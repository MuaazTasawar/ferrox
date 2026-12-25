//! `cargo ferrox build` -- orchestrates a build of the target crate.
//!
//! ## Step 7f-ii: Layer 2 wiring
//! Locates `ferrox-mir-driver`'s compiled binary in *ferrox's own*
//! workspace `target/` directory (not the target crate's -- these are
//! different workspaces, since the target crate being protected is not
//! part of the Ferrox workspace itself), and sets
//! `RUSTC_WORKSPACE_WRAPPER` on the child `cargo build` process so every
//! crate in the target's build graph is compiled through it. Functions
//! not marked `#[ferrox::protect]` are untouched by the wrapper (see
//! `ferrox-mir-pass`'s `is_protected` gate, Phase 8) -- this is safe to
//! apply workspace-wide for the target crate's own build.
//!
//! The driver is **not** auto-built if missing: building a nightly-only
//! binary from this stable-toolchain process opens questions (which
//! nightly, does the user have it installed, do we silently install one)
//! this phase isn't scoped to answer. Missing driver + no `--no-layer2`
//! is a hard, clearly-worded error instead.

use std::io::BufReader;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use cargo_metadata::Message;
use ferrox_runtime::embed::{self, PatchError};

use crate::cli::BuildArgs;
use crate::error::FerroxError;

pub fn run(args: &BuildArgs) -> Result<(), FerroxError> {
    let metadata = cargo_metadata::MetadataCommand::new()
        .exec()
        .map_err(FerroxError::Metadata)?;

    let target_package = resolve_package(&metadata, args.package.as_deref())?;

    if args.seed.is_some() && !args.deterministic {
        return Err(FerroxError::SeedWithoutDeterministic);
    }

    let mut cmd = Command::new("cargo");
    cmd.arg("build");

    if args.release {
        cmd.arg("--release");
    }
    cmd.arg("-p").arg(&target_package);

    if args.deterministic {
        cmd.env("FERROX_DETERMINISTIC", "1");
        if let Some(seed) = args.seed {
            cmd.env("FERROX_SEED", seed.to_string());
        }
    }

    if args.no_layer2 {
        eprintln!(
            "ferrox: building package `{target_package}` with --no-layer2 -- \
             Layer 1/3 only, no MIR control-flow flattening"
        );
    } else {
        let driver_path = find_mir_driver()?;
        eprintln!(
            "ferrox: building package `{target_package}` with Layer 2 (MIR \
             flattening) via driver at {}",
            driver_path.display()
        );
        cmd.env("RUSTC_WORKSPACE_WRAPPER", &driver_path);
    }

    // Capture cargo's JSON on stdout to learn the built artifact paths, while
    // letting it render diagnostics and progress to our inherited stderr.
    cmd.arg("--message-format=json-render-diagnostics");
    cmd.stdout(Stdio::piped());

    let mut child = cmd.spawn().map_err(FerroxError::Spawn)?;
    let executables = collect_executables(&mut child)?;
    let status = child.wait().map_err(FerroxError::Spawn)?;
    if !status.success() {
        let detail = match status.code() {
            Some(code) => format!("exit code {code}"),
            None => "terminated by signal".to_string(),
        };
        return Err(FerroxError::CargoBuildFailed { detail });
    }

    patch_checksums(&executables)?;

    Ok(())
}

/// Reads cargo's streamed JSON messages and returns the executable artifacts
/// it reported (the built binaries).
fn collect_executables(child: &mut std::process::Child) -> Result<Vec<PathBuf>, FerroxError> {
    let stdout = child.stdout.take().ok_or_else(|| {
        FerroxError::ArtifactStream(std::io::Error::other("cargo stdout missing"))
    })?;
    let reader = BufReader::new(stdout);

    let mut executables = Vec::new();
    for message in Message::parse_stream(reader) {
        let message = message.map_err(FerroxError::ArtifactStream)?;
        if let Message::CompilerArtifact(artifact) = message {
            if let Some(path) = artifact.executable {
                executables.push(path.into_std_path_buf());
            }
        }
    }
    Ok(executables)
}

/// Embeds the post-link checksum into each built binary that carries the slot.
/// A binary without the slot (one that does not link `ferrox-runtime`, e.g. a
/// Layer 1/2-only build) is reported and skipped, not treated as an error.
fn patch_checksums(executables: &[PathBuf]) -> Result<(), FerroxError> {
    for exe in executables {
        let display = exe.display().to_string();
        let mut bytes = std::fs::read(exe).map_err(|source| FerroxError::ArtifactRead {
            artifact: display.clone(),
            source,
        })?;

        match embed::patch(&mut bytes) {
            Ok(outcome) => {
                std::fs::write(exe, &bytes).map_err(|source| FerroxError::ArtifactWrite {
                    artifact: display.clone(),
                    source,
                })?;
                eprintln!(
                    "ferrox: embedded Layer 3 checksum into {display} \
                     (code hash {:#018x})",
                    outcome.expected_hash
                );
            }
            Err(PatchError::SlotNotFound) => {
                eprintln!(
                    "ferrox: {display} has no checksum slot (ferrox-runtime not \
                     linked) -- skipping post-link patching for it."
                );
            }
            Err(other) => {
                return Err(FerroxError::ChecksumPatchFailed {
                    artifact: display,
                    detail: format!("{other:?}"),
                });
            }
        }
    }
    Ok(())
}

/// Locates `ferrox-mir-driver`'s compiled binary inside *ferrox's own*
/// workspace target directory, by asking `cargo_metadata` for metadata
/// rooted at this crate's own `CARGO_MANIFEST_DIR` (compiled into the
/// `ferrox-cli` binary at build time via `env!`) rather than the current
/// directory, which may be the target crate's own project instead.
fn find_mir_driver() -> Result<PathBuf, FerroxError> {
    let own_manifest_dir = env!("CARGO_MANIFEST_DIR");
    let own_metadata = cargo_metadata::MetadataCommand::new()
        .manifest_path(PathBuf::from(own_manifest_dir).join("Cargo.toml"))
        .exec()
        .map_err(FerroxError::OwnWorkspaceRoot)?;

    let exe_name = if cfg!(windows) {
        "ferrox-mir-driver.exe"
    } else {
        "ferrox-mir-driver"
    };
    let candidate = own_metadata
        .workspace_root
        .as_std_path()
        .join("target")
        .join("debug")
        .join(exe_name);

    if candidate.exists() {
        Ok(candidate)
    } else {
        Err(FerroxError::DriverNotFound {
            expected_path: candidate.display().to_string(),
        })
    }
}

/// Resolves which package to build: `--package <name>` if given (validated
/// against the workspace's actual member list), the workspace's sole
/// member if there is exactly one and none was named, or an explicit
/// "ambiguous, pass --package" error otherwise.
fn resolve_package(
    metadata: &cargo_metadata::Metadata,
    requested: Option<&str>,
) -> Result<String, FerroxError> {
    let members: Vec<String> = metadata
        .workspace_packages()
        .iter()
        .map(|p| p.name.clone())
        .collect();

    match requested {
        Some(name) => {
            if members.iter().any(|m| m == name) {
                Ok(name.to_string())
            } else {
                Err(FerroxError::UnknownPackage {
                    requested: name.to_string(),
                    available: members.join(", "),
                })
            }
        }
        None => match members.as_slice() {
            [] => Err(FerroxError::NoWorkspaceMembers),
            [only] => Ok(only.clone()),
            many => Err(FerroxError::AmbiguousPackage {
                available: many.join(", "),
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn this_workspace_metadata() -> cargo_metadata::Metadata {
        cargo_metadata::MetadataCommand::new()
            .exec()
            .expect("cargo metadata must succeed when running ferrox-cli's own test suite")
    }

    #[test]
    fn resolve_package_finds_a_real_known_member() {
        let metadata = this_workspace_metadata();
        let resolved = resolve_package(&metadata, Some("ferrox-strings"));
        assert_eq!(resolved.unwrap(), "ferrox-strings");
    }

    #[test]
    fn resolve_package_errors_clearly_on_unknown_name() {
        let metadata = this_workspace_metadata();
        let err = resolve_package(&metadata, Some("not-a-real-crate-xyz")).unwrap_err();
        match err {
            FerroxError::UnknownPackage {
                requested,
                available,
            } => {
                assert_eq!(requested, "not-a-real-crate-xyz");
                assert!(available.contains("ferrox-strings"));
            }
            other => panic!("expected UnknownPackage, got {other:?}"),
        }
    }

    #[test]
    fn resolve_package_is_ambiguous_without_a_name_in_this_multi_member_workspace() {
        let metadata = this_workspace_metadata();
        let err = resolve_package(&metadata, None).unwrap_err();
        assert!(matches!(err, FerroxError::AmbiguousPackage { .. }));
    }

    #[test]
    fn find_mir_driver_resolves_to_this_real_workspace_target_dir() {
        // Doesn't assert the driver binary actually exists (that depends
        // on whether `cargo build -p ferrox-mir-pass --bin
        // ferrox-mir-driver` has been run on this machine) -- just that
        // the path construction lands in the right workspace's target
        // dir, not some other directory.
        let result = find_mir_driver();
        let path_str = match &result {
            Ok(p) => p.display().to_string(),
            Err(FerroxError::DriverNotFound { expected_path }) => expected_path.clone(),
            Err(other) => panic!("unexpected error: {other:?}"),
        };
        assert!(path_str.contains("ferrox-mir-driver"));
        assert!(path_str.contains("target"));
    }
}
