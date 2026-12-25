//! `cargo ferrox build` -- orchestrates a build of the target crate.
//!
//! ## Layer 2 wiring
//! Sets `RUSTC_WORKSPACE_WRAPPER` on the child `cargo build` to the
//! `ferrox-mir-driver` binary, so every crate in the target's build graph is
//! compiled through it. Functions not marked `#[ferrox::protect]`/`#[vm]` are
//! untouched by the wrapper (see `ferrox-mir-pass`'s gates), so this is safe
//! to apply to the whole build.
//!
//! ## Working outside Ferrox's own repo (Phase 10i)
//! The driver is found by trying, in order: the `FERROX_MIR_DRIVER` env var,
//! the directory of the running `cargo-ferrox` binary (how an installed pair
//! ships), then Ferrox's dev-workspace `target/debug` (see [`find_mir_driver`]
//! / [`driver_candidates`]). Because the driver links one specific nightly
//! `rustc_driver`, the child build is pinned to that toolchain via
//! `RUSTUP_TOOLCHAIN` (overridable with `--toolchain` / `FERROX_TOOLCHAIN`;
//! see [`resolve_toolchain`]). `--manifest-path` lets the target project live
//! anywhere. None of this applies under `--no-layer2`, which is a plain
//! `cargo build` on the user's own toolchain.
//!
//! The driver is **not** auto-built if missing: building a nightly-only binary
//! from this process opens questions (which nightly, is it installed) out of
//! scope here. A missing driver without `--no-layer2` is a hard error that
//! lists every path searched.

use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use cargo_metadata::Message;
use ferrox_runtime::embed::{self, PatchError};

use crate::cli::BuildArgs;
use crate::error::FerroxError;

pub fn run(args: &BuildArgs) -> Result<(), FerroxError> {
    if args.seed.is_some() && !args.deterministic {
        return Err(FerroxError::SeedWithoutDeterministic);
    }

    let mut metadata_cmd = cargo_metadata::MetadataCommand::new();
    if let Some(manifest) = &args.manifest_path {
        metadata_cmd.manifest_path(manifest);
    }
    let metadata = metadata_cmd.exec().map_err(FerroxError::Metadata)?;

    let target_package = resolve_package(&metadata, args.package.as_deref())?;

    let mut cmd = Command::new("cargo");
    cmd.arg("build");

    if args.release {
        cmd.arg("--release");
    }
    cmd.arg("-p").arg(&target_package);
    if let Some(manifest) = &args.manifest_path {
        cmd.arg("--manifest-path").arg(manifest);
    }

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

        // The driver links one specific nightly `rustc_driver`, so the build's
        // compiler must be that same toolchain. Pin it for the child cargo
        // (rustup honours RUSTUP_TOOLCHAIN); harmless on non-rustup setups,
        // where the user is responsible for matching the toolchain themselves.
        if let Some(toolchain) = resolve_toolchain(
            args.toolchain.as_deref(),
            std::env::var("FERROX_TOOLCHAIN").ok(),
        ) {
            eprintln!(
                "ferrox: pinning toolchain `{toolchain}` for the build (must match \
                 the driver's rustc)"
            );
            cmd.env("RUSTUP_TOOLCHAIN", toolchain);
        }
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

/// The driver binary's file name for this platform.
fn driver_exe_name() -> &'static str {
    if cfg!(windows) {
        "ferrox-mir-driver.exe"
    } else {
        "ferrox-mir-driver"
    }
}

/// Ordered list of places to look for the driver binary:
/// 1. `FERROX_MIR_DRIVER` -- an explicit path the user set (used verbatim).
/// 2. Alongside the running `cargo-ferrox` binary -- how an installed pair
///    ships (both in `~/.cargo/bin`), and also true in the dev `target/`.
/// 3. Ferrox's own dev-workspace `target/debug` -- a convenience fallback.
///
/// Pure (takes its inputs) so the precedence is unit-testable without probing
/// the real filesystem or environment.
fn driver_candidates(
    env_override: Option<PathBuf>,
    exe_dir: Option<PathBuf>,
    dev_fallback: Option<PathBuf>,
) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(path) = env_override {
        candidates.push(path);
    }
    if let Some(dir) = exe_dir {
        candidates.push(dir.join(driver_exe_name()));
    }
    if let Some(path) = dev_fallback {
        candidates.push(path);
    }
    candidates
}

/// Ferrox's own workspace `target/debug/<driver>`, derived from this crate's
/// `CARGO_MANIFEST_DIR` baked in at build time. `None` if that metadata can no
/// longer be read (e.g. the CLI was installed and the source tree is gone),
/// in which case the other candidates carry the search.
fn dev_workspace_driver() -> Option<PathBuf> {
    let own_manifest_dir = env!("CARGO_MANIFEST_DIR");
    let own_metadata = cargo_metadata::MetadataCommand::new()
        .manifest_path(PathBuf::from(own_manifest_dir).join("Cargo.toml"))
        .exec()
        .ok()?;
    Some(
        own_metadata
            .workspace_root
            .as_std_path()
            .join("target")
            .join("debug")
            .join(driver_exe_name()),
    )
}

/// Locates `ferrox-mir-driver` by trying [`driver_candidates`] in order and
/// returning the first that is a file. On failure, the error lists every place
/// searched so the user knows how to point at or build the driver.
fn find_mir_driver() -> Result<PathBuf, FerroxError> {
    let env_override = std::env::var_os("FERROX_MIR_DRIVER").map(PathBuf::from);
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    let candidates = driver_candidates(env_override, exe_dir, dev_workspace_driver());

    for candidate in &candidates {
        if candidate.is_file() {
            return Ok(candidate.clone());
        }
    }

    let searched = candidates
        .iter()
        .map(|p| format!("  {}", p.display()))
        .collect::<Vec<_>>()
        .join("\n");
    Err(FerroxError::DriverNotFound { searched })
}

/// The pinned nightly baked in from `rust-toolchain.toml` at CLI build time, so
/// the default stays in lock-step with the toolchain the driver is built
/// against -- a single source of truth.
const RUST_TOOLCHAIN_TOML: &str = include_str!("../../../../rust-toolchain.toml");

/// Extracts the `channel = "..."` value from a `rust-toolchain.toml`.
fn parse_toolchain_channel(toml: &str) -> Option<&str> {
    for line in toml.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("channel") {
            if let Some(value) = rest.trim_start().strip_prefix('=') {
                let channel = value.trim().trim_matches('"');
                if !channel.is_empty() {
                    return Some(channel);
                }
            }
        }
    }
    None
}

/// Which toolchain to build the Layer 2 pass under: the `--toolchain` flag, then
/// `FERROX_TOOLCHAIN`, then the pinned nightly. `None` only if the flag/env are
/// unset and the baked `rust-toolchain.toml` has no channel (so the child cargo
/// is left on its default toolchain).
fn resolve_toolchain(flag: Option<&str>, env: Option<String>) -> Option<String> {
    flag.map(str::to_string)
        .or(env)
        .or_else(|| parse_toolchain_channel(RUST_TOOLCHAIN_TOML).map(str::to_string))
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
    fn find_mir_driver_succeeds_or_lists_where_it_looked() {
        // The driver's presence depends on whether it has been built on this
        // machine, so accept either outcome -- but a success must name the
        // driver binary, and a failure must list every searched path.
        match find_mir_driver() {
            Ok(path) => assert!(path.display().to_string().contains("ferrox-mir-driver")),
            Err(FerroxError::DriverNotFound { searched }) => {
                assert!(searched.contains("ferrox-mir-driver"));
            }
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn driver_candidates_are_ordered_env_then_exe_dir_then_fallback() {
        let candidates = driver_candidates(
            Some(PathBuf::from("/explicit/driver")),
            Some(PathBuf::from("/exe/dir")),
            Some(PathBuf::from("/dev/target/debug/driver")),
        );
        assert_eq!(candidates[0], PathBuf::from("/explicit/driver"));
        assert_eq!(
            candidates[1],
            PathBuf::from("/exe/dir").join(driver_exe_name())
        );
        assert_eq!(candidates[2], PathBuf::from("/dev/target/debug/driver"));
    }

    #[test]
    fn driver_candidates_skips_missing_sources() {
        assert!(driver_candidates(None, None, None).is_empty());
        let only_exe = driver_candidates(None, Some(PathBuf::from("/bin")), None);
        assert_eq!(only_exe.len(), 1);
        assert_eq!(only_exe[0], PathBuf::from("/bin").join(driver_exe_name()));
    }

    #[test]
    fn parses_the_pinned_channel_from_toolchain_toml() {
        let toml = "[toolchain]\n# comment\nchannel = \"nightly-2026-09-01\"\ncomponents = []\n";
        assert_eq!(parse_toolchain_channel(toml), Some("nightly-2026-09-01"));
        // A commented-out channel is ignored; absence yields None.
        assert_eq!(parse_toolchain_channel("# channel = \"x\"\n"), None);
    }

    #[test]
    fn the_baked_toolchain_toml_has_a_channel() {
        assert!(parse_toolchain_channel(RUST_TOOLCHAIN_TOML).is_some());
    }

    #[test]
    fn toolchain_resolution_prefers_flag_then_env_then_pinned() {
        assert_eq!(
            resolve_toolchain(Some("flagtc"), Some("envtc".into())).as_deref(),
            Some("flagtc")
        );
        assert_eq!(
            resolve_toolchain(None, Some("envtc".into())).as_deref(),
            Some("envtc")
        );
        // Falls back to the pinned channel baked into the binary.
        assert_eq!(
            resolve_toolchain(None, None).as_deref(),
            parse_toolchain_channel(RUST_TOOLCHAIN_TOML)
        );
    }
}
