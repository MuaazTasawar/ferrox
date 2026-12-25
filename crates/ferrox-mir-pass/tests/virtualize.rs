//! End-to-end proof of Phase 10g code generation: build a real crate through
//! `ferrox-mir-driver` (the way `cargo ferrox build` does), run it, and check
//! both that its virtualized functions behave exactly like native twins (the
//! crate's own asserts) and that the pass reports virtualizing the marked
//! functions and no others.
//!
//! This drives a child `cargo build` so that cargo supplies the correct
//! `ferrox-vm` rlib; the driver is wired in as `RUSTC_WORKSPACE_WRAPPER`.

use std::path::PathBuf;
use std::process::{Command, Output};

const VIRTUALIZED: [&str; 6] = [
    "vm_arith", "vm_u8", "vm_div", "vm_loop", "vm_pred", "vm_match",
];

fn describe(output: &Output) -> String {
    format!(
        "status: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Builds the fixture crate through the driver at one optimization level, runs
/// it, and returns the pass's debug log (forwarded on cargo's stderr).
fn build_and_run(profile_dir: &str, release: bool) -> String {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/virtualize_crate/Cargo.toml");
    let target_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(profile_dir);
    // Cargo's fingerprint does not track changes to the driver binary wired in
    // via RUSTC_WORKSPACE_WRAPPER, so build from a clean directory to be sure
    // the current driver actually runs.
    let _ = std::fs::remove_dir_all(&target_dir);

    let mut build = Command::new(env!("CARGO"));
    build
        .arg("build")
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&target_dir)
        .env(
            "RUSTC_WORKSPACE_WRAPPER",
            env!("CARGO_BIN_EXE_ferrox-mir-driver"),
        )
        .env("FERROX_MIR_DEBUG", "1")
        // Overflow checks on at every level so the panic-path asserts fire.
        .env("RUSTFLAGS", "-Coverflow-checks=on");
    if release {
        build.arg("--release");
    }
    let built = build.output().expect("run cargo build");
    assert!(
        built.status.success(),
        "build failed:\n{}",
        describe(&built)
    );

    let exe = target_dir
        .join(profile_dir)
        .join(format!("virtualize-crate{}", std::env::consts::EXE_SUFFIX));
    let ran = Command::new(&exe).output().expect("run virtualized binary");
    assert!(ran.status.success(), "run failed:\n{}", describe(&ran));
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout).trim(),
        "all checks passed"
    );

    String::from_utf8_lossy(&built.stderr).into_owned()
}

fn assert_only_marked_functions_virtualized(log: &str) {
    for name in VIRTUALIZED {
        assert!(
            log.contains(&format!("virtualized \"{name}\"")),
            "{name} was not virtualized:\n{log}"
        );
    }
    assert!(
        !log.contains("virtualized \"plain_"),
        "a native twin was virtualized:\n{log}"
    );
}

#[test]
fn debug_build_runs_virtualized_and_matches_native() {
    let log = build_and_run("debug", false);
    assert_only_marked_functions_virtualized(&log);
}

#[test]
fn release_build_runs_virtualized_and_matches_native() {
    let log = build_and_run("release", true);
    assert_only_marked_functions_virtualized(&log);
}
