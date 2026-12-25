//! End-to-end tests for `ferrox-mir-driver`: compile a fixture program with
//! the real driver binary, run the result, and check both its behaviour and
//! which functions the pass reports having transformed.
//!
//! Optimized and unoptimized builds are both covered because malformed MIR
//! can work without optimizations and break only once LLVM relies on it.

use std::path::PathBuf;
use std::process::{Command, Output};

const BRANCHING_FUNCTIONS: [&str; 6] = [
    // `protected_calls` has no branches -- only a chain of helper calls -- so
    // it exercises Phase 10h's call-return-edge flattening specifically.
    "protected_calls",
    "protected_classify",
    "protected_nested_loop",
    "protected_match",
    "protected_early_exit",
    "protected_drops",
];

fn describe(output: &Output) -> String {
    format!(
        "status: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Compiles and runs the fixture, returning the pass's debug log.
fn compile_and_run(test_name: &str, rustc_args: &[&str], cargo_style: bool) -> String {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/control_flow.rs");
    let out_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test_name);
    std::fs::create_dir_all(&out_dir).expect("create output directory");
    let exe = out_dir.join(format!("fixture{}", std::env::consts::EXE_SUFFIX));

    let mut driver = Command::new(env!("CARGO_BIN_EXE_ferrox-mir-driver"));
    if cargo_style {
        // How cargo calls a RUSTC_WORKSPACE_WRAPPER: real rustc path first.
        driver.arg("rustc");
    }
    let compiled = driver
        .arg(&fixture)
        .args(["--edition=2021", "--crate-name=fixture"])
        .args(rustc_args)
        .arg("-o")
        .arg(&exe)
        .env("FERROX_MIR_DEBUG", "1")
        .output()
        .expect("run ferrox-mir-driver");
    assert!(compiled.status.success(), "{}", describe(&compiled));

    let ran = Command::new(&exe).output().expect("run compiled fixture");
    assert!(ran.status.success(), "{}", describe(&ran));
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout).trim(),
        "all checks passed"
    );

    String::from_utf8_lossy(&compiled.stderr).into_owned()
}

fn assert_only_marked_functions_flattened(log: &str) {
    for name in BRANCHING_FUNCTIONS {
        assert!(
            log.contains(&format!("flattened \"{name}\"")),
            "{name} was not flattened:\n{log}"
        );
    }
    assert!(
        !log.contains("flattened \"plain_"),
        "an unmarked function was flattened:\n{log}"
    );
    assert!(
        !log.contains("flattened \"protected_straight_line\""),
        "a function without branches was reported as flattened:\n{log}"
    );
}

#[test]
fn unoptimized_build_is_flattened_and_correct() {
    let log = compile_and_run("opt0", &["-Copt-level=0"], false);
    assert_only_marked_functions_flattened(&log);
}

#[test]
fn optimized_build_is_flattened_and_correct() {
    let log = compile_and_run("opt3", &["-Copt-level=3"], false);
    assert_only_marked_functions_flattened(&log);
}

#[test]
fn overflow_checks_with_optimizations_are_correct() {
    let log = compile_and_run(
        "opt3-checked",
        &["-Copt-level=3", "-Coverflow-checks=on"],
        false,
    );
    assert_only_marked_functions_flattened(&log);
}

#[test]
fn cargo_wrapper_invocation_is_supported() {
    let log = compile_and_run("wrapper", &["-Copt-level=0"], true);
    assert_only_marked_functions_flattened(&log);
}
