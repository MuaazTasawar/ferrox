//! End-to-end proof of Phase 10h's post-link checksum embedding: build a real
//! binary that links `ferrox-runtime`, embed its code hash with
//! [`ferrox_runtime::embed::patch`], and confirm it runs clean -- then flip a
//! byte in its `.text` section on disk and confirm the runtime flags it as
//! tampered.
//!
//! Gated to Windows: the dev platform, and the one where flipping a trailing
//! `.text` byte reliably hits padding rather than a live instruction. The
//! parsers and patcher are unit-tested cross-platform in `embed`.
#![cfg(target_os = "windows")]

use std::path::PathBuf;
use std::process::Command;

use ferrox_runtime::embed;

const TAMPER_EXIT_CODE: i32 = 7;

fn build_probe() -> PathBuf {
    let manifest =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/checksum_probe/Cargo.toml");
    let target_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("checksum_probe");
    // Fresh build so the slot is definitely present and unpatched.
    let _ = std::fs::remove_dir_all(&target_dir);

    let built = Command::new(env!("CARGO"))
        .args(["build", "--manifest-path"])
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&target_dir)
        .output()
        .expect("run cargo build for the probe");
    assert!(
        built.status.success(),
        "probe build failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&built.stdout),
        String::from_utf8_lossy(&built.stderr)
    );

    let exe = target_dir.join("debug").join("checksum-probe.exe");
    assert!(exe.exists(), "probe exe not found at {}", exe.display());
    exe
}

fn run(exe: &PathBuf) -> i32 {
    Command::new(exe)
        .output()
        .expect("run the probe")
        .status
        .code()
        .expect("probe exited with a code")
}

#[test]
fn embedded_checksum_detects_a_static_text_patch() {
    let exe = build_probe();

    // 1. Unpatched: the slot flag is 0, so the embedded check stays dormant
    //    and the binary runs clean.
    assert_eq!(run(&exe), 0, "unpatched probe should not report tamper");

    // 2. Patch in the real code hash, then run: still clean, because the code
    //    matches what was embedded.
    let mut bytes = std::fs::read(&exe).expect("read probe");
    let outcome = embed::patch(&mut bytes).expect("probe must carry a checksum slot");
    std::fs::write(&exe, &bytes).expect("write patched probe");
    assert_eq!(run(&exe), 0, "faithfully patched probe should run clean");

    // 3. Flip a byte in .text on disk (its trailing padding, so execution is
    //    unaffected) and run again: the on-disk hash no longer matches the
    //    embedded expectation, so the runtime must flag tampering.
    let mut tampered = std::fs::read(&exe).expect("re-read patched probe");
    let text = embed::text_file_range(&tampered).expect("probe has a .text section");
    let victim = text.end - 1;
    tampered[victim] ^= 0xff;
    assert_ne!(
        embed::hash_text(&tampered),
        Some(outcome.expected_hash),
        "flipping a .text byte must change the code hash"
    );
    std::fs::write(&exe, &tampered).expect("write tampered probe");
    assert_eq!(
        run(&exe),
        TAMPER_EXIT_CODE,
        "statically tampered probe must be detected"
    );
}
