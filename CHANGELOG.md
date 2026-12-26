# Changelog

All notable changes to Ferrox are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versioning follows [Semantic Versioning](https://semver.org/) (NF5).

## [Unreleased]

### Fixed
- CI: the stable-Linux `cargo test` job hung until GitHub's 6-hour timeout.
  `init()` / `checksum::start()` spawned the perpetual anti-tamper watcher
  thread inside the test process, leaving it running after the harness finished
  so `cargo test` waited on it forever. The watcher is now skipped under
  `cfg(test)` and when `FERROX_DISABLE_ANTITAMPER_THREAD` is set (also a
  supported opt-out for embedders), and every CI job now sets `timeout-minutes`
  so any future hang fails fast instead of burning six hours.

## [0.1.0] - 2026-12-26

First tagged release: the full four-layer pipeline (`enc!`, `#[protect]`,
runtime anti-tamper/anti-debug, `#[vm]`) driven by `cargo ferrox build`, with
the `ferrox-redteam` validation harness, docs, and Linux + Windows CI.

### Added
- Workspace scaffold: `ferrox-cli`, `ferrox-macros`, `ferrox-strings`,
  `ferrox-keygen`, `ferrox-runtime`, `ferrox-mir-pass`, `ferrox-vm`,
  `ferrox-redteam` crates.
- Pinned nightly toolchain (`rust-toolchain.toml`) for future `rustc_driver`
  work in `ferrox-mir-pass`.
- CI pipeline: build, test, clippy (`-D warnings`), fmt check.
- Initial `docs/THREAT_MODEL.md` and `docs/ARCHITECTURE.md`.

- `cargo ferrox build` runs Layer 2 through `ferrox-mir-driver`;
  `--no-layer2` opts out explicitly.
- End-to-end driver tests: a fixture is compiled by `ferrox-mir-driver` with
  and without optimizations, then run and compared against unprotected twins.
- `#[ferrox::vm]` functions are lowered to bytecode: all integer types up to
  64 bits, `bool`, `char`, casts, overflow and division checks, and any
  control flow. Tested against native execution. The bytecode does not replace
  the native code yet.

- `#[ferrox::vm]` functions are now **virtualized**: the compiler replaces the
  whole function body with a call into the `ferrox-vm` interpreter over the
  function's bytecode, so the real logic no longer appears as native
  instructions. A crate using `#[ferrox::vm]` must add `ferrox-vm` as a
  dependency; a marked function that cannot be lowered is left native and
  reported under `FERROX_MIR_DEBUG=1`.
- The embedded bytecode is sealed with a fresh key on every build (RC4, keyed
  per function), so no two builds embed the same blob -- one cracked copy does
  not transfer to another build.
- `ferrox-mir-driver` force-loads `ferrox-vm` (via the `--extern force:`
  modifier) so a `#[vm]` function's crate links the interpreter even though its
  source never names it.

- **Post-link checksum embedding (Layer 3).** `cargo ferrox build` now hashes
  each built binary's `.text` section after linking and patches the value into
  a reserved slot in read-only data (`ferrox-runtime::embed`). At startup the
  runtime re-reads its own file and compares, so a binary **statically patched
  before it ran** is detected -- the gap the in-memory trust-on-first-run check
  could not close. The slot sits outside the hashed region, so patching it does
  not disturb the hash. An end-to-end test builds, patches, tampers, and
  confirms detection on Windows.
- **Call-return-edge flattening (Layer 2).** Control-flow flattening now routes
  a protected function's `Call` return edges through the dispatcher too, so
  even a body whose only control flow is a chain of calls is flattened. Ferrox's
  own injected marker calls are left alone, so genuinely straight-line bodies
  are still untouched.
- **Second Linux anti-debug check.** `anti_debug::linux::check_tracer_pid`
  reads `/proc/self/status`'s `TracerPid` field -- a passive detection that,
  unlike the `PTRACE_TRACEME` probe, does not perturb the process's trace
  state. The field parser is unit-tested on every platform.

- **`cargo ferrox build` works outside Ferrox's own repo.** The driver is now
  found via `FERROX_MIR_DRIVER`, then next to the `cargo-ferrox` binary, then
  the dev workspace -- a missing driver lists every path searched. The build is
  pinned to the driver's nightly toolchain via `RUSTUP_TOOLCHAIN` (overridable
  with `--toolchain` / `FERROX_TOOLCHAIN`) so the wrapped `rustc` matches the
  driver's `rustc_driver`, and `--manifest-path` lets the target project live
  anywhere.

- **Red-team harness (`ferrox-redteam`).** Compares a protected binary against
  its baseline with a disassembly engine and prints a 0-100 scorecard: cleartext
  **secret exposure** (a leaked secret caps the verdict at WEAK and exits
  non-zero so it can gate CI) plus **control-flow divergence** (basic-block and
  cyclomatic) of the functions protection touched, matched by stable symbol name
  so linked `std`/library code and address-named functions can't dilute or
  spoof the signal; it falls back to whole-binary totals, and says so, when no
  symbols are matchable. radare2 (`scripts/analyze.py`) and Ghidra headless
  (`scripts/ghidra_analyze.py`) engines. Verified end-to-end with radare2 6.2.6;
  the metrics/scoring logic is unit-tested independently of whether a
  disassembler is installed. `fixtures/bench_lib` is an exported-symbol fixture
  built both ways for a clean per-function measurement, and `docs/BENCHMARKS.md`
  records the measured numbers and their honest interpretation.

- **Release & CI.** Top-level `README.md`, an MIT `LICENSE` file, a Windows CI
  job (pinned nightly: whole-workspace build + test, exercising the Windows-only
  runtime and checksum code), and an end-to-end `cargo ferrox build` pipeline
  job on both Linux and Windows that hardens `license-checker` through all
  layers and asserts it still runs and leaks no cleartext secret.

### Fixed
- Windows: the runtime checksum covered writable data, so every protected
  program reported itself as tampered within seconds. It now covers only the
  code section.
- Flattened loops no longer re-run `StorageLive` on live locals, which is
  undefined behaviour in MIR.
- Functions without branches are no longer reported as flattened.
- `#[ferrox::vm]` functions were always rejected because of their own marker
  call.

### Non-Goals (reaffirmed from day one, see docs/THREAT_MODEL.md)
- Not unbreakable -- raises cost, not impossibility.
- Not a malware-packing tool -- targets protecting your own shipped binary.
- Not cross-language -- Rust only, v1.
