<p align="center">
  <img src="docs/assets/ferrox-hero.svg" alt="Ferrox — layered binary hardening for Rust" width="880">
</p>

<p align="center">
  <a href="https://github.com/MuaazTasawar/ferrox/actions/workflows/ci.yml"><img src="https://github.com/MuaazTasawar/ferrox/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT">
  <img src="https://img.shields.io/badge/rust-nightly--pinned-e8590c.svg" alt="Rust: pinned nightly">
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20Linux-4dabf7.svg" alt="Platforms">
</p>

# Ferrox

**Ferrox makes a compiled Rust binary meaningfully harder to read, patch, and
pull secrets out of with a disassembler** — through four independent, opt-in
layers wired into an ordinary `cargo ferrox build`.

It is **not** DRM and makes no claim of stopping a determined human analyst. It
raises the cost of static and casual dynamic analysis, honestly and measurably.
See [Security posture](#-security-posture) and
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for exactly what it does and does
not buy you, and the [legitimate-use statement](#-license--legitimate-use).

---

## ✨ The four layers

| Layer | Entry point | What it does |
|------:|-------------|--------------|
| **1** | `enc!("...")` | Encrypts string literals at compile time (per-build key via `ferrox-keygen` in `build.rs`); decrypted only on use, so they never appear in `strings`. |
| **2** | `#[protect]` | Control-flow-flattens the function's MIR and inserts opaque predicates, via a custom `rustc` driver. Active under `cargo ferrox build`; an inert marker under plain `cargo build`. |
| **3** | `ferrox-runtime` | `init()` installs a silent release-mode panic hook and a background checksum thread; `anti_debug::{timing,linux,windows}::check()` and a post-link code checksum detect debuggers and tampering. |
| **4** | `#[vm]` | Lowers the function's MIR to encrypted bytecode run by the `ferrox-vm` interpreter — the native instructions are gone entirely. Active under `cargo ferrox build`. |

Layers are independent: a function can use `enc!` alone, be `#[protect]`-flattened,
or be fully `#[vm]`-virtualized.

---

## 🏗️ Architecture

```mermaid
flowchart LR
  subgraph src["Your Rust crate"]
    A1["enc! string literal"]
    A2["#[protect] fn"]
    A3["#[vm] fn"]
  end

  subgraph build["cargo ferrox build"]
    direction TB
    L1["Layer 1 — string encryption<br/>ferrox-strings + keygen"]
    L2["Layer 2 — MIR flattening<br/>ferrox-mir-driver"]
    L4["Layer 4 — virtualization<br/>ferrox-vm bytecode"]
    CK["post-link checksum<br/>ferrox-cli patches .text hash"]
  end

  OUT(["Hardened binary + Layer 3 runtime<br/>anti-tamper · anti-debug"])

  A1 --> L1 --> OUT
  A2 --> L2 --> OUT
  A3 --> L4 --> OUT
  L1 -.-> CK
  L2 -.-> CK
  L4 -.-> CK
  CK --> OUT
```

How `cargo ferrox build` drives a normal cargo build through the custom driver,
then patches the binary:

```mermaid
sequenceDiagram
  autonumber
  participant U as You
  participant C as cargo-ferrox
  participant Cargo as cargo
  participant D as ferrox-mir-driver
  participant Bin as output binary
  U->>C: cargo ferrox build -p app
  C->>Cargo: cargo build (RUSTC_WORKSPACE_WRAPPER = driver)
  Cargo->>D: compile each crate
  Note over D: Layer 2 flatten /<br/>Layer 4 lower, on MIR
  D-->>Cargo: object code
  Cargo-->>C: linked binary
  C->>Bin: embed Layer 3 checksum<br/>(patch .text hash into a read-only slot)
  C-->>U: hardened binary ✓
```

---

## 🎬 See it work

A full hardening build, then proof the encrypted key never reaches the binary:

<p align="center">
  <img src="docs/assets/ferrox-pipeline.svg" alt="cargo ferrox build output" width="820">
</p>

And the `ferrox-redteam` harness scoring a protected binary against its baseline
with radare2 — real measured output:

<p align="center">
  <img src="docs/assets/ferrox-scorecard.svg" alt="ferrox-redteam scorecard" width="840">
</p>

---

## 🚀 Quick start

### Prerequisites

Ferrox's MIR work uses nightly-only `rustc` internals (`rustc_driver`,
`rustc_middle`, …), so it is pinned to an exact nightly in
[`rust-toolchain.toml`](rust-toolchain.toml). `rustup` installs it automatically
on first build; CI fails fast if that exact toolchain is unavailable rather than
silently using another nightly.

### Build & install

```sh
git clone https://github.com/MuaazTasawar/ferrox
cd ferrox
cargo build --workspace                        # builds the CLI and the MIR driver

cargo install --path crates/ferrox-cli         # the `cargo ferrox` subcommand
cargo install --path crates/ferrox-mir-pass    # the ferrox-mir-driver it invokes
```

Installing both puts `cargo-ferrox` and `ferrox-mir-driver` in the same
`~/.cargo/bin`, which is how the CLI finds the driver. If it lives elsewhere,
point the CLI at it with `FERROX_MIR_DRIVER` (a full path to the driver binary).

### Use it

```sh
cargo ferrox build -p my-app --release    # Layers 1-4, as the code opts in
cargo ferrox build -p my-app --no-layer2  # skip MIR flattening (Layers 1/3 only)
```

Pass `--manifest-path` to build a project outside this repo, and `--toolchain`
(or `FERROX_TOOLCHAIN`) to override the pinned nightly.

---

## 🧩 Using Ferrox in your crate

Add the layers you want (see [`examples/license-checker`](examples/license-checker)
for a complete, working template, including the `build.rs` that wires up the
per-build key):

```toml
[dependencies]
ferrox-macros  = { git = "https://github.com/MuaazTasawar/ferrox" }
ferrox-strings = { git = "https://github.com/MuaazTasawar/ferrox" }
ferrox-runtime = { git = "https://github.com/MuaazTasawar/ferrox" }

[build-dependencies]
ferrox-keygen  = { git = "https://github.com/MuaazTasawar/ferrox" } # enc!'s per-build key
```

```rust
use ferrox_macros::{enc, protect};
use ferrox_runtime::{self, anti_debug, tamper_detected};

// Layer 2: this function's control flow is flattened under `cargo ferrox build`.
#[protect]
fn check_license(key: &str) -> bool {
    // Layer 1: the literal is never stored in cleartext.
    key == enc!("FERROX-DEMO-1234-5678")
}

fn main() {
    ferrox_runtime::init();          // Layer 3: panic hook + checksum thread
    anti_debug::timing::check();     // sprinkle anti-debug checks around

    let ok = check_license(std::env::args().nth(1).unwrap_or_default().as_str());
    if ok && !tamper_detected() {    // flip to failure if the binary was patched
        println!("License valid -- thank you.");
    } else {
        println!("Invalid license key.");
    }
}
```

Build it with `cargo ferrox build` (not plain `cargo build`) to get Layers 2 and
4; Layers 1 and 3 are active either way.

---

## 🛡️ Security posture

Ferrox raises the cost of analysis; it does not make a binary unbreakable. The
honest boundaries are in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

To measure effect on your own binaries, the `ferrox-redteam` harness (shown
above) scores a protected binary against its baseline with radare2 or Ghidra —
cleartext secret exposure plus per-function control-flow divergence. It exits
non-zero if a named secret leaks, so it can gate CI. Methodology and measured
numbers are in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

---

## 💻 Platform support

Developed and tested primarily on **Windows x86-64** and **Linux x86-64** — both
built and tested in CI, including the full `cargo ferrox build` pipeline. The
post-link checksum and anti-debug checks are OS-specific (PE/ELF, Windows/Linux
APIs). Other targets are not yet verified.

---

## 📦 Repository layout

| Crate | Role |
|-------|------|
| `ferrox-cli` | The `cargo ferrox` subcommand (orchestration + checksum embedding). |
| `ferrox-macros` | `enc!`, `#[protect]`, `#[vm]`. |
| `ferrox-strings` | Layer 1 string-encryption runtime. |
| `ferrox-keygen` | Per-build key generation, used from a consumer's `build.rs`. |
| `ferrox-runtime` | Layer 3: anti-tamper, anti-debug, panic hook, checksum format. |
| `ferrox-mir-pass` | The `ferrox-mir-driver` `rustc` front-end (Layers 2 & 4 lowering). |
| `ferrox-vm` | Layer 4 bytecode interpreter. |
| `ferrox-redteam` | Disassembler-driven scorecard of protected vs baseline binaries. |

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for how they fit together and
[`CHANGELOG.md`](CHANGELOG.md) for the per-phase history.

---

## 📄 License & legitimate use

Ferrox is [MIT-licensed](LICENSE). It is intended for protecting software you
have the right to protect — your own code, your employer's, or a client's with
permission. Do not use it to conceal malware or to obstruct analysis of software
you are not authorized to modify. Full statement in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) (NF10).
