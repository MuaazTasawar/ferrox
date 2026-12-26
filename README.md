# Ferrox

> A layered binary-hardening toolchain for Rust: compile-time string
> encryption, MIR control-flow flattening, runtime anti-tamper/anti-debug, and
> MIR-level virtualization -- driven by an ordinary `cargo ferrox build`.

Ferrox makes a compiled Rust binary meaningfully harder to read, patch, and
pull secrets out of with a disassembler. It is **not** DRM and makes no claim of
stopping a determined human analyst; see
[Security posture](#security-posture) and
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for exactly what it does and does
not buy you, and the [legitimate-use statement](#license--legitimate-use).

## The four layers

| Layer | Entry point | What it does |
|------:|-------------|--------------|
| 1 | `enc!("...")` | Encrypts string literals at compile time (per-build key via `ferrox-keygen` in `build.rs`); they are decrypted only when used, so they never appear in `strings` output. |
| 2 | `#[protect]` | Control-flow-flattens the function's MIR and inserts opaque predicates, via a custom `rustc` driver. Active only under `cargo ferrox build`; an inert marker under plain `cargo build`. |
| 3 | `ferrox-runtime` | `init()` installs a silent release-mode panic hook and a background checksum thread; `anti_debug::{timing,linux,windows}::check()` and a post-link code checksum detect debuggers and tampering. |
| 4 | `#[vm]` | Lowers the function's MIR to encrypted bytecode run by the `ferrox-vm` interpreter, so the native instructions are gone entirely. Active only under `cargo ferrox build`. |

Layers are opt-in and independent: a function can use `enc!` alone, be
`#[protect]`-flattened, or be fully `#[vm]`-virtualized.

## Prerequisites

Ferrox's MIR work uses nightly-only `rustc` internals (`rustc_driver`,
`rustc_middle`, …), so it is pinned to an exact nightly in
[`rust-toolchain.toml`](rust-toolchain.toml). `rustup` installs it automatically
on first build; CI fails fast if that exact toolchain is unavailable rather than
silently using another nightly.

## Build from source

```sh
git clone https://github.com/MuaazTasawar/ferrox
cd ferrox
cargo build --workspace          # builds the CLI and the MIR driver together
```

Install the two binaries so `cargo ferrox` works from anywhere. Installing both
puts `cargo-ferrox` and `ferrox-mir-driver` in the same `~/.cargo/bin`, which is
how the CLI discovers the driver:

```sh
cargo install --path crates/ferrox-cli        # the `cargo ferrox` subcommand
cargo install --path crates/ferrox-mir-pass   # the ferrox-mir-driver it invokes
```

If the driver lives elsewhere, point the CLI at it with `FERROX_MIR_DRIVER`
(a full path to the `ferrox-mir-driver` binary).

## Usage

Build any crate through the hardening pipeline exactly as you would with cargo:

```sh
cargo ferrox build -p my-app --release   # Layers 1-4 as the code opts into them
cargo ferrox build -p my-app --no-layer2 # skip MIR flattening (Layers 1/3 only)
```

`cargo ferrox build` runs a normal `cargo build` with the Ferrox `rustc` driver
wired in, then embeds the post-link checksum into the output binary. Pass
`--manifest-path` to build a project outside this repository, and `--toolchain`
(or `FERROX_TOOLCHAIN`) to override the pinned nightly.

## Using Ferrox in your crate

Add the layers you want as dependencies (see
[`examples/license-checker`](examples/license-checker) for a complete, working
template, including the `build.rs` that wires up the per-build key):

```toml
[dependencies]
ferrox-macros  = { git = "https://github.com/MuaazTasawar/ferrox" }
ferrox-strings = { git = "https://github.com/MuaazTasawar/ferrox" }
ferrox-runtime = { git = "https://github.com/MuaazTasawar/ferrox" }

[build-dependencies]
ferrox-keygen  = { git = "https://github.com/MuaazTasawar/ferrox" } # for enc!'s per-build key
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
    // Flip to the failure path if the binary was tampered with.
    if ok && !tamper_detected() {
        println!("License valid -- thank you.");
    } else {
        println!("Invalid license key.");
    }
}
```

Build it with `cargo ferrox build` (not plain `cargo build`) to get Layers 2
and 4; Layers 1 and 3 are active either way.

## Security posture

Ferrox raises the cost of static and casual dynamic analysis; it does not make a
binary unbreakable. The honest boundaries are in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

To measure effect on your own binaries, the `ferrox-redteam` harness scores a
protected binary against its baseline with radare2 or Ghidra -- cleartext secret
exposure plus per-function control-flow divergence. Methodology and measured
numbers are in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

## Platform support

Developed and tested primarily on **Windows x86-64** and **Linux x86-64** (both
built and tested in CI, including the full `cargo ferrox build` pipeline). The
post-link checksum and anti-debug checks are OS-specific (PE/ELF, Windows/Linux
APIs). Other targets are not yet verified.

## Repository layout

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

## License & legitimate use

Ferrox is [MIT-licensed](LICENSE). It is intended for protecting software you
have the right to protect -- your own code, your employer's, or a client's with
permission. Do not use it to conceal malware or to obstruct analysis of software
you are not authorized to modify. See the full statement in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) (NF10).
