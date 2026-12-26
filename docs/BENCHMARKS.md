# Ferrox Benchmarks & Red-Team Results

This document records two things:

1. **Cost** -- the size (and, where measured, runtime) overhead each layer adds.
2. **Effect** -- what a disassembler sees differently in a protected binary,
   scored by the `ferrox-redteam` harness.

All figures are reproducible with the commands shown. Numbers below were
collected on the Ferrox dev machine (Windows x86-64); absolute values vary by
toolchain and host, so the **ratios** matter more than the raw bytes.

> Honesty note (NF10, and the project's general stance): this is a red-team
> *sanity signal*, not a proof of strength. The score answers "did the
> protection measurably change the binary, and are the secrets gone?" -- it is
> not a claim about resistance to a determined human analyst. The threat model
> (`docs/THREAT_MODEL.md`) states the real boundaries.

## The `ferrox-redteam` harness

`ferrox-redteam` compares a **protected** binary against its **baseline** using
a disassembly engine and prints a 0-100 scorecard across three dimensions:

| Dimension | What it measures | Weight |
|---|--:|--:|
| secret protection | named cleartext secrets present in baseline but gone from the protected build (else overall visible-string reduction) | 40 |
| basic-block divergence | how far the recovered basic-block count of the changed functions moves from baseline, either direction (full marks at 50%) | 30 |
| cyclomatic divergence | same, for summed cyclomatic complexity of the changed functions (full marks at 50%) | 30 |

A leaked secret caps the verdict at `WEAK` regardless of divergence. Size
overhead is reported but not scored (it is a cost, not an effect).

Control flow is scored by **divergence**, not one-directional "inflation":
flattening does not reliably give a disassembler *more* basic blocks -- the
dispatcher defeats its linear sweep, so it often recovers *fewer* clean blocks
and a different complexity. What matters is that the recovered CFG no longer
matches the clean baseline. Divergence is measured only over functions matched
by a **stable symbol name** across both builds; address-named functions
(radare2 `fcn.*`, Ghidra `FUN_*`) are ignored because their addresses shift
between builds. When neither binary carries stable symbols, the scorer falls
back to whole-binary totals (and says so).

### Engines

- **radare2** (default): needs `rabin2` and `r2` on `PATH`. Driven by
  `crates/ferrox-redteam/scripts/analyze.py`.
- **Ghidra**: set `GHIDRA_HEADLESS` to the `analyzeHeadless` launcher; driven by
  `crates/ferrox-redteam/scripts/ghidra_analyze.py`.

### Running it

```sh
# radare2 (default)
ferrox-redteam baseline.exe protected.exe \
    --secret "LICENSE-SECRET-KEY" --format markdown

# Ghidra
GHIDRA_HEADLESS=/opt/ghidra/support/analyzeHeadless \
    ferrox-redteam baseline.exe protected.exe --engine ghidra
```

It exits non-zero if a named secret leaked, so it can gate CI.

## Methodology

The comparison that isolates **Layer 2** (MIR control-flow flattening) is:

```sh
# baseline: Layer 1 (string encryption) + Layer 3 (runtime), no flattening
cargo ferrox build --no-layer2 -p <pkg>
# protected: + Layer 2 flattening (+ Layer 4 virtualization where #[vm] is used)
cargo ferrox build -p <pkg>
```

To show control-flow divergence on one function, the fixture
`crates/ferrox-redteam/fixtures/bench_lib` exports a single branch-heavy,
`#[protect]`-flattened `#[no_mangle]` function (`ferrox_bench`). Because it is
exported, it keeps a **stable symbol name** in both builds, which is what lets a
disassembler match the same function across them (ordinary Rust functions on
Windows live in the PDB, so radare2 sees them only as address-named `fcn.*` and
cannot match them -- see the interpretation below). Build it twice:

```sh
cargo build  --manifest-path crates/ferrox-redteam/fixtures/bench_lib/Cargo.toml   # baseline
cargo ferrox build --manifest-path crates/ferrox-redteam/fixtures/bench_lib/Cargo.toml  # protected
```

## Results

All numbers below are from radare2 **6.2.6** on Windows x86-64, debug builds.
Treat them as a small, honest sample, not a headline.

### Size cost

| Target | Metric | Baseline | Protected | Δ |
|---|---|--:|--:|--:|
| license-checker | `.text` VirtualSize | 174,670 B | 174,782 B | +112 B (+0.06%) |
| bench_lib (cdylib) | `.text` raw size | 81,920 B | 83,456 B | +1,536 B (+1.9%) |
| bench_lib (cdylib) | file size | 117,248 B | 118,784 B | +1.3% |

Overhead scales with the size of the protected functions, not the whole binary:
the license-checker's `.text` is dominated by unaffected library/`std` code, so
its delta is tiny; the one-function `bench_lib` shows the per-function cost more
directly.

### Disassembler scorecard -- bench_lib (`ferrox_bench`)

`ferrox-redteam baseline.dll protected.dll --engine radare2`:

| Dimension | Baseline | Protected | Points |
|---|--:|--:|--:|
| secret protection | 0 | 0 | 0/40 |
| basic-block divergence (changed fns) | 37 | 25 | 19/30 |
| cyclomatic divergence (changed fns) | 14 | 17 | 13/30 |

**Score: 32/100 (WEAK).** Exactly one function matched by stable symbol
(`ferrox_bench`) changed; its recovered CFG went from 37 basic blocks / cc 14 to
25 / cc 17.

### What these numbers do and don't show

- **Flattening is visible but not as "more blocks."** radare2 recovered *fewer*
  clean basic blocks (37 → 25) and *higher* cyclomatic complexity (14 → 17) for
  the flattened function. The dispatcher defeats its linear sweep, so the
  recovered structure diverges from -- rather than simply inflating -- the clean
  baseline. This is why the scorer measures divergence.
- **Whole-binary metrics are not a useful signal.** For the license-checker the
  whole-binary basic-block count moved only 6,554 → 6,559: the protected
  functions are a rounding error against linked `std`/library code. Meaningful
  measurement must be per-function.
- **Per-function measurement needs stable symbols.** On Windows, Rust keeps
  symbols in the PDB, so 687 of the license-checker's 721 functions are
  address-named `fcn.*` and cannot be matched across builds; the harness
  correctly ignores them (falling back to whole-binary totals, which then read
  as "no change"). The exported-symbol `bench_lib` fixture exists precisely to
  give one reliably matchable function. On ELF targets, where Rust embeds
  symbols in the binary, far more functions would be matchable.
- **The strongest, most objective signal is secret exposure, and it works.**
  The leak gate was exercised by planting a known cleartext string and passing
  it with `--secret`: the harness flagged it and exited non-zero. Ferrox's
  `enc!` keeps the real license key out of cleartext (verified independently by
  the CI `strings` check), so on a real protected binary this dimension passes.

The honest summary: `ferrox-redteam` reliably answers "is this secret in
cleartext?" and "did this function's recovered control flow change?", and it
correctly refuses to invent a signal (whole-binary dilution, unmatchable
symbols) where none exists. It does not, and does not claim to, measure
resistance to a determined human analyst.
