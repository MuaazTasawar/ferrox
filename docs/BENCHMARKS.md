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
| basic-block inflation | total basic blocks, protected / baseline (full marks at 3x) | 30 |
| cyclomatic inflation | summed cyclomatic complexity, protected / baseline (full marks at 3x) | 30 |

A leaked secret caps the verdict at `WEAK` regardless of inflation. Size overhead
is reported but not scored (it is a cost, not an effect).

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

To show **Layer 1** string hiding in the scorecard, the baseline must be a build
that does *not* use `enc!` for the secret (so it is visible to compare against);
pass that cleartext literal with `--secret`.

## Results

### Size cost -- license-checker example (debug, Windows x86-64)

Measured with the `.text` section's `VirtualSize` (total file size is dominated
by debug info and section alignment, so it is too coarse to show the delta):

| Build | `.text` VirtualSize | Δ vs baseline |
|---|--:|--:|
| `--no-layer2` (baseline) | 174,670 B | — |
| full (Layer 2 on) | 174,782 B | +112 B (+0.06%) |

The overhead is small here because flattening touches only the `#[protect]`/
`#[vm]` functions, while most of this binary's `.text` is unaffected library and
`std` code. Overhead scales with the size of the protected functions, not the
whole binary.

### Disassembler scorecard

_Pending: run `ferrox-redteam` with radare2 or Ghidra installed to populate the
basic-block / cyclomatic inflation and secret-exposure numbers. The harness and
its scripts are in `crates/ferrox-redteam`; the scoring logic is unit-tested
regardless of whether a disassembler is present._
