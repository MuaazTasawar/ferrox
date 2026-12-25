//! Command-line argument definitions for `cargo-ferrox`.
//!
//! Cargo invokes a cargo subcommand binary named `cargo-<name>` as
//! `cargo-ferrox ferrox <rest of args...>` -- the subcommand's own name is
//! re-passed as argv[1] by cargo's own dispatch convention, so `main.rs`
//! strips a single leading `"ferrox"` token before handing the rest to
//! clap. This lets the same binary also be run directly during development
//! (`cargo run -p ferrox-cli -- build`) without that extra token.

use clap::{Args, Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(name = "ferrox", version, about = "Ferrox binary hardening pipeline")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Build the target crate through the Ferrox pipeline.
    Build(BuildArgs),
}

#[derive(Args, Debug)]
pub struct BuildArgs {
    /// Build in release mode (passed through to `cargo build --release`).
    #[arg(long)]
    pub release: bool,

    /// Which workspace member to build. Required if the workspace has more
    /// than one member and none is unambiguous.
    #[arg(short, long)]
    pub package: Option<String>,

    /// NF8: force deterministic key generation (same keys across builds).
    #[arg(long)]
    pub deterministic: bool,

    /// NF8: pick a specific seed under --deterministic.
    #[arg(long)]
    pub seed: Option<u64>,

    /// Step 7f-ii: skip Layer 2 (MIR control-flow flattening) even if the
    /// nightly driver is available -- builds with Layer 1/3 only, via a
    /// plain `cargo build` with no RUSTC_WORKSPACE_WRAPPER set. Without
    /// this flag, a missing driver is a hard error (see
    /// FerroxError::DriverNotFound) rather than a silent downgrade, so a
    /// user always knows which protection level they actually got.
    #[arg(long)]
    pub no_layer2: bool,

    /// Path to the target project's `Cargo.toml` (passed through to both
    /// `cargo metadata` and `cargo build`). Defaults to the current
    /// directory's manifest, so you can also just `cd` into the project.
    #[arg(long)]
    pub manifest_path: Option<String>,

    /// Rustup toolchain to build the Layer 2 pass under. The nightly driver
    /// links a specific `rustc_driver`, so the build's compiler must be that
    /// same toolchain. Defaults to the pinned nightly baked into this CLI (or
    /// `FERROX_TOOLCHAIN`). Ignored with `--no-layer2`.
    #[arg(long)]
    pub toolchain: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_build_invocation() {
        let cli = Cli::parse_from(["ferrox", "build"]);
        let Commands::Build(args) = cli.command;
        assert!(!args.release);
        assert!(args.package.is_none());
        assert!(!args.deterministic);
        assert!(args.seed.is_none());
        assert!(!args.no_layer2);
        assert!(args.manifest_path.is_none());
        assert!(args.toolchain.is_none());
    }

    #[test]
    fn parses_full_build_invocation() {
        let cli = Cli::parse_from([
            "ferrox",
            "build",
            "--release",
            "--package",
            "license-checker",
            "--deterministic",
            "--seed",
            "42",
            "--no-layer2",
            "--manifest-path",
            "/proj/Cargo.toml",
            "--toolchain",
            "nightly-2026-09-01",
        ]);
        let Commands::Build(args) = cli.command;
        assert!(args.release);
        assert_eq!(args.package.as_deref(), Some("license-checker"));
        assert!(args.deterministic);
        assert_eq!(args.seed, Some(42));
        assert!(args.no_layer2);
        assert_eq!(args.manifest_path.as_deref(), Some("/proj/Cargo.toml"));
        assert_eq!(args.toolchain.as_deref(), Some("nightly-2026-09-01"));
    }
}
