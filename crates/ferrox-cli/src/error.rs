//! `ferrox-cli`'s single error type. Every variant carries pre-formatted
//! `String` fields rather than relying on thiserror's attribute-macro
//! field-expression syntax -- formatting happens once, in plain Rust, at
//! the point each error is constructed in `commands/build.rs`.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum FerroxError {
    #[error("ferrox: failed to read cargo metadata: {0}")]
    Metadata(#[source] cargo_metadata::Error),

    #[error("ferrox: unknown package `{requested}`. Available workspace members: {available}")]
    UnknownPackage {
        requested: String,
        available: String,
    },

    #[error("ferrox: workspace has no members to build")]
    NoWorkspaceMembers,

    #[error("ferrox: multiple workspace members found ({available}); pass --package <name> to choose one")]
    AmbiguousPackage { available: String },

    #[error("ferrox: --seed was given without --deterministic (seed only has an effect in deterministic mode)")]
    SeedWithoutDeterministic,

    #[error("ferrox: failed to spawn `cargo build`: {0}")]
    Spawn(#[source] std::io::Error),

    #[error("ferrox: `cargo build` failed ({detail})")]
    CargoBuildFailed { detail: String },

    #[error(
        "ferrox: Layer 2 (MIR flattening) driver `ferrox-mir-driver` not found. Searched:\n\
         {searched}\n\
         Point at it with the FERROX_MIR_DRIVER environment variable, install it \
         next to `cargo-ferrox`, or build it with: \
         cargo build -p ferrox-mir-pass --bin ferrox-mir-driver (requires the pinned \
         nightly toolchain -- see rust-toolchain.toml). \
         Re-run with --no-layer2 to build without MIR flattening instead."
    )]
    DriverNotFound { searched: String },

    #[error("ferrox: failed to read cargo's build output: {0}")]
    ArtifactStream(#[source] std::io::Error),

    #[error("ferrox: failed to read built artifact {artifact} for checksum patching: {source}")]
    ArtifactRead {
        artifact: String,
        #[source]
        source: std::io::Error,
    },

    #[error("ferrox: failed to write patched artifact {artifact}: {source}")]
    ArtifactWrite {
        artifact: String,
        #[source]
        source: std::io::Error,
    },

    #[error("ferrox: could not embed the checksum into {artifact}: {detail}")]
    ChecksumPatchFailed { artifact: String, detail: String },
}
