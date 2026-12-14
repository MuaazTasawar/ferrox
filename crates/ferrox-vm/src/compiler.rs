//! MIR-to-bytecode compiler (Ferrox Layer 4, second half).
//!
//! **Moved.** The real `#[ferrox::vm]`-marker detection and MIR-lowering
//! logic lives in `ferrox-mir-pass::vm_lower`, not here -- see this
//! crate's `lib.rs` doc comment for why (keeping `rustc_private` out of
//! `ferrox-vm` so its `cargo test` harness keeps working). This file
//! stays a placeholder so `ferrox-vm`'s module tree doesn't need to
//! change again later if logic ever does move back here.
