//! MIR-to-bytecode compiler (Ferrox Layer 4, second half).
//!
//! Lowers a `#[ferrox::vm]`-marked function's MIR body into a
//! `crate::opcode::Program` the Phase 9b interpreter executes at
//! runtime, mirroring `ferrox-mir-pass`'s `flatten.rs`: same
//! `rustc_middle::mir` dependency, same marker-detection pattern Phase 8
//! established for `#[ferrox::protect]` (see `flatten.rs::is_protected`),
//! applied here to a new, separate marker so `#[protect]` and `#[vm]`
//! can be used independently or together on the same function.
//!
//! **Deferred to Phase 10.** `ferrox-vm`'s `Cargo.toml` has no
//! `rustc_private`/nightly dependencies yet, unlike `ferrox-mir-pass` --
//! this module is a stub until that dependency and the lowering logic
//! itself land. `opcode.rs` and `interpreter.rs` were deliberately built
//! and proven first (Phase 9a/9b) so Phase 10 lowers *onto* an
//! already-tested target ISA, rather than designing the ISA and the
//! lowering logic at the same time.