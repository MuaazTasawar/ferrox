//! `ferrox-vm` -- Ferrox Layer 4: a small stack-based bytecode ISA and
//! interpreter, plus (once Phase 10's lowering lands) a MIR-to-bytecode
//! pass. See `docs/ARCHITECTURE.md`'s crate table: the interpreter links
//! into the protected binary; the MIR-to-bytecode compiler does not
//! (it's a `ferrox-mir-pass`-style, build-time-only transform).
//!
//! **Architecture correction (still step 10b):** the MIR-lowering logic
//! does NOT live in this crate. A first attempt added
//! `#![feature(rustc_private)]` here directly, which broke `cargo test`'s
//! separate `interpreter_tests` harness -- a crate linking `rustc_driver`
//! pulls in a dynamically-linked `std` that conflicts with the normal
//! statically-linked `std` a `cargo test` harness binary uses ("cannot
//! satisfy dependencies so `std` only shows up once"). This is exactly
//! why `ferrox-mir-pass` has no `cargo test` of its own anywhere -- only
//! `ferrox-mir-driver` plus manual smoke-testing. `ferrox-vm` needs to
//! stay a plain, `cargo test`-able crate (Phase 9 depends on that), so
//! the rustc_private lowering logic lives in
//! `ferrox-mir-pass::vm_lower` instead, which depends on this crate as
//! an ordinary (non-rustc_private) library just to construct `Program`
//! values.
//!
//! **Step 9a/9b/9c (unchanged):** ISA (`opcode`) and interpreter
//! (`interpreter`), proven correct by hand-built `Program`s in
//! `tests/interpreter_tests.rs`.

pub mod compiler;
pub mod interpreter;
pub mod opcode;

pub use interpreter::{run, VmError};
pub use opcode::{Opcode, Program, Value};
