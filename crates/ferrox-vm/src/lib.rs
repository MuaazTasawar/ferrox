//! `ferrox-vm` -- Ferrox Layer 4: a small stack-based bytecode ISA and
//! interpreter, plus (once Phase 10's `compiler.rs` lands) a
//! MIR-to-bytecode lowering pass. See `docs/ARCHITECTURE.md`'s crate
//! table: the interpreter links into the protected binary; the
//! MIR-to-bytecode compiler does not (it's a `ferrox-mir-pass`-style,
//! build-time-only transform).
//!
//! **Step 9c (this version):** ISA (`opcode`) and interpreter
//! (`interpreter`) are wired and proven correct by hand-built `Program`s
//! in `tests/interpreter_tests.rs` -- confirming the ISA is expressive
//! enough and the interpreter is correct before any MIR lowering targets
//! it. `compiler.rs` (MIR -> `Program`) and the `#[ferrox::vm]` marker it
//! reacts to (mirroring Phase 8's `#[ferrox::protect]` marker pattern)
//! are Phase 10.

pub mod compiler;
pub mod interpreter;
pub mod opcode;

pub use interpreter::{run, VmError};
pub use opcode::{Opcode, Program, Value};