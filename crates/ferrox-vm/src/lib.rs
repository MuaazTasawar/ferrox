//! `ferrox-vm` -- Ferrox Layer 4: a small stack-based bytecode ISA
//! ([`opcode`]) and its interpreter ([`interpreter`]), which links into the
//! protected binary.
//!
//! The MIR-to-bytecode compiler is `ferrox-mir-pass::vm_lower`. It stays out
//! of this crate because it needs `rustc_private`, which must never be linked
//! into a protected program.

pub mod embed;
pub mod interpreter;
pub mod opcode;
pub mod serialize;

pub use embed::{run_sealed, seal};
pub use interpreter::{run, VmError};
pub use opcode::{ArithOp, IntType, Opcode, Program, TrapKind};
