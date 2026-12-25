//! Bytecode ISA for Ferrox Layer 4 (virtualization).
//!
//! **Step 9a:** defines the instruction set and the in-memory program
//! representation the Phase 9b interpreter executes. Deliberately small --
//! enough to express the straight-line arithmetic and `SwitchInt`-style
//! branching that `ferrox-mir-pass::flatten` already understands (see
//! `flatten.rs`'s `BinOp`/`SwitchTargets` handling) -- not a general-purpose
//! bytecode VM. The MIR-to-bytecode lowering that targets this ISA is
//! Phase 10's `compiler.rs`, not this file.
//!
//! Values are 64-bit signed integers or booleans (`Value`, below). No
//! floats, no pointers, no calls -- out of scope for v1, same boundary
//! `docs/THREAT_MODEL.md` draws for the project as a whole.

/// A runtime value on the VM's operand stack or in a local slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Bool(bool),
}

impl Value {
    pub fn as_int(self) -> Option<i64> {
        match self {
            Value::Int(v) => Some(v),
            Value::Bool(_) => None,
        }
    }

    pub fn as_bool(self) -> Option<bool> {
        match self {
            Value::Bool(v) => Some(v),
            Value::Int(_) => None,
        }
    }
}

/// A single bytecode instruction. Jump targets are absolute indices into
/// `Program::code` (resolved by the compiler, not relative offsets) --
/// simplest possible scheme, matching `flatten.rs`'s preference for
/// explicit `BasicBlock` indices over relative encodings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opcode {
    /// Push `Program::constants[idx]`.
    PushConst(u32),
    /// Push `locals[idx]`.
    LoadLocal(u32),
    /// Pop the top of stack into `locals[idx]`.
    StoreLocal(u32),

    Add,
    Sub,
    Mul,
    Div,
    Rem,

    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,

    And,
    Or,
    Not,

    /// Unconditional jump to instruction index `target`.
    Jump(u32),
    /// Pop a `Value::Bool`; jump to `target` if it was `false`, else fall
    /// through. Mirrors `SwitchTargets`' two-way shape in `flatten.rs`
    /// (which currently only flattens boolean-shaped switches) rather
    /// than supporting arbitrary N-way dispatch.
    JumpIfFalse(u32),

    Dup,
    Pop,

    /// Pop the top of stack and return it from `interpreter::run`.
    Return,
}

/// A complete bytecode program: a constant pool, a declared number of
/// local slots (zero-initialized to `Value::Int(0)` at the start of
/// `interpreter::run`), and the instruction stream itself.
#[derive(Debug, Clone, Default)]
pub struct Program {
    pub constants: Vec<Value>,
    pub num_locals: u32,
    pub code: Vec<Opcode>,
}

impl Program {
    pub fn new(num_locals: u32) -> Self {
        Program {
            constants: Vec::new(),
            num_locals,
            code: Vec::new(),
        }
    }

    /// Interns `value`, returning its constant-pool index for use with
    /// `Opcode::PushConst`. Does not deduplicate -- a compiler that wants
    /// pool deduplication can do so itself before calling this.
    pub fn push_constant(&mut self, value: Value) -> u32 {
        let idx = self.constants.len() as u32;
        self.constants.push(value);
        idx
    }

    pub fn emit(&mut self, op: Opcode) -> u32 {
        let idx = self.code.len() as u32;
        self.code.push(op);
        idx
    }

    /// Current end of the instruction stream -- the index a `Jump`/
    /// `JumpIfFalse` emitted *next* would need to target to jump "here".
    /// Used by a compiler patching forward jumps after emitting a
    /// branch's body (same backpatching pattern `flatten.rs` uses for
    /// `SwitchTargets`).
    pub fn next_index(&self) -> u32 {
        self.code.len() as u32
    }
}
