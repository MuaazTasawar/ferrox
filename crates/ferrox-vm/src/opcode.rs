//! Bytecode ISA for Ferrox Layer 4 (virtualization).
//!
//! Every value is one 64-bit word. An integer narrower than 64 bits is kept
//! zero-extended, whatever its signedness; `bool` is `0` or `1` and `char` is
//! its code point. Instructions whose result depends on width or signedness
//! carry an [`IntType`], so `u8` arithmetic wraps at 256 and `i32` comparisons
//! see negative numbers, exactly as in the original function.
//!
//! Out of scope: floats, 128-bit integers, references, and calls.

/// Width and signedness of an integer operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntType {
    I8,
    I16,
    I32,
    I64,
    U8,
    U16,
    U32,
    U64,
}

impl IntType {
    /// The integer type with this width, or `None` if the VM lacks it.
    pub fn new(bits: u64, signed: bool) -> Option<Self> {
        Some(match (bits, signed) {
            (8, true) => IntType::I8,
            (16, true) => IntType::I16,
            (32, true) => IntType::I32,
            (64, true) => IntType::I64,
            (8, false) => IntType::U8,
            (16, false) => IntType::U16,
            (32, false) => IntType::U32,
            (64, false) => IntType::U64,
            _ => return None,
        })
    }

    pub fn bits(self) -> u32 {
        match self {
            IntType::I8 | IntType::U8 => 8,
            IntType::I16 | IntType::U16 => 16,
            IntType::I32 | IntType::U32 => 32,
            IntType::I64 | IntType::U64 => 64,
        }
    }

    pub fn is_signed(self) -> bool {
        matches!(
            self,
            IntType::I8 | IntType::I16 | IntType::I32 | IntType::I64
        )
    }

    /// Discards the bits of `word` that do not fit this type.
    pub fn truncate(self, word: u64) -> u64 {
        word & (u64::MAX >> (64 - self.bits()))
    }

    /// The mathematical value `word` represents in this type.
    pub fn value_of(self, word: u64) -> i128 {
        let word = self.truncate(word);
        if self.is_signed() {
            let unused_bits = 64 - self.bits();
            i128::from(((word << unused_bits) as i64) >> unused_bits)
        } else {
            i128::from(word)
        }
    }
}

/// An arithmetic operation, named in overflow panics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArithOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Shl,
    Shr,
    Neg,
}

/// Why a program stopped on purpose: the original function would have
/// panicked here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapKind {
    Overflow(ArithOp),
    DivisionByZero,
    RemainderByZero,
    /// Control reached code the compiler had proven unreachable.
    Unreachable,
}

impl TrapKind {
    /// The message rustc's own panic uses for this condition.
    pub fn message(self) -> &'static str {
        match self {
            TrapKind::Overflow(ArithOp::Add) => "attempt to add with overflow",
            TrapKind::Overflow(ArithOp::Sub) => "attempt to subtract with overflow",
            TrapKind::Overflow(ArithOp::Mul) => "attempt to multiply with overflow",
            TrapKind::Overflow(ArithOp::Div) => "attempt to divide with overflow",
            TrapKind::Overflow(ArithOp::Rem) => "attempt to calculate the remainder with overflow",
            TrapKind::Overflow(ArithOp::Shl) => "attempt to shift left with overflow",
            TrapKind::Overflow(ArithOp::Shr) => "attempt to shift right with overflow",
            TrapKind::Overflow(ArithOp::Neg) => "attempt to negate with overflow",
            TrapKind::DivisionByZero => "attempt to divide by zero",
            TrapKind::RemainderByZero => {
                "attempt to calculate the remainder with a divisor of zero"
            }
            TrapKind::Unreachable => "internal error: entered unreachable code",
        }
    }
}

/// A single bytecode instruction. Binary operations pop the right operand
/// first. Jump targets are absolute indices into [`Program::code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    /// Push `Program::constants[idx]`.
    PushConst(u32),
    /// Push `locals[idx]`.
    LoadLocal(u32),
    /// Pop the top of stack into `locals[idx]`.
    StoreLocal(u32),

    /// Wrapping arithmetic.
    Add(IntType),
    Sub(IntType),
    Mul(IntType),
    /// Wrapping division; a zero divisor is an error.
    Div(IntType),
    Rem(IntType),
    Neg(IntType),

    /// Push the wrapped result, then `1` if the exact result did not fit or
    /// `0` if it did.
    AddOverflow(IntType),
    SubOverflow(IntType),
    MulOverflow(IntType),

    BitAnd,
    BitOr,
    BitXor,
    BitNot(IntType),
    /// Shifts use the shift amount modulo the type's width.
    Shl(IntType),
    Shr(IntType),

    Eq,
    Ne,
    Lt(IntType),
    Le(IntType),
    Gt(IntType),
    Ge(IntType),

    /// Boolean negation.
    Not,

    /// Integer conversion with the semantics of `as`.
    Cast {
        from: IntType,
        to: IntType,
    },

    Jump(u32),
    /// Pop a word; jump if it is non-zero, else fall through.
    JumpIfTrue(u32),
    /// Pop a word; jump if it is zero, else fall through.
    JumpIfFalse(u32),

    /// Stop with [`TrapKind`].
    Trap(TrapKind),
    /// Pop the top of stack and return it from `interpreter::run`.
    Return,
}

/// A complete bytecode program: a constant pool, the number of local slots
/// (zero-initialized, except for arguments), and the instruction stream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Program {
    pub constants: Vec<u64>,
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

    /// Returns the constant-pool index of `word`, adding it if it is new.
    pub fn push_constant(&mut self, word: u64) -> u32 {
        if let Some(idx) = self.constants.iter().position(|&c| c == word) {
            return idx as u32;
        }
        self.constants.push(word);
        (self.constants.len() - 1) as u32
    }

    /// Appends `op`, returning its index so a jump can be patched later.
    pub fn emit(&mut self, op: Opcode) -> u32 {
        let idx = self.next_index();
        self.code.push(op);
        idx
    }

    /// The index the next emitted instruction will get.
    pub fn next_index(&self) -> u32 {
        self.code.len() as u32
    }
}
