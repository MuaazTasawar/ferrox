//! Stack-based interpreter for the bytecode ISA in [`crate::opcode`]. This is
//! the part of Layer 4 that links into the protected binary.

use crate::opcode::{IntType, Opcode, Program, TrapKind};

/// Why `run` stopped before reaching a `Return`. Everything except `Trap` and
/// `DivisionByZero` means the bytecode itself is malformed. That is reported
/// rather than panicking, since the bytecode may have been patched (see
/// `docs/THREAT_MODEL.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmError {
    StackUnderflow,
    InvalidConstIndex(u32),
    InvalidLocalIndex(u32),
    TooManyArguments,
    /// A `Div` or `Rem` ran with a zero divisor. Lowered code checks for this
    /// first and traps instead.
    DivisionByZero,
    /// Execution ran or jumped past the end of the code.
    MissingReturn,
    /// The original function would have panicked.
    Trap(TrapKind),
}

/// Executes `program` with `args` in its first local slots, and returns the
/// word popped by `Return`.
pub fn run(program: &Program, args: &[u64]) -> Result<u64, VmError> {
    let num_locals = program.num_locals as usize;
    if args.len() > num_locals {
        return Err(VmError::TooManyArguments);
    }
    let mut locals = vec![0u64; num_locals];
    locals[..args.len()].copy_from_slice(args);

    let mut stack = Stack::default();
    let mut pc = 0usize;

    loop {
        let op = *program.code.get(pc).ok_or(VmError::MissingReturn)?;
        pc += 1;

        match op {
            Opcode::PushConst(idx) => {
                let word = program.constants.get(idx as usize);
                stack.push(*word.ok_or(VmError::InvalidConstIndex(idx))?);
            }
            Opcode::LoadLocal(idx) => {
                let word = locals.get(idx as usize);
                stack.push(*word.ok_or(VmError::InvalidLocalIndex(idx))?);
            }
            Opcode::StoreLocal(idx) => {
                let word = stack.pop()?;
                *locals
                    .get_mut(idx as usize)
                    .ok_or(VmError::InvalidLocalIndex(idx))? = word;
            }

            Opcode::Add(ty) => stack.binary(|a, b| ty.truncate(a.wrapping_add(b)))?,
            Opcode::Sub(ty) => stack.binary(|a, b| ty.truncate(a.wrapping_sub(b)))?,
            Opcode::Mul(ty) => stack.binary(|a, b| ty.truncate(a.wrapping_mul(b)))?,
            Opcode::Div(ty) => stack.divide(ty, i128::checked_div)?,
            Opcode::Rem(ty) => stack.divide(ty, i128::checked_rem)?,
            Opcode::Neg(ty) => stack.unary(|a| ty.truncate(a.wrapping_neg()))?,

            Opcode::AddOverflow(ty) => {
                stack.overflowing(ty, u64::wrapping_add, i128::checked_add)?;
            }
            Opcode::SubOverflow(ty) => {
                stack.overflowing(ty, u64::wrapping_sub, i128::checked_sub)?;
            }
            Opcode::MulOverflow(ty) => {
                stack.overflowing(ty, u64::wrapping_mul, i128::checked_mul)?;
            }

            Opcode::BitAnd => stack.binary(|a, b| a & b)?,
            Opcode::BitOr => stack.binary(|a, b| a | b)?,
            Opcode::BitXor => stack.binary(|a, b| a ^ b)?,
            Opcode::BitNot(ty) => stack.unary(|a| ty.truncate(!a))?,
            Opcode::Shl(ty) => {
                stack.binary(|a, b| ty.truncate(a << shift_amount(ty, b)))?;
            }
            Opcode::Shr(ty) => stack.binary(|a, b| {
                // Shifting the exact value keeps the sign for signed types.
                ty.truncate((ty.value_of(a) >> shift_amount(ty, b)) as u64)
            })?,

            Opcode::Eq => stack.binary(|a, b| u64::from(a == b))?,
            Opcode::Ne => stack.binary(|a, b| u64::from(a != b))?,
            Opcode::Lt(ty) => stack.compare(ty, |a, b| a < b)?,
            Opcode::Le(ty) => stack.compare(ty, |a, b| a <= b)?,
            Opcode::Gt(ty) => stack.compare(ty, |a, b| a > b)?,
            Opcode::Ge(ty) => stack.compare(ty, |a, b| a >= b)?,
            Opcode::Not => stack.unary(|a| u64::from(a == 0))?,

            Opcode::Cast { from, to } => stack.unary(|a| to.truncate(from.value_of(a) as u64))?,

            Opcode::Jump(target) => pc = target as usize,
            Opcode::JumpIfTrue(target) => {
                if stack.pop()? != 0 {
                    pc = target as usize;
                }
            }
            Opcode::JumpIfFalse(target) => {
                if stack.pop()? == 0 {
                    pc = target as usize;
                }
            }

            Opcode::Trap(kind) => return Err(VmError::Trap(kind)),
            Opcode::Return => return stack.pop(),
        }
    }
}

fn shift_amount(ty: IntType, word: u64) -> u32 {
    (word as u32) & (ty.bits() - 1)
}

#[derive(Default)]
struct Stack(Vec<u64>);

impl Stack {
    fn push(&mut self, word: u64) {
        self.0.push(word);
    }

    fn pop(&mut self) -> Result<u64, VmError> {
        self.0.pop().ok_or(VmError::StackUnderflow)
    }

    fn unary(&mut self, op: impl FnOnce(u64) -> u64) -> Result<(), VmError> {
        let a = self.pop()?;
        self.push(op(a));
        Ok(())
    }

    fn binary(&mut self, op: impl FnOnce(u64, u64) -> u64) -> Result<(), VmError> {
        let b = self.pop()?;
        let a = self.pop()?;
        self.push(op(a, b));
        Ok(())
    }

    fn compare(&mut self, ty: IntType, op: impl FnOnce(i128, i128) -> bool) -> Result<(), VmError> {
        self.binary(|a, b| u64::from(op(ty.value_of(a), ty.value_of(b))))
    }

    /// Computes in 128 bits, where the only failing divisor is zero.
    fn divide(
        &mut self,
        ty: IntType,
        op: impl FnOnce(i128, i128) -> Option<i128>,
    ) -> Result<(), VmError> {
        let b = self.pop()?;
        let a = self.pop()?;
        let exact = op(ty.value_of(a), ty.value_of(b)).ok_or(VmError::DivisionByZero)?;
        self.push(ty.truncate(exact as u64));
        Ok(())
    }

    fn overflowing(
        &mut self,
        ty: IntType,
        wrapping: impl FnOnce(u64, u64) -> u64,
        exact: impl FnOnce(i128, i128) -> Option<i128>,
    ) -> Result<(), VmError> {
        let b = self.pop()?;
        let a = self.pop()?;
        let wrapped = ty.truncate(wrapping(a, b));
        // `u64::MAX * u64::MAX` does not fit `i128`; `None` is an overflow too.
        let fits = exact(ty.value_of(a), ty.value_of(b)) == Some(ty.value_of(wrapped));
        self.push(wrapped);
        self.push(u64::from(!fits));
        Ok(())
    }
}
