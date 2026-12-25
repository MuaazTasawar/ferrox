//! Stack-based interpreter for the Phase 9a bytecode ISA.
//!
//! **Step 9b:** `run` executes a `Program` to completion (or to a
//! `VmError`). This is "Layer 4: Interpreter" from `docs/ARCHITECTURE.md`'s
//! crate table -- the half of `ferrox-vm` that links into the protected
//! binary. The MIR-to-bytecode `compiler.rs` that produces `Program`
//! values from real user code is Phase 10's remaining step; this file only
//! assumes a `Program` already exists (see `opcode.rs`'s doc comment and,
//! for now, hand-built `Program`s in `tests/interpreter_tests.rs`).

use crate::opcode::{Opcode, Program, Value};

/// Why `run` stopped before reaching a `Return`, or why it rejects a
/// program outright. Deliberately returned as a `Result` rather than
/// panicking -- a malformed or adversarially-patched bytecode stream
/// (see `docs/THREAT_MODEL.md`'s binary-patching threat) should fail
/// safely, not crash the host process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmError {
    StackUnderflow,
    TypeMismatch,
    InvalidConstIndex(u32),
    InvalidLocalIndex(u32),
    DivisionByZero,
    /// Instruction pointer ran off the end of `code` without hitting a
    /// `Return`. Also what you get for a jump target past the end of
    /// `code` -- `program.code.get(pc)` returning `None` doesn't
    /// distinguish "ran off the end" from "jumped off the end", and for
    /// a fail-safe interpreter that distinction doesn't change what to
    /// do about it.
    MissingReturn,
}

/// Executes `program` with `locals` pre-populated by the caller for
/// argument-passing (e.g. local 0 = first parameter) -- any remaining
/// declared locals up to `program.num_locals` are zero-initialized.
/// Returns the single `Value` popped by the program's `Return`.
pub fn run(program: &Program, args: &[Value]) -> Result<Value, VmError> {
    if args.len() as u32 > program.num_locals {
        return Err(VmError::InvalidLocalIndex(args.len() as u32));
    }

    let mut locals: Vec<Value> = Vec::with_capacity(program.num_locals as usize);
    locals.extend_from_slice(args);
    locals.resize(program.num_locals as usize, Value::Int(0));

    let mut stack: Vec<Value> = Vec::new();
    let mut pc: usize = 0;

    loop {
        let op = program.code.get(pc).ok_or(VmError::MissingReturn)?.clone();

        match op {
            Opcode::PushConst(idx) => {
                let v = *program
                    .constants
                    .get(idx as usize)
                    .ok_or(VmError::InvalidConstIndex(idx))?;
                stack.push(v);
                pc += 1;
            }
            Opcode::LoadLocal(idx) => {
                let v = *locals
                    .get(idx as usize)
                    .ok_or(VmError::InvalidLocalIndex(idx))?;
                stack.push(v);
                pc += 1;
            }
            Opcode::StoreLocal(idx) => {
                let v = pop(&mut stack)?;
                let slot = locals
                    .get_mut(idx as usize)
                    .ok_or(VmError::InvalidLocalIndex(idx))?;
                *slot = v;
                pc += 1;
            }

            Opcode::Add => {
                let (a, b) = pop_two_ints(&mut stack)?;
                stack.push(Value::Int(a.wrapping_add(b)));
                pc += 1;
            }
            Opcode::Sub => {
                let (a, b) = pop_two_ints(&mut stack)?;
                stack.push(Value::Int(a.wrapping_sub(b)));
                pc += 1;
            }
            Opcode::Mul => {
                let (a, b) = pop_two_ints(&mut stack)?;
                stack.push(Value::Int(a.wrapping_mul(b)));
                pc += 1;
            }
            Opcode::Div => {
                let (a, b) = pop_two_ints(&mut stack)?;
                if b == 0 {
                    return Err(VmError::DivisionByZero);
                }
                stack.push(Value::Int(a.wrapping_div(b)));
                pc += 1;
            }
            Opcode::Rem => {
                let (a, b) = pop_two_ints(&mut stack)?;
                if b == 0 {
                    return Err(VmError::DivisionByZero);
                }
                stack.push(Value::Int(a.wrapping_rem(b)));
                pc += 1;
            }

            Opcode::Eq => {
                let (a, b) = pop_two_ints(&mut stack)?;
                stack.push(Value::Bool(a == b));
                pc += 1;
            }
            Opcode::Ne => {
                let (a, b) = pop_two_ints(&mut stack)?;
                stack.push(Value::Bool(a != b));
                pc += 1;
            }
            Opcode::Lt => {
                let (a, b) = pop_two_ints(&mut stack)?;
                stack.push(Value::Bool(a < b));
                pc += 1;
            }
            Opcode::Le => {
                let (a, b) = pop_two_ints(&mut stack)?;
                stack.push(Value::Bool(a <= b));
                pc += 1;
            }
            Opcode::Gt => {
                let (a, b) = pop_two_ints(&mut stack)?;
                stack.push(Value::Bool(a > b));
                pc += 1;
            }
            Opcode::Ge => {
                let (a, b) = pop_two_ints(&mut stack)?;
                stack.push(Value::Bool(a >= b));
                pc += 1;
            }

            Opcode::And => {
                let b = pop_bool(&mut stack)?;
                let a = pop_bool(&mut stack)?;
                stack.push(Value::Bool(a && b));
                pc += 1;
            }
            Opcode::Or => {
                let b = pop_bool(&mut stack)?;
                let a = pop_bool(&mut stack)?;
                stack.push(Value::Bool(a || b));
                pc += 1;
            }
            Opcode::Not => {
                let a = pop_bool(&mut stack)?;
                stack.push(Value::Bool(!a));
                pc += 1;
            }

            Opcode::Jump(target) => {
                pc = target as usize;
            }
            Opcode::JumpIfFalse(target) => {
                let cond = pop_bool(&mut stack)?;
                pc = if cond { pc + 1 } else { target as usize };
            }

            Opcode::Dup => {
                let v = *stack.last().ok_or(VmError::StackUnderflow)?;
                stack.push(v);
                pc += 1;
            }
            Opcode::Pop => {
                pop(&mut stack)?;
                pc += 1;
            }

            Opcode::Return => {
                return pop(&mut stack);
            }
        }
    }
}

fn pop(stack: &mut Vec<Value>) -> Result<Value, VmError> {
    stack.pop().ok_or(VmError::StackUnderflow)
}

fn pop_int(stack: &mut Vec<Value>) -> Result<i64, VmError> {
    pop(stack)?.as_int().ok_or(VmError::TypeMismatch)
}

fn pop_bool(stack: &mut Vec<Value>) -> Result<bool, VmError> {
    pop(stack)?.as_bool().ok_or(VmError::TypeMismatch)
}

fn pop_two_ints(stack: &mut Vec<Value>) -> Result<(i64, i64), VmError> {
    let b = pop_int(stack)?;
    let a = pop_int(stack)?;
    Ok((a, b))
}
