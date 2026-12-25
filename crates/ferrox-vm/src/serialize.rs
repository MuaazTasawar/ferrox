//! A compact byte encoding of a [`Program`], used to embed virtualized
//! functions in the protected binary (see [`crate::embed`]).
//!
//! `encode` is the inverse of `decode`. `decode` never panics and returns
//! `None` for any malformed input, because the bytes it reads may have been
//! tampered with (see `docs/THREAT_MODEL.md`).

use crate::opcode::{ArithOp, IntType, Opcode, Program, TrapKind};

fn int_type_tag(ty: IntType) -> u8 {
    match ty {
        IntType::I8 => 0,
        IntType::I16 => 1,
        IntType::I32 => 2,
        IntType::I64 => 3,
        IntType::U8 => 4,
        IntType::U16 => 5,
        IntType::U32 => 6,
        IntType::U64 => 7,
    }
}

fn int_type_from_tag(tag: u8) -> Option<IntType> {
    Some(match tag {
        0 => IntType::I8,
        1 => IntType::I16,
        2 => IntType::I32,
        3 => IntType::I64,
        4 => IntType::U8,
        5 => IntType::U16,
        6 => IntType::U32,
        7 => IntType::U64,
        _ => return None,
    })
}

fn arith_op_tag(op: ArithOp) -> u8 {
    match op {
        ArithOp::Add => 0,
        ArithOp::Sub => 1,
        ArithOp::Mul => 2,
        ArithOp::Div => 3,
        ArithOp::Rem => 4,
        ArithOp::Shl => 5,
        ArithOp::Shr => 6,
        ArithOp::Neg => 7,
    }
}

fn arith_op_from_tag(tag: u8) -> Option<ArithOp> {
    Some(match tag {
        0 => ArithOp::Add,
        1 => ArithOp::Sub,
        2 => ArithOp::Mul,
        3 => ArithOp::Div,
        4 => ArithOp::Rem,
        5 => ArithOp::Shl,
        6 => ArithOp::Shr,
        7 => ArithOp::Neg,
        _ => return None,
    })
}

struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, value: u8) {
        self.0.push(value);
    }
    fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }
    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }
    fn int_type(&mut self, ty: IntType) {
        self.u8(int_type_tag(ty));
    }
    fn trap(&mut self, kind: TrapKind) {
        match kind {
            TrapKind::Overflow(op) => {
                self.u8(0);
                self.u8(arith_op_tag(op));
            }
            TrapKind::DivisionByZero => self.u8(1),
            TrapKind::RemainderByZero => self.u8(2),
            TrapKind::Unreachable => self.u8(3),
        }
    }
}

/// Encodes `program` into bytes that [`decode`] restores exactly.
pub fn encode(program: &Program) -> Vec<u8> {
    let mut w = Writer(Vec::new());
    w.u32(program.num_locals);
    w.u32(program.constants.len() as u32);
    for &constant in &program.constants {
        w.u64(constant);
    }
    w.u32(program.code.len() as u32);
    for &op in &program.code {
        encode_op(&mut w, op);
    }
    w.0
}

fn encode_op(w: &mut Writer, op: Opcode) {
    match op {
        Opcode::PushConst(idx) => {
            w.u8(0);
            w.u32(idx);
        }
        Opcode::LoadLocal(idx) => {
            w.u8(1);
            w.u32(idx);
        }
        Opcode::StoreLocal(idx) => {
            w.u8(2);
            w.u32(idx);
        }
        Opcode::Add(ty) => {
            w.u8(3);
            w.int_type(ty);
        }
        Opcode::Sub(ty) => {
            w.u8(4);
            w.int_type(ty);
        }
        Opcode::Mul(ty) => {
            w.u8(5);
            w.int_type(ty);
        }
        Opcode::Div(ty) => {
            w.u8(6);
            w.int_type(ty);
        }
        Opcode::Rem(ty) => {
            w.u8(7);
            w.int_type(ty);
        }
        Opcode::Neg(ty) => {
            w.u8(8);
            w.int_type(ty);
        }
        Opcode::AddOverflow(ty) => {
            w.u8(9);
            w.int_type(ty);
        }
        Opcode::SubOverflow(ty) => {
            w.u8(10);
            w.int_type(ty);
        }
        Opcode::MulOverflow(ty) => {
            w.u8(11);
            w.int_type(ty);
        }
        Opcode::BitAnd => w.u8(12),
        Opcode::BitOr => w.u8(13),
        Opcode::BitXor => w.u8(14),
        Opcode::BitNot(ty) => {
            w.u8(15);
            w.int_type(ty);
        }
        Opcode::Shl(ty) => {
            w.u8(16);
            w.int_type(ty);
        }
        Opcode::Shr(ty) => {
            w.u8(17);
            w.int_type(ty);
        }
        Opcode::Eq => w.u8(18),
        Opcode::Ne => w.u8(19),
        Opcode::Lt(ty) => {
            w.u8(20);
            w.int_type(ty);
        }
        Opcode::Le(ty) => {
            w.u8(21);
            w.int_type(ty);
        }
        Opcode::Gt(ty) => {
            w.u8(22);
            w.int_type(ty);
        }
        Opcode::Ge(ty) => {
            w.u8(23);
            w.int_type(ty);
        }
        Opcode::Not => w.u8(24),
        Opcode::Cast { from, to } => {
            w.u8(25);
            w.int_type(from);
            w.int_type(to);
        }
        Opcode::Jump(target) => {
            w.u8(26);
            w.u32(target);
        }
        Opcode::JumpIfTrue(target) => {
            w.u8(27);
            w.u32(target);
        }
        Opcode::JumpIfFalse(target) => {
            w.u8(28);
            w.u32(target);
        }
        Opcode::Trap(kind) => {
            w.u8(29);
            w.trap(kind);
        }
        Opcode::Return => w.u8(30),
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn u8(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(byte)
    }
    fn u32(&mut self) -> Option<u32> {
        let end = self.pos.checked_add(4)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(u32::from_le_bytes(slice.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        let end = self.pos.checked_add(8)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(u64::from_le_bytes(slice.try_into().ok()?))
    }
    fn int_type(&mut self) -> Option<IntType> {
        int_type_from_tag(self.u8()?)
    }
    fn trap(&mut self) -> Option<TrapKind> {
        Some(match self.u8()? {
            0 => TrapKind::Overflow(arith_op_from_tag(self.u8()?)?),
            1 => TrapKind::DivisionByZero,
            2 => TrapKind::RemainderByZero,
            3 => TrapKind::Unreachable,
            _ => return None,
        })
    }
}

/// Restores a [`Program`] from [`encode`]'s output. Returns `None` for any
/// malformed input, including trailing bytes.
pub fn decode(bytes: &[u8]) -> Option<Program> {
    let mut r = Reader { bytes, pos: 0 };

    let num_locals = r.u32()?;
    let constant_count = r.u32()? as usize;
    let mut constants = Vec::with_capacity(constant_count.min(bytes.len()));
    for _ in 0..constant_count {
        constants.push(r.u64()?);
    }

    let code_count = r.u32()? as usize;
    let mut code = Vec::with_capacity(code_count.min(bytes.len()));
    for _ in 0..code_count {
        code.push(decode_op(&mut r)?);
    }

    if r.pos != bytes.len() {
        return None;
    }
    Some(Program {
        constants,
        num_locals,
        code,
    })
}

fn decode_op(r: &mut Reader) -> Option<Opcode> {
    Some(match r.u8()? {
        0 => Opcode::PushConst(r.u32()?),
        1 => Opcode::LoadLocal(r.u32()?),
        2 => Opcode::StoreLocal(r.u32()?),
        3 => Opcode::Add(r.int_type()?),
        4 => Opcode::Sub(r.int_type()?),
        5 => Opcode::Mul(r.int_type()?),
        6 => Opcode::Div(r.int_type()?),
        7 => Opcode::Rem(r.int_type()?),
        8 => Opcode::Neg(r.int_type()?),
        9 => Opcode::AddOverflow(r.int_type()?),
        10 => Opcode::SubOverflow(r.int_type()?),
        11 => Opcode::MulOverflow(r.int_type()?),
        12 => Opcode::BitAnd,
        13 => Opcode::BitOr,
        14 => Opcode::BitXor,
        15 => Opcode::BitNot(r.int_type()?),
        16 => Opcode::Shl(r.int_type()?),
        17 => Opcode::Shr(r.int_type()?),
        18 => Opcode::Eq,
        19 => Opcode::Ne,
        20 => Opcode::Lt(r.int_type()?),
        21 => Opcode::Le(r.int_type()?),
        22 => Opcode::Gt(r.int_type()?),
        23 => Opcode::Ge(r.int_type()?),
        24 => Opcode::Not,
        25 => Opcode::Cast {
            from: r.int_type()?,
            to: r.int_type()?,
        },
        26 => Opcode::Jump(r.u32()?),
        27 => Opcode::JumpIfTrue(r.u32()?),
        28 => Opcode::JumpIfFalse(r.u32()?),
        29 => Opcode::Trap(r.trap()?),
        30 => Opcode::Return,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Program {
        let mut program = Program::new(3);
        program.push_constant(0x1234_5678_9abc_def0);
        program.push_constant(7);
        for op in [
            Opcode::PushConst(0),
            Opcode::LoadLocal(1),
            Opcode::Add(IntType::I32),
            Opcode::Cast {
                from: IntType::I32,
                to: IntType::U8,
            },
            Opcode::MulOverflow(IntType::U64),
            Opcode::Trap(TrapKind::Overflow(ArithOp::Shl)),
            Opcode::Trap(TrapKind::DivisionByZero),
            Opcode::JumpIfFalse(2),
            Opcode::Return,
        ] {
            program.emit(op);
        }
        program
    }

    #[test]
    fn round_trips_every_shape() {
        let program = sample();
        assert_eq!(decode(&encode(&program)), Some(program));
    }

    #[test]
    fn rejects_truncated_input() {
        let bytes = encode(&sample());
        for len in 0..bytes.len() {
            assert_eq!(
                decode(&bytes[..len]),
                None,
                "accepted {len} of {} bytes",
                bytes.len()
            );
        }
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut bytes = encode(&sample());
        bytes.push(0);
        assert_eq!(decode(&bytes), None);
    }

    #[test]
    fn rejects_unknown_opcode_tag() {
        let mut program = Program::new(0);
        program.emit(Opcode::Return);
        let mut bytes = encode(&program);
        *bytes.last_mut().unwrap() = 200;
        assert_eq!(decode(&bytes), None);
    }
}
