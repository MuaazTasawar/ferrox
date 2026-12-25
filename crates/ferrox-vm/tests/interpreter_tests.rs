use ferrox_vm::{run, ArithOp, IntType, Opcode, Program, TrapKind, VmError};

/// Runs `op` on two operands and returns the top of the stack.
fn binary(op: Opcode, a: u64, b: u64) -> Result<u64, VmError> {
    let mut program = Program::new(2);
    program.emit(Opcode::LoadLocal(0));
    program.emit(Opcode::LoadLocal(1));
    program.emit(op);
    program.emit(Opcode::Return);
    run(&program, &[a, b])
}

fn unary(op: Opcode, a: u64) -> Result<u64, VmError> {
    let mut program = Program::new(1);
    program.emit(Opcode::LoadLocal(0));
    program.emit(op);
    program.emit(Opcode::Return);
    run(&program, &[a])
}

/// Returns `(wrapped result, overflow flag)`.
fn overflowing(op: Opcode, a: u64, b: u64) -> (u64, u64) {
    let mut program = Program::new(3);
    program.emit(Opcode::LoadLocal(0));
    program.emit(Opcode::LoadLocal(1));
    program.emit(op);
    program.emit(Opcode::StoreLocal(2));
    program.emit(Opcode::Return);
    let wrapped = run(&program, &[a, b]).unwrap();
    program.emit(Opcode::Return);
    program.code[4] = Opcode::LoadLocal(2);
    (wrapped, run(&program, &[a, b]).unwrap())
}

/// Checks every operation of one integer type against Rust's own arithmetic,
/// on all pairs of boundary values.
macro_rules! matches_native {
    ($name:ident, $ty:ident, $unsigned:ident, $vm:expr) => {
        #[test]
        fn $name() {
            let word = |v: $ty| u64::from(v as $unsigned);
            let samples: [$ty; 9] = [
                $ty::MIN,
                $ty::MIN + 1,
                $ty::MAX / 2,
                $ty::MAX - 1,
                $ty::MAX,
                0,
                1,
                7,
                (0 as $ty).wrapping_sub(3),
            ];
            for a in samples {
                assert_eq!(unary(Opcode::Neg($vm), word(a)), Ok(word(a.wrapping_neg())));
                assert_eq!(unary(Opcode::BitNot($vm), word(a)), Ok(word(!a)));
                for b in samples {
                    let (x, y) = (word(a), word(b));
                    assert_eq!(binary(Opcode::Add($vm), x, y), Ok(word(a.wrapping_add(b))));
                    assert_eq!(binary(Opcode::Sub($vm), x, y), Ok(word(a.wrapping_sub(b))));
                    assert_eq!(binary(Opcode::Mul($vm), x, y), Ok(word(a.wrapping_mul(b))));
                    if b == 0 {
                        assert_eq!(binary(Opcode::Div($vm), x, y), Err(VmError::DivisionByZero));
                        assert_eq!(binary(Opcode::Rem($vm), x, y), Err(VmError::DivisionByZero));
                    } else {
                        assert_eq!(binary(Opcode::Div($vm), x, y), Ok(word(a.wrapping_div(b))));
                        assert_eq!(binary(Opcode::Rem($vm), x, y), Ok(word(a.wrapping_rem(b))));
                    }
                    for (op, (wrapped, overflowed)) in [
                        (Opcode::AddOverflow($vm), a.overflowing_add(b)),
                        (Opcode::SubOverflow($vm), a.overflowing_sub(b)),
                        (Opcode::MulOverflow($vm), a.overflowing_mul(b)),
                    ] {
                        assert_eq!(
                            overflowing(op, x, y),
                            (word(wrapped), u64::from(overflowed)),
                            "{op:?} on {a}, {b}"
                        );
                    }
                    assert_eq!(
                        binary(Opcode::Shl($vm), x, y),
                        Ok(word(a.wrapping_shl(b as u32)))
                    );
                    assert_eq!(
                        binary(Opcode::Shr($vm), x, y),
                        Ok(word(a.wrapping_shr(b as u32)))
                    );
                    assert_eq!(binary(Opcode::Lt($vm), x, y), Ok(u64::from(a < b)));
                    assert_eq!(binary(Opcode::Le($vm), x, y), Ok(u64::from(a <= b)));
                    assert_eq!(binary(Opcode::Gt($vm), x, y), Ok(u64::from(a > b)));
                    assert_eq!(binary(Opcode::Ge($vm), x, y), Ok(u64::from(a >= b)));
                    assert_eq!(binary(Opcode::Eq, x, y), Ok(u64::from(a == b)));
                    assert_eq!(binary(Opcode::Ne, x, y), Ok(u64::from(a != b)));
                }
            }
        }
    };
}

matches_native!(i8_matches_native, i8, u8, IntType::I8);
matches_native!(i16_matches_native, i16, u16, IntType::I16);
matches_native!(i32_matches_native, i32, u32, IntType::I32);
matches_native!(i64_matches_native, i64, u64, IntType::I64);
matches_native!(u8_matches_native, u8, u8, IntType::U8);
matches_native!(u16_matches_native, u16, u16, IntType::U16);
matches_native!(u32_matches_native, u32, u32, IntType::U32);
matches_native!(u64_matches_native, u64, u64, IntType::U64);

#[test]
fn casts_match_as() {
    let cast = |from, to, word| unary(Opcode::Cast { from, to }, word).unwrap();
    let minus_two = u64::from(-2i8 as u8);
    assert_eq!(cast(IntType::I8, IntType::I64, minus_two), -2i64 as u64);
    assert_eq!(
        cast(IntType::I8, IntType::U32, minus_two),
        u64::from(-2i8 as u32)
    );
    assert_eq!(cast(IntType::U8, IntType::I64, minus_two), 254);
    assert_eq!(cast(IntType::U64, IntType::U8, 0x1234), 0x34);
}

#[test]
fn sum_loop_jumps_backward() {
    // total = 0; while n != 0 { total += n; n -= 1 } return total
    let mut program = Program::new(2);
    let one = program.push_constant(1);
    program.emit(Opcode::LoadLocal(0));
    let exit = program.emit(Opcode::JumpIfFalse(0));
    program.emit(Opcode::LoadLocal(1));
    program.emit(Opcode::LoadLocal(0));
    program.emit(Opcode::Add(IntType::U64));
    program.emit(Opcode::StoreLocal(1));
    program.emit(Opcode::LoadLocal(0));
    program.emit(Opcode::PushConst(one));
    program.emit(Opcode::Sub(IntType::U64));
    program.emit(Opcode::StoreLocal(0));
    program.emit(Opcode::Jump(0));
    program.code[exit as usize] = Opcode::JumpIfFalse(program.next_index());
    program.emit(Opcode::LoadLocal(1));
    program.emit(Opcode::Return);

    assert_eq!(run(&program, &[5]), Ok(15));
}

#[test]
fn constants_are_shared() {
    let mut program = Program::new(0);
    assert_eq!(program.push_constant(9), 0);
    assert_eq!(program.push_constant(4), 1);
    assert_eq!(program.push_constant(9), 0);
}

#[test]
fn malformed_programs_are_errors_not_panics() {
    let run_one = |op| {
        let mut program = Program::new(1);
        program.emit(op);
        run(&program, &[])
    };
    assert_eq!(run_one(Opcode::Return), Err(VmError::StackUnderflow));
    assert_eq!(
        run_one(Opcode::PushConst(3)),
        Err(VmError::InvalidConstIndex(3))
    );
    assert_eq!(
        run_one(Opcode::LoadLocal(8)),
        Err(VmError::InvalidLocalIndex(8))
    );
    assert_eq!(run_one(Opcode::Jump(u32::MAX)), Err(VmError::MissingReturn));
    assert_eq!(run(&Program::new(0), &[]), Err(VmError::MissingReturn));
    assert_eq!(run(&Program::new(0), &[1]), Err(VmError::TooManyArguments));
    let trap = TrapKind::Overflow(ArithOp::Add);
    assert_eq!(run_one(Opcode::Trap(trap)), Err(VmError::Trap(trap)));
}
