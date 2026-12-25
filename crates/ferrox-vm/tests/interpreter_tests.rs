use ferrox_vm::{run, Opcode, Program, Value, VmError};

/// `(2 + 3) * 4 == 20` -- straight-line arithmetic, no branches, no
/// locals. Smallest possible proof the stack discipline is right.
#[test]
fn arithmetic_no_branches() {
    let mut program = Program::new(0);
    let c2 = program.push_constant(Value::Int(2));
    let c3 = program.push_constant(Value::Int(3));
    let c4 = program.push_constant(Value::Int(4));

    program.emit(Opcode::PushConst(c2));
    program.emit(Opcode::PushConst(c3));
    program.emit(Opcode::Add);
    program.emit(Opcode::PushConst(c4));
    program.emit(Opcode::Mul);
    program.emit(Opcode::Return);

    assert_eq!(run(&program, &[]).unwrap(), Value::Int(20));
}

/// `fn abs(x: i64) -> i64 { if x < 0 { -x } else { x } }`, hand-assembled
/// to exercise `JumpIfFalse` plus the two-arm shape `flatten.rs` targets.
/// Local 0 is the parameter; local 1 holds the result before the shared
/// `Return`.
fn abs_program() -> Program {
    let mut program = Program::new(2);
    let zero = program.push_constant(Value::Int(0));

    // if x < 0
    program.emit(Opcode::LoadLocal(0));
    program.emit(Opcode::PushConst(zero));
    program.emit(Opcode::Lt);
    let branch_idx = program.emit(Opcode::JumpIfFalse(0)); // patched below

    // then: result = 0 - x
    program.emit(Opcode::PushConst(zero));
    program.emit(Opcode::LoadLocal(0));
    program.emit(Opcode::Sub);
    program.emit(Opcode::StoreLocal(1));
    let jump_end_idx = program.emit(Opcode::Jump(0)); // patched below

    // else: result = x
    let else_target = program.next_index();
    program.emit(Opcode::LoadLocal(0));
    program.emit(Opcode::StoreLocal(1));

    let end_target = program.next_index();
    program.emit(Opcode::LoadLocal(1));
    program.emit(Opcode::Return);

    program.code[branch_idx as usize] = Opcode::JumpIfFalse(else_target);
    program.code[jump_end_idx as usize] = Opcode::Jump(end_target);

    program
}

#[test]
fn abs_negative_input() {
    let program = abs_program();
    assert_eq!(run(&program, &[Value::Int(-7)]).unwrap(), Value::Int(7));
}

#[test]
fn abs_positive_input() {
    let program = abs_program();
    assert_eq!(run(&program, &[Value::Int(7)]).unwrap(), Value::Int(7));
}

/// `fn sum_to(n: i64) -> i64 { let mut acc = 0; let mut i = 1; while i <=
/// n { acc += i; i += 1; } acc }` -- exercises a backward `Jump` (loop),
/// not just forward branches. Locals: 0 = n (arg), 1 = acc, 2 = i.
fn sum_to_program() -> Program {
    let mut program = Program::new(3);
    let zero = program.push_constant(Value::Int(0));
    let one = program.push_constant(Value::Int(1));

    program.emit(Opcode::PushConst(zero));
    program.emit(Opcode::StoreLocal(1)); // acc = 0
    program.emit(Opcode::PushConst(one));
    program.emit(Opcode::StoreLocal(2)); // i = 1

    let loop_start = program.next_index();
    program.emit(Opcode::LoadLocal(2));
    program.emit(Opcode::LoadLocal(0));
    program.emit(Opcode::Le); // i <= n
    let exit_branch_idx = program.emit(Opcode::JumpIfFalse(0)); // patched below

    program.emit(Opcode::LoadLocal(1));
    program.emit(Opcode::LoadLocal(2));
    program.emit(Opcode::Add);
    program.emit(Opcode::StoreLocal(1)); // acc += i

    program.emit(Opcode::LoadLocal(2));
    program.emit(Opcode::PushConst(one));
    program.emit(Opcode::Add);
    program.emit(Opcode::StoreLocal(2)); // i += 1

    program.emit(Opcode::Jump(loop_start));

    let exit_target = program.next_index();
    program.emit(Opcode::LoadLocal(1));
    program.emit(Opcode::Return);

    program.code[exit_branch_idx as usize] = Opcode::JumpIfFalse(exit_target);

    program
}

#[test]
fn sum_to_five_is_fifteen() {
    let program = sum_to_program();
    assert_eq!(run(&program, &[Value::Int(5)]).unwrap(), Value::Int(15));
}

#[test]
fn division_by_zero_is_rejected() {
    let mut program = Program::new(0);
    let one = program.push_constant(Value::Int(1));
    let zero = program.push_constant(Value::Int(0));
    program.emit(Opcode::PushConst(one));
    program.emit(Opcode::PushConst(zero));
    program.emit(Opcode::Div);
    program.emit(Opcode::Return);

    assert_eq!(run(&program, &[]), Err(VmError::DivisionByZero));
}
