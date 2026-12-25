//! Layer 4 marker detection and MIR-to-bytecode lowering, living here
//! (not in `ferrox-vm`) so this crate's existing `rustc_private`
//! dependency covers it -- see `ferrox-vm::lib.rs`'s doc comment for why
//! that separation matters.
//!
//! **Step 10c (corrected):** three nightly-API corrections against the
//! pinned toolchain, same spirit as `callbacks.rs`'s own documented
//! corrections:
//!   - `ScalarInt` has no `try_to_i64` -- `to_i64()` exists and is
//!     infallible (a direct bit-reinterpretation), not a `Result`.
//!   - `Rvalue::Use` carries a second field, `WithRetag`, on this
//!     nightly -- discarded with `_`, not needed for lowering.
//!   - `Operand` has a `RuntimeChecks` variant this lowering doesn't
//!     support -- falls into the same graceful-bail wildcard arm as any
//!     other unsupported operand shape.
//!
//! **Step 10c (original scope, unchanged):** `try_lower` lowers a
//! *restricted* subset of MIR to a `ferrox_vm::Program`:
//!   - `Assign` statements to a plain local, with a `Use` or `BinaryOp`
//!     rvalue (no projections, no aggregates, no casts).
//!   - Operands: a constant (`bool` or integer scalar) or a `Copy`/`Move`
//!     of another plain local.
//!   - `BinOp`: the arithmetic/comparison/bitwise-and-or set
//!     `ferrox-vm`'s ISA already has an opcode for -- everything else is
//!     out of scope, same "not every case, an honest subset" spirit as
//!     `flatten.rs`'s own boolean-only `SwitchInt` restriction (reused
//!     verbatim here).
//!   - Terminators: `Goto`, a boolean-shaped `SwitchInt` with exactly one
//!     explicit arm, `Return`. `Call`/`Drop`/`Assert`/anything else bails
//!     the whole function.
//!
//! Any unsupported shape returns `Err(LowerError)` from `try_lower`,
//! which `compile` turns into a logged skip (`FERROX_MIR_DEBUG=1`) --
//! never a build failure.
//!
//! No `UnaryOp` support -- negation is expressed as `0 - x`.
//!
//! **Known gap (closed in step 10f):** the `#[ferrox::vm]` marker is itself
//! a `Call` terminator, so every marked function currently bails with
//! `UnsupportedTerminator`. `tests/driver.rs` pins that behaviour: marked
//! functions still compile and run correctly, just unvirtualized.
//!
//! A real `rustc_middle::mir::Body` only exists inside a compilation
//! session, so this module is tested by running the driver on fixture
//! programs (`tests/driver.rs`) rather than by unit tests.

use std::collections::HashMap;

use rustc_middle::mir::{
    BasicBlock, BinOp, Body, Local, Operand, Place, Rvalue, StatementKind, TerminatorKind,
};
use rustc_middle::ty::{ScalarInt, TyCtxt, TyKind};

use ferrox_vm::{Opcode, Program, Value};

/// Mirrors `flatten.rs::is_protected` -- scans `body`'s `Call`
/// terminators for one whose callee's `def_path_str` ends in
/// `__ferrox_vm_marker`.
fn is_vm_marked<'tcx>(tcx: TyCtxt<'tcx>, body: &Body<'tcx>) -> bool {
    for bb_data in body.basic_blocks.iter() {
        if let TerminatorKind::Call { func, .. } = &bb_data.terminator().kind {
            let ty = func.ty(&body.local_decls, tcx);
            if let TyKind::FnDef(def_id, _) = ty.kind() {
                let path = tcx.def_path_str(*def_id);
                if path.ends_with("__ferrox_vm_marker") {
                    return true;
                }
            }
        }
    }
    false
}

/// Why `try_lower` gave up on a function. Logged under
/// `FERROX_MIR_DEBUG=1`, never surfaced to the build otherwise.
#[derive(Debug)]
enum LowerError {
    UnsupportedStatement,
    UnsupportedRvalue,
    UnsupportedOperand,
    UnsupportedPlace,
    UnsupportedBinOp,
    UnsupportedTerminator,
    NonBooleanSwitch,
}

/// Assigns a VM local slot to every MIR `Local` in `body`: argument
/// locals (`_1..=_arg_count`) map to VM locals `0..arg_count`, matching
/// `interpreter::run`'s contract that `args` populate locals starting at
/// index 0; every other local (the return place `_0` and all
/// temporaries) maps to a VM local starting at `arg_count`, in `Local`
/// index order.
fn build_local_map(body: &Body<'_>) -> HashMap<Local, u32> {
    let mut map = HashMap::new();
    let mut next_slot = 0u32;

    for i in 1..=body.arg_count {
        map.insert(Local::from_usize(i), next_slot);
        next_slot += 1;
    }
    for local in body.local_decls.indices() {
        map.entry(local).or_insert_with(|| {
            let slot = next_slot;
            next_slot += 1;
            slot
        });
    }

    map
}

fn local_slot(local_map: &HashMap<Local, u32>, place: &Place<'_>) -> Result<u32, LowerError> {
    let local = place.as_local().ok_or(LowerError::UnsupportedPlace)?;
    local_map
        .get(&local)
        .copied()
        .ok_or(LowerError::UnsupportedPlace)
}

/// `ScalarInt` doesn't tag its own type, so this tries `bool` first (the
/// only shape where misreading an int as a bool or vice versa would
/// silently produce a wrong value) and falls back to a 64-bit int
/// otherwise via `to_i64()`, which is infallible (a direct
/// bit-reinterpretation, not a `Result`) -- corrected from an earlier
/// draft that assumed a fallible `try_to_i64`, which doesn't exist on
/// this nightly.
fn scalar_to_value(scalar_int: ScalarInt) -> Value {
    if let Ok(b) = scalar_int.try_to_bool() {
        return Value::Bool(b);
    }
    Value::Int(scalar_int.to_i64())
}

fn emit_operand<'tcx>(
    program: &mut Program,
    local_map: &HashMap<Local, u32>,
    operand: &Operand<'tcx>,
) -> Result<(), LowerError> {
    match operand {
        Operand::Copy(place) | Operand::Move(place) => {
            let slot = local_slot(local_map, place)?;
            program.emit(Opcode::LoadLocal(slot));
            Ok(())
        }
        Operand::Constant(const_operand) => {
            let scalar_int = const_operand
                .const_
                .try_to_scalar_int()
                .ok_or(LowerError::UnsupportedOperand)?;
            let value = scalar_to_value(scalar_int);
            let idx = program.push_constant(value);
            program.emit(Opcode::PushConst(idx));
            Ok(())
        }
        // Covers `Operand::RuntimeChecks` (and anything else this nightly
        // adds later) -- outside this lowering's restricted subset by
        // definition, so it bails gracefully like any other unsupported
        // operand shape rather than needing a case-by-case update every
        // time rustc_middle grows a variant.
        _ => Err(LowerError::UnsupportedOperand),
    }
}

fn binop_to_opcode(op: BinOp) -> Result<Opcode, LowerError> {
    match op {
        BinOp::Add => Ok(Opcode::Add),
        BinOp::Sub => Ok(Opcode::Sub),
        BinOp::Mul => Ok(Opcode::Mul),
        BinOp::Div => Ok(Opcode::Div),
        BinOp::Rem => Ok(Opcode::Rem),
        BinOp::Eq => Ok(Opcode::Eq),
        BinOp::Ne => Ok(Opcode::Ne),
        BinOp::Lt => Ok(Opcode::Lt),
        BinOp::Le => Ok(Opcode::Le),
        BinOp::Gt => Ok(Opcode::Gt),
        BinOp::Ge => Ok(Opcode::Ge),
        BinOp::BitAnd => Ok(Opcode::And),
        BinOp::BitOr => Ok(Opcode::Or),
        _ => Err(LowerError::UnsupportedBinOp),
    }
}

fn emit_rvalue<'tcx>(
    program: &mut Program,
    local_map: &HashMap<Local, u32>,
    rvalue: &Rvalue<'tcx>,
) -> Result<(), LowerError> {
    match rvalue {
        // `Use`'s second field, `WithRetag`, is retag-tracking metadata
        // this nightly added -- not needed for lowering, discarded.
        Rvalue::Use(operand, _) => emit_operand(program, local_map, operand),
        Rvalue::BinaryOp(op, operands) => {
            let (a, b) = &**operands;
            emit_operand(program, local_map, a)?;
            emit_operand(program, local_map, b)?;
            program.emit(binop_to_opcode(*op)?);
            Ok(())
        }
        _ => Err(LowerError::UnsupportedRvalue),
    }
}

/// Statements with no runtime meaning for this restricted lowering --
/// compiler bookkeeping only. Skipped, not an error.
fn is_ignorable_statement(kind: &StatementKind<'_>) -> bool {
    matches!(
        kind,
        StatementKind::StorageLive(_)
            | StatementKind::StorageDead(_)
            | StatementKind::Nop
            | StatementKind::FakeRead(_)
            | StatementKind::PlaceMention(_)
            | StatementKind::AscribeUserType(..)
    )
}

/// Attempts to lower `body` into a bytecode `Program`. See this file's
/// top doc comment for exactly what's supported. Lays out bytecode in
/// the same linear order as `body`'s basic blocks, recording each
/// block's start offset, then backpatches every `Jump`/`JumpIfFalse`
/// placeholder once all offsets are known -- same backpatching idea
/// `opcode.rs::Program::next_index` was built for.
fn try_lower(body: &Body<'_>) -> Result<Program, LowerError> {
    let local_map = build_local_map(body);
    let num_locals = local_map.len() as u32;
    let mut program = Program::new(num_locals);

    let num_blocks = body.basic_blocks.len();
    let mut block_start = vec![0u32; num_blocks];
    // (instruction index holding a placeholder, its target block, whether
    // it's a JumpIfFalse rather than a Jump)
    let mut pending: Vec<(u32, BasicBlock, bool)> = Vec::new();

    for (bb, data) in body.basic_blocks.iter_enumerated() {
        block_start[bb.as_usize()] = program.next_index();

        for stmt in &data.statements {
            match &stmt.kind {
                StatementKind::Assign(assign) => {
                    let (place, rvalue) = &**assign;
                    emit_rvalue(&mut program, &local_map, rvalue)?;
                    let slot = local_slot(&local_map, place)?;
                    program.emit(Opcode::StoreLocal(slot));
                }
                other if is_ignorable_statement(other) => {}
                _ => return Err(LowerError::UnsupportedStatement),
            }
        }

        match &data.terminator().kind {
            TerminatorKind::Goto { target } => {
                let idx = program.emit(Opcode::Jump(0));
                pending.push((idx, *target, false));
            }
            TerminatorKind::Return => {
                let return_local = Local::from_usize(0);
                let slot = *local_map
                    .get(&return_local)
                    .ok_or(LowerError::UnsupportedPlace)?;
                program.emit(Opcode::LoadLocal(slot));
                program.emit(Opcode::Return);
            }
            TerminatorKind::SwitchInt { discr, targets } => {
                if targets.iter().count() != 1 {
                    return Err(LowerError::NonBooleanSwitch);
                }
                let (value, false_target) = targets.iter().next().expect("checked count == 1");
                if value != 0 {
                    return Err(LowerError::NonBooleanSwitch);
                }
                let true_target = targets.otherwise();

                emit_operand(&mut program, &local_map, discr)?;
                let false_idx = program.emit(Opcode::JumpIfFalse(0));
                pending.push((false_idx, false_target, true));
                let true_idx = program.emit(Opcode::Jump(0));
                pending.push((true_idx, true_target, false));
            }
            _ => return Err(LowerError::UnsupportedTerminator),
        }
    }

    for (idx, target, is_jump_if_false) in pending {
        let resolved = block_start[target.as_usize()];
        program.code[idx as usize] = if is_jump_if_false {
            Opcode::JumpIfFalse(resolved)
        } else {
            Opcode::Jump(resolved)
        };
    }

    Ok(program)
}

/// Checks the marker, then attempts real lowering via `try_lower`.
/// Returns `None` for any function not marked `#[ferrox::vm]`, or marked
/// but outside this step's supported subset -- either way, logged under
/// `FERROX_MIR_DEBUG=1`, never a build failure.
pub fn compile<'tcx>(tcx: TyCtxt<'tcx>, body: &Body<'tcx>) -> Option<Program> {
    let debug = std::env::var("FERROX_MIR_DEBUG").as_deref() == Ok("1");

    if !is_vm_marked(tcx, body) {
        if debug {
            eprintln!(
                "ferrox-mir-pass: skipping {:?} (not marked #[vm])",
                tcx.def_path_str(body.source.def_id())
            );
        }
        return None;
    }

    match try_lower(body) {
        Ok(program) => {
            if debug {
                eprintln!(
                    "ferrox-mir-pass: lowered {:?} to a {}-instruction bytecode Program ({} locals, {} constants)",
                    tcx.def_path_str(body.source.def_id()),
                    program.code.len(),
                    program.num_locals,
                    program.constants.len()
                );
            }
            Some(program)
        }
        Err(reason) => {
            if debug {
                eprintln!(
                    "ferrox-mir-pass: {:?} is marked #[vm] but couldn't be lowered ({:?}) -- left unvirtualized",
                    tcx.def_path_str(body.source.def_id()),
                    reason
                );
            }
            None
        }
    }
}
