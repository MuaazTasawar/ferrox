//! MIR-to-bytecode compiler for `#[ferrox::vm]` functions (Layer 4).
//!
//! It lives here rather than in `ferrox-vm` because it needs `rustc_private`,
//! while `ferrox-vm` links into the protected binary.
//!
//! ## What can be lowered
//! - Values: integers up to 64 bits, `bool`, `char`, and `()`.
//! - Arithmetic, bitwise, shift, and comparison operators, with the overflow
//!   and division checks rustc inserted; `as` casts between those types.
//! - Any control flow: `if`, `match`, loops, early returns.
//! - `wrapping_add`/`wrapping_sub`/`wrapping_mul`, which unoptimized builds
//!   leave as calls.
//!
//! References, floats, 128-bit integers, aggregates, and other calls are not
//! supported. One unsupported construct rejects the whole function: it is
//! either virtualized with identical behaviour or left exactly as it was.
//!
//! A real `Body` only exists inside a compilation session, so this module is
//! tested by `tests/vm_lowering.rs`, which runs the compiler in-process.

use std::collections::HashMap;
use std::fmt;

use rustc_middle::mir::{
    AssertKind, BasicBlock, BinOp, Body, CastKind, Local, NonDivergingIntrinsic, Operand, Place,
    ProjectionElem, RuntimeChecks, Rvalue, StatementKind, TerminatorKind, UnOp,
};
use rustc_middle::ty::{Ty, TyCtxt, TyKind};
use rustc_span::def_id::DefId;
use rustc_span::Span;

use ferrox_vm::{ArithOp, IntType, Opcode, Program, TrapKind};

/// The function a `Call` terminator's `func` operand names, if it is a direct
/// call.
fn callee<'tcx>(tcx: TyCtxt<'tcx>, body: &Body<'tcx>, func: &Operand<'tcx>) -> Option<DefId> {
    match func.ty(&body.local_decls, tcx).kind() {
        TyKind::FnDef(def_id, _) => Some(*def_id),
        _ => None,
    }
}

fn is_vm_marked<'tcx>(tcx: TyCtxt<'tcx>, body: &Body<'tcx>) -> bool {
    body.basic_blocks
        .iter()
        .any(|data| match &data.terminator().kind {
            TerminatorKind::Call { func, .. } => callee(tcx, body, func)
                .is_some_and(|def_id| tcx.def_path_str(def_id).ends_with("__ferrox_vm_marker")),
            _ => false,
        })
}

/// Why a function could not be lowered, and where.
#[derive(Debug)]
pub struct Unsupported {
    pub reason: String,
    pub span: Span,
}

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {:?}", self.reason, self.span)
    }
}

/// `Err` holds the reason; `Lowering::run` attaches the span.
type Lowered<T> = Result<T, String>;

/// Where a MIR local lives in the VM.
#[derive(Clone, Copy)]
enum Slot {
    /// `()`: carries no data.
    Unit,
    /// An integer, `bool`, or `char`.
    Scalar(u32),
    /// The `(result, overflowed)` pair of a checked operation, in this slot
    /// and the next.
    Checked(u32),
}

/// How the VM represents a scalar type, or `None` if it cannot.
fn int_type<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<IntType> {
    let pointer_bits = tcx.data_layout.pointer_size().bits();
    match ty.kind() {
        TyKind::Bool => Some(IntType::U8),
        TyKind::Char => Some(IntType::U32),
        TyKind::Int(int) => IntType::new(int.bit_width().unwrap_or(pointer_bits), true),
        TyKind::Uint(uint) => IntType::new(uint.bit_width().unwrap_or(pointer_bits), false),
        _ => None,
    }
}

/// Whether `ty` is `(integer, bool)`, the type of a checked operation.
fn is_checked_pair<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    match ty.kind() {
        TyKind::Tuple(fields) => {
            fields.len() == 2 && int_type(tcx, fields[0]).is_some() && fields[1].is_bool()
        }
        _ => false,
    }
}

struct Lowering<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    body: &'a Body<'tcx>,
    /// Locals of unsupported types have no entry. That only matters if a
    /// statement actually uses one.
    slots: HashMap<Local, Slot>,
    program: Program,
    /// Jumps emitted before their target's position was known.
    pending_jumps: Vec<(u32, BasicBlock)>,
}

impl<'a, 'tcx> Lowering<'a, 'tcx> {
    fn new(tcx: TyCtxt<'tcx>, body: &'a Body<'tcx>) -> Self {
        let mut slots = HashMap::new();
        let mut num_locals = 0u32;

        // Arguments come first, where `interpreter::run` places them.
        let arguments = body.args_iter();
        let others = body
            .local_decls
            .indices()
            .filter(|local| local.as_usize() == 0 || local.as_usize() > body.arg_count);
        for local in arguments.chain(others) {
            let ty = body.local_decls[local].ty;
            let slot = if ty.is_unit() {
                Slot::Unit
            } else if int_type(tcx, ty).is_some() {
                num_locals += 1;
                Slot::Scalar(num_locals - 1)
            } else if is_checked_pair(tcx, ty) {
                num_locals += 2;
                Slot::Checked(num_locals - 2)
            } else {
                continue;
            };
            slots.insert(local, slot);
        }

        Lowering {
            tcx,
            body,
            slots,
            program: Program::new(num_locals),
            pending_jumps: Vec::new(),
        }
    }

    fn run(mut self) -> Result<Program, Unsupported> {
        let body = self.body;
        let fail = |span| move |reason| Unsupported { reason, span };

        // The caller passes exactly one word per argument.
        for local in body.args_iter() {
            if !matches!(self.slots.get(&local), Some(Slot::Scalar(_))) {
                let decl = &body.local_decls[local];
                return Err(fail(decl.source_info.span)(format!(
                    "argument type `{}` is not supported",
                    decl.ty
                )));
            }
        }

        let mut block_starts = Vec::with_capacity(body.basic_blocks.len());
        for data in body.basic_blocks.iter() {
            block_starts.push(self.program.next_index());
            if data.is_cleanup {
                // Runs only while unwinding, and lowered code has nothing to
                // drop. No lowered block can jump here.
                continue;
            }
            for statement in &data.statements {
                self.statement(&statement.kind)
                    .map_err(fail(statement.source_info.span))?;
            }
            let terminator = data.terminator();
            self.terminator(&terminator.kind)
                .map_err(fail(terminator.source_info.span))?;
        }

        for (index, target) in self.pending_jumps {
            let start = block_starts[target.as_usize()];
            match &mut self.program.code[index as usize] {
                Opcode::Jump(to) | Opcode::JumpIfTrue(to) | Opcode::JumpIfFalse(to) => *to = start,
                other => unreachable!("ferrox-mir-pass: {other:?} is not a jump"),
            }
        }
        Ok(self.program)
    }

    /// Emits a jump to `target`; `make` is given a placeholder position.
    fn jump(&mut self, make: fn(u32) -> Opcode, target: BasicBlock) {
        let index = self.program.emit(make(0));
        self.pending_jumps.push((index, target));
    }

    fn push_word(&mut self, word: u64) {
        let index = self.program.push_constant(word);
        self.program.emit(Opcode::PushConst(index));
    }

    fn operand_type(&self, operand: &Operand<'tcx>) -> Ty<'tcx> {
        operand.ty(&self.body.local_decls, self.tcx)
    }

    fn scalar_type(&self, ty: Ty<'tcx>) -> Lowered<IntType> {
        int_type(self.tcx, ty).ok_or_else(|| format!("type `{ty}` is not supported"))
    }

    /// Resolves `_x`, or `_x.0`/`_x.1` of a checked operation's result.
    fn place(&self, place: &Place<'tcx>) -> Lowered<Slot> {
        let slot = self.slots.get(&place.local).copied();
        match (slot, place.projection.as_slice()) {
            (Some(slot), []) => Ok(slot),
            (Some(Slot::Checked(base)), [ProjectionElem::Field(field, _)]) => {
                Ok(Slot::Scalar(base + field.as_u32()))
            }
            (None, []) => Err(format!(
                "type `{}` is not supported",
                self.body.local_decls[place.local].ty
            )),
            _ => Err("memory access is not supported".to_owned()),
        }
    }

    /// Pushes a scalar operand.
    fn operand(&mut self, operand: &Operand<'tcx>) -> Lowered<()> {
        match operand {
            Operand::Copy(place) | Operand::Move(place) => match self.place(place)? {
                Slot::Scalar(slot) => {
                    self.program.emit(Opcode::LoadLocal(slot));
                    Ok(())
                }
                _ => Err("aggregate values are not supported".to_owned()),
            },
            Operand::Constant(constant) => {
                self.scalar_type(constant.const_.ty())?;
                let typing_env = self.body.typing_env(self.tcx);
                let scalar = constant
                    .const_
                    .try_eval_scalar_int(self.tcx, typing_env)
                    .ok_or_else(|| "constant has no known integer value".to_owned())?;
                // `scalar_type` limits this to 64 bits.
                self.push_word(scalar.to_bits_unchecked() as u64);
                Ok(())
            }
            Operand::RuntimeChecks(check) => {
                let enabled = match check {
                    RuntimeChecks::OverflowChecks => self.tcx.sess.overflow_checks(),
                    RuntimeChecks::UbChecks => self.tcx.sess.ub_checks(),
                    RuntimeChecks::ContractChecks => self.tcx.sess.contract_checks(),
                };
                self.push_word(u64::from(enabled));
                Ok(())
            }
        }
    }

    fn operands(&mut self, a: &Operand<'tcx>, b: &Operand<'tcx>) -> Lowered<()> {
        self.operand(a)?;
        self.operand(b)
    }

    fn statement(&mut self, kind: &StatementKind<'tcx>) -> Lowered<()> {
        match kind {
            StatementKind::Assign(assign) => {
                let (place, rvalue) = &**assign;
                match self.place(place)? {
                    Slot::Unit => match rvalue {
                        Rvalue::Use(..) => Ok(()),
                        _ => Err("this expression is not supported".to_owned()),
                    },
                    Slot::Scalar(slot) => {
                        self.scalar_rvalue(rvalue)?;
                        self.program.emit(Opcode::StoreLocal(slot));
                        Ok(())
                    }
                    Slot::Checked(base) => {
                        self.checked_rvalue(rvalue)?;
                        self.program.emit(Opcode::StoreLocal(base + 1));
                        self.program.emit(Opcode::StoreLocal(base));
                        Ok(())
                    }
                }
            }
            // An assumption only informs the optimizer.
            StatementKind::Intrinsic(intrinsic)
                if matches!(**intrinsic, NonDivergingIntrinsic::Assume(_)) =>
            {
                Ok(())
            }
            StatementKind::StorageLive(_)
            | StatementKind::StorageDead(_)
            | StatementKind::Nop
            | StatementKind::FakeRead(_)
            | StatementKind::PlaceMention(_)
            | StatementKind::AscribeUserType(..)
            | StatementKind::ConstEvalCounter => Ok(()),
            _ => Err("this statement is not supported".to_owned()),
        }
    }

    /// Pushes the one-word result of `rvalue`.
    fn scalar_rvalue(&mut self, rvalue: &Rvalue<'tcx>) -> Lowered<()> {
        match rvalue {
            Rvalue::Use(operand, _) => self.operand(operand),
            Rvalue::Cast(CastKind::IntToInt, operand, target) => {
                let from = self.scalar_type(self.operand_type(operand))?;
                let to = self.scalar_type(*target)?;
                self.operand(operand)?;
                self.program.emit(Opcode::Cast { from, to });
                Ok(())
            }
            Rvalue::UnaryOp(op, operand) => {
                let ty = self.operand_type(operand);
                let int = self.scalar_type(ty)?;
                let opcode = match op {
                    UnOp::Not if ty.is_bool() => Opcode::Not,
                    UnOp::Not => Opcode::BitNot(int),
                    UnOp::Neg => Opcode::Neg(int),
                    UnOp::PtrMetadata => return Err("pointers are not supported".to_owned()),
                };
                self.operand(operand)?;
                self.program.emit(opcode);
                Ok(())
            }
            Rvalue::BinaryOp(op, operands) => {
                let (a, b) = &**operands;
                // For shifts only the left operand's type matters.
                let int = self.scalar_type(self.operand_type(a))?;
                let opcode = match op {
                    // Overflowing an unchecked operation is undefined
                    // behaviour, so wrapping is a valid implementation.
                    BinOp::Add | BinOp::AddUnchecked => Opcode::Add(int),
                    BinOp::Sub | BinOp::SubUnchecked => Opcode::Sub(int),
                    BinOp::Mul | BinOp::MulUnchecked => Opcode::Mul(int),
                    BinOp::Div => Opcode::Div(int),
                    BinOp::Rem => Opcode::Rem(int),
                    BinOp::BitAnd => Opcode::BitAnd,
                    BinOp::BitOr => Opcode::BitOr,
                    BinOp::BitXor => Opcode::BitXor,
                    BinOp::Shl | BinOp::ShlUnchecked => Opcode::Shl(int),
                    BinOp::Shr | BinOp::ShrUnchecked => Opcode::Shr(int),
                    BinOp::Eq => Opcode::Eq,
                    BinOp::Ne => Opcode::Ne,
                    BinOp::Lt => Opcode::Lt(int),
                    BinOp::Le => Opcode::Le(int),
                    BinOp::Gt => Opcode::Gt(int),
                    BinOp::Ge => Opcode::Ge(int),
                    _ => return Err(format!("operator {op:?} is not supported")),
                };
                self.operands(a, b)?;
                self.program.emit(opcode);
                Ok(())
            }
            _ => Err("this expression is not supported".to_owned()),
        }
    }

    /// Pushes the result and the overflow flag of a checked operation.
    fn checked_rvalue(&mut self, rvalue: &Rvalue<'tcx>) -> Lowered<()> {
        let Rvalue::BinaryOp(op, operands) = rvalue else {
            return Err("tuples are not supported".to_owned());
        };
        let (a, b) = &**operands;
        let int = self.scalar_type(self.operand_type(a))?;
        let opcode = match op {
            BinOp::AddWithOverflow => Opcode::AddOverflow(int),
            BinOp::SubWithOverflow => Opcode::SubOverflow(int),
            BinOp::MulWithOverflow => Opcode::MulOverflow(int),
            _ => return Err(format!("operator {op:?} is not supported")),
        };
        self.operands(a, b)?;
        self.program.emit(opcode);
        Ok(())
    }

    fn terminator(&mut self, kind: &TerminatorKind<'tcx>) -> Lowered<()> {
        match kind {
            TerminatorKind::Goto { target } => {
                self.jump(Opcode::Jump, *target);
                Ok(())
            }
            TerminatorKind::Return => {
                match self.place(&Place::return_place())? {
                    Slot::Unit => self.push_word(0),
                    Slot::Scalar(slot) => {
                        self.program.emit(Opcode::LoadLocal(slot));
                    }
                    Slot::Checked(_) => return Err("returning a tuple is not supported".into()),
                }
                self.program.emit(Opcode::Return);
                Ok(())
            }
            TerminatorKind::SwitchInt { discr, targets } => {
                for (value, target) in targets.iter() {
                    self.operand(discr)?;
                    // The operand's type limits its values to 64 bits.
                    self.push_word(value as u64);
                    self.program.emit(Opcode::Eq);
                    self.jump(Opcode::JumpIfTrue, target);
                }
                self.jump(Opcode::Jump, targets.otherwise());
                Ok(())
            }
            TerminatorKind::Assert {
                cond,
                expected,
                msg,
                target,
                ..
            } => {
                let trap = trap_kind(msg)?;
                self.operand(cond)?;
                let continue_if = if *expected {
                    Opcode::JumpIfTrue
                } else {
                    Opcode::JumpIfFalse
                };
                self.jump(continue_if, *target);
                self.program.emit(Opcode::Trap(trap));
                Ok(())
            }
            TerminatorKind::Unreachable => {
                self.program.emit(Opcode::Trap(TrapKind::Unreachable));
                Ok(())
            }
            TerminatorKind::Call {
                func,
                args,
                destination,
                target,
                ..
            } => {
                let def_id = callee(self.tcx, self.body, func)
                    .ok_or_else(|| "indirect calls are not supported".to_owned())?;
                let path = self.tcx.def_path_str(def_id);
                let Some(target) = *target else {
                    return Err(format!("call to `{path}` is not supported"));
                };

                if path.ends_with("__ferrox_vm_marker") || path.ends_with("__ferrox_protect_marker")
                {
                    self.jump(Opcode::Jump, target);
                    return Ok(());
                }

                let (Some(make), [a, b]) = (self.wrapping_method(def_id), &**args) else {
                    return Err(format!("call to `{path}` is not supported"));
                };
                let int = self.scalar_type(self.operand_type(&a.node))?;
                let Slot::Scalar(slot) = self.place(destination)? else {
                    return Err(format!("call to `{path}` is not supported"));
                };
                self.operands(&a.node, &b.node)?;
                self.program.emit(make(int));
                self.program.emit(Opcode::StoreLocal(slot));
                self.jump(Opcode::Jump, target);
                Ok(())
            }
            _ => Err("this control flow is not supported".to_owned()),
        }
    }

    /// The opcode for `core`'s inherent `wrapping_*` integer methods.
    fn wrapping_method(&self, def_id: DefId) -> Option<fn(IntType) -> Opcode> {
        let implementation = self.tcx.inherent_impl_of_assoc(def_id)?;
        let self_type = self.tcx.type_of(implementation).skip_binder();
        if !self_type.is_integral() {
            return None;
        }
        match self.tcx.item_name(def_id).as_str() {
            "wrapping_add" => Some(Opcode::Add),
            "wrapping_sub" => Some(Opcode::Sub),
            "wrapping_mul" => Some(Opcode::Mul),
            _ => None,
        }
    }
}

fn trap_kind<O>(kind: &AssertKind<O>) -> Lowered<TrapKind> {
    let overflow = |op| Ok(TrapKind::Overflow(op));
    match kind {
        AssertKind::Overflow(BinOp::Add, ..) => overflow(ArithOp::Add),
        AssertKind::Overflow(BinOp::Sub, ..) => overflow(ArithOp::Sub),
        AssertKind::Overflow(BinOp::Mul, ..) => overflow(ArithOp::Mul),
        AssertKind::Overflow(BinOp::Div, ..) => overflow(ArithOp::Div),
        AssertKind::Overflow(BinOp::Rem, ..) => overflow(ArithOp::Rem),
        AssertKind::Overflow(BinOp::Shl, ..) => overflow(ArithOp::Shl),
        AssertKind::Overflow(BinOp::Shr, ..) => overflow(ArithOp::Shr),
        AssertKind::OverflowNeg(_) => overflow(ArithOp::Neg),
        AssertKind::DivisionByZero(_) => Ok(TrapKind::DivisionByZero),
        AssertKind::RemainderByZero(_) => Ok(TrapKind::RemainderByZero),
        _ => Err("this runtime check is not supported".to_owned()),
    }
}

/// Lowers `body` if it is marked `#[ferrox::vm]`.
///
/// Returns `None` for an unmarked function, and the reason for a marked one
/// that uses something the VM does not support.
pub fn compile<'tcx>(tcx: TyCtxt<'tcx>, body: &Body<'tcx>) -> Option<Result<Program, Unsupported>> {
    if !is_vm_marked(tcx, body) {
        return None;
    }

    let result = Lowering::new(tcx, body).run();

    if std::env::var("FERROX_MIR_DEBUG").as_deref() == Ok("1") {
        let name = tcx.def_path_str(body.source.def_id());
        match &result {
            Ok(program) => eprintln!(
                "ferrox-mir-pass: lowered {name:?} to {} bytecode instruction(s) ({} locals, {} constants)",
                program.code.len(),
                program.num_locals,
                program.constants.len()
            ),
            Err(reason) => eprintln!("ferrox-mir-pass: cannot virtualize {name:?}: {reason}"),
        }
    }
    Some(result)
}
