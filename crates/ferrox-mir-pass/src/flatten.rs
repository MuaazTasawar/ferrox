//! Control-flow flattening (Layer 2's core transformation).
//!
//! ## Root cause found and fixed: dispatch table included dead arms
//! targeting the entry block
//! Confirmed by directly dumping and reading the final MIR (see
//! callbacks.rs's debug dump): the dispatch block's SwitchInt table was
//! built for every original block index `0..num_original_blocks`,
//! regardless of whether that index was ever actually assigned to the
//! state local anywhere. In `classify_protected`, state is only ever set
//! to 2/3/4/5/6 -- never 0 or 1 -- yet the dispatch table still had an
//! arm `0 -> bb0`, creating a static CFG edge back into the function's
//! own entry block (which itself begins with StorageLive(state) and a
//! second call to the protect marker). rustc's own MIR builder never
//! creates an in-edge into block 0 (it is always the unique, predecessor-
//! free root) -- violating that assumption is consistent with code that
//! works fine unoptimized but breaks once LLVM's full optimizer relies on
//! it. Fix: the dispatch table is now built only from the set of state
//! values actually assigned somewhere in the function, with every other
//! value (including anything not on that list, by construction) falling
//! through `otherwise` to the existing unreachable block.
//!
//! ## No storage markers on injected locals
//! The locals added here carry no `StorageLive`/`StorageDead`. A flattened
//! loop runs the same guard block many times, and `StorageLive` on a local
//! that is already live is undefined behaviour in MIR. A local without any
//! storage markers is simply live for the whole function, which is what a
//! dispatcher that can re-enter any block needs.

use std::collections::{BTreeMap, BTreeSet};

use rustc_middle::mir::{
    BasicBlock, BasicBlockData, BinOp, Body, Const, ConstOperand, LocalDecl, Operand, Place,
    Rvalue, SourceInfo, Statement, StatementKind, SwitchTargets, Terminator, TerminatorKind,
    WithRetag,
};
use rustc_middle::ty::{TyCtxt, TyKind};

fn is_protected<'tcx>(tcx: TyCtxt<'tcx>, body: &Body<'tcx>) -> bool {
    for bb_data in body.basic_blocks.iter() {
        if let TerminatorKind::Call { func, .. } = &bb_data.terminator().kind {
            let ty = func.ty(&body.local_decls, tcx);
            if let TyKind::FnDef(def_id, _) = ty.kind() {
                let path = tcx.def_path_str(*def_id);
                if path.ends_with("__ferrox_protect_marker") {
                    return true;
                }
            }
        }
    }
    false
}

/// Whether a terminator is a call to one of Ferrox's own injected marker
/// functions (`__ferrox_protect_marker` / `__ferrox_vm_marker`). Those calls
/// are plumbing, not user control flow: flattening the edge returning from one
/// would wrap even a genuinely straight-line body in a dispatcher that hides
/// no branch, so call-flattening leaves them alone.
fn is_ferrox_marker_call<'tcx>(
    tcx: TyCtxt<'tcx>,
    body: &Body<'tcx>,
    terminator: &TerminatorKind<'tcx>,
) -> bool {
    if let TerminatorKind::Call { func, .. } = terminator {
        let ty = func.ty(&body.local_decls, tcx);
        if let TyKind::FnDef(def_id, _) = ty.kind() {
            let path = tcx.def_path_str(*def_id);
            return path.ends_with("__ferrox_protect_marker")
                || path.ends_with("__ferrox_vm_marker");
        }
    }
    false
}

fn make_usize_const_operand<'tcx>(
    tcx: TyCtxt<'tcx>,
    span: rustc_span::Span,
    value: u64,
) -> Operand<'tcx> {
    let const_val = Const::from_usize(tcx, value);
    Operand::Constant(Box::new(ConstOperand {
        span,
        user_ty: None,
        const_: const_val,
    }))
}

fn make_set_state_stmts<'tcx>(
    span: rustc_span::Span,
    state_place: Place<'tcx>,
    value_operand: Operand<'tcx>,
) -> Vec<Statement<'tcx>> {
    let rvalue = Rvalue::Use(value_operand, WithRetag::No);
    let assign = Statement::new(
        SourceInfo::outermost(span),
        StatementKind::Assign(Box::new((state_place, rvalue))),
    );
    vec![assign]
}

fn make_opaque_guard<'tcx>(
    tcx: TyCtxt<'tcx>,
    span: rustc_span::Span,
    body: &mut Body<'tcx>,
    state_place: Place<'tcx>,
    real_target: BasicBlock,
    decoy_target: BasicBlock,
) -> (Vec<Statement<'tcx>>, TerminatorKind<'tcx>) {
    let usize_ty = tcx.types.usize;
    let bool_ty = tcx.types.bool;

    let sq_local = body.local_decls.push(LocalDecl::new(usize_ty, span));
    let sq_place = Place::from(sq_local);
    let md_local = body.local_decls.push(LocalDecl::new(usize_ty, span));
    let md_place = Place::from(md_local);
    let cond_local = body.local_decls.push(LocalDecl::new(bool_ty, span));
    let cond_place = Place::from(cond_local);

    let four = make_usize_const_operand(tcx, span, 4);
    let two = make_usize_const_operand(tcx, span, 2);

    let stmts = vec![
        Statement::new(
            SourceInfo::outermost(span),
            StatementKind::Assign(Box::new((
                sq_place,
                Rvalue::BinaryOp(
                    BinOp::Mul,
                    Box::new((Operand::Copy(state_place), Operand::Copy(state_place))),
                ),
            ))),
        ),
        Statement::new(
            SourceInfo::outermost(span),
            StatementKind::Assign(Box::new((
                md_place,
                Rvalue::BinaryOp(BinOp::Rem, Box::new((Operand::Copy(sq_place), four))),
            ))),
        ),
        Statement::new(
            SourceInfo::outermost(span),
            StatementKind::Assign(Box::new((
                cond_place,
                Rvalue::BinaryOp(BinOp::Ne, Box::new((Operand::Copy(md_place), two))),
            ))),
        ),
    ];

    let targets = SwitchTargets::new(std::iter::once((0u128, decoy_target)), real_target);
    let terminator_kind = TerminatorKind::SwitchInt {
        discr: Operand::Move(cond_place),
        targets,
    };

    (stmts, terminator_kind)
}

/// Records `target` as a block a hidden edge will land on, unless it is one
/// of the blocks this pass appends (index `>= num_original_blocks`) or already
/// listed. Returns whether it named an original block (so the caller can count
/// the terminator as touched).
fn note_pad(target: BasicBlock, num_original_blocks: usize, pads: &mut Vec<BasicBlock>) -> bool {
    if target.as_usize() < num_original_blocks {
        if !pads.contains(&target) {
            pads.push(target);
        }
        true
    } else {
        false
    }
}

fn make_block<'tcx>(
    span: rustc_span::Span,
    statements: Vec<Statement<'tcx>>,
    kind: TerminatorKind<'tcx>,
) -> BasicBlockData<'tcx> {
    let terminator = Terminator {
        source_info: SourceInfo::outermost(span),
        kind,
        attributes: Default::default(),
    };
    let mut data = BasicBlockData::new(Some(terminator), false);
    data.statements = statements;
    data
}

pub fn maybe_flatten<'tcx>(tcx: TyCtxt<'tcx>, body: &mut Body<'tcx>) {
    let debug = std::env::var("FERROX_MIR_DEBUG").as_deref() == Ok("1");

    if !is_protected(tcx, body) {
        if debug {
            eprintln!(
                "ferrox-mir-pass: skipping {:?} (not marked #[protect])",
                tcx.def_path_str(body.source.def_id())
            );
        }
        return;
    }

    let num_original_blocks = body.basic_blocks.len();
    if num_original_blocks <= 1 {
        if debug {
            eprintln!(
                "ferrox-mir-pass: flatten skipped for {:?} (protected, but only {} block(s), nothing to flatten)",
                tcx.def_path_str(body.source.def_id()),
                num_original_blocks
            );
        }
        return;
    }

    let span = body.span;

    // Blocks a hidden edge will land on: every SwitchInt target, and (Phase
    // 10h) every Call return target. Routing call-return edges through the
    // dispatcher means even code whose only control flow is "call, then
    // continue" is flattened, instead of being left as a visible straight
    // edge from the call site to its continuation.
    let mut targets_needing_pads: Vec<BasicBlock> = Vec::new();
    let mut switch_terminators_touched = 0u32;
    let mut call_terminators_touched = 0u32;
    for i in 0..num_original_blocks {
        let bb = BasicBlock::from_usize(i);
        let bb_data = &body.basic_blocks[bb];
        if bb_data.is_cleanup {
            continue;
        }
        match &bb_data.terminator().kind {
            TerminatorKind::SwitchInt { targets, .. } => {
                let mut touches_any = false;
                for (_, target) in targets.iter() {
                    touches_any |= note_pad(target, num_original_blocks, &mut targets_needing_pads);
                }
                touches_any |= note_pad(
                    targets.otherwise(),
                    num_original_blocks,
                    &mut targets_needing_pads,
                );
                if touches_any {
                    switch_terminators_touched += 1;
                }
            }
            TerminatorKind::Call {
                target: Some(target),
                ..
            } => {
                // Ferrox's own injected marker call is plumbing, not user
                // control flow -- do not register a pad for the edge returning
                // from it (see `is_ferrox_marker_call`).
                let is_marker = is_ferrox_marker_call(tcx, body, &bb_data.terminator().kind);
                let registered =
                    !is_marker && note_pad(*target, num_original_blocks, &mut targets_needing_pads);
                if registered {
                    call_terminators_touched += 1;
                }
            }
            _ => {}
        }
    }
    targets_needing_pads.sort_by_key(|bb| bb.as_usize());

    let has_goto_edge = body.basic_blocks.iter().any(|data| {
        !data.is_cleanup && matches!(data.terminator().kind, TerminatorKind::Goto { .. })
    });
    if !has_goto_edge && targets_needing_pads.is_empty() {
        // Nothing to hide: no Goto edges, no SwitchInt targets, and no Call
        // return edges into original blocks. Leave the body untouched instead
        // of adding an unused dispatcher and claiming it was flattened.
        if debug {
            eprintln!(
                "ferrox-mir-pass: flatten skipped for {:?} (protected, but it has no branches to flatten)",
                tcx.def_path_str(body.source.def_id())
            );
        }
        return;
    }

    let landing_pad_count = targets_needing_pads.len();
    let landing_pad_base = num_original_blocks;
    let unreachable_bb = BasicBlock::from_usize(landing_pad_base + landing_pad_count);
    let dispatch_bb = BasicBlock::from_usize(landing_pad_base + landing_pad_count + 1);

    let landing_pad_for: BTreeMap<BasicBlock, BasicBlock> = targets_needing_pads
        .iter()
        .enumerate()
        .map(|(offset, &target)| (target, BasicBlock::from_usize(landing_pad_base + offset)))
        .collect();

    let state_local = body.local_decls.push(LocalDecl::new(tcx.types.usize, span));
    let state_place = Place::from(state_local);

    // Tracks every block index actually assigned to `state` anywhere --
    // this, not 0..num_original_blocks, is what the dispatch table's
    // explicit arms are built from (see module docs: the bug was
    // including dead arms for indices never actually used, one of which
    // pointed at the entry block itself).
    let mut used_state_values: BTreeSet<u32> = BTreeSet::new();

    let mut goto_edges_flattened = 0u32;
    let mut opaque_guards_inserted = 0u32;
    for i in 0..num_original_blocks {
        let bb = BasicBlock::from_usize(i);
        if body.basic_blocks[bb].is_cleanup {
            continue;
        }
        let terminator_kind = body.basic_blocks[bb].terminator().kind.clone();
        if let TerminatorKind::Goto { target } = terminator_kind {
            if target.as_usize() < num_original_blocks {
                let target_u32 = target.as_u32();
                used_state_values.insert(target_u32);
                let value_operand = make_usize_const_operand(tcx, span, target_u32 as u64);
                let set_stmts = make_set_state_stmts(span, state_place, value_operand);
                let (guard_stmts, guard_kind) =
                    make_opaque_guard(tcx, span, body, state_place, dispatch_bb, unreachable_bb);
                let data = &mut body.basic_blocks_mut()[bb];
                data.statements.extend(set_stmts);
                data.statements.extend(guard_stmts);
                data.terminator_mut().kind = guard_kind;
                goto_edges_flattened += 1;
                opaque_guards_inserted += 1;
            }
        }
    }

    for i in 0..num_original_blocks {
        let bb = BasicBlock::from_usize(i);
        if body.basic_blocks[bb].is_cleanup {
            continue;
        }
        let terminator_kind = body.basic_blocks[bb].terminator().kind.clone();
        if let TerminatorKind::SwitchInt { discr, targets } = terminator_kind {
            let new_arms: Vec<(u128, BasicBlock)> = targets
                .iter()
                .map(|(value, target)| {
                    let new_target = landing_pad_for.get(&target).copied().unwrap_or(target);
                    (value, new_target)
                })
                .collect();
            let old_otherwise = targets.otherwise();
            let new_otherwise = landing_pad_for
                .get(&old_otherwise)
                .copied()
                .unwrap_or(old_otherwise);

            let new_targets = SwitchTargets::new(new_arms.into_iter(), new_otherwise);
            body.basic_blocks_mut()[bb].terminator_mut().kind = TerminatorKind::SwitchInt {
                discr,
                targets: new_targets,
            };
        }
    }

    // Phase 10h: redirect each Call's return target to that target's landing
    // pad, so control returns from the call into the dispatcher rather than
    // flowing straight to the continuation block. Only the return edge is
    // touched; the call's unwind/cleanup edge is left exactly as it was.
    let mut call_edges_flattened = 0u32;
    for i in 0..num_original_blocks {
        let bb = BasicBlock::from_usize(i);
        if body.basic_blocks[bb].is_cleanup {
            continue;
        }
        if let TerminatorKind::Call {
            target: Some(target),
            ..
        } = &mut body.basic_blocks_mut()[bb].terminator_mut().kind
        {
            if let Some(&pad) = landing_pad_for.get(&*target) {
                *target = pad;
                call_edges_flattened += 1;
            }
        }
    }

    for &target in &targets_needing_pads {
        let target_u32 = target.as_u32();
        used_state_values.insert(target_u32);
        let value_operand = make_usize_const_operand(tcx, span, target_u32 as u64);
        let set_stmts = make_set_state_stmts(span, state_place, value_operand);
        let (guard_stmts, guard_kind) =
            make_opaque_guard(tcx, span, body, state_place, dispatch_bb, unreachable_bb);
        let mut statements = set_stmts;
        statements.extend(guard_stmts);
        let pushed = body
            .basic_blocks_mut()
            .push(make_block(span, statements, guard_kind));
        debug_assert_eq!(
            pushed, landing_pad_for[&target],
            "ferrox-mir-pass: landing pad index drifted from its reserved slot"
        );
        opaque_guards_inserted += 1;
    }

    let pushed_unreachable =
        body.basic_blocks_mut()
            .push(make_block(span, vec![], TerminatorKind::Unreachable));
    debug_assert_eq!(pushed_unreachable, unreachable_bb);

    // Dispatch table: ONLY the state values actually assigned somewhere
    // (see fix note above) -- not a blanket 0..num_original_blocks.
    let dispatch_arms: Vec<(u128, BasicBlock)> = used_state_values
        .iter()
        .map(|&v| (v as u128, BasicBlock::from_usize(v as usize)))
        .collect();
    let dispatch_targets = SwitchTargets::new(dispatch_arms.into_iter(), unreachable_bb);
    let pushed_dispatch = body.basic_blocks_mut().push(make_block(
        span,
        vec![],
        TerminatorKind::SwitchInt {
            discr: Operand::Copy(state_place),
            targets: dispatch_targets,
        },
    ));
    debug_assert_eq!(pushed_dispatch, dispatch_bb);

    if debug {
        eprintln!(
            "ferrox-mir-pass: flattened {:?} (protected) -- {} original block(s), {} Goto edge(s), {} SwitchInt terminator(s) touched, {} Call return edge(s) flattened ({} Call terminator(s) touched), {} landing pad(s), {} opaque guard(s) inserted, dispatch arms for {:?} (cleanup blocks excluded)",
            tcx.def_path_str(body.source.def_id()),
            num_original_blocks,
            goto_edges_flattened,
            switch_terminators_touched,
            call_edges_flattened,
            call_terminators_touched,
            landing_pad_count,
            opaque_guards_inserted,
            used_state_values
        );
    }
}
