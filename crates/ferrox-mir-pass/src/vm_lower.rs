//! Layer 4 marker detection, living here (not in `ferrox-vm`) so this
//! crate's existing `rustc_private` dependency covers it -- `ferrox-vm`
//! stays a plain, `cargo test`-able crate (see its `lib.rs` doc comment).
//!
//! **Step 10b (relocated):** `is_vm_marked` mirrors
//! `flatten.rs::is_protected` exactly (same Call-terminator scan, same
//! `TyKind::FnDef` + `def_path_str` pattern), checking for a callee
//! ending in `__ferrox_vm_marker` instead of `__ferrox_protect_marker`.
//! `compile` checks the marker and, under the same `FERROX_MIR_DEBUG=1`
//! convention `flatten.rs` uses, logs whether lowering *would* be
//! attempted -- then returns `None` unconditionally either way. Real
//! lowering (the restricted statement/terminator subset described in
//! `docs/ARCHITECTURE.md`'s Layer 4 section) is step 10c.
//!
//! Not yet called from `callbacks.rs` (that's step 10d, the same kind of
//! wiring `flatten::maybe_flatten` already has there) -- `compile` is
//! `pub`, so this doesn't trigger a dead-code lint in the meantime.

use rustc_middle::mir::{Body, TerminatorKind};
use rustc_middle::ty::{TyCtxt, TyKind};

use ferrox_vm::Program;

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

/// Attempts to lower `body` to a bytecode `Program`. Returns `None` for
/// any function not marked `#[ferrox::vm]`, and (for now, step 10b)
/// unconditionally for marked functions too -- step 10c fills in the
/// actual lowering.
pub fn compile<'tcx>(tcx: TyCtxt<'tcx>, body: &Body<'tcx>) -> Option<Program> {
    let debug = std::env::var("FERROX_MIR_DEBUG").as_deref() == Ok("1");
    let marked = is_vm_marked(tcx, body);

    if debug {
        if marked {
            eprintln!(
                "ferrox-mir-pass: {:?} is marked #[vm] -- lowering not yet implemented (step 10c)",
                tcx.def_path_str(body.source.def_id())
            );
        } else {
            eprintln!(
                "ferrox-mir-pass: skipping {:?} (not marked #[vm])",
                tcx.def_path_str(body.source.def_id())
            );
        }
    }

    None
}