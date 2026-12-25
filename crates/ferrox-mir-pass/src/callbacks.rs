//! `rustc_driver::Callbacks` implementation.
//!
//! Step 7b-i: overrides the `optimized_mir` query provider so
//! `flatten::maybe_flatten` runs on every function body the compiler
//! optimizes.
//!
//! Step 10d: also calls `vm_lower::compile` on the (possibly-flattened)
//! body afterward, for any `#[ferrox::vm]`-marked function. This proves
//! the Layer 4 lowering actually runs during a real build (see
//! `scratch/vm-smoke` for the end-to-end proof) -- it does NOT yet do
//! anything with the resulting `Program`. The MIR body handed back to
//! the compiler is unchanged by this call; wiring a `Program` into
//! actual codegen (replacing the body with a call into `ferrox_vm::run`)
//! is Phase 10e, not this step.
//!
//! API notes, corrected against this nightly's real compiler errors:
//! - The provider field is `providers.queries.optimized_mir`, not
//!   `providers.optimized_mir` directly.
//! - `rustc_mir_transform::provide_default_optimized_mir` does not exist
//!   as public API -- the real `optimized_mir` implementation is private
//!   to that crate. The default provider is instead reached through
//!   `rustc_interface::DEFAULT_QUERY_PROVIDERS`, a static table of the
//!   unmodified default providers that `rustc_interface` exposes
//!   specifically so tools like this one can wrap one query's default
//!   behavior without reimplementing it.

use rustc_driver::Callbacks;
use rustc_interface::interface;
use rustc_interface::DEFAULT_QUERY_PROVIDERS;
use rustc_middle::mir::Body;
use rustc_middle::ty::TyCtxt;
use rustc_span::def_id::LocalDefId;

use crate::flatten;
use crate::vm_lower;

#[derive(Default)]
pub struct FerroxCallbacks;

impl Callbacks for FerroxCallbacks {
    fn config(&mut self, config: &mut interface::Config) {
        config.override_queries = Some(|_session, providers| {
            providers.queries.optimized_mir = ferrox_optimized_mir;
        });
    }
}

/// Our replacement for the default `optimized_mir` provider: calls the
/// real default provider first (via `DEFAULT_QUERY_PROVIDERS`, so we
/// start from a fully-optimized body, same as the default pipeline),
/// runs `flatten::maybe_flatten` on the result, then (step 10d) attempts
/// `vm_lower::compile` on whatever that produced -- logged only, not yet
/// acted on -- before handing the body back.
fn ferrox_optimized_mir<'tcx>(tcx: TyCtxt<'tcx>, def_id: LocalDefId) -> &'tcx Body<'tcx> {
    let body = (DEFAULT_QUERY_PROVIDERS.queries.optimized_mir)(tcx, def_id);
    // `optimized_mir` returns a `&'tcx Body`, allocated in the tcx arena --
    // we can't mutate it in place through a shared reference, so clone it,
    // mutate the clone, and re-allocate into the arena. Not how a
    // production pass would do this long-term, but the simplest correct
    // starting point for proving the transform logic.
    let mut owned = body.clone();
    flatten::maybe_flatten(tcx, &mut owned);
    // Step 10d: runs the lowering, discards the Program for now. See this
    // file's top doc comment -- acting on it is Phase 10e.
    let _ = vm_lower::compile(tcx, &owned);
    tcx.arena.alloc(owned)
}
