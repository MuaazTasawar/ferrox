// Phase 10d end-to-end smoke test. `compute_checksum` is marked
// #[vm]; `compute_checksum_unmarked` is IDENTICAL logic without the
// attribute. If vm_lower's marker detection and lowering (flatten.rs's
// sibling, same restricted-subset design) work correctly,
// FERROX_MIR_DEBUG=1 output should show a successful lowering ONLY for
// compute_checksum, and compute_checksum_unmarked reported as skipped
// (not marked #[vm]). Both must still produce correct output regardless
// -- step 10d only observes the lowering, it doesn't act on it yet (see
// callbacks.rs's doc comment), so program behavior is unaffected either
// way.
//
// `abs` exercises the branching (SwitchInt) path specifically, since
// compute_checksum alone is straight-line arithmetic only.

use ferrox_macros::vm;

#[vm]
fn compute_checksum(a: i64, b: i64) -> i64 {
    a * b + 7
}

fn compute_checksum_unmarked(a: i64, b: i64) -> i64 {
    a * b + 7
}

#[vm]
fn abs(x: i64) -> i64 {
    if x < 0 {
        -x
    } else {
        x
    }
}

fn main() {
    println!("marked:   {}", compute_checksum(3, 4));
    println!("unmarked: {}", compute_checksum_unmarked(3, 4));
    println!("abs(-7) = {}", abs(-7));
    println!("abs(7)  = {}", abs(7));
}