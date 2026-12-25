//! Integration test for `#[vm]`. Like `#[protect]`'s integration test,
//! attribute-macro expansion needs a real separate crate to exercise
//! properly rather than calling expansion logic directly from a unit
//! test.
//!
//! This only proves the *stable* half of Phase 10a: the attribute
//! injects a call and the function still compiles and runs correctly
//! under plain `cargo test`. It says nothing about `ferrox-vm` actually
//! detecting these functions or lowering them to bytecode -- that's
//! Phase 10b/10c, not exercised here.

use ferrox_macros::vm;

#[vm]
fn compute_checksum(a: i64, b: i64) -> i64 {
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

#[test]
fn vm_marked_function_still_behaves_correctly() {
    assert_eq!(compute_checksum(3, 4), 19);
    assert_eq!(compute_checksum(0, 0), 7);
}

#[test]
fn vm_marked_branching_function_still_works() {
    assert_eq!(abs(-7), 7);
    assert_eq!(abs(7), 7);
}
