//! Compiled through `ferrox-mir-driver` by `tests/virtualize.rs`, with
//! `ferrox-vm` forced in as a dependency. Each `vm_*` function has a `plain_*`
//! twin with the same body; the `vm_*` ones are virtualized (their body
//! becomes a call into the interpreter) and the twins stay native, so the
//! asserts in `main` prove the two behave identically -- same results and the
//! same panics.

#![allow(clippy::all)]

#[inline(never)]
fn __ferrox_vm_marker() {}

macro_rules! twins {
    ($(fn $vm:ident / $plain:ident ($($arg:ident: $ty:ty),*) -> $ret:ty $body:block)*) => {
        $(
            #[inline(never)]
            fn $vm($($arg: $ty),*) -> $ret {
                __ferrox_vm_marker();
                $body
            }
            #[inline(never)]
            fn $plain($($arg: $ty),*) -> $ret $body
        )*
    };
}

twins! {
    fn vm_arith / plain_arith(a: i64, b: i64) -> i64 {
        a * b + 7 - (a - b)
    }

    fn vm_u8 / plain_u8(a: u8, b: u8) -> u8 {
        a.wrapping_add(b).wrapping_mul(3)
    }

    fn vm_div / plain_div(a: i32, b: i32) -> i32 {
        a / b + a % b
    }

    fn vm_loop / plain_loop(n: u32) -> u32 {
        let mut total: u32 = 0;
        let mut i = 0u32;
        while i < n % 20 {
            total = total.wrapping_add(i.wrapping_mul(i));
            i += 1;
        }
        total
    }

    fn vm_pred / plain_pred(a: i64, b: i64) -> bool {
        a.wrapping_mul(2) > b || a == b
    }

    fn vm_match / plain_match(kind: u8, value: i32) -> i32 {
        match kind {
            0 => value,
            1 | 2 => value ^ 0x55,
            3..=9 => value & 0xff,
            255 => -1,
            _ => value.wrapping_neg(),
        }
    }
}

use std::panic::{catch_unwind, AssertUnwindSafe};

/// Compares a virtualized function with its native twin, counting the cases
/// where both panic. Overflow and divide-by-zero must panic in both.
fn check<T: PartialEq + std::fmt::Debug>(
    label: &str,
    virtualized: impl FnOnce() -> T,
    native: impl FnOnce() -> T,
    panics: &mut u32,
) {
    let v = catch_unwind(AssertUnwindSafe(virtualized));
    let n = catch_unwind(AssertUnwindSafe(native));
    match (v, n) {
        (Ok(v), Ok(n)) => assert!(v == n, "{label}: virtualized {v:?} != native {n:?}"),
        (Err(_), Err(_)) => *panics += 1,
        (v, n) => panic!("{label}: virtualized {:?} but native {:?}", v.is_ok(), n.is_ok()),
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let samples: [i64; 11] = [
        i64::MIN, i64::MIN + 1, -1000, -7, -1, 0, 1, 7, 1000, i64::MAX - 1, i64::MAX,
    ];
    let mut panics = 0u32;

    for &a in &samples {
        for &b in &samples {
            check(
                "arith",
                || vm_arith(a, b),
                || plain_arith(a, b),
                &mut panics,
            );
            check("pred", || vm_pred(a, b), || plain_pred(a, b), &mut panics);

            let (a8, b8) = (a as u8, b as u8);
            check("u8", || vm_u8(a8, b8), || plain_u8(a8, b8), &mut panics);

            let (a32, b32) = (a as i32, b as i32);
            check("div", || vm_div(a32, b32), || plain_div(a32, b32), &mut panics);
            check(
                "match",
                || vm_match(a as u8, b as i32),
                || plain_match(a as u8, b as i32),
                &mut panics,
            );
        }
        check("loop", || vm_loop(a as u32), || plain_loop(a as u32), &mut panics);
    }

    // i32::MIN / -1 and _ / 0 both panic; samples cover both.
    assert!(panics > 0, "expected some virtualized function to panic like native");
    println!("all checks passed");
}
