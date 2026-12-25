//! Compiled by `tests/driver.rs` through `ferrox-mir-driver`. Every
//! `protected_*` function has a `plain_*` twin with the same body, so any
//! difference in behaviour is caused by flattening.
//!
//! The markers are defined locally: detection matches on the function name,
//! and this keeps the fixture free of dependencies.

use std::cell::Cell;

#[inline(never)]
fn __ferrox_protect_marker() {}

#[inline(never)]
fn __ferrox_vm_marker() {}

macro_rules! twins {
    ($(fn $protected:ident / $plain:ident ($($arg:ident: $ty:ty),*) -> $ret:ty $body:block)*) => {
        $(
            #[inline(never)]
            fn $protected($($arg: $ty),*) -> $ret {
                __ferrox_protect_marker();
                $body
            }

            #[inline(never)]
            fn $plain($($arg: $ty),*) -> $ret $body
        )*
    };
}

struct CountsDrops<'a>(&'a Cell<u32>);

impl Drop for CountsDrops<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

// Non-protected helpers kept as real calls, so `protected_calls` below is a
// run of Call terminators joined only by return edges -- the case Phase 10h's
// call-flattening targets (before it, such a body had no branch to hide and
// was left untouched).
#[inline(never)]
fn helper_add(x: i64) -> i64 {
    x.wrapping_add(1)
}

#[inline(never)]
fn helper_double(x: i64) -> i64 {
    x.wrapping_mul(2)
}

#[inline(never)]
fn helper_combine(a: i64, b: i64) -> i64 {
    a.wrapping_sub(b)
}

twins! {
    fn protected_calls / plain_calls(x: i64) -> i64 {
        let a = helper_add(x);
        let b = helper_double(a);
        helper_combine(a, b)
    }

    fn protected_classify / plain_classify(n: i32) -> &'static str {
        if n < 0 {
            "negative"
        } else if n == 0 {
            "zero"
        } else {
            "positive"
        }
    }

    fn protected_nested_loop / plain_nested_loop(n: i32) -> i64 {
        let mut total = 0i64;
        let mut i = 0i64;
        while i < i64::from(n) {
            let mut j = 0i64;
            loop {
                if j > i {
                    break;
                }
                j += 1;
                if (i + j) % 3 == 0 {
                    continue;
                }
                total += i * j;
            }
            i += 1;
        }
        total
    }

    fn protected_match / plain_match(n: i32) -> i32 {
        match n {
            0 => 10,
            1 | 2 => 20,
            3..=9 => n * 2,
            -5 => return -1,
            _ if n % 2 == 0 => 30,
            _ => 40,
        }
    }

    fn protected_early_exit / plain_early_exit(text: &str) -> Result<i32, String> {
        let mut sum = 0;
        for part in text.split(',') {
            let value: i32 = part.trim().parse().map_err(|_| format!("bad: {part}"))?;
            if value < 0 {
                return Ok(-1);
            }
            sum += value;
        }
        Ok(sum)
    }

    fn protected_drops / plain_drops(counter: &Cell<u32>, n: u32) -> u32 {
        for i in 0..n {
            let guard = CountsDrops(counter);
            if i == 7 {
                panic!("requested");
            }
            if i % 2 == 0 {
                drop(guard);
            }
        }
        counter.get()
    }
}

// Only the (skipped) marker call and a branch-free, call-free body: nothing
// for either edge- or call-flattening to touch, so the pass must leave it
// alone. `^` lowers to a plain BitXor with no overflow-check branch and no
// function call, unlike `wrapping_mul`, which is a real call at opt-level 0.
#[inline(never)]
fn protected_straight_line(a: i32) -> i32 {
    __ferrox_protect_marker();
    a ^ 0x55
}

#[inline(never)]
fn virtual_abs(x: i64) -> i64 {
    __ferrox_vm_marker();
    if x < 0 {
        -x
    } else {
        x
    }
}

fn main() {
    for n in -20..=20 {
        assert_eq!(
            protected_calls(i64::from(n)),
            plain_calls(i64::from(n)),
            "calls({n})"
        );
        assert_eq!(protected_classify(n), plain_classify(n), "classify({n})");
        assert_eq!(protected_match(n), plain_match(n), "match({n})");
        assert_eq!(
            protected_nested_loop(n),
            plain_nested_loop(n),
            "nested_loop({n})"
        );
        assert_eq!(virtual_abs(i64::from(n)), i64::from(n).abs());
    }

    for text in ["1,2,3", " 4 , 5", "1,-2,3", "1,x", ""] {
        assert_eq!(protected_early_exit(text), plain_early_exit(text), "{text:?}");
    }

    assert_eq!(protected_straight_line(5), 5 ^ 0x55);

    // Drops must run exactly once, on the normal path and while unwinding.
    std::panic::set_hook(Box::new(|_| {}));
    for n in 0..12 {
        let protected_count = Cell::new(0);
        let plain_count = Cell::new(0);
        let protected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            protected_drops(&protected_count, n)
        }));
        let plain = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            plain_drops(&plain_count, n)
        }));
        assert_eq!(protected.ok(), plain.ok(), "drops({n})");
        assert_eq!(protected_count.get(), plain_count.get(), "drops({n})");
    }

    println!("all checks passed");
}
