//! One exported, `#[protect]`-flattened function, for the red-team benchmark.
//!
//! The body is deliberately branchy (loops, nested conditionals, several
//! `match` arms) so control-flow flattening has real basic blocks to reroute
//! through its dispatcher. Built plain (`cargo build`) the `#[protect]` marker
//! is inert; built via `cargo ferrox build` the MIR pass flattens it.

use ferrox_macros::protect;

/// A pure, branch-heavy transform over `seed`. Exported with a stable C symbol
/// (`ferrox_bench`) so a disassembler can find the same function in both the
/// baseline and the protected build.
#[no_mangle]
#[protect]
pub extern "C" fn ferrox_bench(seed: u64) -> u64 {
    let mut acc = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut i: u64 = 0;
    while i < 96 {
        match i % 4 {
            0 => acc = acc.wrapping_mul(31).wrapping_add(i),
            1 => {
                if acc & 1 == 0 {
                    acc ^= i.rotate_left((i & 31) as u32);
                } else {
                    acc = acc.wrapping_sub(i.wrapping_mul(7));
                }
            }
            2 => {
                if i % 3 == 0 {
                    acc = acc.rotate_right(((i >> 1) & 31) as u32);
                } else if i % 5 == 0 {
                    acc = acc.wrapping_add(acc >> 3);
                } else {
                    acc ^= 0x5555_5555_5555_5555;
                }
            }
            _ => {
                let mut j = 0u64;
                while j < (i & 7) {
                    acc = acc.wrapping_add(j).rotate_left(1);
                    j += 1;
                }
            }
        }
        if acc % 97 == 0 {
            acc = acc.wrapping_add(0xABCD);
        }
        i += 1;
    }
    acc
}
