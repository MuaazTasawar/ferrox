//! Functions `tests/vm_lowering.rs` uses twice: compiled natively into the
//! test itself, and lowered to bytecode by the compiler it runs in-process.

#![allow(dead_code)]

#[inline(never)]
fn __ferrox_vm_marker() {}

#[inline(never)]
fn __ferrox_protect_marker() {}

const MODULUS: u32 = 65_521;

pub fn mixed_arithmetic(a: i64, b: i64) -> i64 {
    __ferrox_vm_marker();
    a * b + 7 - (a - b)
}

pub fn small_ints(a: u8, b: u8) -> u8 {
    __ferrox_vm_marker();
    (a + b) * 2
}

pub fn wrapping_hash(seed: u32, value: u32) -> u32 {
    __ferrox_vm_marker();
    let mut hash = seed.wrapping_add(0x9e37_79b9);
    let mut i = 0u32;
    while i < 8 {
        hash ^= value >> (i * 4);
        hash = hash.wrapping_mul(16_777_619).wrapping_sub(i);
        i += 1;
    }
    hash
}

pub fn division(a: i32, b: i32) -> i32 {
    __ferrox_vm_marker();
    a / b + a % b
}

pub fn unsigned_compare(a: u64, b: u64) -> bool {
    __ferrox_vm_marker();
    a > b || a == 0
}

pub fn negate(a: i16) -> i16 {
    __ferrox_vm_marker();
    if a < 0 {
        -a
    } else {
        !a
    }
}

pub fn shifts(a: i32, amount: u32) -> i32 {
    __ferrox_vm_marker();
    (a >> amount) ^ (a << (amount / 2))
}

pub fn casts(a: i32, b: u8) -> u64 {
    __ferrox_vm_marker();
    let sign_extended = a as i64 as u64;
    let narrowed = a as i8 as u16 as u64;
    sign_extended ^ narrowed ^ (b as char as u32 as u64) ^ ((a > 0) as u64)
}

pub fn many_arms(kind: u8, value: i32) -> i32 {
    __ferrox_vm_marker();
    match kind {
        0 => value,
        1 | 2 => value ^ 0x55,
        3..=9 => value & 0xff,
        255 => -1,
        _ => 1234,
    }
}

pub fn adler_like(n: u32, start: u32) -> u32 {
    __ferrox_vm_marker();
    let mut a = 1u32;
    let mut b = start % MODULUS;
    let mut i = 0;
    loop {
        if i == n % 64 {
            break;
        }
        a = (a + i) % MODULUS;
        b = (b + a) % MODULUS;
        i += 1;
    }
    (b << 16) | a
}

/// Both attributes: flattened first, then virtualized.
pub fn flattened_too(a: i32, b: i32) -> i32 {
    __ferrox_protect_marker();
    __ferrox_vm_marker();
    let mut total = 0i32;
    let mut i = 0;
    while i < 10 {
        if (a ^ i) & 1 == 0 {
            total = total.wrapping_add(a);
        } else if b > i {
            total = total.wrapping_sub(b);
        } else {
            total ^= i;
        }
        i += 1;
    }
    total
}

pub fn takes_reference(a: &i32) -> i32 {
    __ferrox_vm_marker();
    *a
}

pub fn uses_float(a: i32) -> i32 {
    __ferrox_vm_marker();
    (a as f64 * 1.5) as i32
}

pub fn unmarked(a: i32) -> i32 {
    a
}
