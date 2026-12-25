//! Embedding a virtualized function in the protected binary.
//!
//! The build-time compiler (`ferrox-mir-pass::vm_lower`) replaces a
//! `#[ferrox::vm]` function's body with a call to one of the `vmN` entry
//! points below, passing a *sealed blob* built by [`seal`]. The blob is a
//! 32-byte key followed by the RC4-encrypted [`crate::serialize`] encoding of
//! the bytecode.
//!
//! Encryption is not a secrecy boundary -- the key travels with the
//! ciphertext, exactly like Layer 1 string encryption. Its purpose is to keep
//! the bytecode out of plain sight and, because the key is fresh per build, to
//! make every build's blob different so one cracked copy does not transfer.

use crate::interpreter::{run, VmError};
use crate::opcode::{Program, TrapKind};
use crate::serialize;

/// Length of the per-build key prepended to every sealed blob.
pub const KEY_LEN: usize = 32;

/// Builds the blob embedded in the binary: `key` followed by the encrypted
/// bytecode. Called at build time by `vm_lower`.
pub fn seal(program: &Program, key: &[u8; KEY_LEN]) -> Vec<u8> {
    let plaintext = serialize::encode(program);
    let mut blob = Vec::with_capacity(KEY_LEN + plaintext.len());
    blob.extend_from_slice(key);
    blob.extend_from_slice(&ferrox_strings::encrypt::rc4_apply(key, &plaintext));
    blob
}

fn open(blob: &[u8]) -> Option<Program> {
    let key = blob.get(..KEY_LEN)?;
    let ciphertext = blob.get(KEY_LEN..)?;
    let plaintext = ferrox_strings::encrypt::rc4_apply(key, ciphertext);
    serialize::decode(&plaintext)
}

/// Decrypts, decodes, and runs a sealed blob. The one panicking path mirrors
/// the original function: a `Trap` reproduces the exact panic (overflow,
/// divide by zero) rustc would have produced. A blob that fails to decode or
/// run was corrupted or patched; that panics too, which the release panic
/// hook silences just as it would any other.
pub fn run_sealed(blob: &[u8], args: &[u64]) -> u64 {
    let outcome = open(blob)
        .ok_or(VmError::MissingReturn)
        .and_then(|program| run(&program, args));
    match outcome {
        Ok(value) => value,
        Err(VmError::Trap(kind)) => trap(kind),
        Err(_) => corrupted(),
    }
}

#[cold]
#[inline(never)]
fn trap(kind: TrapKind) -> ! {
    panic!("{}", kind.message());
}

#[cold]
#[inline(never)]
fn corrupted() -> ! {
    panic!("ferrox-vm: virtualized function could not be executed");
}

/// Entry points, one per supported argument count. The build-time compiler
/// picks the one matching the function's arity. Each argument is the
/// zero-extended bits of the original (so `-1i8` arrives as `255`), and the
/// return value carries the result's bits the same way.
macro_rules! entry_points {
    ($($name:ident($($arg:ident),*);)*) => {
        $(
            #[doc(hidden)]
            pub fn $name(blob: &[u8], $($arg: u64),*) -> u64 {
                run_sealed(blob, &[$($arg),*])
            }
        )*
    };
}

entry_points! {
    vm0();
    vm1(a0);
    vm2(a0, a1);
    vm3(a0, a1, a2);
    vm4(a0, a1, a2, a3);
    vm5(a0, a1, a2, a3, a4);
    vm6(a0, a1, a2, a3, a4, a5);
}

/// The entry point name for a function taking `arg_count` arguments, if one
/// exists.
pub fn entry_point_name(arg_count: usize) -> Option<&'static str> {
    const NAMES: [&str; 7] = ["vm0", "vm1", "vm2", "vm3", "vm4", "vm5", "vm6"];
    NAMES.get(arg_count).copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opcode::{IntType, Opcode};

    /// `fn(a, b) = a + b` over i64, sealed and run through the public entry.
    fn add_program() -> Program {
        let mut program = Program::new(2);
        program.emit(Opcode::LoadLocal(0));
        program.emit(Opcode::LoadLocal(1));
        program.emit(Opcode::Add(IntType::I64));
        program.emit(Opcode::Return);
        program
    }

    #[test]
    fn seal_then_run_round_trips() {
        let key = [7u8; KEY_LEN];
        let blob = seal(&add_program(), &key);
        assert_eq!(vm2(&blob, 20, 22), 42);
    }

    #[test]
    fn different_keys_make_different_blobs_with_equal_behaviour() {
        let program = add_program();
        let a = seal(&program, &[1u8; KEY_LEN]);
        let b = seal(&program, &[2u8; KEY_LEN]);
        assert_ne!(a, b, "a fresh key must change the ciphertext");
        assert_eq!(vm2(&a, 2, 3), vm2(&b, 2, 3));
    }

    #[test]
    #[should_panic(expected = "attempt to divide by zero")]
    fn trap_reproduces_the_native_panic_message() {
        let mut program = Program::new(2);
        program.emit(Opcode::LoadLocal(0));
        program.emit(Opcode::LoadLocal(1));
        // A guard the lowering would emit: divisor == 0 traps.
        program.emit(Opcode::Trap(TrapKind::DivisionByZero));
        let blob = seal(&program, &[3u8; KEY_LEN]);
        vm2(&blob, 1, 0);
    }

    #[test]
    #[should_panic(expected = "could not be executed")]
    fn a_corrupted_blob_panics() {
        let mut blob = seal(&add_program(), &[5u8; KEY_LEN]);
        *blob.last_mut().unwrap() ^= 0xff;
        vm2(&blob, 1, 2);
    }
}
