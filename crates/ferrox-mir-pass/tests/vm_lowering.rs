//! Differential tests for `vm_lower`: runs the compiler in-process on
//! `fixtures/vm_functions.rs`, interprets the bytecode it produces, and
//! compares every result with the same function compiled natively, including
//! the inputs on which the native function panics.
#![feature(rustc_private)]

extern crate rustc_driver;
extern crate rustc_hir;
extern crate rustc_interface;
extern crate rustc_middle;

#[path = "fixtures/vm_functions.rs"]
mod native;

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::process::Command;

use ferrox_mir_pass::{flatten, vm_lower};
use ferrox_vm::{run, Program, VmError};
use rustc_driver::{Callbacks, Compilation};
use rustc_hir::def::DefKind;
use rustc_interface::interface::Compiler;
use rustc_middle::ty::TyCtxt;

/// Function name to bytecode, or to the reason it was rejected. Unmarked
/// functions are absent.
type LoweredFunctions = BTreeMap<String, Result<Program, String>>;

#[derive(Default)]
struct CollectPrograms(LoweredFunctions);

impl Callbacks for CollectPrograms {
    fn after_analysis<'tcx>(&mut self, _: &Compiler, tcx: TyCtxt<'tcx>) -> Compilation {
        for def_id in tcx.hir_body_owners() {
            if tcx.def_kind(def_id) != DefKind::Fn {
                continue;
            }
            // The same order as `callbacks::ferrox_optimized_mir`.
            let mut body = tcx.optimized_mir(def_id).clone();
            flatten::maybe_flatten(tcx, &mut body);
            if let Some(result) = vm_lower::compile(tcx, &body) {
                let name = tcx.item_name(def_id.to_def_id()).to_string();
                self.0
                    .insert(name, result.map_err(|unsupported| unsupported.reason));
            }
        }
        Compilation::Stop
    }
}

fn lower_fixture(opt_level: &str) -> LoweredFunctions {
    let sysroot = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect("run rustc --print sysroot");
    let sysroot = String::from_utf8(sysroot.stdout).expect("sysroot is UTF-8");
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vm_functions.rs");

    let args = [
        "rustc".to_owned(),
        fixture.display().to_string(),
        "--crate-type=lib".to_owned(),
        "--edition=2021".to_owned(),
        format!("--sysroot={}", sysroot.trim()),
        format!("-Copt-level={opt_level}"),
        // Match the native copy, which `cargo test` builds with checks on.
        "-Coverflow-checks=on".to_owned(),
    ];
    let mut callbacks = CollectPrograms::default();
    rustc_driver::run_compiler(&args, &mut callbacks);
    callbacks.0
}

/// Boundary values of every width, as raw words.
const SAMPLES: [u64; 17] = [
    0,
    1,
    2,
    3,
    7,
    31,
    32,
    100,
    127,
    128,
    255,
    0x7fff,
    0x8000,
    0x7fff_ffff,
    0x8000_0000,
    0x7fff_ffff_ffff_ffff,
    u64::MAX,
];

fn check(
    name: &str,
    program: &Program,
    args: [u64; 2],
    native: impl FnOnce() -> u64,
    panics: &mut u32,
) {
    let expected = catch_unwind(AssertUnwindSafe(native));
    let actual = run(program, &args);
    match (&expected, &actual) {
        (Ok(expected), Ok(actual)) => assert_eq!(expected, actual, "{name}{args:?}"),
        (Err(panic), Err(VmError::Trap(trap))) => {
            let message = panic
                .downcast_ref::<&str>()
                .map(|text| (*text).to_owned())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .expect("panic message is text");
            assert_eq!(message, trap.message(), "{name}{args:?}");
            *panics += 1;
        }
        _ => panic!(
            "{name}{args:?}: native returned {:?}, VM returned {actual:?}",
            expected.ok()
        ),
    }
}

/// Compares two-argument functions on every pair of samples. Arguments and
/// results convert through the unsigned type of the same width, which is the
/// VM's zero-extended representation.
macro_rules! compare_all {
    ($programs:expr, $panics:expr, $($name:ident($a:ty as $ua:ty, $b:ty as $ub:ty) -> $ret:ty;)*) => {
        $(
            let program = $programs[stringify!($name)]
                .as_ref()
                .unwrap_or_else(|reason| panic!("{} not lowered: {reason}", stringify!($name)));
            for a in SAMPLES {
                for b in SAMPLES {
                    let words = [a as $ua as u64, b as $ub as u64];
                    check(
                        stringify!($name),
                        program,
                        words,
                        || native::$name(a as $a, b as $b) as $ret as u64,
                        &mut $panics,
                    );
                }
            }
        )*
    };
}

fn compare_with_native(opt_level: &str) {
    let programs = lower_fixture(opt_level);

    // Expected panics would otherwise flood the test output.
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let mut panics = 0;
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        compare_all! { programs, panics,
            mixed_arithmetic(i64 as u64, i64 as u64) -> u64;
            small_ints(u8 as u8, u8 as u8) -> u8;
            wrapping_hash(u32 as u32, u32 as u32) -> u32;
            division(i32 as u32, i32 as u32) -> u32;
            unsigned_compare(u64 as u64, u64 as u64) -> u8;
            shifts(i32 as u32, u32 as u32) -> u32;
            casts(i32 as u32, u8 as u8) -> u64;
            many_arms(u8 as u8, i32 as u32) -> u32;
            adler_like(u32 as u32, u32 as u32) -> u32;
            flattened_too(i32 as u32, i32 as u32) -> u32;
        }
        let negate = programs["negate"].as_ref().expect("negate is lowered");
        for a in 0..=u16::MAX {
            let expected = catch_unwind(|| native::negate(a as i16) as u16 as u64).ok();
            assert_eq!(run(negate, &[u64::from(a)]).ok(), expected, "negate({a})");
        }
    }));
    std::panic::set_hook(previous_hook);
    if let Err(failure) = outcome {
        std::panic::resume_unwind(failure);
    }
    assert!(panics > 0, "no sample exercised a panic path");

    let reason = |name: &str| match &programs[name] {
        Err(reason) => reason.clone(),
        Ok(_) => panic!("{name} must be rejected"),
    };
    assert_eq!(
        reason("takes_reference"),
        "argument type `&i32` is not supported"
    );
    assert!(!reason("uses_float").is_empty());
    assert!(!programs.contains_key("unmarked"));
}

/// One test, not two: both runs replace the process-wide panic hook.
#[test]
fn bytecode_matches_native_code_at_every_optimization_level() {
    compare_with_native("0");
    compare_with_native("3");
}
