//! `ferrox-mir-driver` -- a drop-in `rustc` replacement binary.
//!
//! Cargo invokes it through `RUSTC_WORKSPACE_WRAPPER` as
//! `ferrox-mir-driver <path-to-rustc> <args...>`; it also works when called
//! directly with plain rustc arguments.
//!
//! ## Force-loading `ferrox-vm`
//! A `#[ferrox::vm]` function's source never names `ferrox-vm`, so rustc would
//! load that crate only lazily and the MIR pass could not find its interpreter
//! entry points. The driver rewrites `--extern ferrox_vm=...` to the `force:`
//! form (with `-Zunstable-options`, which that modifier requires) so the
//! crate is always loaded when it is a dependency.
//!
//! ## Why `-Zvalidate-mir` is always on
//! `flatten.rs` builds MIR by hand. Malformed MIR can reach LLVM without any
//! diagnostic and miscompile or crash only in optimized builds, which is how
//! an early dispatch-table bug showed up. The validator turns that class of
//! mistake into a readable compile error, so users never ship the result.
#![feature(rustc_private)]

extern crate rustc_driver;

use std::process::ExitCode;

fn looks_like_wrapper_identifier(arg: &str) -> bool {
    let file_name = arg.rsplit(['/', '\\']).next().unwrap_or(arg);
    file_name == "rustc" || file_name == "rustc.exe"
}

/// Rewrites a `--extern ferrox_vm=<path>` argument (in either the separate
/// `--extern ferrox_vm=..` or combined `--extern=ferrox_vm=..` form) to the
/// `force:` modifier, so rustc loads the crate even though the source never
/// refers to it. A spec that already carries a modifier is left alone.
fn force_load_ferrox_vm(args: &mut [String]) -> bool {
    fn forced(spec: &str) -> Option<String> {
        let rest = spec.strip_prefix("ferrox_vm=")?;
        Some(format!("force:ferrox_vm={rest}"))
    }

    let mut expecting_spec = false;
    let mut rewrote = false;
    for arg in args.iter_mut() {
        if expecting_spec {
            expecting_spec = false;
            if let Some(rewritten) = forced(arg) {
                *arg = rewritten;
                rewrote = true;
            }
        } else if arg == "--extern" {
            expecting_spec = true;
        } else if let Some(spec) = arg.strip_prefix("--extern=") {
            if let Some(rewritten) = forced(spec) {
                *arg = format!("--extern={rewritten}");
                rewrote = true;
            }
        }
    }
    rewrote
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().collect();
    let mut args: Vec<String> = if raw_args.len() > 1 && looks_like_wrapper_identifier(&raw_args[1])
    {
        std::iter::once(raw_args[0].clone())
            .chain(raw_args.iter().skip(2).cloned())
            .collect()
    } else {
        raw_args
    };

    if force_load_ferrox_vm(&mut args) {
        // The `force:` extern modifier is gated behind unstable options.
        args.push("-Zunstable-options".to_string());
    }

    // See module docs: always validate the MIR we rewrote.
    args.push("-Zvalidate-mir".to_string());

    let mut callbacks = ferrox_mir_pass::FerroxCallbacks;
    rustc_driver::catch_with_exit_code(|| {
        rustc_driver::run_compiler(&args, &mut callbacks);
    })
}
