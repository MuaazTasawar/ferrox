//! `ferrox-mir-driver` -- a drop-in `rustc` replacement binary.
//!
//! Cargo invokes it through `RUSTC_WORKSPACE_WRAPPER` as
//! `ferrox-mir-driver <path-to-rustc> <args...>`; it also works when called
//! directly with plain rustc arguments.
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

    // See module docs: always validate the MIR we rewrote.
    args.push("-Zvalidate-mir".to_string());

    let mut callbacks = ferrox_mir_pass::FerroxCallbacks;
    rustc_driver::catch_with_exit_code(|| {
        rustc_driver::run_compiler(&args, &mut callbacks);
    })
}
