//! `#[ferrox::vm]` -- Phase 10's attribute macro. Marks a function for
//! Layer 4 (MIR-to-bytecode virtualization, Phase 10b/10c/10d) by
//! injecting a call to `ferrox_runtime::__ferrox_vm_marker()` as the
//! function's first statement -- exactly the same shape as
//! `protect_macro.rs`'s injection for `#[ferrox::protect]`, with a
//! separate marker function so the two attributes can be detected
//! independently (see `ferrox_runtime::__ferrox_vm_marker`'s doc comment
//! for why a dedicated marker rather than a shared, parameterized one).
//!
//! A crate using `#[ferrox::vm]` must also depend on `ferrox-vm` (the driver
//! links its interpreter into the build) and on `ferrox-runtime` directly,
//! same convention as `enc!` and `#[protect]` (the expansion emits an
//! absolute path, `::ferrox_runtime::...`).
//!
//! Without `ferrox-vm`'s compiler actually running (Phase 10b/10c are not
//! wired into the build yet), this attribute is inert: the function
//! compiles and runs completely normally, just with one extra no-op call
//! at the top -- same documented behavior `protect_macro.rs` had before
//! Phase 7f wired flattening into the real build pipeline.

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::quote;
use syn::{parse_macro_input, ItemFn};

pub fn expand(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let mut func = parse_macro_input!(item as ItemFn);

    let marker_call: syn::Stmt = syn::parse_quote! {
        ::ferrox_runtime::__ferrox_vm_marker();
    };
    func.block.stmts.insert(0, marker_call);

    let expanded: TokenStream2 = quote! { #func };
    expanded.into()
}
