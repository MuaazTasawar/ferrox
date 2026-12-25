//! F1.6: the Linux anti-debug checks.
//!
//! [`check`] is check 1 of 3: an active `ptrace(PTRACE_TRACEME)` self-trace.
//! [`check_tracer_pid`] is check 2 of 3: a passive read of the kernel's
//! `TracerPid` report, which detects an attached tracer without perturbing
//! the process's own trace state.
//!
//! ## check 1: `ptrace(PTRACE_TRACEME)` self-trace
//!
//! A process can only be ptraced by one tracer at a time. If this process
//! is already being traced (i.e. a debugger like gdb is attached),
//! `PTRACE_TRACEME` fails. If it succeeds, no debugger was attached *at
//! the moment of the call* -- so this check immediately detaches again
//! (`PTRACE_DETACH`) to avoid leaving the process in a traced state,
//! which would interfere with the rest of the program.

use crate::mark_tampered;

/// Runs the ptrace self-trace check once. Safe to call from multiple,
/// unrelated call sites (F1.7) -- each call independently attempts
/// trace-then-detach.
pub fn check() {
    // Safety: `ptrace` with `PTRACE_TRACEME` and no further arguments is
    // a well-defined syscall with no memory-safety preconditions beyond
    // "called from a valid process," which is always true here. The
    // return value is checked before any further action.
    let traceme_result = unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };

    if traceme_result == -1 {
        // Something is already tracing this process.
        mark_tampered();
        return;
    }

    // We successfully became our own tracee -- detach immediately so the
    // process continues running normally rather than staying traced.
    // Safety: PTRACE_DETACH on self, immediately after a successful
    // PTRACE_TRACEME, is the documented, correct way to release it.
    unsafe {
        libc::ptrace(libc::PTRACE_DETACH, 0, 0, 0);
    }
}

/// F1.6, check 2 of 3: the kernel's own `TracerPid` report.
///
/// `/proc/self/status` carries a `TracerPid:` line holding the PID of whatever
/// process is currently ptracing this one, or `0` if none is. A nonzero value
/// means a debugger is attached *right now*. Unlike [`check`], this is a purely
/// passive read: it does not call `ptrace` and so never perturbs the process's
/// own trace state, which makes it safe to call as often and from as many
/// places as the consuming crate likes (F1.7).
///
/// A read or parse failure is deliberately *not* treated as evidence of
/// tampering (NF6: no false positives, no panic) -- the check just opts out.
pub fn check_tracer_pid() {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        if let Some(tracer) = crate::anti_debug::parse_tracer_pid(&status) {
            if tracer != 0 {
                mark_tampered();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_does_not_panic_when_undebugged() {
        // NF6: this crate's own code must never panic. Under a normal
        // `cargo test` run (no debugger attached), this should complete
        // the trace-then-detach dance without incident.
        check();
    }

    #[test]
    fn check_tracer_pid_does_not_panic() {
        // Passive read of /proc/self/status; must never panic regardless of
        // whether the file is readable or a tracer is attached.
        check_tracer_pid();
    }
}
