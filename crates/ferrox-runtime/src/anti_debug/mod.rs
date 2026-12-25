//! F1.6/F1.7: anti-debug checks. Three independent, non-adjacent checks,
//! each its own public function rather than funneled through one
//! `is_debugged()` aggregator (F1.7 explicitly calls out centralization
//! as something to avoid) -- a consuming crate is expected to call these
//! from different, unrelated call sites scattered through its own logic
//! (demonstrated concretely in `examples/license-checker`, Phase 6), not
//! all from one spot.
//!
//! Each check, on firing, calls `crate::mark_tampered()` directly rather
//! than only returning a value -- so even a caller that ignores the
//! outcome still triggers Layer 3's response (F1.5: silent corruption, no
//! crash, no message).

#[cfg(target_os = "linux")]
pub mod linux;
pub mod timing;
#[cfg(target_os = "windows")]
pub mod windows;

/// Parses the `TracerPid:` field out of `/proc/<pid>/status` contents (Linux).
/// A nonzero value is the PID of the process currently ptracing this one, i.e.
/// an attached debugger. Kept here, platform-independent, so the parsing is
/// unit-tested on every platform even though only `linux::check_tracer_pid`
/// reads the actual file. Returns `None` if the field is absent or unparseable
/// (so the caller opts out rather than risking a false positive, NF6).
// Used only by `linux::check_tracer_pid`, but compiled and tested on every
// platform; silence the unused warning where no caller is compiled in.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_tracer_pid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("TracerPid:"))
        .and_then(|rest| rest.trim().parse().ok())
}

#[cfg(test)]
mod tests {
    use super::parse_tracer_pid;

    #[test]
    fn parses_an_untraced_status() {
        let status = "Name:\tcat\nState:\tR (running)\nTracerPid:\t0\nUid:\t1000\t1000\n";
        assert_eq!(parse_tracer_pid(status), Some(0));
    }

    #[test]
    fn parses_a_traced_status() {
        let status = "Name:\tvictim\nTgid:\t4200\nTracerPid:\t4242\nFDSize:\t64\n";
        assert_eq!(parse_tracer_pid(status), Some(4242));
    }

    #[test]
    fn returns_none_when_the_field_is_absent_or_malformed() {
        assert_eq!(parse_tracer_pid("Name:\tx\nState:\tR\n"), None);
        assert_eq!(parse_tracer_pid("TracerPid:\tnot-a-number\n"), None);
        assert_eq!(parse_tracer_pid(""), None);
    }
}
