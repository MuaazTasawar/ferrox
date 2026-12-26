//! Layer 3's self-checksum / anti-tamper thread (F1.4, F1.5).
//!
//! ## Two complementary checks
//! **In-memory, trust-on-first-run (TOFU):** the baseline hash is computed
//! from the *running* process's own code region the first time `start()`
//! runs, then compared on each subsequent tick. This defeats a debugger that
//! attaches *after* the process starts and patches a check in place.
//!
//! **On-disk, post-link embedded (Phase 10h):** a hash computed *after* final
//! linking is patched into a slot in read-only data (see [`crate::embed`]) by
//! `ferrox-cli`'s post-link step. At startup `verify_embedded_checksum`
//! re-reads this binary's own file and compares its `.text` hash to that
//! embedded value, so a binary **statically patched before it ever ran** --
//! the case TOFU cannot catch, since its baseline would reflect the already
//! patched bytes -- is detected. A binary that was not patched by the CLI
//! leaves the slot dormant and relies on TOFU alone. Neither check defeats an
//! attacker who patches *both* the code and the embedded/baseline hash;
//! docs/THREAT_MODEL.md states that boundary plainly.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Once;
use std::thread;
use std::time::Duration;

use crate::{embed, mark_tampered};

static BASELINE_HASH: AtomicU64 = AtomicU64::new(0);
static BASELINE_INIT: Once = Once::new();

/// The post-link checksum slot (Phase 10h). Lives in read-only data, outside
/// the hashed `.text` section. Left unpatched (flag `0`) it does nothing;
/// `ferrox-cli`'s post-link patcher rewrites it with this binary's code hash.
/// `#[used]` plus the volatile read in [`embedded_expected`] keep the linker
/// from discarding it and keep the optimizer from folding away the pre-patch
/// (all-zero) value it would otherwise see at compile time.
#[used]
static FERROX_CHECKSUM_SLOT: [u8; embed::SLOT_LEN] = embed::initial_slot();

/// The embedded expected hash, or `None` if this binary was never patched (so
/// the check stays dormant and the trust-on-first-run baseline is used alone).
fn embedded_expected() -> Option<u64> {
    // Volatile read: the patcher edits these bytes after codegen, so the
    // compiler must not assume the static's compile-time contents.
    let slot = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(FERROX_CHECKSUM_SLOT)) };
    if slot.get(embed::FLAG_OFFSET).copied()? != 1 {
        return None;
    }
    let bytes = slot.get(embed::HASH_OFFSET..embed::HASH_OFFSET + 8)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

/// Hashes this process's own executable file's `.text` section from disk, to
/// compare against [`embedded_expected`]. Reading the file (rather than the
/// loaded image) is what makes the runtime agree with the build-time patcher
/// by construction.
fn on_disk_code_hash() -> Option<u64> {
    let exe = std::env::current_exe().ok()?;
    let bytes = std::fs::read(exe).ok()?;
    embed::hash_text(&bytes)
}

/// Compares the on-disk code hash against the embedded expectation once, at
/// startup. A static patch applied before the process launched shows up here
/// as a mismatch. Dormant (does nothing) on an unpatched binary or if the exe
/// cannot be read -- never a false positive, never a panic (NF6).
fn verify_embedded_checksum() {
    if let Some(expected) = embedded_expected() {
        if let Some(actual) = on_disk_code_hash() {
            if actual != expected {
                mark_tampered();
            }
        }
    }
}

/// FNV-1a 64-bit hash. Chosen over a cryptographic hash deliberately
/// (NF12, minimal dependency footprint): this is a tamper-evidence
/// checksum, not a security boundary that needs collision resistance
/// against a cryptanalyst -- the same reasoning `encrypt.rs` applies to
/// RC4 for a different primitive.
fn fnv1a_64(data: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf29ce484222325;
    const PRIME: u64 = 0x100000001b3;
    let mut hash = OFFSET_BASIS;
    for &byte in data {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

mod locate {
    #[cfg(target_os = "linux")]
    pub mod linux {
        /// Parses `/proc/self/maps` to find the first executable (`r-xp`)
        /// mapping whose backing file matches this process's own
        /// executable path -- i.e. the main binary's code segment.
        ///
        /// Simplification, documented: this locates the first executable
        /// mapping of the main binary, which in a typical non-split
        /// single-segment layout corresponds closely to `.text`, but is
        /// not a true ELF section-header parse. A precise `.text`-only
        /// parse is a documented stretch goal, not required for F1.4 as
        /// specified.
        ///
        /// # Safety
        /// Returns a raw pointer/length describing a region this process
        /// itself has mapped as executable, per the OS's own
        /// authoritative `/proc/self/maps` report. Sound to read for the
        /// lifetime of the process, since a process's own main executable
        /// mapping does not move or unmap itself.
        pub unsafe fn own_code_region() -> Option<(*const u8, usize)> {
            let exe_path = std::env::current_exe().ok()?;
            let exe_name = exe_path.file_name()?.to_str()?;
            let maps = std::fs::read_to_string("/proc/self/maps").ok()?;

            for line in maps.lines() {
                // Format: "start-end perms offset dev inode pathname"
                let mut parts = line.split_whitespace();
                let range = parts.next()?;
                let perms = parts.next()?;
                let pathname = parts.last().unwrap_or("");

                if !perms.starts_with("r-xp") {
                    continue;
                }
                if !pathname.ends_with(exe_name) {
                    continue;
                }

                let (start_str, end_str) = range.split_once('-')?;
                let start = usize::from_str_radix(start_str, 16).ok()?;
                let end = usize::from_str_radix(end_str, 16).ok()?;
                return Some((start as *const u8, end - start));
            }
            None
        }
    }

    #[cfg(target_os = "windows")]
    pub mod windows {
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows_sys::Win32::System::ProcessStatus::{GetModuleInformation, MODULEINFO};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
        const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
        const SECTION_HEADER_LEN: usize = 40;

        fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
            let raw = bytes.get(offset..offset.checked_add(2)?)?;
            Some(u16::from_le_bytes(raw.try_into().ok()?))
        }

        fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
            let raw = bytes.get(offset..offset.checked_add(4)?)?;
            Some(u32::from_le_bytes(raw.try_into().ok()?))
        }

        /// Finds the first executable, non-writable section in a loaded PE
        /// image's headers and returns its `(offset, length)` from the image
        /// base. Returns `None` for anything malformed or out of bounds.
        pub(crate) fn code_section(headers: &[u8], image_len: usize) -> Option<(usize, usize)> {
            if headers.get(..2)? != b"MZ" {
                return None;
            }
            let nt = u32_at(headers, 0x3c)? as usize;
            if headers.get(nt..nt.checked_add(4)?)? != b"PE\0\0" {
                return None;
            }
            let section_count = u16_at(headers, nt + 6)? as usize;
            let optional_header_len = u16_at(headers, nt + 20)? as usize;
            let table = nt + 24 + optional_header_len;

            for index in 0..section_count {
                let section = table + index * SECTION_HEADER_LEN;
                let characteristics = u32_at(headers, section + 36)?;
                if characteristics & IMAGE_SCN_MEM_EXECUTE == 0
                    || characteristics & IMAGE_SCN_MEM_WRITE != 0
                {
                    continue;
                }
                let len = u32_at(headers, section + 8)? as usize;
                let offset = u32_at(headers, section + 12)? as usize;
                if len == 0 || offset.checked_add(len)? > image_len {
                    return None;
                }
                return Some((offset, len));
            }
            None
        }

        /// Locates the main module's code section (`.text`).
        ///
        /// Only the code section is covered, never the whole image: `.data`
        /// holds ordinary mutable statics, so hashing it would report
        /// tampering as soon as the program changed any of its own state.
        ///
        /// # Safety
        /// `GetModuleHandleW(null)` and `GetModuleInformation` have no
        /// preconditions beyond a valid process handle (always true for
        /// `GetCurrentProcess()`). The returned range lies inside this
        /// process's own loaded image, in a section mapped readable and
        /// executable, which stays mapped for the process's lifetime.
        pub unsafe fn own_code_region() -> Option<(*const u8, usize)> {
            /// The PE headers occupy the image's first page, which the
            /// loader always maps readable.
            const HEADER_PAGE_LEN: usize = 4096;

            let handle = GetModuleHandleW(std::ptr::null());
            if handle == 0 {
                return None;
            }
            let process = GetCurrentProcess();
            let mut info: MODULEINFO = std::mem::zeroed();
            let ok = GetModuleInformation(
                process,
                handle,
                &mut info,
                std::mem::size_of::<MODULEINFO>() as u32,
            );
            if ok == 0 || info.lpBaseOfDll.is_null() {
                return None;
            }
            let base = info.lpBaseOfDll as *const u8;
            let image_len = info.SizeOfImage as usize;
            let headers = std::slice::from_raw_parts(base, image_len.min(HEADER_PAGE_LEN));
            let (offset, len) = code_section(headers, image_len)?;
            Some((base.add(offset), len))
        }
    }
}

/// # Safety
/// Delegates to the platform-specific `locate::*::own_code_region`,
/// whose safety contracts are documented at each implementation.
unsafe fn own_code_region() -> Option<(*const u8, usize)> {
    #[cfg(target_os = "linux")]
    {
        locate::linux::own_code_region()
    }
    #[cfg(target_os = "windows")]
    {
        locate::windows::own_code_region()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

fn hash_own_code_region() -> Option<u64> {
    // Safety: see `own_code_region`'s doc comment and its platform
    // implementations.
    let (ptr, len) = unsafe { own_code_region() }?;
    if ptr.is_null() || len == 0 {
        return None;
    }
    // Safety: ptr/len come directly from the OS's own module/mapping
    // metadata for this process, valid per `own_code_region`'s contract.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(fnv1a_64(slice))
}

/// Starts the background anti-tamper thread (F1.4). Idempotent: calling
/// this more than once (e.g. from multiple scattered call sites, per the
/// spirit of F1.7) only spawns the thread once.
pub fn start() {
    BASELINE_INIT.call_once(|| {
        // Static-tamper check (Phase 10h): compare the on-disk code hash to
        // the post-link-embedded expectation. Independent of the in-memory
        // trust-on-first-run baseline below, which catches runtime patching.
        verify_embedded_checksum();

        if let Some(hash) = hash_own_code_region() {
            BASELINE_HASH.store(hash, Ordering::SeqCst);
            spawn_watch_thread();
        }
        // If hashing failed (unsupported platform, or an OS API failure),
        // we deliberately do not spawn the thread and do not panic or
        // report an error (NF6) -- Layer 3 degrades to a no-op rather
        // than crashing the user's build on a platform it doesn't yet
        // support (NF9 limits v1 to Linux/Windows anyway).
    });
}

fn spawn_watch_thread() {
    // Never start the perpetual watcher under a test harness. A never-ending
    // background thread leaves the test *process* running after `main` returns,
    // which hangs `cargo test` on Linux until the CI job times out (the thread
    // is detached, so the fix is to not spawn it, not to join it). `cfg!(test)`
    // covers this crate's own tests; the env var covers any other crate whose
    // tests call `init()`/`start()` (and doubles as a supported opt-out for an
    // embedder that does not want the thread). Production builds spawn it.
    if cfg!(test) || std::env::var_os("FERROX_DISABLE_ANTITAMPER_THREAD").is_some() {
        return;
    }

    thread::spawn(|| loop {
        // Randomized 2-5s interval (F1.4). Not cryptographically random
        // -- this only needs to avoid a fixed, predictable period an
        // attacker could time around.
        let secs = 2.0 + rand_fraction() * 3.0;
        thread::sleep(Duration::from_secs_f64(secs));

        match hash_own_code_region() {
            Some(current) if current != BASELINE_HASH.load(Ordering::SeqCst) => {
                // F1.5: silently corrupt, never crash cleanly or print.
                mark_tampered();
            }
            Some(_) => {}
            None => {
                // Couldn't re-hash this tick (e.g. transient OS API
                // failure) -- skip this tick rather than treating a read
                // failure as tamper evidence (would be a false positive)
                // or panicking (NF6).
            }
        }
    });
}

/// Small dependency-free random fraction in `[0.0, 1.0)`, used only to
/// jitter the checksum thread's sleep interval (F1.4). Deliberately not
/// using the `rand` crate here: that would add this crate's first
/// dependency purely for interval jitter, where a coarse
/// non-cryptographic source (current time's sub-second bits) is
/// completely sufficient (NF12).
fn rand_fraction() -> f64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    (nanos % 1_000_000_000) as f64 / 1_000_000_000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_checksum_is_dormant_on_an_unpatched_binary() {
        // The test binary is built by plain `cargo`, never patched by the CLI,
        // so the slot's flag is still 0 and the embedded check must opt out
        // (returning None) rather than fire a false positive.
        assert_eq!(embedded_expected(), None);
    }

    #[test]
    fn verify_embedded_checksum_never_false_positives_when_unpatched() {
        // Must not mark tamper on this unpatched binary. (Runs in the same
        // process as other tests; it only ever *sets* the flag, so asserting
        // it stays false here is not reliable across tests -- instead assert
        // the function simply returns without panicking and without an
        // embedded expectation to compare.)
        verify_embedded_checksum();
        assert_eq!(embedded_expected(), None);
    }

    #[test]
    fn fnv1a_is_deterministic_and_sensitive_to_input() {
        let a = fnv1a_64(b"hello world");
        let b = fnv1a_64(b"hello world");
        let c = fnv1a_64(b"hello world!");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn hash_own_code_region_succeeds_on_supported_platforms() {
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        {
            let hash = hash_own_code_region();
            assert!(
                hash.is_some(),
                "expected to successfully hash own code region on a supported platform"
            );
        }
    }

    /// Regression test: hashing writable data made every protected program
    /// report itself as tampered after its first watch-thread tick.
    #[test]
    fn writing_to_a_static_does_not_change_the_code_hash() {
        static MUTABLE_STATE: AtomicU64 = AtomicU64::new(1);

        let before = hash_own_code_region();
        MUTABLE_STATE.fetch_add(1, Ordering::SeqCst);
        let after = hash_own_code_region();

        assert_eq!(MUTABLE_STATE.load(Ordering::SeqCst), 2);
        assert_eq!(before, after);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn code_region_contains_this_crates_functions() {
        // Safety: see `own_code_region`'s contract.
        let (ptr, len) = unsafe { own_code_region() }.expect("code section must be found");
        let start = ptr as usize;
        let function = hash_own_code_region as *const () as usize;
        assert!((start..start + len).contains(&function));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn malformed_pe_headers_are_rejected_without_panicking() {
        use super::locate::windows::code_section;

        assert_eq!(code_section(&[], 4096), None);
        assert_eq!(code_section(b"MZ", 4096), None);

        let mut bad_nt_offset = vec![0u8; 128];
        bad_nt_offset[..2].copy_from_slice(b"MZ");
        bad_nt_offset[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(code_section(&bad_nt_offset, 4096), None);
    }

    #[test]
    fn rand_fraction_is_in_unit_range() {
        let f = rand_fraction();
        assert!((0.0..1.0).contains(&f));
    }
}
