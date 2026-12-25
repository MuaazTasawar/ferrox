//! Post-link checksum embedding (Phase 10h): the data layout and parsing
//! shared between the runtime's self-check and `ferrox-cli`'s post-link
//! patcher.
//!
//! ## The chicken-and-egg problem, and how this solves it
//! A self-checksumming binary wants to compare its own code against a hash of
//! that code -- but the hash cannot be known until the binary is fully linked,
//! and once it is linked, writing the hash into it would change the very bytes
//! being hashed. The standard fix is to keep the expected-hash *out* of the
//! hashed region: this module reserves a small slot in read-only **data**
//! (`.rdata` / `.rodata`), which is not part of the executable `.text` section
//! the hash covers. After linking, [`patch`] computes the `.text` hash and
//! writes it into the slot; the two never overlap, so patching the slot does
//! not disturb the hash.
//!
//! ## What is hashed
//! Both sides hash the **on-disk** `.text` section bytes (PE) / first
//! executable `PROGBITS` section (ELF). On-disk rather than in-memory so the
//! patcher (which only has the file) and the runtime (which re-reads its own
//! file via [`std::env::current_exe`]) compute exactly the same value by
//! construction. This detects a binary that was **statically patched** before
//! it ever ran -- the gap the runtime's in-memory trust-on-first-run check in
//! `checksum.rs` cannot close. The two mechanisms are complementary.
//!
//! ## Assumption (documented)
//! On-disk `.text` bytes equal the in-memory ones for position-independent
//! x86-64 code: `.text` carries no load-time base relocations (code uses
//! RIP-relative addressing), so a static patch to the file is observable in
//! the on-disk hash. This holds for the x86-64 PE and ELF targets Ferrox
//! supports (NF9).

use core::ops::Range;

/// Marks the start of the embedded slot. 16 bytes of fixed, high-entropy
/// content so the patcher can locate the slot by scanning the file, and so it
/// is overwhelmingly unlikely to collide with unrelated bytes.
pub const MAGIC: [u8; 16] = [
    0x9e, 0x3b, 0xf1, 0x27, 0x46, 0x45, 0x52, 0x52, 0x4f, 0x58, 0x43, 0x4b, 0x53, 0x4d, 0x30, 0x31,
];

/// Total slot length: [`MAGIC`] (16) ++ flag (1) ++ reserved (7, keeps the
/// hash 8-byte aligned and leaves room to grow) ++ expected hash (`u64` LE, 8).
pub const SLOT_LEN: usize = 32;

/// Offset of the patched flag within the slot: `0` before patching, `1` after.
pub const FLAG_OFFSET: usize = 16;

/// Offset of the little-endian `u64` expected hash within the slot.
pub const HASH_OFFSET: usize = 24;

/// The slot's initial, unpatched contents: [`MAGIC`] followed by zeros (so the
/// flag reads `0` and the runtime falls back to trust-on-first-run until a
/// build actually patches it).
pub const fn initial_slot() -> [u8; SLOT_LEN] {
    let mut slot = [0u8; SLOT_LEN];
    let mut i = 0;
    while i < MAGIC.len() {
        slot[i] = MAGIC[i];
        i += 1;
    }
    slot
}

/// FNV-1a 64-bit, identical to `checksum.rs`'s (kept here too so the patcher
/// does not need to reach into that module). Non-cryptographic by design: this
/// is tamper *evidence*, not a security boundary (NF12).
pub fn fnv1a_64(data: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf29ce484222325;
    const PRIME: u64 = 0x100000001b3;
    let mut hash = OFFSET_BASIS;
    for &byte in data {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

fn u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes(raw.try_into().ok()?))
}

fn u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(raw.try_into().ok()?))
}

fn u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let raw = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(raw.try_into().ok()?))
}

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// Whether `file` looks like a format this module can parse.
fn is_known_format(file: &[u8]) -> bool {
    file.starts_with(b"MZ") || file.starts_with(&ELF_MAGIC)
}

/// The on-disk byte range of the code section to hash, or `None` if the format
/// is unrecognized or the headers are malformed.
pub fn text_file_range(file: &[u8]) -> Option<Range<usize>> {
    if file.starts_with(b"MZ") {
        pe_text_range(file)
    } else if file.starts_with(&ELF_MAGIC) {
        elf_text_range(file)
    } else {
        None
    }
}

/// FNV-1a over [`text_file_range`]. The value the runtime compares against the
/// embedded expectation.
pub fn hash_text(file: &[u8]) -> Option<u64> {
    let range = text_file_range(file)?;
    Some(fnv1a_64(file.get(range)?))
}

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const SECTION_HEADER_LEN: usize = 40;

/// First executable, non-writable PE section's raw (on-disk) byte range.
fn pe_text_range(file: &[u8]) -> Option<Range<usize>> {
    let nt = u32_le(file, 0x3c)? as usize;
    if file.get(nt..nt.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let section_count = u16_le(file, nt + 6)? as usize;
    let optional_header_len = u16_le(file, nt + 20)? as usize;
    let table = nt.checked_add(24)?.checked_add(optional_header_len)?;

    for index in 0..section_count {
        let section = table.checked_add(index.checked_mul(SECTION_HEADER_LEN)?)?;
        let characteristics = u32_le(file, section + 36)?;
        if characteristics & IMAGE_SCN_MEM_EXECUTE == 0
            || characteristics & IMAGE_SCN_MEM_WRITE != 0
        {
            continue;
        }
        let raw_size = u32_le(file, section + 16)? as usize;
        let raw_ptr = u32_le(file, section + 20)? as usize;
        let end = raw_ptr.checked_add(raw_size)?;
        if raw_size == 0 || end > file.len() {
            return None;
        }
        return Some(raw_ptr..end);
    }
    None
}

const SHT_PROGBITS: u32 = 1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;
const SHDR_LEN: usize = 64;

/// First allocated, executable `PROGBITS` section of a 64-bit little-endian
/// ELF -- `.text` in a normal layout. Other ELF classes/encodings return
/// `None`; the only ELF target Ferrox supports is x86-64 (NF9).
fn elf_text_range(file: &[u8]) -> Option<Range<usize>> {
    // e_ident: class (index 4) must be ELFCLASS64 (2), data (index 5) ELFDATA2LSB (1).
    if file.get(4).copied()? != 2 || file.get(5).copied()? != 1 {
        return None;
    }
    let sh_off = u64_le(file, 0x28)? as usize;
    let sh_entsize = u16_le(file, 0x3a)? as usize;
    let sh_num = u16_le(file, 0x3c)? as usize;
    if sh_entsize < SHDR_LEN {
        return None;
    }

    for index in 0..sh_num {
        let shdr = sh_off.checked_add(index.checked_mul(sh_entsize)?)?;
        let sh_type = u32_le(file, shdr + 4)?;
        let sh_flags = u64_le(file, shdr + 8)?;
        if sh_type != SHT_PROGBITS || sh_flags & SHF_EXECINSTR == 0 || sh_flags & SHF_ALLOC == 0 {
            continue;
        }
        let offset = u64_le(file, shdr + 24)? as usize;
        let size = u64_le(file, shdr + 32)? as usize;
        let end = offset.checked_add(size)?;
        if size == 0 || end > file.len() {
            return None;
        }
        return Some(offset..end);
    }
    None
}

/// Why [`patch`] could not patch a binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchError {
    /// No slot found -- the binary does not link `ferrox-runtime`, or the
    /// linker discarded the unreferenced slot.
    SlotNotFound,
    /// More than one slot-shaped region found; refusing to guess which to use.
    MultipleSlots,
    /// Not a PE or ELF file this module understands.
    UnsupportedFormat,
    /// The format was recognized but no code section could be located.
    NoCodeSection,
    /// The slot overlaps the code region, so patching it would change the
    /// hash. Indicates the slot was placed in an executable section, which
    /// should never happen for read-only data.
    SlotOverlapsCode,
}

/// Where the slot was found and the hash written into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchOutcome {
    pub expected_hash: u64,
    pub slot_offset: usize,
}

/// Finds the single embedded slot by scanning for [`MAGIC`].
pub fn find_slot(file: &[u8]) -> Result<usize, PatchError> {
    if file.len() < SLOT_LEN {
        return Err(PatchError::SlotNotFound);
    }
    let mut found: Option<usize> = None;
    for offset in 0..=file.len() - MAGIC.len() {
        if file[offset..offset + MAGIC.len()] == MAGIC {
            if found.is_some() {
                return Err(PatchError::MultipleSlots);
            }
            found = Some(offset);
        }
    }
    found.ok_or(PatchError::SlotNotFound)
}

fn ranges_overlap(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

/// Computes `file`'s code-section hash and writes it (with the patched flag)
/// into the embedded slot. Idempotent in effect: re-patching an already
/// patched binary recomputes the same hash (the slot lies outside the hashed
/// region, so its own contents never affect the result).
pub fn patch(file: &mut [u8]) -> Result<PatchOutcome, PatchError> {
    if !is_known_format(file) {
        return Err(PatchError::UnsupportedFormat);
    }
    let slot = find_slot(file)?;
    let code = text_file_range(file).ok_or(PatchError::NoCodeSection)?;
    let slot_range = slot..slot + SLOT_LEN;
    if slot + SLOT_LEN > file.len() {
        return Err(PatchError::SlotNotFound);
    }
    if ranges_overlap(&slot_range, &code) {
        return Err(PatchError::SlotOverlapsCode);
    }

    let expected_hash = fnv1a_64(&file[code]);
    file[slot + FLAG_OFFSET] = 1;
    file[slot + HASH_OFFSET..slot + HASH_OFFSET + 8].copy_from_slice(&expected_hash.to_le_bytes());
    Ok(PatchOutcome {
        expected_hash,
        slot_offset: slot,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_slot_starts_with_magic_and_is_unpatched() {
        let slot = initial_slot();
        assert_eq!(&slot[..MAGIC.len()], &MAGIC);
        assert_eq!(slot[FLAG_OFFSET], 0);
        assert_eq!(&slot[HASH_OFFSET..HASH_OFFSET + 8], &[0u8; 8]);
    }

    #[test]
    fn fnv1a_matches_a_known_vector() {
        // Same constants as checksum.rs; sensitive to input.
        assert_ne!(fnv1a_64(b"ferrox"), fnv1a_64(b"ferroy"));
        assert_eq!(fnv1a_64(b""), 0xcbf29ce484222325);
    }

    #[test]
    fn find_slot_locates_a_unique_slot() {
        let mut file = vec![0xabu8; 100];
        file[40..40 + SLOT_LEN].copy_from_slice(&initial_slot());
        assert_eq!(find_slot(&file), Ok(40));
    }

    #[test]
    fn find_slot_reports_absence_and_ambiguity() {
        assert_eq!(find_slot(&[0u8; 100]), Err(PatchError::SlotNotFound));

        let mut two = vec![0u8; 200];
        two[10..10 + MAGIC.len()].copy_from_slice(&MAGIC);
        two[120..120 + MAGIC.len()].copy_from_slice(&MAGIC);
        assert_eq!(find_slot(&two), Err(PatchError::MultipleSlots));
    }

    /// Builds a minimal but valid PE: one executable `.text` section holding
    /// `text_bytes`, with the slot placed after it (outside the code region).
    fn fake_pe(text_bytes: &[u8]) -> (Vec<u8>, Range<usize>) {
        let pe_off = 0x40usize;
        let opt_len = 0usize;
        let table = pe_off + 24 + opt_len;
        let headers_end = table + SECTION_HEADER_LEN;
        let raw_ptr = headers_end; // section data right after the one header
        let slot_off = raw_ptr + text_bytes.len();
        let total = slot_off + SLOT_LEN;

        let mut file = vec![0u8; total];
        file[0..2].copy_from_slice(b"MZ");
        file[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        file[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        // COFF header: NumberOfSections at +6, SizeOfOptionalHeader at +20.
        file[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes());
        file[pe_off + 20..pe_off + 22].copy_from_slice(&(opt_len as u16).to_le_bytes());
        // Section header.
        file[table..table + 5].copy_from_slice(b".text");
        file[table + 16..table + 20].copy_from_slice(&(text_bytes.len() as u32).to_le_bytes());
        file[table + 20..table + 24].copy_from_slice(&(raw_ptr as u32).to_le_bytes());
        file[table + 36..table + 40].copy_from_slice(&IMAGE_SCN_MEM_EXECUTE.to_le_bytes());
        // Section data and slot.
        file[raw_ptr..raw_ptr + text_bytes.len()].copy_from_slice(text_bytes);
        file[slot_off..slot_off + SLOT_LEN].copy_from_slice(&initial_slot());
        (file, raw_ptr..raw_ptr + text_bytes.len())
    }

    #[test]
    fn pe_text_range_and_hash_are_found() {
        let text = b"\x90\x90\xc3 some code bytes";
        let (file, expected) = fake_pe(text);
        assert_eq!(text_file_range(&file), Some(expected.clone()));
        assert_eq!(hash_text(&file), Some(fnv1a_64(text)));
    }

    #[test]
    fn patch_writes_the_code_hash_into_the_slot() {
        let text = b"executable section contents";
        let (mut file, code) = fake_pe(text);
        let outcome = patch(&mut file).expect("patch a well-formed PE");

        assert_eq!(outcome.expected_hash, fnv1a_64(text));
        let slot = outcome.slot_offset;
        assert_eq!(file[slot + FLAG_OFFSET], 1);
        let stored = u64::from_le_bytes(
            file[slot + HASH_OFFSET..slot + HASH_OFFSET + 8]
                .try_into()
                .expect("8 bytes"),
        );
        assert_eq!(stored, outcome.expected_hash);
        // Patching the slot must not have changed the hashed code bytes.
        assert_eq!(&file[code], text);
    }

    #[test]
    fn patch_is_idempotent() {
        let (mut file, _) = fake_pe(b"stable code");
        let first = patch(&mut file).expect("first patch");
        let second = patch(&mut file).expect("second patch");
        assert_eq!(first, second);
    }

    #[test]
    fn patch_rejects_an_unknown_format() {
        let mut junk = vec![0u8; 100];
        junk[40..40 + SLOT_LEN].copy_from_slice(&initial_slot());
        assert_eq!(patch(&mut junk), Err(PatchError::UnsupportedFormat));
    }

    /// Minimal 64-bit LE ELF with one executable PROGBITS section.
    #[test]
    fn elf_text_range_is_found() {
        let text = b"\x55\x48\x89\xe5\x5d\xc3"; // push rbp; mov rbp,rsp; pop rbp; ret
        let sh_off = 64usize; // section headers right after a 64-byte ELF header
        let text_off = sh_off + SHDR_LEN; // text data after the one header
        let total = text_off + text.len();

        let mut file = vec![0u8; total];
        file[0..4].copy_from_slice(&ELF_MAGIC);
        file[4] = 2; // ELFCLASS64
        file[5] = 1; // ELFDATA2LSB
        file[0x28..0x30].copy_from_slice(&(sh_off as u64).to_le_bytes()); // e_shoff
        file[0x3a..0x3c].copy_from_slice(&(SHDR_LEN as u16).to_le_bytes()); // e_shentsize
        file[0x3c..0x3e].copy_from_slice(&1u16.to_le_bytes()); // e_shnum
                                                               // Section header: type PROGBITS, flags ALLOC|EXECINSTR, offset, size.
        file[sh_off + 4..sh_off + 8].copy_from_slice(&SHT_PROGBITS.to_le_bytes());
        file[sh_off + 8..sh_off + 16].copy_from_slice(&(SHF_ALLOC | SHF_EXECINSTR).to_le_bytes());
        file[sh_off + 24..sh_off + 32].copy_from_slice(&(text_off as u64).to_le_bytes());
        file[sh_off + 32..sh_off + 40].copy_from_slice(&(text.len() as u64).to_le_bytes());
        file[text_off..text_off + text.len()].copy_from_slice(text);

        assert_eq!(
            text_file_range(&file),
            Some(text_off..text_off + text.len())
        );
        assert_eq!(hash_text(&file), Some(fnv1a_64(text)));
    }

    /// On a supported platform, this crate's own test binary must carry a
    /// parseable code section (proves the parser works on a real artifact).
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    #[test]
    fn real_executable_has_a_hashable_code_section() {
        let exe = std::env::current_exe().expect("current exe path");
        let bytes = std::fs::read(exe).expect("read own exe");
        assert!(
            hash_text(&bytes).is_some(),
            "expected to locate a code section in this test binary"
        );
    }
}
