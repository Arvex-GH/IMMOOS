//! From a parsed image to a load plan, and from a load plan to mapped bytes.
//!
//! The loader is where "native" is decided. There is no interpreter and no
//! re-compilation: the bytes in the file are the bytes that run. What this crate does
//! is the part that must happen regardless of personality — choose a base, place
//! segments, merge them into page-runs with one protection each, apply relocations,
//! size the TLS block, and describe the start-up records the personality's C runtime
//! expects to find on the stack.
//!
//! `materialize` produces a host-backed image so the whole path is testable before
//! there is a page table to program; the real mapping code later consumes the same
//! [`LoadPlan`].

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod startup;

use alloc::string::String;
use alloc::vec::Vec;

use moos_abi::error::{CoreError, CoreResult};
use moos_abi::personality::Personality;
use moos_image::{Image, Perm, Reloc, RelocKind};

/// Preferred placement policy.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Placement {
    /// Honour the image's own base (non-relocatable images).
    Fixed,
    /// Load at this base, applying the delta to every relocation.
    At(u64),
}

#[derive(Clone, Debug)]
pub struct PlacedSegment {
    pub name: String,
    pub vaddr: u64,
    pub mem_size: u64,
    pub file_off: u64,
    pub file_size: u64,
    pub perm: Perm,
}

/// A run of pages with uniform protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageSpan {
    pub start: u64,
    pub end: u64,
    pub perm: Perm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsPlan {
    pub raw_size: u64,
    pub zero_fill: u64,
    pub align: u64,
    /// Address of the per-module TLS index cell (PE), if any.
    pub index_addr: u64,
    /// Total bytes the thread's static TLS block must reserve.
    pub block_size: u64,
}

#[derive(Clone, Debug)]
pub struct LoadPlan {
    pub base: u64,
    pub delta: i64,
    pub entry: u64,
    pub image_size: u64,
    pub page_align: u64,
    pub segments: Vec<PlacedSegment>,
    pub pages: Vec<PageSpan>,
    /// Relocations with `offset` rewritten to an absolute virtual address.
    pub relocs: Vec<Reloc>,
    pub tls: Option<TlsPlan>,
    /// Page runs that are writable and executable at once; a policy violation.
    pub wx_violations: Vec<PageSpan>,
    pub personality: Personality,
}

impl LoadPlan {
    /// Absolute address of an image-relative offset.
    pub fn addr(&self, offset: u64) -> u64 {
        self.base.wrapping_add(offset)
    }

    pub fn reloc_counts(&self) -> (usize, usize) {
        let mut apply = 0;
        let mut symbolic = 0;
        for r in &self.relocs {
            match r.kind {
                RelocKind::Dir64 | RelocKind::HighLow | RelocKind::Rebase => apply += 1,
                _ => symbolic += 1,
            }
        }
        (apply, symbolic)
    }
}

/// The image format a personality expects to execute.
pub fn expected_format(p: Personality) -> moos_image::Format {
    match p {
        Personality::Linux => moos_image::Format::Elf,
        Personality::Windows => moos_image::Format::Pe,
        Personality::Darwin => moos_image::Format::MachO,
    }
}

/// A personality may run foreign images, but it must be told (this is how a Linux
/// program runs a Windows binary: through the Windows personality, not by magic).
pub fn format_matches(image: &Image, p: Personality) -> bool {
    image.format == expected_format(p)
}

pub fn plan(image: &Image, personality: Personality, placement: Placement) -> CoreResult<LoadPlan> {
    if image.segments.is_empty() {
        return Err(CoreError::NotExecutable);
    }
    let base = match placement {
        Placement::Fixed => image.base,
        Placement::At(b) => {
            if image.base != 0 && image.relocs.is_empty() && b != image.base {
                // Non-relocatable image asked to move.
                return Err(CoreError::NotSupported);
            }
            b
        }
    };
    let page_align = image.page_align.max(0x1000);
    let delta = base as i64 - image.base as i64;

    let mut segments = Vec::with_capacity(image.segments.len());
    for (i, seg) in image.segments.iter().enumerate() {
        segments.push(PlacedSegment {
            name: image.segment_label(i),
            vaddr: seg.vaddr.wrapping_add(delta as u64),
            mem_size: seg.mem_size,
            file_off: seg.file_off,
            file_size: seg.file_size,
            perm: seg.perm,
        });
    }

    let entry = if image.entry == 0 {
        0
    } else {
        image.entry.wrapping_add(delta as u64)
    };

    let image_size = segments
        .iter()
        .map(|s| s.vaddr + s.mem_size)
        .max()
        .unwrap_or(base)
        .saturating_sub(base);

    let pages = page_runs(&segments, page_align);
    let wx_violations = pages.iter().copied().filter(|p| p.perm.violates_wx()).collect();

    let relocs = image
        .relocs
        .iter()
        .map(|r| Reloc { offset: base.wrapping_add(r.offset), ..*r })
        .collect();

    let tls = image.tls.as_ref().map(|t| {
        let align = t.alignment.max(8);
        let block = align_up(t.raw_size + t.zero_fill, align);
        TlsPlan {
            raw_size: t.raw_size,
            zero_fill: t.zero_fill,
            align,
            index_addr: if t.index_addr == 0 { 0 } else { t.index_addr.wrapping_add(delta as u64) },
            block_size: block,
        }
    });

    Ok(LoadPlan {
        base,
        delta,
        entry,
        image_size,
        page_align,
        segments,
        pages,
        relocs,
        tls,
        wx_violations,
        personality,
    })
}

/// Collapses segments into page-aligned runs, merging neighbours with equal rights.
fn page_runs(segments: &[PlacedSegment], page: u64) -> Vec<PageSpan> {
    let mut runs: Vec<PageSpan> = Vec::new();
    let mut ordered: Vec<&PlacedSegment> = segments.iter().filter(|s| s.mem_size > 0).collect();
    ordered.sort_by_key(|s| s.vaddr);
    for seg in ordered {
        let start = align_down(seg.vaddr, page);
        let end = align_up(seg.vaddr + seg.mem_size, page);
        if end <= start {
            continue;
        }
        match runs.last_mut() {
            Some(last) if last.perm == seg.perm && last.end >= start => last.end = last.end.max(end),
            _ => runs.push(PageSpan { start, end, perm: seg.perm }),
        }
    }
    runs
}

fn align_down(v: u64, a: u64) -> u64 {
    if a <= 1 { v } else { v / a * a }
}

fn align_up(v: u64, a: u64) -> u64 {
    if a <= 1 { v } else { v.div_ceil(a) * a }
}

/// A load plan with its bytes committed somewhere addressable.
pub struct MappedImage {
    pub base: u64,
    pub bytes: Vec<u8>,
    pub plan: LoadPlan,
    /// Relocations that need a symbol resolver (imports), left for the binder.
    pub unresolved: usize,
}

impl MappedImage {
    pub fn entry(&self) -> u64 {
        self.plan.entry
    }

    pub fn slice_at(&self, vaddr: u64, len: usize) -> CoreResult<&[u8]> {
        let off = vaddr
            .checked_sub(self.base)
            .ok_or(CoreError::Fault)? as usize;
        self.bytes.get(off..off + len).ok_or(CoreError::Fault)
    }
}

/// Copies segment contents into a flat image and applies every self-relative
/// relocation. Symbol-based relocations are counted, not guessed.
pub fn materialize(_image: &Image, file: &[u8], plan: &LoadPlan) -> CoreResult<MappedImage> {
    let size = plan.image_size as usize;
    if size == 0 || size > 1 << 32 {
        return Err(CoreError::NotExecutable);
    }
    let mut bytes = alloc::vec![0u8; size];

    for seg in &plan.segments {
        let dst = (seg.vaddr - plan.base) as usize;
        if seg.file_size == 0 {
            continue;
        }
        let src = seg.file_off as usize;
        let len = seg.file_size.min(seg.mem_size) as usize;
        let src_bytes = file.get(src..src + len).ok_or(CoreError::NotExecutable)?;
        let dst_end = dst + len;
        if dst_end > bytes.len() {
            return Err(CoreError::NotExecutable);
        }
        bytes[dst..dst_end].copy_from_slice(src_bytes);
    }

    let mut unresolved = 0usize;
    for reloc in &plan.relocs {
        let off = (reloc.offset - plan.base) as usize;
        match reloc.kind {
            RelocKind::Dir64 | RelocKind::Rebase => {
                let slot = bytes.get_mut(off..off + 8).ok_or(CoreError::Fault)?;
                let mut word = [0u8; 8];
                word.copy_from_slice(slot);
                let value = if reloc.kind == RelocKind::Rebase {
                    (reloc.addend as u64).wrapping_add(plan.delta as u64)
                } else {
                    u64::from_le_bytes(word).wrapping_add(plan.delta as u64)
                };
                slot.copy_from_slice(&value.to_le_bytes());
            }
            RelocKind::HighLow => {
                let slot = bytes.get_mut(off..off + 4).ok_or(CoreError::Fault)?;
                let mut word = [0u8; 4];
                word.copy_from_slice(slot);
                let value = (u32::from_le_bytes(word) as i64 + plan.delta) as u32;
                slot.copy_from_slice(&value.to_le_bytes());
            }
            RelocKind::Import | RelocKind::Symbol | RelocKind::Bind => unresolved += 1,
            RelocKind::None => {}
        }
    }

    Ok(MappedImage { base: plan.base, bytes, plan: plan.clone(), unresolved })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use moos_image::{Image, ImageKind};

    fn synth_pe() -> (Vec<u8>, Image) {
        let bytes = moos_image::synth_pe();
        let image = moos_image::parse(&bytes).expect("parse");
        (bytes, image)
    }

    #[test]
    fn rejected_when_no_segments() {
        let mut image = Image {
            format: moos_image::Format::Elf,
            arch: moos_image::Arch::X86_64,
            kind: ImageKind::Executable,
            base: 0,
            entry: 0,
            segments: Vec::new(),
            deps: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            relocs: Vec::new(),
            tls: None,
            page_align: 0x1000,
            has_signature: false,
            notes: Vec::new(),
        };
        assert!(matches!(plan(&image, Personality::Linux, Placement::Fixed), Err(CoreError::NotExecutable)));
        image.segments.push(moos_image::Segment {
            name: None,
            vaddr: 0,
            mem_size: 0x1000,
            file_off: 0,
            file_size: 0,
            perm: Perm::RX,
        });
        assert!(plan(&image, Personality::Linux, Placement::Fixed).is_ok());
    }

    #[test]
    fn pe_plan_places_sections_and_flags_wx() {
        let (_bytes, image) = synth_pe();
        let p = plan(&image, Personality::Windows, Placement::Fixed).unwrap();
        assert_eq!(p.base, 0x1_4000_0000);
        assert_eq!(p.entry, 0x1_4000_1000);
        assert_eq!(p.segments.len(), 3);
        // Adjacent read-only sections (.rdata, .reloc) merge into one protected run.
        assert_eq!(p.pages.len(), 2);
        assert_eq!(p.pages[0].perm, Perm::RX);
        assert_eq!(p.pages[1].perm, Perm::R);
        assert!(p.wx_violations.is_empty());
        assert_eq!(p.relocs.len(), 2);
        assert!(p.relocs.iter().all(|r| r.offset >= p.base));
        assert_eq!(p.reloc_counts(), (2, 0));
        let tls = p.tls.expect("tls");
        assert_eq!(tls.raw_size, 0x10);
        assert_eq!(tls.zero_fill, 0x20);
        assert_eq!(tls.align, 8);
        assert_eq!(tls.block_size, align_up(0x30, 8));
    }

    #[test]
    fn materialize_applies_delta_to_pe_relocations() {
        let (bytes, image) = synth_pe();
        // Rebase the image 0x10000 higher and check the relocated words.
        let p = plan(&image, Personality::Windows, Placement::At(image.base + 0x10000)).unwrap();
        assert_eq!(p.delta, 0x10000);
        let mapped = materialize(&image, &bytes, &p).unwrap();
        assert_eq!(mapped.base, image.base + 0x10000);
        assert_eq!(mapped.unresolved, 0);
        // .text+0x10 was a DIR64 holding zero: it must now hold the delta.
        let off = (0x1000u64 + 0x10) as usize;
        let word = u64::from_le_bytes(mapped.bytes[off..off + 8].try_into().unwrap());
        assert_eq!(word, 0x10000);
        // .text+0x20 was HIGHLOW holding zero.
        let off = (0x1000u64 + 0x20) as usize;
        let word = u32::from_le_bytes(mapped.bytes[off..off + 4].try_into().unwrap());
        assert_eq!(word, 0x10000);
    }

    #[test]
    fn elf_plan_at_random_base() {
        let bytes = moos_image::synth_elf();
        let image = moos_image::parse(&bytes).unwrap();
        let p = plan(&image, Personality::Linux, Placement::At(0x7f00_0000_0000)).unwrap();
        assert_eq!(p.base, 0x7f00_0000_0000);
        assert_eq!(p.entry, 0x7f00_0000_0000 + 0x180);
        let mapped = materialize(&image, &bytes, &p).unwrap();
        // One RELATIVE relocation at 0x100 pointing at 0x180.
        let off = 0x100usize;
        let word = u64::from_le_bytes(mapped.bytes[off..off + 8].try_into().unwrap());
        assert_eq!(word, 0x7f00_0000_0000 + 0x180);
    }

    #[test]
    fn wx_violation_is_detected() {
        let mut image = Image {
            format: moos_image::Format::Pe,
            arch: moos_image::Arch::X86_64,
            kind: ImageKind::Executable,
            base: 0,
            entry: 0x1000,
            segments: alloc::vec![moos_image::Segment {
                name: Some(".text".to_string()),
                vaddr: 0,
                mem_size: 0x1000,
                file_off: 0,
                file_size: 0,
                perm: Perm::RWX,
            }],
            deps: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            relocs: Vec::new(),
            tls: None,
            page_align: 0x1000,
            has_signature: false,
            notes: Vec::new(),
        };
        let p = plan(&image, Personality::Windows, Placement::Fixed).unwrap();
        assert_eq!(p.wx_violations.len(), 1);
        image.segments[0].perm = Perm::RX;
        assert!(plan(&image, Personality::Windows, Placement::Fixed).unwrap().wx_violations.is_empty());
    }

    #[test]
    fn format_must_match_personality() {
        let (_bytes, pe) = synth_pe();
        assert!(format_matches(&pe, Personality::Windows));
        assert!(!format_matches(&pe, Personality::Linux));
        assert!(!format_matches(&pe, Personality::Darwin));
    }
}
