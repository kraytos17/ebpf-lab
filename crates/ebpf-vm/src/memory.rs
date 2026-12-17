//! Memory model for the current interpreter: stack, packet, XDP context, alignment.
//!
//! Every access goes through [`MemoryView::load`] / [`MemoryView::store`],
//! the same chokepoint the verifier reasons about statically.
//!
//! Regions:
//!
//! - Stack: `[STACK_BASE - STACK_SIZE, STACK_BASE)`, read-write, with a
//!   per-byte initialization bitmap. Reading a byte that was never written
//!   is [`MemError::UninitializedRead`], mirroring the kernel verifier.
//! - Packet: `[PACKET_BASE, PACKET_BASE + len)`, read-only, backing
//!   the XDP context. With no packet loaded, any packet-range
//!   access is [`MemError::NoPacket`].
//! - XDP context (`xdp_md`): `[XDP_MD_BASE, XDP_MD_BASE + XDP_MD_LEN)`,
//!   read-only, staged by [`MemoryView::set_packet`]: `data` (u32 LE) at
//!   `+0`, `data_end` (u32 LE) at `+4`, `data_meta` (u32 LE) at `+8`.
//!   `r1` points here on XDP entry.
//! - Metadata window: `[PACKET_BASE - 256, PACKET_BASE)`, writable, the
//!   valid suffix grows/shrinks with `bpf_xdp_adjust_meta`; programs
//!   reach it through the staged `data_meta` pointer.
//! - Map scratch: `[MAP_SCRATCH_BASE, …)`, written by lookup hits.
//! - Anything else: [`MemError::OutOfBounds`].
//!
//! Multi-byte accesses require natural alignment while
//! [`MemoryView::align_checks`] is enabled (the default); disable it to
//! model targets with unaligned-access relaxation.

use crate::maps::{MAX_MAP_FD, MapDesc};
use ebpf_isa::MemSize;
use thiserror::Error;

/// Size of the eBPF stack in bytes (matches the kernel).
pub const STACK_SIZE: usize = 512;

/// Lowest address reserved for the entry frame plus nested call frames.
pub const STACK_REGION_LOW: i64 = STACK_BASE - 512 * 9;

/// Virtual address held in `r10` (the frame pointer).
///
/// The stack occupies `[STACK_BASE - STACK_SIZE, STACK_BASE)`. The base is
/// arbitrary — what matters is that out-of-range accesses are rejected.
pub const STACK_BASE: i64 = 0x1_0000;

/// Virtual address of the first packet byte, when a packet is loaded.
///
/// Well clear of the stack so region classification never overlaps.
pub const PACKET_BASE: i64 = 0x2_0000;

/// Maximum bytes `bpf_xdp_adjust_head` may grow the front at once.
///
/// Kernel `XDP_PACKET_HEADROOM` parity: the verifier enforces the same
/// bound statically, so accepted programs never approach it; the VM
/// re-checks so unverified runs cannot allocate unboundedly either.
pub const MAX_ADJUST_GROWTH: usize = 256;

/// Virtual address of the map-value scratch area.
///
/// `bpf_map_lookup_elem` copies the hit value here and returns this address.
/// Well clear of stack and packet so classification never overlaps. The
/// scratch holds exactly one value (the latest lookup); each lookup
/// overwrites it, mirroring how kernel map-value pointers stay valid only
/// until the next call in practice.
pub const MAP_SCRATCH_BASE: i64 = 0x3_0000;

/// Virtual address of the XDP metadata struct (`struct xdp_md`).
///
/// Layout (little-endian, kernel-faithful for the two fields clang emits):
/// `data` (u32) at `+0`, `data_end` (u32) at `+4`. Well clear of stack,
/// packet, and scratch so classification never overlaps. `r1` holds this
/// address on XDP entry; stores fault (read-only, like packet).
pub const XDP_MD_BASE: i64 = 0x4_0000;

/// Length of the staged `xdp_md` struct in bytes: `data` at `+0`,
/// `data_end` at `+4`, `data_meta` at `+8` (all u32 LE, kernel order).
pub const XDP_MD_LEN: usize = 12;

/// Base of the XDP metadata window: the bytes below the packet.
///
/// Written out (rather than `PACKET_BASE - MAX_ADJUST_GROWTH`) because
/// `classify` is `const` and the `usize`→`i64` conversion is not: 256
/// is the [`MAX_ADJUST_GROWTH`] kernel-headroom bound, shared by the
/// packet growth cap and the meta cap below.
pub const META_BASE: i64 = PACKET_BASE - 256;

/// Virtual address of staged read-only data (`.rodata`).
///
/// Well clear of every lower region so classification never overlaps;
/// the [`MemRegion::Rodata`] arm in [`MemoryView::classify`] precedes
/// [`MemRegion::XdpMd`] for exactly this reason. Bytes come from the
/// object file at link time and are fully initialized by construction.
/// Stores fault (read-only, like packet).
pub const RODATA_BASE: i64 = 0x5_0000;

/// Virtual address of staged writable data (`.data`, `.bss`).
///
/// The next free window above [`RODATA_BASE`] (staged images are small;
/// like every other region pair, classification assumes no image reaches
/// the next base). Bytes come from the object file at link time, with
/// `.bss` zero-filled, and are fully initialized by construction. Stores
/// to in-bounds addresses succeed and mutate the staged bytes.
pub const DATA_BASE: i64 = 0x6_0000;

/// Virtual base of read-only direct map-value snapshots.
///
/// One [`MAP_VALUE_STRIDE`]-byte slot per fd; the CLI rejects descriptors
/// whose value is larger. Stores are rejected: helper-based map state is
/// authoritative, so a direct snapshot must never drift from it.
pub const MAP_VALUE_BASE: i64 = 0x7_0000;

/// Slot width for one staged direct map value.
pub const MAP_VALUE_STRIDE: usize = 256;

/// Virtual base of read-only typed kernel-global snapshots.
pub const TYPED_GLOBAL_BASE: i64 = 0x8_0000;

/// Slot width for one staged typed global.
pub const TYPED_GLOBAL_STRIDE: usize = 256;

/// Largest staged typed-global BTF id; kept in sync with `ebpf_elf`.
pub const MAX_TYPED_GLOBAL_ID: usize = 1024;

/// Require natural alignment for multi-byte accesses.
#[inline]
fn check_alignment(addr: i64, size: MemSize) -> Result<(), MemError> {
    let align = i64::from(size.bytes());
    if align > 1 && (addr & (align - 1)) != 0 {
        return Err(MemError::Misaligned { addr, size: size.bytes(), align: size.bytes() });
    }
    Ok(())
}

/// Memory access failure.
///
/// `#[non_exhaustive]` so later stages (map faults, helper errors) can
/// extend this without breaking matches.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum MemError {
    /// Address (plus access width) falls outside every known region.
    #[error("out-of-bounds {size}-byte access at address {addr:#x}")]
    OutOfBounds {
        /// Faulting virtual address.
        addr: i64,
        /// Access width in bytes.
        size: u8,
    },
    /// Address is stack-shaped but outside
    /// `[STACK_BASE - STACK_SIZE, STACK_BASE)`.
    #[error("stack overflow: {size}-byte access at address {addr:#x}")]
    StackOverflow {
        /// Faulting virtual address.
        addr: i64,
        /// Access width in bytes.
        size: u8,
    },
    /// Stack read of a byte that was never written.
    #[error("uninitialized {size}-byte stack read at address {addr:#x}")]
    UninitializedRead {
        /// Faulting virtual address.
        addr: i64,
        /// Access width in bytes.
        size: u8,
    },
    /// Packet-range access with no packet loaded.
    #[error("packet access with no packet loaded")]
    NoPacket,
    /// Store through a read-only region (packet, staged data, or direct
    /// map-value snapshot).
    #[error("read-only {size}-byte store at address {addr:#x}")]
    ReadOnlyRegion {
        /// Faulting virtual address.
        addr: i64,
        /// Access width in bytes.
        size: u8,
    },
    /// Multi-byte access at a naturally-unaligned address.
    #[error("misaligned {size}-byte access at address {addr:#x} (needs {align}-byte alignment)")]
    Misaligned {
        /// Faulting virtual address.
        addr: i64,
        /// Access width in bytes.
        size: u8,
        /// Required alignment in bytes.
        align: u8,
    },
}

/// Which region an address belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemRegion {
    /// `[STACK_BASE - STACK_SIZE, STACK_BASE)`.
    Stack,
    /// `[PACKET_BASE, …)`.
    Packet,
    /// `[MAP_SCRATCH_BASE, …)` (length-checked on access).
    MapScratch,
    /// `[PACKET_BASE - 256, PACKET_BASE)` (suffix-checked on access,
    /// writable).
    Meta,
    /// `[XDP_MD_BASE, XDP_MD_BASE + XDP_MD_LEN)`.
    XdpMd,
    /// `[RODATA_BASE, …)` (length-checked on access, read-only).
    Rodata,
    /// `[DATA_BASE, …)` (length-checked on access, writable).
    Data,
    /// `[MAP_VALUE_BASE, …)` (per-fd value-length checked, read-only).
    MapValue,
    /// `[TYPED_GLOBAL_BASE, …)` (per-BTF-id length checked, read-only).
    TypedGlobal,
    /// Outside every known region.
    Unknown,
}

/// Read-only packet buffer backing the XDP context.
#[derive(Debug, Clone, Default)]
pub struct PacketBuffer {
    bytes: Vec<u8>,
}

impl PacketBuffer {
    /// Copy packet bytes into the buffer.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Packet length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the packet is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Raw packet bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    #[inline]
    fn load(&self, addr: i64, size: MemSize, align_checks: bool) -> Result<i64, MemError> {
        let width = usize::from(size.bytes());
        let off = addr
            .checked_sub(PACKET_BASE)
            .and_then(|o| usize::try_from(o).ok())
            .filter(|&o| o.checked_add(width).is_some_and(|end| end <= self.bytes.len()))
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        if align_checks {
            check_alignment(addr, size)?;
        }

        let mut v: i64 = 0;
        for (i, b) in self.bytes[off..off + width].iter().enumerate() {
            v |= i64::from(*b) << (8 * i);
        }
        Ok(v)
    }

    /// Write bytes at an absolute packet address (split out for the
    /// `csum_replace` helpers: the only packet writers, routed around
    /// `MemoryView::store` which still rejects `Packet`). Unaligned by
    /// design, like the reads.
    fn store(&mut self, addr: i64, bytes: &[u8]) -> Result<(), MemError> {
        let off = addr.checked_sub(PACKET_BASE).and_then(|o| usize::try_from(o).ok());
        let end = off.and_then(|o| o.checked_add(bytes.len()));
        match (off, end) {
            (Some(off), Some(end)) if end <= self.bytes.len() => {
                self.bytes[off..end].copy_from_slice(bytes);
                Ok(())
            }
            _ => Err(MemError::OutOfBounds {
                addr,
                size: u8::try_from(bytes.len()).unwrap_or(u8::MAX),
            }),
        }
    }
}

impl From<Vec<u8>> for PacketBuffer {
    /// Copy packet bytes into the buffer.
    fn from(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }
}

impl From<&[u8]> for PacketBuffer {
    /// Copy a packet slice into the buffer.
    fn from(bytes: &[u8]) -> Self {
        Self { bytes: bytes.to_vec() }
    }
}

impl AsRef<[u8]> for PacketBuffer {
    /// Raw packet bytes, so the buffer flows into any `&[u8]` API.
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// The 512-byte program stack with a 512-bit initialization bitset.
///
/// One bit per byte in `[u64; 8]` (8× smaller than a byte bitmap); an access
/// tests its whole range with at most two word masks.
#[derive(Debug, Clone)]
pub struct StackMemory {
    bytes: [u8; STACK_SIZE],
    initialized: [u64; STACK_SIZE / 64],
}

impl StackMemory {
    /// Lowest valid virtual address (inclusive).
    ///
    /// Written as a literal so the const context needs no lossy cast; the
    /// `low_matches_size` test pins it to [`STACK_SIZE`].
    pub const LOW: i64 = STACK_BASE - 512;

    /// Stack length as `i64` (matches [`STACK_SIZE`]; pinned by the same test).
    const LEN: i64 = 512;

    /// `off as usize` below is sound: the range test proved
    /// `0 <= off <= 512`, which always fits.
    #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
    #[inline]
    fn index(addr: i64, size: MemSize, base: i64) -> Result<usize, MemError> {
        let low = base - Self::LEN;
        let width = i64::from(size.bytes());
        // `checked_sub` keeps the check itself overflow-free; a single
        // range test then covers both ends (no per-call `try_from` on the
        // constant length, no closure allocation).
        let off = addr
            .checked_sub(low)
            .ok_or_else(|| MemError::StackOverflow { addr, size: size.bytes() })?;
        if off < 0 || off > Self::LEN - width {
            return Err(MemError::StackOverflow { addr, size: size.bytes() });
        }
        // Sound: `0 <= off <= LEN - width <= LEN <= usize::MAX`.
        Ok(off as usize)
    }

    /// Whether every byte in `[i, i + width)` was written (`width <= 8`, so
    /// the range covers at most two words).
    #[inline]
    const fn is_init(&self, i: usize, width: usize) -> bool {
        let word = i >> 6;
        let bit = i & 63;
        if bit + width <= 64 {
            let mask = ((1u64 << width) - 1) << bit;
            self.initialized[word] & mask == mask
        } else {
            let first = 64 - bit;
            let mask_lo = u64::MAX << bit;
            let mask_hi = (1u64 << (width - first)) - 1;
            self.initialized[word] & mask_lo == mask_lo
                && self.initialized[word + 1] & mask_hi == mask_hi
        }
    }

    /// Mark every byte in `[i, i + width)` written.
    #[inline]
    const fn mark_init(&mut self, i: usize, width: usize) {
        let word = i >> 6;
        let bit = i & 63;
        if bit + width <= 64 {
            self.initialized[word] |= ((1u64 << width) - 1) << bit;
        } else {
            let first = 64 - bit;
            self.initialized[word] |= u64::MAX << bit;
            self.initialized[word + 1] |= (1u64 << (width - first)) - 1;
        }
    }

    #[inline]
    fn load(
        &self,
        addr: i64,
        size: MemSize,
        align_checks: bool,
        base: i64,
    ) -> Result<i64, MemError> {
        let i = Self::index(addr, size, base)?;
        if align_checks {
            check_alignment(addr, size)?;
        }

        let width = usize::from(size.bytes());
        if !self.is_init(i, width) {
            return Err(MemError::UninitializedRead { addr, size: size.bytes() });
        }
        // One checked slice copy per width, then a pure `from_le_bytes` —
        // a single bounds check instead of one per byte.
        let v = match size {
            MemSize::B => i64::from(self.bytes[i]),
            MemSize::H => {
                let mut b = [0u8; 2];
                b.copy_from_slice(&self.bytes[i..i + 2]);
                i64::from(u16::from_le_bytes(b))
            }
            MemSize::W => {
                let mut b = [0u8; 4];
                b.copy_from_slice(&self.bytes[i..i + 4]);
                i64::from(u32::from_le_bytes(b))
            }
            MemSize::Dw => {
                let mut b = [0u8; 8];
                b.copy_from_slice(&self.bytes[i..i + 8]);
                i64::from_le_bytes(b)
            }
        };
        Ok(v)
    }

    #[inline]
    fn store(
        &mut self,
        addr: i64,
        size: MemSize,
        value: i64,
        align_checks: bool,
        base: i64,
    ) -> Result<(), MemError> {
        let i = Self::index(addr, size, base)?;
        if align_checks {
            check_alignment(addr, size)?;
        }

        // Little-endian low bytes; slicing `to_le_bytes` truncates without
        // any lossy `as` cast.
        let le = value.to_le_bytes();
        match size {
            MemSize::B => self.bytes[i] = le[0],
            MemSize::H => self.bytes[i..i + 2].copy_from_slice(&le[..2]),
            MemSize::W => self.bytes[i..i + 4].copy_from_slice(&le[..4]),
            MemSize::Dw => self.bytes[i..i + 8].copy_from_slice(&le[..]),
        }

        self.mark_init(i, usize::from(size.bytes()));
        Ok(())
    }
}

impl Default for StackMemory {
    fn default() -> Self {
        Self { bytes: [0; STACK_SIZE], initialized: [0; STACK_SIZE / 64] }
    }
}

/// The VM's view of memory.
///
/// Stack, optional packet buffer, XDP context, the map-value scratch area
/// (written by `bpf_map_lookup_elem`, read by direct loads through the
/// returned pointer), the XDP metadata window below the packet (grown by
/// `bpf_xdp_adjust_meta`, reached through `data_meta`), staged read-only
/// data (`.rodata`), and staged writable data (`.data`/`.bss`, served by
/// direct loads and stores through linked addresses).
#[derive(Debug, Clone)]
pub struct MemoryView {
    stack: StackMemory,
    saved_stacks: Vec<(StackMemory, i64)>,
    stack_base: i64,
    packet: Option<PacketBuffer>,
    xdp_md: [u8; XDP_MD_LEN],
    /// Metadata bytes; only the suffix `[256 - meta_len, 256)` is
    /// valid, addressed at `[PACKET_BASE - 256, PACKET_BASE)`.
    meta: [u8; MAX_ADJUST_GROWTH],
    /// Valid metadata bytes (suffixed, top-anchored at `PACKET_BASE`).
    meta_len: usize,
    map_scratch: Vec<u8>,
    /// Direct map-value snapshots, one 256-byte slot per fd.
    map_value_bytes: Vec<u8>,
    /// Valid byte length of each fd's staged value.
    map_value_lens: Vec<usize>,
    /// Typed kernel-global snapshots, one 256-byte slot per BTF id.
    typed_global_bytes: Vec<u8>,
    /// Valid byte length of each staged typed global.
    typed_global_lens: Vec<usize>,
    rodata: Option<Vec<u8>>,
    data: Option<Vec<u8>>,
    align_checks: bool,
}

impl Default for MemoryView {
    /// Empty stack, no packet, zeroed `xdp_md`, empty meta, empty
    /// scratch, no data, alignment on.
    fn default() -> Self {
        Self {
            stack: StackMemory::default(),
            saved_stacks: Vec::new(),
            stack_base: STACK_BASE,
            packet: None,
            xdp_md: [0u8; XDP_MD_LEN],
            meta: [0u8; MAX_ADJUST_GROWTH],
            meta_len: 0,
            map_scratch: Vec::new(),
            map_value_bytes: vec![
                0u8;
                (usize::try_from(MAX_MAP_FD).unwrap_or(0) + 1) * MAP_VALUE_STRIDE
            ],
            map_value_lens: vec![0; usize::try_from(MAX_MAP_FD).unwrap_or(0) + 1],
            typed_global_bytes: vec![0u8; (MAX_TYPED_GLOBAL_ID + 1) * TYPED_GLOBAL_STRIDE],
            typed_global_lens: vec![0; MAX_TYPED_GLOBAL_ID + 1],
            rodata: None,
            data: None,
            align_checks: true,
        }
    }
}

impl MemoryView {
    /// Pushes a zeroed private stack frame for a subprogram call.
    pub(crate) fn push_stack_frame(&mut self) -> i64 {
        self.saved_stacks.push((std::mem::take(&mut self.stack), self.stack_base));
        self.stack_base = self.stack_base.saturating_sub(StackMemory::LEN);
        self.stack_base
    }

    /// Restores the caller's stack after a subprogram returns.
    pub(crate) fn pop_stack_frame(&mut self) -> Option<i64> {
        let (caller, base) = self.saved_stacks.pop()?;
        self.stack = caller;
        self.stack_base = base;
        Some(base)
    }

    /// Classify an address into its region.
    ///
    /// Stack-shaped addresses classify as [`MemRegion::Stack`] even when the
    /// access width would straddle the boundary — the width check then
    /// reports [`MemError::StackOverflow`] rather than a generic fault.
    /// The frame-pointer value itself (`STACK_BASE`, one past the top)
    /// counts as stack-shaped for the same reason. Higher regions win over
    /// lower ones (`Rodata` > `XdpMd` > `MapScratch` > `Meta` > `Packet`),
    /// so the bases never overlap. Packet-shaped addresses classify as
    /// [`MemRegion::Packet`] whether or not a packet is currently loaded;
    /// the access itself reports [`MemError::NoPacket`] when unset.
    /// Meta-window addresses classify as [`MemRegion::Meta`]; the access
    /// itself reports [`MemError::OutOfBounds`] past the valid suffix.
    /// Scratch-shaped addresses
    /// classify as [`MemRegion::MapScratch`]; the access itself reports
    /// [`MemError::OutOfBounds`] past the latest lookup's value. Context
    /// addresses classify as [`MemRegion::XdpMd`]; past-the-struct reads
    /// report [`MemError::OutOfBounds`]. Data-shaped addresses classify as
    /// [`MemRegion::Rodata`] (read-only) or [`MemRegion::Data`]
    /// (writable); the access itself reports [`MemError::OutOfBounds`]
    /// past the staged bytes (or with nothing staged).
    #[must_use]
    #[inline]
    pub const fn classify(addr: i64) -> MemRegion {
        if addr >= STACK_REGION_LOW && addr <= STACK_BASE {
            MemRegion::Stack
        } else if addr >= TYPED_GLOBAL_BASE {
            MemRegion::TypedGlobal
        } else if addr >= MAP_VALUE_BASE {
            MemRegion::MapValue
        } else if addr >= DATA_BASE {
            MemRegion::Data
        } else if addr >= RODATA_BASE {
            MemRegion::Rodata
        } else if addr >= XDP_MD_BASE {
            MemRegion::XdpMd
        } else if addr >= MAP_SCRATCH_BASE {
            MemRegion::MapScratch
        } else if addr >= META_BASE && addr < PACKET_BASE {
            MemRegion::Meta
        } else if addr >= PACKET_BASE {
            MemRegion::Packet
        } else {
            MemRegion::Unknown
        }
    }

    /// Load a packet buffer into the view (replaces any previous one).
    ///
    /// Also stages the `xdp_md` context: `data = PACKET_BASE`,
    /// `data_end = PACKET_BASE + len` (both u32 LE), and `data_meta =
    /// PACKET_BASE` (empty metadata, kernel-consistent). Lengths that do
    /// not fit `u32` saturate (unreachable for real packets; keeps this
    /// total).
    pub fn set_packet(&mut self, packet: PacketBuffer) {
        let len = packet.len();
        self.packet = Some(packet);
        self.meta_len = 0;
        self.refresh_xdp_md(len);
        self.stage_data_meta();
    }

    /// Re-stage `data`/`data_end` after the packet length changes.
    ///
    /// `data` stays `PACKET_BASE`; `data_end = PACKET_BASE + len` (both
    /// u32 LE). Shared by [`set_packet`](Self::set_packet) and
    /// [`packet_resize`](Self::packet_resize).
    fn refresh_xdp_md(&mut self, len: usize) {
        let data = PACKET_BASE;
        let end = PACKET_BASE.saturating_add(i64::try_from(len).unwrap_or(i64::MAX));
        // `PACKET_BASE` plus real-packet lengths always fit `u32`
        let (data, end) =
            (u32::try_from(data).unwrap_or(u32::MAX), u32::try_from(end).unwrap_or(u32::MAX));

        self.xdp_md[..4].copy_from_slice(&data.to_le_bytes());
        self.xdp_md[4..8].copy_from_slice(&end.to_le_bytes());
    }

    /// Re-stage `data_meta` after the metadata length changes.
    ///
    /// `data_meta = PACKET_BASE - meta_len` (u32 LE): top-anchored, so
    /// the pointer moves with `delta` like the kernel's. Called by
    /// [`set_packet`](Self::set_packet) (empty meta) and
    /// [`packet_resize_meta`](Self::packet_resize_meta).
    fn stage_data_meta(&mut self) {
        let meta = PACKET_BASE.saturating_sub(i64::try_from(self.meta_len).unwrap_or(i64::MAX));
        // `PACKET_BASE` minus a capped length always fits `u32`.
        let meta = u32::try_from(meta).unwrap_or(u32::MAX);
        self.xdp_md[8..].copy_from_slice(&meta.to_le_bytes());
    }

    /// Resize the metadata window in place for `bpf_xdp_adjust_meta`:
    /// positive `delta` pulls `data_meta` forward (shrinks), negative
    /// pushes it back (grows, zero-filling the newly valid prefix).
    /// Bounds mirror [`packet_resize`](Self::packet_resize)
    /// (non-negative result, growth cap `len + MAX_ADJUST_GROWTH` is
    /// not packet-relative here — the cap is the bare window size);
    /// only the front moves, the packet is untouched.
    pub(crate) fn packet_resize_meta(&mut self, delta: i32) -> Result<(), MemError> {
        if self.packet.is_none() {
            return Err(MemError::NoPacket);
        }
        let len = self.meta_len;
        let new_len = i64::try_from(len)
            .ok()
            .and_then(|l| l.checked_sub(i64::from(delta)))
            .filter(|&l| l >= 0)
            .and_then(|l| usize::try_from(l).ok())
            .filter(|&l| l <= MAX_ADJUST_GROWTH);
        let Some(new_len) = new_len else {
            return Err(MemError::OutOfBounds { addr: PACKET_BASE, size: 2 });
        };
        if new_len > len {
            // Growth exposes a previously-invalid prefix; zero it so
            // programs never read stale metadata.
            self.meta[MAX_ADJUST_GROWTH - new_len..MAX_ADJUST_GROWTH - len].fill(0);
        }
        self.meta_len = new_len;
        self.stage_data_meta();
        Ok(())
    }

    /// Resize the staged packet in place for `bpf_xdp_adjust_head`:
    /// positive `delta` drains front bytes, negative prepends that many
    /// zero bytes. Rejects negative results and growth past
    /// `len + MAX_ADJUST_GROWTH` with the packet `OutOfBounds` shape.
    pub(crate) fn packet_resize(&mut self, delta: i32) -> Result<(), MemError> {
        let packet = self.packet.as_mut().ok_or(MemError::NoPacket)?;
        let len = packet.len();
        let new_len = i64::try_from(len)
            .ok()
            .and_then(|l| l.checked_sub(i64::from(delta)))
            .filter(|&l| l >= 0)
            .and_then(|l| usize::try_from(l).ok())
            .filter(|&l| l <= len.saturating_add(MAX_ADJUST_GROWTH));
        let Some(new_len) = new_len else {
            return Err(MemError::OutOfBounds { addr: PACKET_BASE, size: 2 });
        };
        // Counts derive from the validated lengths, never from the raw
        // delta — no truncation or sign casts.
        if new_len < len {
            packet.bytes.drain(..len - new_len);
        } else if new_len > len {
            packet.bytes.splice(..0, core::iter::repeat_n(0, new_len - len));
        }
        self.refresh_xdp_md(new_len);
        Ok(())
    }

    /// Resize the staged packet in place for `bpf_xdp_adjust_tail`:
    /// positive `delta` truncates trailing bytes, negative appends that
    /// many zero bytes. Bounds mirror [`packet_resize`](Self::packet_resize)
    /// (non-negative result, growth cap `len + MAX_ADJUST_GROWTH`); only
    /// the end moves, the front stays put.
    pub(crate) fn packet_resize_tail(&mut self, delta: i32) -> Result<(), MemError> {
        let packet = self.packet.as_mut().ok_or(MemError::NoPacket)?;
        let len = packet.len();
        let new_len = i64::try_from(len)
            .ok()
            .and_then(|l| l.checked_sub(i64::from(delta)))
            .filter(|&l| l >= 0)
            .and_then(|l| usize::try_from(l).ok())
            .filter(|&l| l <= len.saturating_add(MAX_ADJUST_GROWTH));
        let Some(new_len) = new_len else {
            return Err(MemError::OutOfBounds { addr: PACKET_BASE, size: 2 });
        };
        // Counts derive from the validated lengths, never from the raw
        // delta — no truncation or sign casts.
        if new_len < len {
            packet.bytes.truncate(new_len);
        } else if new_len > len {
            packet.bytes.extend(core::iter::repeat_n(0, new_len - len));
        }
        self.refresh_xdp_md(new_len);
        Ok(())
    }

    /// Drop the loaded packet and zero the `xdp_md` context.
    pub fn clear_packet(&mut self) {
        self.packet = None;
        self.xdp_md = [0u8; XDP_MD_LEN];
    }

    /// Raw `xdp_md` bytes (always 12 bytes; zeroed when no packet is loaded).
    #[must_use]
    pub const fn xdp_md(&self) -> &[u8; XDP_MD_LEN] {
        &self.xdp_md
    }

    /// Length of the loaded packet, or `None` when unset.
    #[must_use]
    pub fn packet_len(&self) -> Option<usize> {
        self.packet.as_ref().map(PacketBuffer::len)
    }

    /// Install the map-value scratch contents (replaces any previous one).
    ///
    /// Called by `bpf_map_lookup_elem` on a hit; the returned guest
    /// pointer is [`MAP_SCRATCH_BASE`]. The scratch is always fully
    /// readable (no init bitmap) until the next lookup overwrites it.
    pub fn set_map_scratch(&mut self, value: Vec<u8>) {
        self.map_scratch = value;
    }

    /// Length of the current scratch value (0 when no lookup has hit yet).
    #[must_use]
    pub const fn map_scratch_len(&self) -> usize {
        self.map_scratch.len()
    }

    /// Stage read-only data (`.rodata` from the object file).
    ///
    /// Called once at load time with the concatenated section bytes; the
    /// linker resolves data relocations against [`RODATA_BASE`] plus the
    /// section offset. Staged bytes are fully readable (no init bitmap);
    /// stores fault (read-only, like packet).
    pub fn set_rodata(&mut self, data: Vec<u8>) {
        self.rodata = Some(data);
    }

    /// Length of the staged read-only data (0 when nothing is staged).
    #[must_use]
    pub fn rodata_len(&self) -> usize {
        self.rodata.as_ref().map_or(0, Vec::len)
    }

    /// Stage writable data (`.data`/`.bss` from the object file).
    ///
    /// Called once at load time with the concatenated section bytes; the
    /// linker resolves data relocations against [`DATA_BASE`] plus the
    /// section offset. Staged bytes are fully readable and writable (no
    /// init bitmap); stores mutate the staged bytes in place.
    pub fn set_data(&mut self, data: Vec<u8>) {
        self.data = Some(data);
    }

    /// Stage one descriptor's initial value bytes at its fd slot.
    ///
    /// Only the first `BTreeMap` entry is modeled: direct map-value
    /// relocations name `map[0]`, matching the JSON boundary contract.
    /// The slot stays read-only at the VM layer; helper maps remain the
    /// authoritative state.
    pub(crate) fn stage_map_value(&mut self, desc: &MapDesc) {
        let Some(fd) = usize::try_from(desc.fd).ok() else { return };
        let Some(slot) = fd.checked_mul(MAP_VALUE_STRIDE) else { return };
        let Some(lens) = self.map_value_lens.get_mut(fd) else { return };
        *lens = desc.value_size;
        let Some(bytes) = self.map_value_bytes.get_mut(slot..slot + desc.value_size) else {
            return;
        };
        bytes.fill(0);
        if let Some((_, initial)) = desc.initial.iter().next()
            && let Some(dst) = bytes.get_mut(..initial.len().min(desc.value_size))
        {
            dst.copy_from_slice(&initial[..dst.len()]);
        }
    }

    /// Valid value length of an fd's staged snapshot (0 when absent).
    #[must_use]
    pub fn map_value_len(&self, fd: usize) -> usize {
        self.map_value_lens.get(fd).copied().unwrap_or(0)
    }

    /// Split a direct map-value address into `(fd, byte offset, length)`.
    fn value_at(addr: i64) -> Option<(usize, usize)> {
        let off = usize::try_from(addr.checked_sub(MAP_VALUE_BASE)?).ok()?;
        let fd = off / MAP_VALUE_STRIDE;
        let byte = off % MAP_VALUE_STRIDE;
        (fd <= usize::try_from(MAX_MAP_FD).ok()?).then_some((fd, byte))
    }

    /// Stage one typed kernel-global snapshot at its BTF id slot.
    pub(crate) fn stage_typed_global(&mut self, btf_id: u32, bytes: &[u8]) {
        let Ok(id) = usize::try_from(btf_id) else { return };
        let Some(slot) = id.checked_mul(TYPED_GLOBAL_STRIDE) else { return };
        let Some(len) = self.typed_global_lens.get_mut(id) else { return };
        let Some(dst) = self.typed_global_bytes.get_mut(slot..slot + TYPED_GLOBAL_STRIDE) else {
            return;
        };
        dst.fill(0);
        if let Some(src) = dst.get_mut(..bytes.len().min(TYPED_GLOBAL_STRIDE)) {
            src.copy_from_slice(&bytes[..src.len()]);
        }
        *len = bytes.len().min(TYPED_GLOBAL_STRIDE);
    }

    /// Valid value length of a typed global's staged snapshot.
    #[must_use]
    pub fn typed_global_len(&self, id: u32) -> usize {
        usize::try_from(id).ok().and_then(|id| self.typed_global_lens.get(id).copied()).unwrap_or(0)
    }

    /// Split a typed-global address into `(btf_id, byte offset)`.
    fn typed_global_at(addr: i64) -> Option<(usize, usize)> {
        let off = usize::try_from(addr.checked_sub(TYPED_GLOBAL_BASE)?).ok()?;
        let id = off / TYPED_GLOBAL_STRIDE;
        let byte = off % TYPED_GLOBAL_STRIDE;
        (id <= MAX_TYPED_GLOBAL_ID).then_some((id, byte))
    }

    /// Length of the staged writable data (0 when nothing is staged).
    #[must_use]
    pub fn data_len(&self) -> usize {
        self.data.as_ref().map_or(0, Vec::len)
    }

    /// Enable or disable natural-alignment enforcement.
    pub const fn set_align_checks(&mut self, enabled: bool) {
        self.align_checks = enabled;
    }

    /// Whether alignment is currently enforced.
    #[must_use]
    pub const fn align_checks(&self) -> bool {
        self.align_checks
    }

    /// Load `size` bytes (little-endian, zero-extended) from `addr`.
    ///
    /// Bounds are checked before alignment, so a straddling access reports
    /// [`MemError::StackOverflow`]/[`MemError::OutOfBounds`] rather than
    /// [`MemError::Misaligned`].
    ///
    /// # Errors
    ///
    /// Returns [`MemError::StackOverflow`] for stack-shaped out-of-range
    /// accesses, [`MemError::OutOfBounds`] outside every region,
    /// [`MemError::NoPacket`] for packet-range accesses with nothing loaded,
    /// [`MemError::Misaligned`] for unaligned multi-byte accesses, and
    /// [`MemError::UninitializedRead`] for stack bytes never written.
    /// Scratch reads need no init tracking (a hit always fills the whole
    /// value); past-the-value reads are [`MemError::OutOfBounds`].
    /// Staged read-only data behaves the same (fully initialized by
    /// construction); past-the-bytes reads are [`MemError::OutOfBounds`].
    #[inline]
    pub fn load(&self, addr: i64, size: MemSize) -> Result<i64, MemError> {
        match Self::classify(addr) {
            MemRegion::Stack => self.stack.load(addr, size, self.align_checks, self.stack_base),
            MemRegion::Packet => {
                let Some(packet) = self.packet.as_ref() else {
                    return Err(MemError::NoPacket);
                };
                packet.load(addr, size, self.align_checks)
            }
            MemRegion::MapScratch => self.scratch_load(addr, size),
            MemRegion::MapValue => self.map_value_load(addr, size),
            MemRegion::TypedGlobal => self.typed_global_load(addr, size),
            MemRegion::Meta => self.meta_load(addr, size),
            MemRegion::XdpMd => self.xdp_md_load(addr, size),
            MemRegion::Rodata => self.rodata_load(addr, size),
            MemRegion::Data => self.data_load(addr, size),
            MemRegion::Unknown => Err(MemError::OutOfBounds { addr, size: size.bytes() }),
        }
    }

    /// Bulk byte read for map-helper key/value copies.
    ///
    /// Classifies once and bounds-checks the whole range up front, then a
    /// single copy — instead of one full `load` dispatch per byte. Bytes
    /// need no alignment enforcement (the byte-wise path never trips it),
    /// so this path checks bounds and stack-init only. Anything the bulk
    /// path cannot serve falls back to the byte-wise loop, which reports
    /// the exact faulting byte — diagnostics are identical either way.
    ///
    /// # Errors
    ///
    /// Same variants as [`load`](Self::load), naming the faulting byte.
    pub(crate) fn load_bytes(&self, addr: i64, len: usize) -> Result<Vec<u8>, MemError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if let Some(bytes) = self.load_bytes_bulk(addr, len) {
            return Ok(bytes);
        }
        self.load_bytes_slow(addr, len)
    }

    /// Write bytes into the staged packet (split out for the
    /// `csum_replace` helpers: the only packet writers). Missing packet
    /// maps to the existing `NoPacket`, like the read path.
    pub(crate) fn packet_store(&mut self, addr: i64, bytes: &[u8]) -> Result<(), MemError> {
        let Some(packet) = self.packet.as_mut() else {
            return Err(MemError::NoPacket);
        };
        packet.store(addr, bytes)
    }

    /// Whole-range attempt for [`load_bytes`](Self::load_bytes): `Some`
    /// on full success, `None` when the slow path must name the fault.
    fn load_bytes_bulk(&self, addr: i64, len: usize) -> Option<Vec<u8>> {
        match Self::classify(addr) {
            MemRegion::Stack => {
                let low = self.stack_base - StackMemory::LEN;
                let off = addr.checked_sub(low).and_then(|o| usize::try_from(o).ok())?;
                let end = off.checked_add(len)?;
                if end > STACK_SIZE || !(off..end).all(|i| self.stack.is_init(i, 1)) {
                    return None;
                }
                Some(self.stack.bytes[off..end].to_vec())
            }
            MemRegion::Packet => {
                let packet = self.packet.as_ref()?;
                let off = addr.checked_sub(PACKET_BASE).and_then(|o| usize::try_from(o).ok())?;
                let end = off.checked_add(len)?;
                if end > packet.len() {
                    return None;
                }
                Some(packet.as_slice()[off..end].to_vec())
            }
            MemRegion::MapScratch => {
                let off =
                    addr.checked_sub(MAP_SCRATCH_BASE).and_then(|o| usize::try_from(o).ok())?;
                let end = off.checked_add(len)?;
                if end > self.map_scratch.len() {
                    return None;
                }
                Some(self.map_scratch[off..end].to_vec())
            }
            MemRegion::Meta => {
                let floor = MAX_ADJUST_GROWTH - self.meta_len;
                let off = addr.checked_sub(META_BASE).and_then(|o| usize::try_from(o).ok())?;
                let end = off.checked_add(len)?;
                if off < floor || end > MAX_ADJUST_GROWTH {
                    return None;
                }
                Some(self.meta[off..end].to_vec())
            }
            MemRegion::XdpMd => {
                let off = addr.checked_sub(XDP_MD_BASE).and_then(|o| usize::try_from(o).ok())?;
                let end = off.checked_add(len)?;
                if end > XDP_MD_LEN {
                    return None;
                }
                Some(self.xdp_md[off..end].to_vec())
            }
            MemRegion::Rodata => {
                let data = self.rodata.as_ref()?;
                let off = addr.checked_sub(RODATA_BASE).and_then(|o| usize::try_from(o).ok())?;
                let end = off.checked_add(len)?;
                if end > data.len() {
                    return None;
                }
                Some(data[off..end].to_vec())
            }
            MemRegion::Data => {
                let data = self.data.as_ref()?;
                let off = addr.checked_sub(DATA_BASE).and_then(|o| usize::try_from(o).ok())?;
                let end = off.checked_add(len)?;
                if end > data.len() {
                    return None;
                }
                Some(data[off..end].to_vec())
            }
            MemRegion::MapValue => {
                let (fd, byte) = Self::value_at(addr)?;
                let valid = self.map_value_len(fd);
                let end = byte.checked_add(len)?;
                if end > valid {
                    return None;
                }
                let off = fd.checked_mul(MAP_VALUE_STRIDE)?.checked_add(byte)?;
                self.map_value_bytes.get(off..off + len).map(<[u8]>::to_vec)
            }
            MemRegion::TypedGlobal => {
                let (id, byte) = Self::typed_global_at(addr)?;
                let valid = self.typed_global_len(u32::try_from(id).unwrap_or(u32::MAX));
                let end = byte.checked_add(len)?;
                if end > valid {
                    return None;
                }
                let off = id.checked_mul(TYPED_GLOBAL_STRIDE)?.checked_add(byte)?;
                self.typed_global_bytes.get(off..off + len).map(<[u8]>::to_vec)
            }
            MemRegion::Unknown => None,
        }
    }

    /// Byte-wise fallback for [`load_bytes`](Self::load_bytes): one full
    /// dispatch per byte, so the first fault names its exact address.
    // `B` loads always return `0..=255`; the `as` is exact — neither
    // truncating nor sign-losing.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn load_bytes_slow(&self, addr: i64, len: usize) -> Result<Vec<u8>, MemError> {
        let mut out = Vec::with_capacity(len);
        let mut a = addr;
        for _ in 0..len {
            out.push(self.load(a, MemSize::B).map(|b| b as u8)?);
            a = a.wrapping_add(1);
        }
        Ok(out)
    }

    /// Context load: bounds then alignment (same diagnostic priority as
    /// every other region), then a direct little-endian copy.
    fn xdp_md_load(&self, addr: i64, size: MemSize) -> Result<i64, MemError> {
        let width = usize::from(size.bytes());
        let off = addr
            .checked_sub(XDP_MD_BASE)
            .and_then(|o| usize::try_from(o).ok())
            .filter(|&o| o.checked_add(width).is_some_and(|end| end <= XDP_MD_LEN))
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        if self.align_checks {
            check_alignment(addr, size)?;
        }

        let mut v: i64 = 0;
        for (i, b) in self.xdp_md[off..off + width].iter().enumerate() {
            v |= i64::from(*b) << (8 * i);
        }
        Ok(v)
    }

    /// Scratch load: bounds then alignment (mirroring [`load`](Self::load)'s
    /// diagnostic priority), then a direct little-endian copy.
    fn scratch_load(&self, addr: i64, size: MemSize) -> Result<i64, MemError> {
        let width = usize::from(size.bytes());
        let off = addr
            .checked_sub(MAP_SCRATCH_BASE)
            .and_then(|o| usize::try_from(o).ok())
            .filter(|&o| o.checked_add(width).is_some_and(|end| end <= self.map_scratch.len()))
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        if self.align_checks {
            check_alignment(addr, size)?;
        }

        let mut v: i64 = 0;
        for (i, b) in self.map_scratch[off..off + width].iter().enumerate() {
            v |= i64::from(*b) << (8 * i);
        }
        Ok(v)
    }

    /// Read-only data load: bounds then alignment (same diagnostic
    /// priority as every other region), then a direct little-endian
    /// copy. Staged bytes are fully initialized; unstaged (no `set_rodata`
    /// yet) reads are [`MemError::OutOfBounds`].
    fn rodata_load(&self, addr: i64, size: MemSize) -> Result<i64, MemError> {
        let width = usize::from(size.bytes());
        let data = self
            .rodata
            .as_ref()
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        let off = addr
            .checked_sub(RODATA_BASE)
            .and_then(|o| usize::try_from(o).ok())
            .filter(|&o| o.checked_add(width).is_some_and(|end| end <= data.len()))
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        if self.align_checks {
            check_alignment(addr, size)?;
        }

        let mut v: i64 = 0;
        for (i, b) in data[off..off + width].iter().enumerate() {
            v |= i64::from(*b) << (8 * i);
        }
        Ok(v)
    }

    /// Writable data load: same bounds-then-alignment order as
    /// [`rodata_load`](Self::rodata_load). Staged bytes are fully
    /// initialized; unstaged (no `set_data` yet) reads are
    /// [`MemError::OutOfBounds`].
    fn data_load(&self, addr: i64, size: MemSize) -> Result<i64, MemError> {
        let width = usize::from(size.bytes());
        let data =
            self.data.as_ref().ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        let off = addr
            .checked_sub(DATA_BASE)
            .and_then(|o| usize::try_from(o).ok())
            .filter(|&o| o.checked_add(width).is_some_and(|end| end <= data.len()))
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        if self.align_checks {
            check_alignment(addr, size)?;
        }

        let mut v: i64 = 0;
        for (i, b) in data[off..off + width].iter().enumerate() {
            v |= i64::from(*b) << (8 * i);
        }
        Ok(v)
    }

    /// Store the low `size` bytes of `value` at `addr`.
    ///
    /// Packet, `xdp_md`, and staged read-only data are read-only: stores
    /// there report [`MemError::OutOfBounds`]. Scratch memory is writable
    /// (it models a kernel map value obtained through lookup), as is the
    /// metadata suffix (grown by `bpf_xdp_adjust_meta`) and staged writable
    /// data (it models mutable `.data`/`.bss`). All other
    /// error cases mirror [`load`](Self::load); a successful stack store
    /// marks the stack bytes initialized.
    ///
    /// # Errors
    ///
    /// See [`load`](Self::load).
    #[inline]
    pub fn store(&mut self, addr: i64, size: MemSize, value: i64) -> Result<(), MemError> {
        match Self::classify(addr) {
            MemRegion::Stack => {
                self.stack.store(addr, size, value, self.align_checks, self.stack_base)
            }
            MemRegion::MapScratch => self.scratch_store(addr, size, value),
            MemRegion::Meta => self.meta_store(addr, size, value),
            MemRegion::MapValue | MemRegion::TypedGlobal => {
                Err(MemError::ReadOnlyRegion { addr, size: size.bytes() })
            }
            MemRegion::Data => self.data_store(addr, size, value),
            MemRegion::Packet | MemRegion::XdpMd | MemRegion::Rodata | MemRegion::Unknown => {
                Err(MemError::OutOfBounds { addr, size: size.bytes() })
            }
        }
    }

    /// Writable-data store: same bounds-then-alignment order as the load
    /// path, mutating the staged bytes in place.
    fn data_store(&mut self, addr: i64, size: MemSize, value: i64) -> Result<(), MemError> {
        let width = usize::from(size.bytes());
        let len = self.data.as_ref().map_or(0, Vec::len);
        let off = addr
            .checked_sub(DATA_BASE)
            .and_then(|o| usize::try_from(o).ok())
            .filter(|&o| o.checked_add(width).is_some_and(|end| end <= len))
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        if self.align_checks {
            check_alignment(addr, size)?;
        }

        let le = value.to_le_bytes();
        let Some(data) = self.data.as_mut() else {
            return Err(MemError::OutOfBounds { addr, size: size.bytes() });
        };

        data[off..off + width].copy_from_slice(&le[..width]);
        Ok(())
    }

    /// Direct map-value load: per-fd length before alignment, like every
    /// other region. The snapshot is fully initialized by construction.
    fn map_value_load(&self, addr: i64, size: MemSize) -> Result<i64, MemError> {
        let width = usize::from(size.bytes());
        let (fd, byte) = Self::value_at(addr)
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        let len = self.map_value_len(fd);
        let base = fd
            .checked_mul(MAP_VALUE_STRIDE)
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        let off = base
            .checked_add(byte)
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        if byte.checked_add(width).is_none_or(|end| end > len) {
            return Err(MemError::OutOfBounds { addr, size: size.bytes() });
        }
        if self.align_checks {
            check_alignment(addr, size)?;
        }
        let mut v: i64 = 0;
        for (i, b) in self.map_value_bytes[off..off + width].iter().enumerate() {
            v |= i64::from(*b) << (8 * i);
        }
        Ok(v)
    }

    /// Typed global load: per-id length before alignment, like the map-value
    /// snapshot path. The staged bytes are fully initialized.
    fn typed_global_load(&self, addr: i64, size: MemSize) -> Result<i64, MemError> {
        let width = usize::from(size.bytes());
        let (id, byte) = Self::typed_global_at(addr)
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        let len = self.typed_global_len(u32::try_from(id).unwrap_or(u32::MAX));
        let base = id
            .checked_mul(TYPED_GLOBAL_STRIDE)
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        let off = base
            .checked_add(byte)
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        if byte.checked_add(width).is_none_or(|end| end > len) {
            return Err(MemError::OutOfBounds { addr, size: size.bytes() });
        }
        if self.align_checks {
            check_alignment(addr, size)?;
        }
        let mut v: i64 = 0;
        for (i, b) in self.typed_global_bytes[off..off + width].iter().enumerate() {
            v |= i64::from(*b) << (8 * i);
        }
        Ok(v)
    }

    /// Metadata load: bounds then alignment (same diagnostic priority as
    /// every other region). Only the valid suffix reads: `addr` must sit
    /// at or above `data_meta` (`PACKET_BASE - meta_len`) with the whole
    /// width inside the window; anything else (including the always-empty
    /// window) is [`MemError::OutOfBounds`].
    fn meta_load(&self, addr: i64, size: MemSize) -> Result<i64, MemError> {
        let width = usize::from(size.bytes());
        let floor = MAX_ADJUST_GROWTH - self.meta_len;
        let off = addr
            .checked_sub(META_BASE)
            .and_then(|o| usize::try_from(o).ok())
            .filter(|&o| {
                o >= floor && o.checked_add(width).is_some_and(|end| end <= MAX_ADJUST_GROWTH)
            })
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        if self.align_checks {
            check_alignment(addr, size)?;
        }

        let mut v: i64 = 0;
        for (i, b) in self.meta[off..off + width].iter().enumerate() {
            v |= i64::from(*b) << (8 * i);
        }
        Ok(v)
    }

    /// Metadata store: same bounds-then-alignment order as the load path,
    /// mutating the valid suffix in place. Out-of-suffix stores are
    /// [`MemError::OutOfBounds`] (never a silent clamp).
    fn meta_store(&mut self, addr: i64, size: MemSize, value: i64) -> Result<(), MemError> {
        let width = usize::from(size.bytes());
        let floor = MAX_ADJUST_GROWTH - self.meta_len;
        let off = addr
            .checked_sub(META_BASE)
            .and_then(|o| usize::try_from(o).ok())
            .filter(|&o| {
                o >= floor && o.checked_add(width).is_some_and(|end| end <= MAX_ADJUST_GROWTH)
            })
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        if self.align_checks {
            check_alignment(addr, size)?;
        }

        let le = value.to_le_bytes();
        self.meta[off..off + width].copy_from_slice(&le[..width]);
        Ok(())
    }

    /// Scratch store: same bounds-then-alignment order as the load path.
    fn scratch_store(&mut self, addr: i64, size: MemSize, value: i64) -> Result<(), MemError> {
        let width = usize::from(size.bytes());
        let off = addr
            .checked_sub(MAP_SCRATCH_BASE)
            .and_then(|o| usize::try_from(o).ok())
            .filter(|&o| o.checked_add(width).is_some_and(|end| end <= self.map_scratch.len()))
            .ok_or_else(|| MemError::OutOfBounds { addr, size: size.bytes() })?;
        if self.align_checks {
            check_alignment(addr, size)?;
        }

        let le = value.to_le_bytes();
        self.map_scratch[off..off + width].copy_from_slice(&le[..width]);
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn packet_buffer_from_conversions() {
        let v = vec![0xAAu8, 0xBB, 0xCC];
        let a = PacketBuffer::from(v.clone());
        assert_eq!(a.as_slice(), v.as_slice());
        let b = PacketBuffer::from(v.as_slice());
        assert_eq!(b.as_slice(), v.as_slice());
        assert_eq!(a.len(), 3);

        let via_ref: &[u8] = a.as_ref();
        assert_eq!(via_ref, v.as_slice());
    }

    #[test]
    fn roundtrip_all_widths() {
        let mut mem = MemoryView::default();
        mem.store(STACK_BASE - 8, MemSize::Dw, 0x0102_0304_0506_0708).unwrap();
        assert_eq!(mem.load(STACK_BASE - 8, MemSize::Dw).unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(mem.load(STACK_BASE - 8, MemSize::W).unwrap(), 0x0506_0708);
        assert_eq!(mem.load(STACK_BASE - 8, MemSize::H).unwrap(), 0x0708);
        assert_eq!(mem.load(STACK_BASE - 8, MemSize::B).unwrap(), 0x08);
    }

    #[test]
    fn call_frames_match_stack_region() {
        assert_eq!(STACK_REGION_LOW, STACK_BASE - 512 * 9);
        assert_eq!(crate::MAX_CALL_FRAMES, 8);
    }

    #[test]
    fn low_matches_size() {
        assert_eq!(usize::try_from(STACK_BASE - StackMemory::LOW).unwrap(), STACK_SIZE);
        assert_eq!(i64::try_from(STACK_SIZE).unwrap(), StackMemory::LEN);
    }

    #[test]
    fn rejects_oob() {
        let mem = MemoryView::default();
        assert_matches!(mem.load(STACK_BASE, MemSize::B), Err(MemError::StackOverflow { .. }));
        assert_matches!(mem.load(STACK_BASE - 4, MemSize::Dw), Err(MemError::StackOverflow { .. }));
        assert_matches!(mem.load(0, MemSize::W), Err(MemError::OutOfBounds { .. }));
    }

    #[test]
    fn rejects_uninitialized_read() {
        let mem = MemoryView::default();
        assert_matches!(
            mem.load(STACK_BASE - 8, MemSize::Dw),
            Err(MemError::UninitializedRead { .. })
        );
    }

    #[test]
    fn store_marks_only_written_bytes() {
        let mut mem = MemoryView::default();
        mem.store(STACK_BASE - 8, MemSize::B, 0xAB).unwrap();
        assert_eq!(mem.load(STACK_BASE - 8, MemSize::B).unwrap(), 0xAB);
        assert_matches!(
            mem.load(STACK_BASE - 7, MemSize::B),
            Err(MemError::UninitializedRead { .. })
        );
        // A wide load over a half-written range still faults.
        assert_matches!(
            mem.load(STACK_BASE - 8, MemSize::Dw),
            Err(MemError::UninitializedRead { .. })
        );
    }

    #[test]
    fn rejects_misaligned() {
        let mut mem = MemoryView::default();
        assert_matches!(mem.store(STACK_BASE - 7, MemSize::W, 1), Err(MemError::Misaligned { .. }));
        assert_matches!(mem.load(STACK_BASE - 12, MemSize::Dw), Err(MemError::Misaligned { .. }));
        // Single-byte accesses are always aligned; disabling the check
        // admits the rest.
        mem.store(STACK_BASE - 8, MemSize::B, 1).unwrap();
        mem.set_align_checks(false);
        mem.store(STACK_BASE - 7, MemSize::W, 1).unwrap();
        assert_eq!(mem.load(STACK_BASE - 7, MemSize::W).unwrap(), 1);
    }

    #[test]
    fn packet_load_and_bounds() {
        let mut mem = MemoryView::default();
        assert_matches!(mem.load(PACKET_BASE, MemSize::B), Err(MemError::NoPacket));
        mem.set_packet(PacketBuffer::new(vec![0xAA, 0xBB, 0xCC, 0xDD]));
        assert_eq!(mem.packet_len(), Some(4));
        assert_eq!(mem.load(PACKET_BASE, MemSize::B).unwrap(), 0xAA);
        assert_eq!(mem.load(PACKET_BASE, MemSize::H).unwrap(), 0xBBAA);
        assert_eq!(mem.load(PACKET_BASE, MemSize::W).unwrap(), 0xDDCC_BBAA);
        assert_matches!(mem.load(PACKET_BASE + 1, MemSize::Dw), Err(MemError::OutOfBounds { .. }));
        // Packet memory is read-only.
        assert_matches!(mem.store(PACKET_BASE, MemSize::B, 0), Err(MemError::OutOfBounds { .. }));
        // `set_packet` also stages the `xdp_md` context.
        assert_eq!(mem.load(XDP_MD_BASE, MemSize::W).unwrap(), PACKET_BASE);
        assert_eq!(mem.load(XDP_MD_BASE + 4, MemSize::W).unwrap(), PACKET_BASE + 4);
        mem.clear_packet();
        assert_eq!(mem.packet_len(), None);
        assert_matches!(mem.load(PACKET_BASE, MemSize::B), Err(MemError::NoPacket));
        // Context zeroes with the packet.
        assert_eq!(mem.load(XDP_MD_BASE, MemSize::W).unwrap(), 0);
    }

    #[test]
    fn rodata_load_and_bounds() {
        let mut mem = MemoryView::default();
        assert_eq!(mem.rodata_len(), 0);
        // Nothing staged: data-shaped reads are out-of-bounds (not `NoPacket`).
        assert_matches!(mem.load(RODATA_BASE, MemSize::B), Err(MemError::OutOfBounds { .. }));
        assert_eq!(MemoryView::classify(RODATA_BASE), MemRegion::Rodata);
        mem.set_rodata(vec![0x0A, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00]);
        assert_eq!(mem.rodata_len(), 8);
        assert_eq!(mem.load(RODATA_BASE, MemSize::W).unwrap(), 10);
        assert_eq!(mem.load(RODATA_BASE + 4, MemSize::W).unwrap(), 20);
        // Bounds before alignment: straddling read faults OOB, not misaligned.
        assert_matches!(mem.load(RODATA_BASE + 6, MemSize::W), Err(MemError::OutOfBounds { .. }));
        // In-range but unaligned.
        assert_matches!(mem.load(RODATA_BASE + 1, MemSize::W), Err(MemError::Misaligned { .. }));
        // Read-only data: stores fault like packet stores.
        assert_matches!(mem.store(RODATA_BASE, MemSize::W, 0), Err(MemError::OutOfBounds { .. }));
        // Bulk path serves staged bytes too.
        assert_eq!(mem.load_bytes(RODATA_BASE + 4, 4).unwrap(), vec![0x14, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn writable_data_load_store() {
        let mut mem = MemoryView::default();
        assert_eq!(mem.data_len(), 0);
        // Nothing staged: data-shaped accesses are out-of-bounds.
        assert_matches!(mem.load(DATA_BASE, MemSize::B), Err(MemError::OutOfBounds { .. }));
        assert_eq!(MemoryView::classify(DATA_BASE), MemRegion::Data);
        mem.set_data(vec![0x0A, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00]);
        assert_eq!(mem.data_len(), 8);
        assert_eq!(mem.load(DATA_BASE, MemSize::W).unwrap(), 10);
        // Bounds before alignment: straddling read faults OOB, not misaligned.
        assert_matches!(mem.load(DATA_BASE + 6, MemSize::W), Err(MemError::OutOfBounds { .. }));
        // In-range but unaligned.
        assert_matches!(mem.load(DATA_BASE + 1, MemSize::W), Err(MemError::Misaligned { .. }));
        // Writable data: in-bounds stores round-trip.
        mem.store(DATA_BASE, MemSize::W, 42).unwrap();
        assert_eq!(mem.load(DATA_BASE, MemSize::W).unwrap(), 42);
        // Store past the bytes faults; the image is unchanged past the write.
        assert_matches!(mem.store(DATA_BASE + 8, MemSize::B, 1), Err(MemError::OutOfBounds { .. }));
        assert_matches!(mem.store(DATA_BASE + 7, MemSize::W, 1), Err(MemError::OutOfBounds { .. }));
        assert_eq!(mem.load(DATA_BASE + 4, MemSize::W).unwrap(), 20);
        // Bulk path serves staged bytes too.
        assert_eq!(mem.load_bytes(DATA_BASE + 4, 4).unwrap(), vec![0x14, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn xdp_md_roundtrip_and_bounds() {
        let mut mem = MemoryView::default();
        // Zeroed before any packet: reads succeed (the struct exists),
        // stores fault (read-only).
        assert_eq!(mem.load(XDP_MD_BASE, MemSize::Dw).unwrap(), 0);
        assert_matches!(mem.store(XDP_MD_BASE, MemSize::W, 1), Err(MemError::OutOfBounds { .. }));
        // `+8` is `data_meta` now (12-byte struct): zeroed pre-packet.
        assert_eq!(mem.load(XDP_MD_BASE + 8, MemSize::W).unwrap(), 0);
        assert_matches!(mem.load(XDP_MD_BASE + 12, MemSize::B), Err(MemError::OutOfBounds { .. }));
        // Straddling the 12-byte struct faults before alignment is checked.
        assert_matches!(mem.load(XDP_MD_BASE + 10, MemSize::W), Err(MemError::OutOfBounds { .. }));
        // Misaligned in-bounds access faults (base is 8-aligned).
        assert_matches!(mem.load(XDP_MD_BASE + 1, MemSize::W), Err(MemError::Misaligned { .. }));
        assert_eq!(MemoryView::classify(XDP_MD_BASE), MemRegion::XdpMd);
        assert_eq!(MemoryView::classify(XDP_MD_BASE + 100), MemRegion::XdpMd);
    }

    #[test]
    fn scratch_roundtrip_and_bounds() {
        let mut mem = MemoryView::default();
        assert_eq!(mem.map_scratch_len(), 0);
        // Empty scratch: every read is out of bounds.
        assert_matches!(mem.load(MAP_SCRATCH_BASE, MemSize::B), Err(MemError::OutOfBounds { .. }));
        mem.set_map_scratch(vec![0x0A, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(mem.map_scratch_len(), 8);
        assert_eq!(mem.load(MAP_SCRATCH_BASE, MemSize::B).unwrap(), 0x0A);
        assert_eq!(mem.load(MAP_SCRATCH_BASE, MemSize::Dw).unwrap(), 0x0A);
        // Past-the-value reads fault; stores work and are readable back.
        assert_matches!(
            mem.load(MAP_SCRATCH_BASE + 8, MemSize::B),
            Err(MemError::OutOfBounds { .. })
        );
        mem.store(MAP_SCRATCH_BASE, MemSize::B, 0xFF).unwrap();
        assert_eq!(mem.load(MAP_SCRATCH_BASE, MemSize::B).unwrap(), 0xFF);
        // Misaligned multi-byte access faults (scratch base is 8-aligned).
        assert_matches!(
            mem.load(MAP_SCRATCH_BASE + 1, MemSize::W),
            Err(MemError::Misaligned { .. })
        );
        // A fresh lookup overwrites the whole scratch.
        mem.set_map_scratch(vec![1, 2]);
        assert_eq!(mem.map_scratch_len(), 2);
        assert_matches!(
            mem.load(MAP_SCRATCH_BASE + 2, MemSize::B),
            Err(MemError::OutOfBounds { .. })
        );
    }

    use proptest::prelude::*;

    /// Any `MemSize`, uniformly.
    fn arb_size() -> impl Strategy<Value = MemSize> {
        prop_oneof![Just(MemSize::B), Just(MemSize::H), Just(MemSize::W), Just(MemSize::Dw),]
    }

    /// Zero-extended low bytes of `value` for `size`, matching `store`/`load`.
    fn trunc(value: i64, size: MemSize) -> i64 {
        let width = usize::from(size.bytes());
        let mut b = [0u8; 8];
        b[..width].copy_from_slice(&value.to_le_bytes()[..width]);
        i64::from_le_bytes(b)
    }

    /// Stack address for a 0-based offset (offsets here are always < 512,
    /// so the conversion is infallible).
    fn at(off: usize) -> i64 {
        StackMemory::LOW + i64::try_from(off).unwrap()
    }

    proptest! {
        /// Aligned in-bounds store→load round-trips the truncated value.
        #[test]
        fn stack_roundtrip(off in 0..512usize, size in arb_size(), value in any::<i64>()) {
            let width = usize::from(size.bytes());
            let aligned = off & !(width - 1);
            prop_assume!(aligned + width <= STACK_SIZE);
            let mut mem = MemoryView::default();
            let addr = at(aligned);
            mem.store(addr, size, value).unwrap();
            prop_assert_eq!(mem.load(addr, size).unwrap(), trunc(value, size));
        }

        /// On a fresh view, every aligned in-bounds load faults with
        /// `UninitializedRead` — never `Ok`, never another variant.
        #[test]
        fn fresh_stack_never_readable(off in 0..512usize, size in arb_size()) {
            let width = usize::from(size.bytes());
            let aligned = off & !(width - 1);
            prop_assume!(aligned + width <= STACK_SIZE);
            let mem = MemoryView::default();
            let addr = at(aligned);
            let is_uninit = matches!(mem.load(addr, size), Err(MemError::UninitializedRead { .. }));
            prop_assert!(is_uninit);
        }

        /// Outside the stack and packet ranges, loads always report
        /// `OutOfBounds` regardless of width (no panic, no success).
        #[test]
        fn unknown_region_always_oob(addr in any::<i64>(), size in arb_size()) {
            prop_assume!(MemoryView::classify(addr) == MemRegion::Unknown);
            let mem = MemoryView::default();
            let is_oob = matches!(mem.load(addr, size), Err(MemError::OutOfBounds { .. }));
            prop_assert!(is_oob);
        }
    }
}
