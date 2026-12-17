//! Abstract state for the verifier: the [`Range`] interval lattice,
//! [`RegType`] register kinds, stack-slot initialization, and the
//! [`VerifierState`] propagated by the worklist.

use std::rc::Rc;
use std::{array, fmt};

use ebpf_vm::maps::MapDesc;

/// An interval abstract value forming a flat lattice:
///
/// ```text
///              Top          ← unknown / anything
///             /   \
///     Interval{lo,hi}      ← bounded concrete range
///             \   /
///             Bottom        ← unreachable / contradictory
/// ```
///
/// `join` computes the least upper bound (union); `meet` computes the
/// greatest lower bound (intersection). Arithmetic operations are
/// sound: the result always *contains* every value achievable by
/// applying the operation to any two concrete values in the inputs.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Range {
    /// Unreachable or contradictory — the register holds no value.
    Bottom,
    /// Every value in `[lo, hi]` (inclusive). `lo <= hi` by construction.
    Interval {
        /// Lower bound (inclusive).
        lo: i64,
        /// Upper bound (inclusive).
        hi: i64,
    },
    /// Anything — no useful bound.
    Top,
}

impl Range {
    /// A single concrete value.
    #[must_use]
    pub const fn exact(v: i64) -> Self {
        Self::Interval { lo: v, hi: v }
    }

    /// Least upper bound: the smallest range containing both inputs.
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bottom, r) | (r, Self::Bottom) => r,
            (Self::Top, _) | (_, Self::Top) => Self::Top,
            (Self::Interval { lo: l1, hi: h1 }, Self::Interval { lo: l2, hi: h2 }) => {
                Self::Interval { lo: l1.min(l2), hi: h1.max(h2) }
            }
        }
    }

    /// Greatest lower bound: the largest range contained in both inputs.
    /// Returns `Bottom` when the intervals don't overlap (that branch
    /// is provably dead).
    #[must_use]
    pub fn meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bottom, _) | (_, Self::Bottom) => Self::Bottom,
            (Self::Top, r) | (r, Self::Top) => r,
            (Self::Interval { lo: l1, hi: h1 }, Self::Interval { lo: l2, hi: h2 }) => {
                let lo = l1.max(l2);
                let hi = h1.min(h2);
                if lo <= hi { Self::Interval { lo, hi } } else { Self::Bottom }
            }
        }
    }

    /// Widen `self` toward `other`: expand the interval to cover both,
    /// jumping to the extreme when the new bound moves outward.
    /// Used at loop headers after the iteration threshold to force
    /// convergence (each widening step strictly grows toward `Top`,
    /// which has finite height).
    #[must_use]
    pub const fn widen(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bottom, r) | (r, Self::Bottom) => r,
            (Self::Top, _) | (_, Self::Top) => Self::Top,
            (Self::Interval { lo: l1, hi: h1 }, Self::Interval { lo: l2, hi: h2 }) => {
                // lo: if l2 < l1 → MIN (widened outward); else l1 (l2 >= l1, so min = l1).
                let lo = if l2 < l1 { i64::MIN } else { l1 };
                // hi: if h2 > h1 → MAX (widened outward); else h1 (h2 <= h1, so max = h1).
                let hi = if h2 > h1 { i64::MAX } else { h1 };
                if lo == i64::MIN && hi == i64::MAX { Self::Top } else { Self::Interval { lo, hi } }
            }
        }
    }

    /// Clamp to 32-bit range (for ALU32 zero-extension).
    ///
    /// Exact singletons compute directly; already-32-bit intervals
    /// are the identity (no wrap possible below 2**32); spans at or
    /// above 2**32 cover every low word, so the image is exactly the
    /// full u32 range. Everything else widens to `Top`: the u64 image
    /// of a negative span wraps the sign boundary, and endpoint
    /// masking under-approximates there.
    #[must_use]
    pub const fn trunc32(self) -> Self {
        match self {
            Self::Bottom | Self::Top => self,
            Self::Interval { lo, hi } if lo == hi => {
                Self::exact((lo.cast_unsigned() & 0xFFFF_FFFF).cast_signed())
            }
            Self::Interval { lo, hi } if 0 <= lo && hi <= 0xFFFF_FFFF => Self::Interval { lo, hi },
            Self::Interval { lo, hi } => {
                // A span at or above 2**32 covers every low word, so
                // the image is exactly the full u32 range (overflow
                // means the span exceeds `i64`, hence 2**32).
                let huge = match hi.checked_sub(lo) {
                    Some(span) => span >= 0x1_0000_0000,
                    None => true,
                };
                if huge { Self::Interval { lo: 0, hi: 0xFFFF_FFFF } } else { Self::Top }
            }
        }
    }

    /// Arithmetic right shift.
    ///
    /// Conservatively `Top`, same rationale as [`Shr`](std::ops::Shr).
    /// (There is no std trait for arithmetic shift, so this stays inherent.)
    #[must_use]
    pub const fn sar(self, shift: Self) -> Self {
        match (self, shift) {
            (Self::Bottom, _) | (_, Self::Bottom) => Self::Bottom,
            _ => Self::Top,
        }
    }
}

/// Sound over-approximations of the integer operators on abstract ranges.
/// `a + b` contains every value achievable by adding concrete members,
/// and likewise for the rest. See [`Range`] for the lattice.
impl std::ops::Add for Range {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bottom, _) | (_, Self::Bottom) => Self::Bottom,
            (Self::Top, _) | (_, Self::Top) => Self::Top,
            (Self::Interval { lo: l1, hi: h1 }, Self::Interval { lo: l2, hi: h2 }) => {
                match (l1.checked_add(l2), h1.checked_add(h2)) {
                    (Some(lo), Some(hi)) => Self::Interval { lo, hi },
                    _ => Self::Top,
                }
            }
        }
    }
}

impl std::ops::Sub for Range {
    type Output = Self;

    /// Sound interval subtraction: `[l1, h1] - [l2, h2] = [l1 - h2, h1 - l2]`.
    /// Overflow degrades to `Top`, matching [`Add`](std::ops::Add).
    fn sub(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bottom, _) | (_, Self::Bottom) => Self::Bottom,
            (Self::Top, _) | (_, Self::Top) => Self::Top,
            (Self::Interval { lo: l1, hi: h1 }, Self::Interval { lo: l2, hi: h2 }) => {
                match (l1.checked_sub(h2), h1.checked_sub(l2)) {
                    (Some(lo), Some(hi)) => Self::Interval { lo, hi },
                    _ => Self::Top,
                }
            }
        }
    }
}

impl std::ops::Mul for Range {
    type Output = Self;

    /// Sound interval multiplication: the image of a product of
    /// intervals under multiplication is an interval, so the four
    /// corner products suffice. Overflow degrades to `Top`, matching
    /// [`Add`](std::ops::Add).
    fn mul(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bottom, _) | (_, Self::Bottom) => Self::Bottom,
            (Self::Top, _) | (_, Self::Top) => Self::Top,
            (Self::Interval { lo: l1, hi: h1 }, Self::Interval { lo: l2, hi: h2 }) => {
                let corners = [
                    l1.checked_mul(l2),
                    l1.checked_mul(h2),
                    h1.checked_mul(l2),
                    h1.checked_mul(h2),
                ];
                match corners {
                    [Some(a), Some(b), Some(c), Some(d)] => {
                        Self::Interval { lo: a.min(b).min(c).min(d), hi: a.max(b).max(c).max(d) }
                    }
                    _ => Self::Top,
                }
            }
        }
    }
}

impl std::ops::BitAnd for Range {
    type Output = Self;

    /// Widened to `Top`, except exact singletons which compute
    /// directly: endpoint-wise `min`/`max` under-approximates because
    /// middle values wrap past the endpoints
    /// (`999 & 7 == 7` exceeds `[0 & 7, 1000 & 7]`), and the same
    /// holds for `Or` by duality.
    fn bitand(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bottom, _) | (_, Self::Bottom) => Self::Bottom,
            (Self::Interval { lo: l1, hi: h1 }, Self::Interval { lo: l2, hi: h2 })
                if l1 == h1 && l2 == h2 =>
            {
                Self::exact(l1 & l2)
            }
            _ => Self::Top,
        }
    }
}

impl std::ops::BitOr for Range {
    type Output = Self;

    /// Widened to `Top`, except exact singletons which compute
    /// directly: `Or` of overlapping intervals is not interval-shaped.
    fn bitor(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bottom, _) | (_, Self::Bottom) => Self::Bottom,
            (Self::Interval { lo: l1, hi: h1 }, Self::Interval { lo: l2, hi: h2 })
                if l1 == h1 && l2 == h2 =>
            {
                Self::exact(l1 | l2)
            }
            _ => Self::Top,
        }
    }
}

impl std::ops::BitXor for Range {
    type Output = Self;

    /// Widened to `Top`: XOR of overlapping intervals is not interval-shaped.
    fn bitxor(self, other: Self) -> Self {
        match (self, other) {
            (Self::Bottom, _) | (_, Self::Bottom) => Self::Bottom,
            _ => Self::Top,
        }
    }
}

impl std::ops::Shl for Range {
    type Output = Self;

    /// Sound; returns `Top` for unknown or out-of-range shift amounts.
    fn shl(self, shift: Self) -> Self {
        match (self, shift) {
            (Self::Bottom, _) | (_, Self::Bottom) => Self::Bottom,
            (Self::Interval { lo, hi }, Self::Interval { lo: s, hi: sh })
                if lo >= 0 && hi >= 0 && s >= 0 && sh <= 63 =>
            {
                let (Some(s), Some(sh)) = (u32::try_from(s).ok(), u32::try_from(sh).ok()) else {
                    return Self::Top;
                };

                let lo = lo.checked_shl(s).unwrap_or(i64::MAX);
                let hi = hi.checked_shl(sh).unwrap_or(i64::MAX);
                if lo <= hi { Self::Interval { lo, hi } } else { Self::Top }
            }
            _ => Self::Top,
        }
    }
}

impl std::ops::Shr for Range {
    type Output = Self;

    /// When the shift is a known constant in `[0, 64)`, compute the
    /// precise interval (unsigned shift). Otherwise conservatively `Top`.
    fn shr(self, shift: Self) -> Self {
        match (self, shift) {
            (Self::Bottom, _) | (_, Self::Bottom) => Self::Bottom,
            (Self::Interval { lo, hi }, Self::Interval { lo: s_lo, hi: s_hi })
                if s_lo == s_hi && (0..64).contains(&s_lo) =>
            {
                #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
                let s = s_lo as u32;
                let lo = lo.cast_unsigned().wrapping_shr(s);
                let hi = hi.cast_unsigned().wrapping_shr(s);
                Self::Interval { lo: lo.cast_signed(), hi: hi.cast_signed() }
            }
            _ => Self::Top,
        }
    }
}

impl fmt::Debug for Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bottom => write!(f, "⊥"),
            Self::Top => write!(f, "⊤"),
            Self::Interval { lo, hi } if lo == hi => write!(f, "{lo}"),
            Self::Interval { lo, hi } => write!(f, "[{lo}, {hi}]"),
        }
    }
}

impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// What a register currently holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegType {
    /// Never written — using it is an error.
    NotInit,
    /// An arithmetic value within a known range.
    Scalar(Range),
    /// A stack pointer: r10 + offset (the frame pointer is always this).
    StackPtr {
        /// Constant byte offset from r10.
        offset: i32,
    },
    /// A pointer to a map value, from `bpf_map_lookup_elem`.
    ///
    /// Non-null by construction: the only way to obtain it is a successful
    /// null check on a [`RegType::MaybeMapPtr`]. Carries the map fd so
    /// accesses are checked against `value_size`, plus the proven byte
    /// offset into the value (`exact(0)` at lookup, shifted by
    /// pointer arithmetic).
    MapPtr {
        /// File descriptor of the map the pointer belongs to.
        fd: i64,
        /// Proven byte offset into the map value.
        offset: Range,
    },
    /// A possibly-null pointer to a map value, from `bpf_map_lookup_elem`.
    ///
    /// A miss returns `0` at runtime, so this state can never back a
    /// load/store directly: an immediate `== 0` / `!= 0` check refines it
    /// to a scalar zero or a [`RegType::MapPtr`].
    MaybeMapPtr {
        /// File descriptor of the map the pointer belongs to.
        fd: i64,
    },
    /// Pointer to the staged `xdp_md` context.
    ///
    /// The entry type of `r1` for XDP programs. Loads at `+0` yield the
    /// packet base ([`RegType::PacketPtr`] at offset 0); loads at `+4`
    /// yield the packet end as an exact scalar (when `packet_len` is
    /// known). Never produced by arithmetic — any ALU move degrades to
    /// `Scalar(Top)`, like map pointers.
    XdpMdPtr,
    /// Pointer into the packet at `PACKET_BASE + offset`.
    ///
    /// `offset` is range-tracked so bound checks (`offset < data_end`)
    /// narrow it via branch refinement. Pointer arithmetic (`mov`,
    /// `add`/`sub` by constant) preserves packet-ness by shifting the
    /// range; anything else degrades to `Scalar(Top)`.
    PacketPtr {
        /// Byte offset from the packet start.
        offset: Range,
    },
    /// Pointer into staged read-only data at `RODATA_BASE + offset`.
    ///
    /// Same range discipline as [`RegType::PacketPtr`], but the bound is
    /// the staged length (absolute — no `data_end` register exists, so no
    /// edge refinement applies). Pointer arithmetic (`mov`, `add`/`sub`
    /// by constant) preserves data-ness by shifting the range; anything
    /// else degrades to `Scalar(Top)`.
    DataPtr {
        /// Byte offset from the staged data start.
        offset: Range,
    },
    /// Pointer into staged writable data at `DATA_BASE + offset`.
    ///
    /// Same discipline as [`RegType::DataPtr`], bound by the writable
    /// length instead. The two regions share offset zero, so one type
    /// cannot serve both — stores accept through this variant and
    /// reject through [`RegType::DataPtr`].
    MutDataPtr {
        /// Byte offset from the staged writable start.
        offset: Range,
    },
    /// Pointer into the XDP metadata window below the packet.
    ///
    /// Window-relative offset: absolute address is `PACKET_BASE - 256 +
    /// offset`, valid while `offset >= 256 - meta_len` (top-anchored, so
    /// `data_meta` moves with adjusts). Same writable-region discipline
    /// as [`RegType::MutDataPtr`]: loads span-check, stores accept.
    MetaPtr {
        /// Byte offset from the metadata window base.
        offset: Range,
    },
    /// Pointer into a read-only direct map-value snapshot.
    ///
    /// Absolute address is `MAP_VALUE_BASE + fd * MAP_VALUE_STRIDE +
    /// offset`; `offset` is bounded by the descriptor's `value_size`.
    /// Loads fit one value; stores are rejected so helper map state
    /// stays authoritative. Same range discipline as [`RegType::MapPtr`].
    MapValuePtr {
        /// Map fd owning the staged snapshot.
        fd: i32,
        /// Byte offset from the staged value start.
        offset: Range,
    },
    /// Pointer into a read-only typed kernel-global snapshot.
    ///
    /// Absolute address is `TYPED_GLOBAL_BASE + btf_id *
    /// TYPED_GLOBAL_STRIDE + offset`; loads are bounded by the staged
    /// value size and BTF member geometry.
    TypedGlobalPtr {
        /// Target BTF id of the staged variable.
        btf_id: u32,
        /// Byte offset from the staged value start.
        offset: Range,
    },
}

impl RegType {
    /// Merge two abstract register types.
    #[must_use]
    pub fn join(a: &Self, b: &Self) -> Self {
        match (a, b) {
            (Self::NotInit, _) | (_, Self::NotInit) => Self::NotInit,
            (Self::Scalar(r1), Self::Scalar(r2)) => Self::Scalar(r1.join(*r2)),
            (Self::StackPtr { offset: o1 }, Self::StackPtr { offset: o2 }) => {
                if *o1 == *o2 {
                    Self::StackPtr { offset: *o1 }
                } else {
                    Self::Scalar(Range::Top)
                }
            }
            (Self::MapPtr { fd: f1, offset: o1 }, Self::MapPtr { fd: f2, offset: o2 }) => {
                if *f1 == *f2 {
                    Self::MapPtr { fd: *f1, offset: o1.join(*o2) }
                } else {
                    Self::Scalar(Range::Top)
                }
            }
            (
                Self::MaybeMapPtr { fd: f1 } | Self::MapPtr { fd: f1, .. },
                Self::MaybeMapPtr { fd: f2 },
            )
            | (Self::MaybeMapPtr { fd: f2 }, Self::MapPtr { fd: f1, .. }) => {
                if *f1 == *f2 {
                    Self::MaybeMapPtr { fd: *f1 }
                } else {
                    Self::Scalar(Range::Top)
                }
            }
            (Self::XdpMdPtr, Self::XdpMdPtr) => Self::XdpMdPtr,
            (Self::PacketPtr { offset: o1 }, Self::PacketPtr { offset: o2 }) => {
                Self::PacketPtr { offset: o1.join(*o2) }
            }
            (Self::DataPtr { offset: o1 }, Self::DataPtr { offset: o2 }) => {
                Self::DataPtr { offset: o1.join(*o2) }
            }
            (Self::MutDataPtr { offset: o1 }, Self::MutDataPtr { offset: o2 }) => {
                Self::MutDataPtr { offset: o1.join(*o2) }
            }
            (Self::MetaPtr { offset: o1 }, Self::MetaPtr { offset: o2 }) => {
                Self::MetaPtr { offset: o1.join(*o2) }
            }
            (
                Self::MapValuePtr { fd: f1, offset: o1 },
                Self::MapValuePtr { fd: f2, offset: o2 },
            ) if f1 == f2 => Self::MapValuePtr { fd: *f1, offset: o1.join(*o2) },
            (
                Self::TypedGlobalPtr { btf_id: i1, offset: o1 },
                Self::TypedGlobalPtr { btf_id: i2, offset: o2 },
            ) if i1 == i2 => Self::TypedGlobalPtr { btf_id: *i1, offset: o1.join(*o2) },
            _ => Self::Scalar(Range::Top),
        }
    }

    /// Join `other` into `self` in place. Returns true if `self` changed.
    ///
    /// Avoids allocating a fresh state on the hot merge path; the
    /// boolean carries the fixed-point signal without a second compare.
    #[must_use]
    pub fn join_assign(&mut self, other: &Self) -> bool {
        let joined = Self::join(self, other);
        if *self == joined {
            false
        } else {
            *self = joined;
            true
        }
    }
}

impl fmt::Display for RegType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInit => f.write_str("⊥"),
            Self::Scalar(r) => write!(f, "s:{r}"),
            Self::StackPtr { offset } => write!(f, "sp+{offset}"),
            Self::MapPtr { fd, .. } => write!(f, "mp({fd})"),
            Self::MaybeMapPtr { fd } => write!(f, "?mp({fd})"),
            Self::XdpMdPtr => f.write_str("xdp_md"),
            Self::PacketPtr { offset } => write!(f, "pkt+{offset}"),
            Self::DataPtr { offset } => write!(f, "dat+{offset}"),
            Self::MutDataPtr { offset } => write!(f, "mdat+{offset}"),
            Self::MetaPtr { offset } => write!(f, "meta+{offset}"),
            Self::MapValuePtr { fd, offset } => write!(f, "mv({fd})+{offset}"),
            Self::TypedGlobalPtr { btf_id, offset } => write!(f, "tg({btf_id})+{offset}"),
        }
    }
}

/// A single 8-byte stack slot's abstract value.
///
/// Initialization is tracked per byte in [`VerifierState::stack_init`],
/// not per slot.
pub type StackSlot = RegType;

/// Number of 8-byte stack slots (512 / 8 = 64).
pub const STACK_SLOTS: usize = 64;

/// Stack size in bytes.
///
/// Pinned equal to `STACK_SLOTS * 8` by `stack_bytes_matches_slots`.
/// The `usize` type keeps array lengths cast-free; [`STACK_BYTES_I32`]
/// is the signed twin for offset arithmetic.
pub const STACK_BYTES: usize = 512;

/// Stack size as `i32` for r10-relative offset arithmetic.
///
/// Same value as [`STACK_BYTES`], pinned by the same test. Prefer this
/// over `i32::try_from(STACK_BYTES)` at runtime: the range is known at
/// compile time, so a named const beats a fallible conversion.
pub const STACK_BYTES_I32: i32 = 512;

/// Abstract machine state at a single program counter.
///
/// `stack_init` is a `[u64; 8]` bitset (one bit per stack byte) — 8×
/// smaller than the old `[bool; 512]` and joinable with 8 word-ANDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierState {
    /// Register file: r0–r10.
    pub regs: [RegType; 11],
    /// Per-byte initialization bitset. Word `i` covers bytes
    /// `i*64 .. i*64+64`. A set bit means the byte has been written
    /// and is safe to read. Mirrors the VM's own `[u64; 8]` bitmap.
    pub stack_init: [u64; 8],
    /// fd-indexed map table (index 0 always `None`). Immutable,
    /// reference-counted configuration: set once from
    /// [`VerifyConfig`](crate::verify::VerifyConfig), shared
    /// across every worklist state — merges keep entries both sides agree
    /// on. `Rc` makes the per-block state clone a refcount bump instead of
    /// a deep descriptor copy.
    pub maps: Rc<[Option<MapDesc>]>,
    /// Concrete packet length for bound checks (`None` = no packet
    /// context: packet-base and context loads reject). Immutable
    /// configuration, shared across every worklist state like `maps`
    /// (Copy, so no `Rc` needed — joins keep it when both sides agree).
    pub packet_len: Option<usize>,
    /// Staged read-only data length for bound checks (`None` = nothing
    /// staged: data loads reject). Immutable configuration, shared like
    /// `packet_len` (joins keep it when both sides agree).
    pub data_len: Option<usize>,
    /// Staged writable data length for bound checks (`None` = nothing
    /// staged: writable loads and stores reject). Same discipline as
    /// `data_len`.
    pub writable_data_len: Option<usize>,
    /// Valid byte length of each fd's staged direct map-value snapshot
    /// (`0` when absent). Immutable configuration: joins keep it when
    /// both sides agree and clear it on disagreement.
    pub map_value_lens: Vec<usize>,
    /// Valid lengths of read-only typed kernel-global snapshots.
    pub typed_global_lens: Vec<(u32, usize)>,
    /// BTF layouts of typed kernel globals, keyed by BTF id.
    pub typed_global_layouts: Vec<(u32, DataLayout)>,
    /// Valid XDP metadata bytes for bound checks (`None` = no packet
    /// context: metadata loads and `adjust_meta` reject). Joins keep it
    /// when both sides agree, like `packet_len`.
    pub meta_len: Option<usize>,
    /// BTF layouts of typed globals in the concatenated read-only image.
    /// Immutable configuration: joins keep them when both sides agree.
    pub rodata_layouts: Vec<DataLayout>,
    /// BTF layouts of typed globals in the concatenated writable image.
    pub writable_data_layouts: Vec<DataLayout>,
}

/// One typed global's offset in a concatenated staged data image and
/// its BTF byte geometry. The offset is relative to the region base,
/// exactly like [`RegType::DataPtr`] offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataLayout {
    /// Byte offset of the typed global from the staged region base.
    pub offset: usize,
    /// Byte geometry of the global's value type.
    pub layout: ebpf_isa::BtfValueLayout,
}

impl VerifierState {
    /// Initial state at function entry: everything unknown except r10.
    #[must_use]
    pub fn initial() -> Self {
        Self::initial_with_maps(Vec::new())
    }

    /// Initial state with an fd-indexed map table installed.
    #[must_use]
    pub fn initial_with_maps(maps: Vec<Option<MapDesc>>) -> Self {
        let mut regs = array::from_fn(|_| RegType::NotInit);
        regs[10] = RegType::StackPtr { offset: 0 };
        Self {
            regs,
            stack_init: [0u64; 8],
            maps: maps.into(),
            packet_len: None,
            data_len: None,
            writable_data_len: None,
            map_value_lens: Vec::new(),
            typed_global_lens: Vec::new(),
            typed_global_layouts: Vec::new(),
            meta_len: None,
            rodata_layouts: Vec::new(),
            writable_data_layouts: Vec::new(),
        }
    }

    /// XDP entry state: `r1` is the `xdp_md` context pointer, `r10` the
    /// frame pointer, `packet_len` the concrete packet length (`None`
    /// rejects packet accesses — strict by design).
    #[must_use]
    pub fn initial_xdp(packet_len: Option<usize>, maps: Vec<Option<MapDesc>>) -> Self {
        let mut regs = array::from_fn(|_| RegType::NotInit);
        regs[1] = RegType::XdpMdPtr;
        regs[10] = RegType::StackPtr { offset: 0 };
        Self {
            regs,
            stack_init: [0u64; 8],
            maps: maps.into(),
            packet_len,
            data_len: None,
            writable_data_len: None,
            map_value_lens: Vec::new(),
            typed_global_lens: Vec::new(),
            typed_global_layouts: Vec::new(),
            meta_len: packet_len.map(|_| 0),
            rodata_layouts: Vec::new(),
            writable_data_layouts: Vec::new(),
        }
    }

    /// Set one byte in the `stack_init` bitset.
    #[inline]
    pub const fn mark_stack_byte(&mut self, byte: usize) {
        self.stack_init[byte >> 6] |= 1u64 << (byte & 63);
    }

    /// Fill a range of bytes in the `stack_init` bitset.
    pub fn mark_stack_range(&mut self, lo: usize, hi: usize) {
        for byte in lo..=hi {
            self.mark_stack_byte(byte);
        }
    }

    /// Whether every byte in `lo..=hi` is initialized.
    #[must_use]
    pub fn stack_range_init(&self, lo: usize, hi: usize) -> bool {
        (lo..=hi).all(|byte| self.stack_init[byte >> 6] & (1u64 << (byte & 63)) != 0)
    }

    /// Zero the entire `stack_init` bitset
    pub const fn clear_stack_init(&mut self) {
        self.stack_init = [0u64; 8];
    }

    /// Merge two fd tables: keep entries both sides agree on.
    ///
    /// Fast paths first: identical tables (the common case — the table is
    /// immutable configuration, so most merges reunite the same `Rc`) and
    /// double-empty tables share without allocating or comparing.
    fn join_maps(a: &Rc<[Option<MapDesc>]>, b: &Rc<[Option<MapDesc>]>) -> Rc<[Option<MapDesc>]> {
        if Rc::ptr_eq(a, b) || (a.is_empty() && b.is_empty()) {
            return a.clone();
        }

        let len = a.len().max(b.len());
        (0..len)
            .map(|i| match (a.get(i).and_then(Option::as_ref), b.get(i).and_then(Option::as_ref)) {
                (Some(x), Some(y)) if x == y => Some(x.clone()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .into()
    }

    /// Adopt a merged table, reporting whether it changed.
    ///
    /// Pointer equality short-circuits the deep compare: `join_maps`
    /// returns a shared `Rc` whenever nothing changed.
    fn adopt_maps(&mut self, maps: Rc<[Option<MapDesc>]>) -> bool {
        if Rc::ptr_eq(&maps, &self.maps) || maps == self.maps {
            false
        } else {
            self.maps = maps;
            true
        }
    }

    /// Join two states at a CFG merge point.
    #[must_use]
    pub fn join(a: &Self, b: &Self) -> Self {
        let regs = array::from_fn(|i| RegType::join(&a.regs[i], &b.regs[i]));
        let stack_init = array::from_fn(|i| a.stack_init[i] & b.stack_init[i]);
        let maps = Self::join_maps(&a.maps, &b.maps);
        let packet_len = if a.packet_len == b.packet_len { a.packet_len } else { None };
        let data_len = if a.data_len == b.data_len { a.data_len } else { None };
        let writable_data_len =
            if a.writable_data_len == b.writable_data_len { a.writable_data_len } else { None };
        let map_value_lens = if a.map_value_lens == b.map_value_lens {
            a.map_value_lens.clone()
        } else {
            Vec::new()
        };
        let typed_global_lens = if a.typed_global_lens == b.typed_global_lens {
            a.typed_global_lens.clone()
        } else {
            Vec::new()
        };
        let typed_global_layouts = if a.typed_global_layouts == b.typed_global_layouts {
            a.typed_global_layouts.clone()
        } else {
            Vec::new()
        };

        let meta_len = if a.meta_len == b.meta_len { a.meta_len } else { None };
        let rodata_layouts = if a.rodata_layouts == b.rodata_layouts {
            a.rodata_layouts.clone()
        } else {
            Vec::new()
        };
        let writable_data_layouts = if a.writable_data_layouts == b.writable_data_layouts {
            a.writable_data_layouts.clone()
        } else {
            Vec::new()
        };
        Self {
            regs,
            stack_init,
            maps,
            packet_len,
            data_len,
            writable_data_len,
            map_value_lens,
            typed_global_lens,
            typed_global_layouts,
            meta_len,
            rodata_layouts,
            writable_data_layouts,
        }
    }

    /// Widen two states at a loop header: widen each scalar register,
    /// join everything else. `stack_init` uses intersection (a byte must
    /// be initialized on *every* path to stay marked).
    #[must_use]
    pub fn widen(old: &Self, new: &Self) -> Self {
        let regs = array::from_fn(|i| match (&old.regs[i], &new.regs[i]) {
            (RegType::Scalar(r1), RegType::Scalar(r2)) => RegType::Scalar(r1.widen(*r2)),
            (RegType::PacketPtr { offset: o1 }, RegType::PacketPtr { offset: o2 }) => {
                RegType::PacketPtr { offset: o1.widen(*o2) }
            }
            (RegType::DataPtr { offset: o1 }, RegType::DataPtr { offset: o2 }) => {
                RegType::DataPtr { offset: o1.widen(*o2) }
            }
            (RegType::MapPtr { fd: f1, offset: o1 }, RegType::MapPtr { fd: f2, offset: o2 })
                if f1 == f2 =>
            {
                RegType::MapPtr { fd: *f1, offset: o1.widen(*o2) }
            }
            (RegType::MutDataPtr { offset: o1 }, RegType::MutDataPtr { offset: o2 }) => {
                RegType::MutDataPtr { offset: o1.widen(*o2) }
            }
            (RegType::MetaPtr { offset: o1 }, RegType::MetaPtr { offset: o2 }) => {
                RegType::MetaPtr { offset: o1.widen(*o2) }
            }
            (
                RegType::MapValuePtr { fd: f1, offset: o1 },
                RegType::MapValuePtr { fd: f2, offset: o2 },
            ) if f1 == f2 => RegType::MapValuePtr { fd: *f1, offset: o1.widen(*o2) },
            (
                RegType::TypedGlobalPtr { btf_id: i1, offset: o1 },
                RegType::TypedGlobalPtr { btf_id: i2, offset: o2 },
            ) if i1 == i2 => RegType::TypedGlobalPtr { btf_id: *i1, offset: o1.widen(*o2) },
            _ => RegType::join(&old.regs[i], &new.regs[i]),
        });

        let stack_init = array::from_fn(|i| old.stack_init[i] & new.stack_init[i]);
        let maps = Self::join_maps(&old.maps, &new.maps);
        let packet_len = if old.packet_len == new.packet_len { old.packet_len } else { None };
        let data_len = if old.data_len == new.data_len { old.data_len } else { None };
        let writable_data_len = if old.writable_data_len == new.writable_data_len {
            old.writable_data_len
        } else {
            None
        };
        let map_value_lens = if old.map_value_lens == new.map_value_lens {
            old.map_value_lens.clone()
        } else {
            Vec::new()
        };
        let typed_global_lens = if old.typed_global_lens == new.typed_global_lens {
            old.typed_global_lens.clone()
        } else {
            Vec::new()
        };
        let typed_global_layouts = if old.typed_global_layouts == new.typed_global_layouts {
            old.typed_global_layouts.clone()
        } else {
            Vec::new()
        };

        let meta_len = if old.meta_len == new.meta_len { old.meta_len } else { None };
        let rodata_layouts = if old.rodata_layouts == new.rodata_layouts {
            old.rodata_layouts.clone()
        } else {
            Vec::new()
        };
        let writable_data_layouts = if old.writable_data_layouts == new.writable_data_layouts {
            old.writable_data_layouts.clone()
        } else {
            Vec::new()
        };
        Self {
            regs,
            stack_init,
            maps,
            packet_len,
            data_len,
            writable_data_len,
            map_value_lens,
            typed_global_lens,
            typed_global_layouts,
            meta_len,
            rodata_layouts,
            writable_data_layouts,
        }
    }

    /// Join `other` into `self` in place. Returns true if anything changed.
    ///
    /// The merge-path fast path: mutates the stored state directly and
    /// reports the fixed-point signal without allocating a fresh state
    /// plus a second equality compare.
    #[must_use]
    pub fn join_assign(&mut self, other: &Self) -> bool {
        let mut changed = false;
        for (a, b) in self.regs.iter_mut().zip(other.regs.iter()) {
            changed |= a.join_assign(b);
        }
        for (a, b) in self.stack_init.iter_mut().zip(other.stack_init.iter()) {
            let next = *a & *b;
            if next != *a {
                *a = next;
                changed = true;
            }
        }

        changed |= self.adopt_maps(Self::join_maps(&self.maps, &other.maps));
        if self.packet_len != other.packet_len && self.packet_len.is_some() {
            // `packet_len` is immutable configuration; disagreement degrades
            // to no context.
            self.packet_len = None;
            changed = true;
        }
        if self.data_len != other.data_len && self.data_len.is_some() {
            self.data_len = None;
            changed = true;
        }
        if self.writable_data_len != other.writable_data_len && self.writable_data_len.is_some() {
            self.writable_data_len = None;
            changed = true;
        }
        if self.map_value_lens != other.map_value_lens && !self.map_value_lens.is_empty() {
            self.map_value_lens.clear();
            changed = true;
        }
        if self.typed_global_lens != other.typed_global_lens && !self.typed_global_lens.is_empty() {
            self.typed_global_lens.clear();
            changed = true;
        }
        if self.typed_global_layouts != other.typed_global_layouts
            && !self.typed_global_layouts.is_empty()
        {
            self.typed_global_layouts.clear();
            changed = true;
        }
        if self.meta_len != other.meta_len && self.meta_len.is_some() {
            // Same immutable-configuration discipline as `packet_len`.
            self.meta_len = None;
            changed = true;
        }
        if self.rodata_layouts != other.rodata_layouts && !self.rodata_layouts.is_empty() {
            self.rodata_layouts.clear();
            changed = true;
        }
        if self.writable_data_layouts != other.writable_data_layouts
            && !self.writable_data_layouts.is_empty()
        {
            self.writable_data_layouts.clear();
            changed = true;
        }
        changed
    }

    /// Widen `other` into `self` in place. Returns true if anything changed.
    ///
    /// Same in-place contract as [`Self::join_assign`], but scalar
    /// registers use [`Range::widen`] to force loop convergence.
    #[must_use]
    pub fn widen_assign(&mut self, other: &Self) -> bool {
        let mut changed = false;
        for (a, b) in self.regs.iter_mut().zip(other.regs.iter()) {
            let next = match (&*a, b) {
                (RegType::Scalar(r1), RegType::Scalar(r2)) => RegType::Scalar(r1.widen(*r2)),
                (RegType::PacketPtr { offset: o1 }, RegType::PacketPtr { offset: o2 }) => {
                    RegType::PacketPtr { offset: o1.widen(*o2) }
                }
                (RegType::DataPtr { offset: o1 }, RegType::DataPtr { offset: o2 }) => {
                    RegType::DataPtr { offset: o1.widen(*o2) }
                }
                (RegType::MutDataPtr { offset: o1 }, RegType::MutDataPtr { offset: o2 }) => {
                    RegType::MutDataPtr { offset: o1.widen(*o2) }
                }
                (RegType::MetaPtr { offset: o1 }, RegType::MetaPtr { offset: o2 }) => {
                    RegType::MetaPtr { offset: o1.widen(*o2) }
                }
                (
                    RegType::MapValuePtr { fd: f1, offset: o1 },
                    RegType::MapValuePtr { fd: f2, offset: o2 },
                ) if f1 == f2 => RegType::MapValuePtr { fd: *f1, offset: o1.widen(*o2) },
                (
                    RegType::TypedGlobalPtr { btf_id: i1, offset: o1 },
                    RegType::TypedGlobalPtr { btf_id: i2, offset: o2 },
                ) if i1 == i2 => RegType::TypedGlobalPtr { btf_id: *i1, offset: o1.widen(*o2) },
                (
                    RegType::MapPtr { fd: f1, offset: o1 },
                    RegType::MapPtr { fd: f2, offset: o2 },
                ) if f1 == f2 => RegType::MapPtr { fd: *f1, offset: o1.widen(*o2) },
                _ => RegType::join(a, b),
            };
            if *a != next {
                *a = next;
                changed = true;
            }
        }
        for (a, b) in self.stack_init.iter_mut().zip(other.stack_init.iter()) {
            let next = *a & *b;
            if next != *a {
                *a = next;
                changed = true;
            }
        }

        changed |= self.adopt_maps(Self::join_maps(&self.maps, &other.maps));
        if self.packet_len != other.packet_len && self.packet_len.is_some() {
            self.packet_len = None;
            changed = true;
        }
        if self.data_len != other.data_len && self.data_len.is_some() {
            // Same immutable-configuration discipline as `packet_len`.
            self.data_len = None;
            changed = true;
        }
        if self.writable_data_len != other.writable_data_len && self.writable_data_len.is_some() {
            self.writable_data_len = None;
            changed = true;
        }
        if self.map_value_lens != other.map_value_lens && !self.map_value_lens.is_empty() {
            self.map_value_lens.clear();
            changed = true;
        }
        if self.typed_global_lens != other.typed_global_lens && !self.typed_global_lens.is_empty() {
            self.typed_global_lens.clear();
            changed = true;
        }
        if self.typed_global_layouts != other.typed_global_layouts
            && !self.typed_global_layouts.is_empty()
        {
            self.typed_global_layouts.clear();
            changed = true;
        }
        if self.rodata_layouts != other.rodata_layouts && !self.rodata_layouts.is_empty() {
            self.rodata_layouts.clear();
            changed = true;
        }
        if self.writable_data_layouts != other.writable_data_layouts
            && !self.writable_data_layouts.is_empty()
        {
            self.writable_data_layouts.clear();
            changed = true;
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::assert_matches;

    /// Any lattice element: extremes plus a random valid interval.
    fn arb_range() -> impl Strategy<Value = Range> {
        prop_oneof![
            Just(Range::Bottom),
            Just(Range::Top),
            (-1000i64..1000, 0i64..100)
                .prop_map(|(lo, w)| { Range::Interval { lo, hi: lo.saturating_add(w) } }),
        ]
    }

    /// Membership: the ground truth every operation must respect.
    fn contains(r: Range, v: i64) -> bool {
        match r {
            Range::Bottom => false,
            Range::Top => true,
            Range::Interval { lo, hi } => (lo..=hi).contains(&v),
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn join_commutative(a in arb_range(), b in arb_range()) {
            prop_assert_eq!(a.join(b), b.join(a));
        }

        #[test]
        fn join_idempotent(a in arb_range()) {
            prop_assert_eq!(a.join(a), a);
        }

        #[test]
        fn meet_commutative(a in arb_range(), b in arb_range()) {
            prop_assert_eq!(a.meet(b), b.meet(a));
        }

        #[test]
        fn meet_idempotent(a in arb_range()) {
            prop_assert_eq!(a.meet(a), a);
        }

        #[test]
        fn top_bottom_absorption(a in arb_range()) {
            prop_assert_eq!(Range::Top.join(a), Range::Top);
            prop_assert_eq!(a.join(Range::Top), Range::Top);
            prop_assert_eq!(Range::Bottom.join(a), a);
            prop_assert_eq!(a.join(Range::Bottom), a);
            prop_assert_eq!(Range::Bottom.meet(a), Range::Bottom);
            prop_assert_eq!(a.meet(Range::Bottom), Range::Bottom);
        }

        #[test]
        fn meet_bottom_means_disjoint(a in arb_range(), b in arb_range()) {
            if a.meet(b) == Range::Bottom {
                let disjoint = match (a, b) {
                    (
                        Range::Interval { lo: l1, hi: h1 },
                        Range::Interval { lo: l2, hi: h2 },
                    ) => h1 < l2 || h2 < l1,
                    // Bottom absorbs, so any Bottom side explains itself.
                    _ => true,
                };
                prop_assert!(disjoint, "meet gave Bottom for overlapping {a:?} {b:?}");
            }
        }

        #[test]
        fn widen_prop_idempotent(a in arb_range()) {
            prop_assert_eq!(a.widen(a), a);
        }

        #[test]
        fn widen_extends(a in arb_range(), b in arb_range()) {
            // Every concrete point of either input must survive widening.
            let w = a.widen(b);
            for r in [a, b] {
                match r {
                    Range::Bottom => {}
                    Range::Top => prop_assert_eq!(w, Range::Top),
                    Range::Interval { lo, hi } => {
                        prop_assert!(contains(w, lo), "{a:?} widen {b:?} lost {lo}");
                        prop_assert!(contains(w, hi), "{a:?} widen {b:?} lost {hi}");
                    }
                }
            }
        }

        #[test]
        fn add_sound(
            x in -1000i64..1000, dx in 0i64..100,
            y in -1000i64..1000, dy in 0i64..100,
        ) {
            let a = Range::Interval { lo: x - dx, hi: x + dx };
            let b = Range::Interval { lo: y - dy, hi: y + dy };
            let r = a + b;
            // Every corner sum that exists must be contained in the result.
            // (Linearity makes corners sufficient: the image of a product
            // of intervals under addition is an interval.)
            for (u, v) in [(x - dx, y - dy), (x - dx, y + dy), (x + dx, y - dy), (x + dx, y + dy)]
            {
                if let Some(s) = u.checked_add(v) {
                    prop_assert!(contains(r, s), "{a:?} + {b:?} lost {s}");
                }
            }
        }

        #[test]
        fn mul_sound(
            x in -1000i64..1000, dx in 0i64..100,
            y in -1000i64..1000, dy in 0i64..100,
        ) {
            let a = Range::Interval { lo: x - dx, hi: x + dx };
            let b = Range::Interval { lo: y - dy, hi: y + dy };
            let r = a * b;
            // Every corner product that exists must be contained in the result.
            // (Bilinearity makes corners sufficient: the image of a product
            // of intervals under multiplication is an interval.)
            for (u, v) in [(x - dx, y - dy), (x - dx, y + dy), (x + dx, y - dy), (x + dx, y + dy)]
            {
                if let Some(s) = u.checked_mul(v) {
                    prop_assert!(contains(r, s), "{a:?} * {b:?} lost {s}");
                }
            }
        }
    }

    #[test]
    fn range_join_bottom() {
        assert_eq!(Range::Bottom.join(Range::exact(5)), Range::exact(5));
        assert_eq!(Range::exact(5).join(Range::Bottom), Range::exact(5));
    }

    #[test]
    fn range_join_intervals() {
        let a = Range::Interval { lo: 1, hi: 5 };
        let b = Range::Interval { lo: 3, hi: 8 };
        assert_eq!(a.join(b), Range::Interval { lo: 1, hi: 8 });
    }

    #[test]
    fn range_meet_disjoint() {
        let a = Range::Interval { lo: 1, hi: 5 };
        let b = Range::Interval { lo: 10, hi: 20 };
        assert_eq!(a.meet(b), Range::Bottom);
    }

    #[test]
    fn range_meet_overlapping() {
        let a = Range::Interval { lo: 1, hi: 10 };
        let b = Range::Interval { lo: 5, hi: 15 };
        assert_eq!(a.meet(b), Range::Interval { lo: 5, hi: 10 });
    }

    #[test]
    fn range_add_sound() {
        let a = Range::Interval { lo: 1, hi: 5 };
        let b = Range::Interval { lo: 10, hi: 20 };
        assert_eq!(a + b, Range::Interval { lo: 11, hi: 25 });
    }

    #[test]
    fn range_add_overflow() {
        let a = Range::Interval { lo: i64::MAX - 1, hi: i64::MAX };
        let b = Range::Interval { lo: 1, hi: 1 };
        assert_eq!(a + b, Range::Top);
    }

    #[test]
    fn range_sub_sound() {
        let a = Range::Interval { lo: 10, hi: 20 };
        let b = Range::Interval { lo: 1, hi: 5 };
        assert_eq!(a - b, Range::Interval { lo: 5, hi: 19 });
    }

    #[test]
    fn range_sub_overflow() {
        let a = Range::Interval { lo: i64::MIN, hi: i64::MIN };
        let b = Range::Interval { lo: 1, hi: 1 };
        assert_eq!(a - b, Range::Top);
    }

    #[test]
    fn range_mul_sound() {
        let a = Range::Interval { lo: 2, hi: 3 };
        let b = Range::Interval { lo: 10, hi: 20 };
        assert_eq!(a * b, Range::Interval { lo: 20, hi: 60 });
        let c = Range::Interval { lo: -2, hi: 1 };
        assert_eq!(c * b, Range::Interval { lo: -40, hi: 20 });
        let z = Range::exact(0);
        assert_eq!(z * b, Range::exact(0));
    }

    #[test]
    fn range_mul_overflow() {
        let a = Range::Interval { lo: i64::MIN, hi: i64::MIN };
        let b = Range::Interval { lo: -1, hi: -1 };
        assert_eq!(a * b, Range::Top);
        let c = Range::Interval { lo: i64::MAX, hi: i64::MAX };
        let d = Range::Interval { lo: 2, hi: 2 };
        assert_eq!(c * d, Range::Top);
    }

    #[test]
    fn range_bitwise_extremes() {
        let t = Range::Top;
        let b = Range::Bottom;
        let x = Range::exact(5);
        assert_eq!(b & x, b);
        assert_eq!(x & b, b);
        assert_eq!(t & x, t);
        assert_eq!(x | b, b);
        assert_eq!(t | x, t);
        assert_eq!(b ^ x, b);
        assert_eq!(x ^ t, t);
        assert_eq!(x << b, b);
        assert_eq!(b << x, b);
        assert_eq!(x >> b, b);
        assert_eq!(x.sar(b), b);
    }

    #[test]
    fn range_bitwise_intervals() {
        let a = Range::Interval { lo: 0b1100, hi: 0b1100 };
        let b = Range::Interval { lo: 0b1010, hi: 0b1010 };
        assert_eq!(a & b, Range::exact(0b1000));
        assert_eq!(a | b, Range::exact(0b1110));
        // XOR always widens (not interval-shaped).
        assert_eq!(a ^ b, Range::Top);
        assert_eq!(a ^ a, Range::Top);
    }

    #[test]
    fn range_shl_sound() {
        let v = Range::Interval { lo: 1, hi: 3 };
        assert_eq!(v << Range::exact(2), Range::Interval { lo: 4, hi: 12 });
        // Out-of-range shift amount degrades to Top.
        assert_eq!(v << Range::exact(64), Range::Top);
        assert_eq!(v << Range::Top, Range::Top);
        // Negative values degrade to Top.
        assert_eq!(Range::Interval { lo: -1, hi: 3 } << Range::exact(1), Range::Top);
        // Shr is precise for constant shifts.
        assert_eq!(v >> Range::exact(1), Range::Interval { lo: 0, hi: 1 });
        assert_eq!(v.sar(Range::exact(1)), Range::Top);
    }

    #[test]
    fn range_trunc32() {
        assert_eq!(Range::Bottom.trunc32(), Range::Bottom);
        assert_eq!(Range::Top.trunc32(), Range::Top);
        assert_eq!(Range::exact(5).trunc32(), Range::exact(5));
        // High bits are masked away.
        assert_eq!(Range::exact(-1).trunc32(), Range::exact(0xFFFF_FFFF));
        // A span at or above 2**32 covers every low word.
        assert_eq!(
            Range::Interval { lo: 0, hi: 0x1_0000_0000 }.trunc32(),
            Range::Interval { lo: 0, hi: 0xFFFF_FFFF }
        );
        // Everything else widens: endpoint masking under-approximates
        // once the u64 image can wrap a 2**32 boundary.
        assert_eq!(Range::Interval { lo: -10, hi: -5 }.trunc32(), Range::Top);
    }

    #[test]
    fn range_bitand_widens() {
        // `999 & 7 == 7` is reachable but outside `[0&7, 1000&7]`,
        // so overlapping intervals widen instead of masking endpoints.
        assert_eq!(Range::Interval { lo: 0, hi: 1000 } & Range::exact(7), Range::Top);
        assert_eq!(Range::Bottom & Range::exact(1), Range::Bottom);
        assert_eq!(Range::exact(1) & Range::Top, Range::Top);
    }

    #[test]
    fn range_bitor_widens() {
        // `10 | 9 == 11` is reachable but outside `[9|9, 10|10]`,
        // so overlapping intervals widen instead of masking endpoints.
        assert_eq!(
            Range::Interval { lo: 9, hi: 10 } | Range::Interval { lo: 9, hi: 10 },
            Range::Top
        );
        assert_eq!(Range::Bottom | Range::exact(1), Range::Bottom);
        assert_eq!(Range::exact(1) | Range::Top, Range::Top);
    }

    #[test]
    fn range_debug_forms() {
        assert_eq!(format!("{:?}", Range::Bottom), "⊥");
        assert_eq!(format!("{:?}", Range::Top), "⊤");
        assert_eq!(format!("{:?}", Range::exact(7)), "7");
        assert_eq!(format!("{:?}", Range::Interval { lo: 1, hi: 2 }), "[1, 2]");
    }

    #[test]
    fn reg_join_notinit() {
        let a = RegType::NotInit;
        let b = RegType::Scalar(Range::exact(5));
        assert_matches!(RegType::join(&a, &b), RegType::NotInit);
    }

    #[test]
    fn map_ptr_join() {
        let a = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        let b = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        assert_eq!(RegType::join(&a, &b), RegType::MapPtr { fd: 1, offset: Range::exact(0) });
        let c = RegType::MapPtr { fd: 2, offset: Range::exact(0) };
        assert_eq!(RegType::join(&a, &c), RegType::Scalar(Range::Top));
        assert_eq!(
            RegType::join(&a, &RegType::Scalar(Range::exact(0))),
            RegType::Scalar(Range::Top)
        );
    }

    #[test]
    fn map_ptr_join_widens_offsets() {
        // Same-fd joins union the proven ranges; widening extends a
        // loop-carried index the same way packet offsets widen.
        let a = RegType::MapPtr { fd: 1, offset: Range::Interval { lo: 0, hi: 3 } };
        let b = RegType::MapPtr { fd: 1, offset: Range::Interval { lo: 2, hi: 5 } };
        assert_eq!(
            RegType::join(&a, &b),
            RegType::MapPtr { fd: 1, offset: Range::Interval { lo: 0, hi: 5 } }
        );
        // A loop-carried index widens its upper bound instead of
        // collapsing (same rule as packet offsets).
        let mut s1 = VerifierState::initial();
        s1.regs[1] = RegType::MapPtr { fd: 1, offset: Range::Interval { lo: 0, hi: 3 } };
        let mut s2 = VerifierState::initial();
        s2.regs[1] = RegType::MapPtr { fd: 1, offset: Range::Interval { lo: 0, hi: 4 } };
        let w = VerifierState::widen(&s1, &s2);
        assert_eq!(
            w.regs[1],
            RegType::MapPtr { fd: 1, offset: Range::Interval { lo: 0, hi: i64::MAX } }
        );
    }

    #[test]
    fn map_ptr_widen_assign_reaches_fixpoint() {
        // Regression test: `widen_assign` once lacked the `MapPtr` arm,
        // so same-fd offsets fell through to `join` and grew by the
        // stride on every visit — the worklist never converged and the
        // verifier hung on loop-carried map pointers (fuzz-found).
        let mut stored = VerifierState::initial();
        stored.regs[1] = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        let mut incoming = VerifierState::initial();
        incoming.regs[1] = RegType::MapPtr { fd: 1, offset: Range::exact(5) };
        assert!(stored.widen_assign(&incoming));
        assert_eq!(
            stored.regs[1],
            RegType::MapPtr { fd: 1, offset: Range::Interval { lo: 0, hi: i64::MAX } }
        );
        // A second application is a fixpoint: joining or widening the
        // widened state changes nothing, so the worklist stops here.
        assert!(!stored.widen_assign(&incoming));
        assert!(!stored.widen_assign(&stored.clone()));
    }

    #[test]
    fn maybe_map_ptr_join() {
        // Nullable lookup results weaken correctly at merges: a proven
        // pointer joined with a possibly-null one stays possibly-null.
        let maybe = RegType::MaybeMapPtr { fd: 1 };
        let proven = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        assert_eq!(RegType::join(&maybe, &maybe), RegType::MaybeMapPtr { fd: 1 });
        assert_eq!(RegType::join(&proven, &maybe), RegType::MaybeMapPtr { fd: 1 });
        assert_eq!(RegType::join(&maybe, &proven), RegType::MaybeMapPtr { fd: 1 });
        assert_eq!(
            RegType::join(&maybe, &RegType::MapPtr { fd: 2, offset: Range::exact(0) }),
            RegType::Scalar(Range::Top)
        );
        assert_eq!(
            RegType::join(&maybe, &RegType::Scalar(Range::exact(0))),
            RegType::Scalar(Range::Top)
        );
    }

    #[test]
    fn stack_slot_default() {
        let s: StackSlot = RegType::NotInit;
        assert_matches!(s, RegType::NotInit);
    }

    #[test]
    fn stack_bytes_matches_slots() {
        // `STACK_BYTES` is the `usize` twin of `STACK_SLOTS * 8` so array
        // lengths stay cast-free; pin the two together here.
        assert_eq!(STACK_BYTES, STACK_SLOTS * 8);
        assert_eq!(STACK_BYTES_I32, i32::try_from(STACK_BYTES).expect("512 fits in i32"));
    }

    #[test]
    fn verifier_state_initial() {
        let s = VerifierState::initial();
        assert_matches!(s.regs[10], RegType::StackPtr { offset: 0 });
        assert_matches!(s.regs[0], RegType::NotInit);
        assert!(s.stack_init.iter().all(|&w| w == 0));
        assert_eq!(s.packet_len, None);
    }

    #[test]
    fn packet_ptr_join_keeps_precision() {
        // Same-offset packet pointers survive; differing offsets join the
        // ranges (sound: bounds checks use the joined interval).
        let a = RegType::PacketPtr { offset: Range::Interval { lo: 0, hi: 5 } };
        let b = RegType::PacketPtr { offset: Range::Interval { lo: 3, hi: 8 } };
        assert_eq!(
            RegType::join(&a, &b),
            RegType::PacketPtr { offset: Range::Interval { lo: 0, hi: 8 } }
        );
        assert_eq!(RegType::join(&a, &a), a);
        // Cross-kind pairs degrade to Top.
        assert_eq!(
            RegType::join(&a, &RegType::Scalar(Range::exact(0))),
            RegType::Scalar(Range::Top)
        );
        assert_eq!(
            RegType::join(&a, &RegType::StackPtr { offset: 0 }),
            RegType::Scalar(Range::Top)
        );
        assert_eq!(RegType::join(&RegType::XdpMdPtr, &RegType::XdpMdPtr), RegType::XdpMdPtr);
        assert_eq!(RegType::join(&RegType::XdpMdPtr, &a), RegType::Scalar(Range::Top));
    }

    #[test]
    fn data_ptr_join_keeps_precision() {
        // Same discipline as packet pointers: same-shape joins merge
        // ranges, cross-kind pairs degrade to Top.
        let a = RegType::DataPtr { offset: Range::Interval { lo: 0, hi: 4 } };
        let b = RegType::DataPtr { offset: Range::Interval { lo: 2, hi: 8 } };
        assert_eq!(
            RegType::join(&a, &b),
            RegType::DataPtr { offset: Range::Interval { lo: 0, hi: 8 } }
        );
        assert_eq!(RegType::join(&a, &a), a);
        assert_eq!(
            RegType::join(&a, &RegType::Scalar(Range::exact(0))),
            RegType::Scalar(Range::Top)
        );
        assert_eq!(
            RegType::join(&a, &RegType::PacketPtr { offset: Range::exact(0) }),
            RegType::Scalar(Range::Top)
        );
    }

    #[test]
    fn initial_xdp_shape() {
        let s = VerifierState::initial_xdp(Some(64), Vec::new());
        assert_matches!(s.regs[1], RegType::XdpMdPtr);
        assert_matches!(s.regs[10], RegType::StackPtr { offset: 0 });
        assert_eq!(s.packet_len, Some(64));
        // Mismatched lengths degrade to no context.
        let t = VerifierState::initial_xdp(Some(128), Vec::new());
        assert_eq!(VerifierState::join(&s, &t).packet_len, None);
        assert_eq!(VerifierState::join(&s, &s).packet_len, Some(64));
    }

    #[test]
    fn widen_idempotent() {
        let a = Range::Interval { lo: 1, hi: 5 };
        assert_eq!(a.widen(a), a);
        assert_eq!(Range::Top.widen(Range::Top), Range::Top);
        assert_eq!(Range::Bottom.widen(Range::Bottom), Range::Bottom);
    }

    #[test]
    fn widen_grows_left() {
        // New lo moves outward → jump to MIN.
        let old = Range::Interval { lo: 5, hi: 10 };
        let new = Range::Interval { lo: 2, hi: 10 };
        assert_eq!(old.widen(new), Range::Interval { lo: i64::MIN, hi: 10 });
    }

    #[test]
    fn widen_grows_to_top() {
        let old = Range::Interval { lo: 5, hi: 10 };
        let new = Range::Interval { lo: -100, hi: 100 };
        assert_eq!(old.widen(new), Range::Top);
    }

    #[test]
    fn widen_absorbs_top() {
        let a = Range::exact(5);
        assert_eq!(Range::Top.widen(a), Range::Top);
        assert_eq!(a.widen(Range::Top), Range::Top);
        assert_eq!(Range::Bottom.widen(a), a);
        assert_eq!(a.widen(Range::Bottom), a);
    }

    #[test]
    fn state_widen_basic() {
        let mut a = VerifierState::initial();
        let mut b = VerifierState::initial();
        a.regs[0] = RegType::Scalar(Range::Interval { lo: 0, hi: 5 });
        b.regs[0] = RegType::Scalar(Range::Interval { lo: 0, hi: 10 });
        // hi moved outward → MAX.
        let w = VerifierState::widen(&a, &b);
        assert_eq!(w.regs[0], RegType::Scalar(Range::Interval { lo: 0, hi: i64::MAX }));
        // StackPtr registers fall back to join.
        assert_matches!(w.regs[10], RegType::StackPtr { offset: 0 });
    }

    #[test]
    fn join_assign_matches_join() {
        let mut a = VerifierState::initial();
        let mut b = VerifierState::initial();
        a.regs[0] = RegType::Scalar(Range::Interval { lo: 0, hi: 5 });
        b.regs[0] = RegType::Scalar(Range::Interval { lo: 3, hi: 8 });
        let expected = VerifierState::join(&a, &b);
        let mut assigned = a;
        assert!(assigned.join_assign(&b));
        assert_eq!(assigned, expected);
        // Second join is a no-op.
        assert!(!assigned.join_assign(&b));
    }

    #[test]
    fn widen_assign_matches_widen() {
        let mut a = VerifierState::initial();
        let mut b = VerifierState::initial();
        a.regs[0] = RegType::Scalar(Range::Interval { lo: 0, hi: 5 });
        b.regs[0] = RegType::Scalar(Range::Interval { lo: 0, hi: 10 });
        let expected = VerifierState::widen(&a, &b);
        let mut assigned = a;
        assert!(assigned.widen_assign(&b));
        assert_eq!(assigned, expected);
        assert!(!assigned.widen_assign(&b));
    }
}
