//! Worklist algorithm and per-instruction verification.
//!
//! Verification is a fixed-point forward walk over the CFG: block states are
//! seeded in reverse-postorder and re-joined until they stop changing, with
//! [`VerifierState::widen`] taking over after `widening_threshold` re-joins
//! at a block to force convergence on loops. Each instruction has a transfer
//! function (`*_transfer`) and, for memory access, a bounds/type check
//! (`check_*`).
//!
//! Trace collection is an entry-point choice, not configuration:
//! [`verify_traced`] renders the per-PC trace, [`verify_with_config`] and
//! [`verify`] do not, so the verdict-only paths never allocate trace strings.
//!
//! Bounded-loop contract: widening forces the *analysis* to terminate
//! (finite ascent toward Top); iteration-bound enforcement (see
//! [`crate::bound`]) additionally proves the *program* terminates inside
//! `VerifyConfig::max_loop_steps` when configured. With a budget set
//! (the CLI always sets one), acceptance implies termination inside it:
//! every natural loop needs a proven trip count fitting the budget, and
//! unprovable shapes reject with `UnboundedLoop`. With no budget
//! (`None`, the lib default), loops need provability but no numeric cap
//! — `loop_over_budget` still verifies there. Pinned in
//! `crates/ebpf-verifier/tests/bounded.rs`.

use ebpf_cfg::{Cfg, EdgeKind};
use ebpf_isa::insn::{AluOp, Insn, JumpOp, MemSize, Operand, Reg, Width};
use ebpf_vm::maps::{MAX_MAP_FD, MapDesc};
use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use std::collections::VecDeque;

use crate::refine::refine;
use crate::state::{DataLayout, Range, RegType, STACK_BYTES, VerifierState};
use crate::trace::{TraceEntry, format_reg, format_stack};
use crate::{VerifiedProgram, VerifyError};

/// Semantic configuration for the verifier: widening, maps, packets, data.
///
/// Trace collection is deliberately *not* a field here — it is an
/// entry-point choice ([`verify_traced`] vs [`verify_with_config`]), so
/// verdict-only callers can never pay for trace rendering by accident.
#[derive(Debug, Clone)]
pub struct VerifyConfig {
    /// Maximum join-only iterations at a block before widening fires.
    /// After this many re-joins, [`VerifierState::widen`] replaces
    /// [`VerifierState::join`] to force convergence on loops. This bounds
    /// the analysis, not the program: an accepted loop may still exceed
    /// the interpreter's step budget (see the module-level
    /// bounded-loop contract).
    pub widening_threshold: usize,
    /// Map descriptors (from `--maps` JSON). Empty means no maps: any
    /// map-helper call rejects with [`VerifyError::BadMapFd`].
    pub maps: Vec<MapDesc>,
    /// Concrete packet length for bound checks (`None` = no packet
    /// context: packet-base and context loads reject with
    /// [`VerifyError::NoPacketContext`]). Set from `--packet` /
    /// `--packet-len` (CLI) or the `xdp` subcommand's packet file.
    pub packet_len: Option<usize>,
    /// Staged read-only data length for bound checks (`None` = nothing
    /// staged: data loads reject with [`VerifyError::NoDataContext`]).
    /// Set from the object file's data sections at link time.
    pub data_len: Option<usize>,
    /// Staged writable data length for bound checks (`None` = nothing
    /// staged: writable loads and stores reject the same way). Set from
    /// the object file's writable sections at link time.
    pub writable_data_len: Option<usize>,
    /// BTF layouts of typed globals in the staged read-only image.
    /// Loads through their offsets get member-precise bounds; sections
    /// without a layout keep length-only checks.
    pub rodata_layouts: Vec<DataLayout>,
    /// Valid lengths of staged direct map-value snapshots, indexed by fd.
    /// Empty means no direct map values are staged.
    pub map_value_fds: Vec<(i32, usize)>,
    /// Valid lengths of staged typed kernel globals, as `(btf_id, len)`.
    pub typed_global_lens: Vec<(u32, usize)>,
    /// BTF layouts of typed kernel globals, keyed by BTF id.
    pub typed_global_layouts: Vec<(u32, DataLayout)>,
    /// BTF layouts of typed globals in the staged writable image.
    /// Same discipline as [`Self::rodata_layouts`].
    pub writable_data_layouts: Vec<DataLayout>,
    /// Step budget for iteration-bound enforcement (`None` = provability
    /// only: loops need a proven trip count, but no numeric cap applies).
    /// The CLI passes its run budget here so acceptance implies termination
    /// inside it; see the module-level bounded-loop contract.
    pub max_loop_steps: Option<u64>,
    /// Decoded instruction indices of linked subprogram call sites.
    /// Empty keeps every `Insn::Call` on the helper path.
    pub call_sites: Vec<usize>,
    /// Linked static-function entry indices (bpf_loop-style callback
    /// targets). Empty means no resolvable callbacks: every `call 181`
    /// rejects as an invalid target.
    pub func_entries: Vec<usize>,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        Self {
            widening_threshold: 16,
            maps: Vec::new(),
            packet_len: None,
            data_len: None,
            writable_data_len: None,
            map_value_fds: Vec::new(),
            typed_global_lens: Vec::new(),
            typed_global_layouts: Vec::new(),
            rodata_layouts: Vec::new(),
            writable_data_layouts: Vec::new(),
            max_loop_steps: None,
            call_sites: Vec::new(),
            func_entries: Vec::new(),
        }
    }
}

impl VerifyConfig {
    /// Config with linked subprogram call sites installed.
    #[must_use]
    pub fn with_call_sites(mut self, call_sites: Vec<usize>) -> Self {
        self.call_sites = call_sites;
        self
    }

    /// Config with linked static-function entries installed.
    #[must_use]
    pub fn with_func_entries(mut self, func_entries: Vec<usize>) -> Self {
        self.func_entries = func_entries;
        self
    }

    /// Config with default widening settings and `maps` installed.
    #[must_use]
    pub const fn with_maps(maps: Vec<MapDesc>) -> Self {
        Self {
            widening_threshold: 16,
            maps,
            packet_len: None,
            data_len: None,
            writable_data_len: None,
            map_value_fds: Vec::new(),
            typed_global_lens: Vec::new(),
            typed_global_layouts: Vec::new(),
            rodata_layouts: Vec::new(),
            writable_data_layouts: Vec::new(),
            max_loop_steps: None,
            call_sites: Vec::new(),
            func_entries: Vec::new(),
        }
    }

    /// Config with default widening settings and a packet length installed.
    #[must_use]
    pub const fn with_packet_len(packet_len: usize) -> Self {
        Self {
            widening_threshold: 16,
            maps: Vec::new(),
            packet_len: Some(packet_len),
            data_len: None,
            writable_data_len: None,
            map_value_fds: Vec::new(),
            typed_global_lens: Vec::new(),
            typed_global_layouts: Vec::new(),
            rodata_layouts: Vec::new(),
            writable_data_layouts: Vec::new(),
            max_loop_steps: None,
            call_sites: Vec::new(),
            func_entries: Vec::new(),
        }
    }

    /// Config with default widening settings and a data length installed.
    #[must_use]
    pub const fn with_data_len(data_len: usize) -> Self {
        Self {
            widening_threshold: 16,
            maps: Vec::new(),
            packet_len: None,
            data_len: Some(data_len),
            writable_data_len: None,
            map_value_fds: Vec::new(),
            typed_global_lens: Vec::new(),
            typed_global_layouts: Vec::new(),
            rodata_layouts: Vec::new(),
            writable_data_layouts: Vec::new(),
            max_loop_steps: None,
            call_sites: Vec::new(),
            func_entries: Vec::new(),
        }
    }

    /// Config with default widening settings and a writable data length
    /// installed.
    #[must_use]
    pub const fn with_writable_data_len(writable_data_len: usize) -> Self {
        Self {
            widening_threshold: 16,
            maps: Vec::new(),
            packet_len: None,
            data_len: None,
            writable_data_len: Some(writable_data_len),
            map_value_fds: Vec::new(),
            typed_global_lens: Vec::new(),
            typed_global_layouts: Vec::new(),
            rodata_layouts: Vec::new(),
            writable_data_layouts: Vec::new(),
            max_loop_steps: None,
            call_sites: Vec::new(),
            func_entries: Vec::new(),
        }
    }

    /// Config with default widening settings and a loop step budget.
    #[must_use]
    pub const fn with_loop_steps(max_loop_steps: u64) -> Self {
        Self {
            widening_threshold: 16,
            maps: Vec::new(),
            packet_len: None,
            data_len: None,
            writable_data_len: None,
            map_value_fds: Vec::new(),
            typed_global_lens: Vec::new(),
            typed_global_layouts: Vec::new(),
            rodata_layouts: Vec::new(),
            writable_data_layouts: Vec::new(),
            max_loop_steps: Some(max_loop_steps),
            call_sites: Vec::new(),
            func_entries: Vec::new(),
        }
    }
}

/// How a helper function transforms abstract state.
///
/// Takes the current register state and returns the abstract effect
/// on `r0` (the return value). Side effects on memory are modeled by
/// the verifier forgetting stack slot values when
/// [`HelperSignature::may_write_memory`] returns true. Effects that
/// evolve other state (currently only `xdp_adjust_head`'s packet length
/// and packet-pointer invalidation) mutate `state` directly; every
/// other effect only reads it.
pub trait HelperSignature: Send + Sync {
    /// Compute the abstract return value for `r0`, evolving `state`
    /// for helpers with broader effects.
    ///
    /// # Errors
    ///
    /// Returns [`VerifyError`] if the helper's preconditions are violated.
    fn effect(&self, state: &mut VerifierState, pc: usize) -> Result<RegType, VerifyError>;

    /// Whether this helper may write to BPF memory.
    /// If true, the verifier conservatively forgets stack slot values.
    fn may_write_memory(&self) -> bool {
        false
    }
}

/// `bpf_get_prandom_u32` (func 7): pure, returns a `u32`.
///
/// Modeled as `[0, i32::MAX]`: `i64` cannot represent the full `u32`
/// range as signed, so this is a documented under-approximation that
/// stays sound for the differential oracle (the VM uses `i64` too).
/// The id follows the kernel uapi table (`linux/bpf.h`); every
/// registered helper does, so clang-built callers link up.
#[derive(Debug, Clone, Copy)]
pub struct PrandomU32;

impl HelperSignature for PrandomU32 {
    fn effect(&self, _state: &mut VerifierState, _pc: usize) -> Result<RegType, VerifyError> {
        Ok(RegType::Scalar(Range::Interval { lo: 0, hi: i64::from(i32::MAX) }))
    }
}

/// `bpf_get_smp_processor_id` (func 8): the lab is single-CPU, so the
/// return is exact 0 — the tightest range, and exactly what the VM runs.
#[derive(Debug, Clone, Copy)]
pub struct SmpProcessorId;

impl HelperSignature for SmpProcessorId {
    fn effect(&self, _state: &mut VerifierState, _pc: usize) -> Result<RegType, VerifyError> {
        Ok(RegType::Scalar(Range::exact(0)))
    }
}

/// `bpf_redirect` (func 23): the lab models no interfaces, so any
/// ifindex succeeds with `XDP_REDIRECT` (4) — the tightest range, and
/// exactly what the VM runs. Arguments are ignored, so no register
/// initialization is required (rejecting unread registers would be
/// false strictness).
#[derive(Debug, Clone, Copy)]
pub struct Redirect;

impl HelperSignature for Redirect {
    fn effect(&self, _state: &mut VerifierState, _pc: usize) -> Result<RegType, VerifyError> {
        Ok(RegType::Scalar(Range::exact(4)))
    }
}

/// `bpf_csum_diff` (func 28): pure, returns the ones-complement diff as
/// a `u32`.
///
/// Modeled as `[0, u32::MAX]`: every 32-bit result fits, so the range is
/// exact. Id follows the kernel uapi table (`linux/bpf.h`), like every
/// other registered helper.
#[derive(Debug, Clone, Copy)]
pub struct CsumDiff;

impl HelperSignature for CsumDiff {
    fn effect(&self, state: &mut VerifierState, pc: usize) -> Result<RegType, VerifyError> {
        for (ptr, size) in [(Reg(1), Reg(2)), (Reg(3), Reg(4))] {
            // Null buffer with zero size is skipped by the kernel; each
            // side skips independently. An exact-0 pointer with nonzero
            // size falls into the `Scalar` arm below and rejects.
            let null = matches!(
                state.regs[ptr.index()],
                RegType::Scalar(Range::Interval { lo: 0, hi: 0 })
            );
            let empty = matches!(
                state.regs[size.index()],
                RegType::Scalar(Range::Interval { lo: 0, hi: 0 })
            );
            if null && empty {
                continue;
            }
            check_csum_buffer(state, ptr, size, pc)?;
        }
        ensure_init(state, Reg(5), pc)?;
        Ok(RegType::Scalar(Range::Interval { lo: 0, hi: i64::from(u32::MAX) }))
    }
}

/// Readable-range proof for one `bpf_csum_diff` buffer (split out of the
/// `CsumDiff` effect for line length): the size register contributes its
/// `hi` bound, then each region mirrors its `Load` rule with `usize`
/// arithmetic and no alignment check (checksums handle unaligned and odd
/// sizes). Every failure reuses the region's own variant — no new error
/// shapes for old failure modes.
fn check_csum_buffer(
    state: &VerifierState,
    ptr: Reg,
    size_reg: Reg,
    pc: usize,
) -> Result<(), VerifyError> {
    let size_hi = match &state.regs[size_reg.index()] {
        RegType::Scalar(Range::Interval { hi, .. }) => *hi,
        RegType::Scalar(Range::Top) => i64::MAX,
        RegType::Scalar(Range::Bottom) => return Ok(()),
        RegType::NotInit => {
            return Err(VerifyError::UninitRegister { pc, reg: size_reg.0 });
        }
        _ => {
            return Err(VerifyError::TypeMismatch {
                pc,
                register: size_reg.0,
                expected: "scalar size",
                found: "pointer",
            });
        }
    };
    if let Some((fd, base_off)) = map_value_fd(state, ptr, pc)? {
        let desc = map_desc(state, fd).ok_or(VerifyError::BadMapFd { pc, fd })?;
        // Bulk span starts at the proven base offset: dynamic size
        // extends the whole base range, not just an exact base.
        // `Top`/`Bottom` bases name no concrete span: fail closed.
        let Range::Interval { lo: blo, hi: bhi } = base_off else {
            return Err(VerifyError::MapValueOutOfBounds {
                pc,
                fd,
                offset: i32::MAX,
                size: u8::try_from(size_hi).unwrap_or(u8::MAX),
                value_size: desc.value_size,
            });
        };

        let size_u8 = u8::try_from(size_hi).unwrap_or(u8::MAX);
        let (lo_u, end_u) = map_span_bounds(desc, fd, blo, bhi, size_hi, size_u8, pc)?;
        // Member containment over the whole span, mirroring
        // `check_map_value_bounds` without the alignment check.
        // Exact-zero bases reduce to the old shape (`offset == 0`
        // members); ranged bases must fit one member.
        if let Some(layout) = desc.btf_value.as_ref()
            && !layout.members.is_empty()
            && (lo_u != 0 || end_u != desc.value_size)
            && !layout.members.iter().any(|member| {
                member.offset <= lo_u && end_u <= member.offset.saturating_add(member.size)
            })
        {
            return Err(VerifyError::MapMemberOutOfBounds {
                pc,
                fd,
                offset: i32::try_from(blo).unwrap_or(if blo < 0 { i32::MIN } else { i32::MAX }),
                size: size_u8,
                value_size: desc.value_size,
            });
        }
        Ok(())
    } else if let RegType::PacketPtr { offset: base_off } = &state.regs[ptr.index()] {
        let Some(len) = state.packet_len else {
            return Err(VerifyError::NoPacketContext { pc });
        };
        if matches!(base_off, Range::Bottom) {
            return Ok(());
        }
        let out_of_bounds = || VerifyError::PacketOutOfBounds {
            pc,
            offset: 0,
            size: u8::try_from(size_hi).unwrap_or(u8::MAX),
            packet_len: len,
        };
        let (lo, hi) = match base_off {
            Range::Interval { lo, hi } => (*lo, *hi),
            Range::Top => (i64::MIN, i64::MAX),
            Range::Bottom => return Ok(()),
        };
        let size = u64::try_from(size_hi).map_err(|_| out_of_bounds())?;
        let end_hi = hi.checked_add_unsigned(size).ok_or_else(out_of_bounds)?;
        let len_i64 = i64::try_from(len).map_err(|_| out_of_bounds())?;
        if lo < 0 || end_hi > len_i64 {
            return Err(out_of_bounds());
        }
        Ok(())
    } else if let RegType::DataPtr { offset: base_off } = &state.regs[ptr.index()] {
        check_csum_data(base_off, size_hi, pc, state.data_len)
    } else if let RegType::MutDataPtr { offset: base_off } = &state.regs[ptr.index()] {
        check_csum_data(base_off, size_hi, pc, state.writable_data_len)
    } else if let RegType::MetaPtr { offset: base_off } = &state.regs[ptr.index()] {
        check_meta_bulk(state, base_off, size_hi, pc)
    } else {
        // Stack path plus every other shape: `ensure_stack_ptr` rejects
        // scalars, context pointers, and uninitialized registers with
        // its own `TypeMismatch`; only `StackPtr` passes it.
        ensure_stack_ptr(state, ptr, pc)?;
        let RegType::StackPtr { offset } = &state.regs[ptr.index()] else {
            unreachable!("ensure_stack_ptr admits only StackPtr (checked above)")
        };
        let start = i64::from(*offset);
        let size = u64::try_from(size_hi).map_err(|_| VerifyError::StackOverflow { pc })?;
        let end = start.checked_add_unsigned(size).ok_or(VerifyError::StackOverflow { pc })?;
        let bytes = i64::try_from(STACK_BYTES).map_err(|_| VerifyError::StackOverflow { pc })?;
        if start < -bytes || end > 0 {
            return Err(VerifyError::StackOverflow { pc });
        }
        let lo = usize::try_from(start + bytes).map_err(|_| VerifyError::StackOverflow { pc })?;
        let hi = usize::try_from(end - 1 + bytes).map_err(|_| VerifyError::StackOverflow { pc })?;
        if !state.stack_range_init(lo, hi) {
            return Err(VerifyError::UninitStackRead { pc, offset: *offset });
        }
        Ok(())
    }
}

/// Metadata bulk span against the valid suffix (split out for line
/// length): mirrors `check_csum_data` in window-relative coords (no
/// alignment: the byte-wise loop never trips).
fn check_meta_bulk(
    state: &VerifierState,
    base_off: &Range,
    size_hi: i64,
    pc: usize,
) -> Result<(), VerifyError> {
    let Some(meta_len) = state.meta_len else {
        return Err(VerifyError::NoPacketContext { pc });
    };
    if matches!(base_off, Range::Bottom) {
        return Ok(());
    }
    let out_of_bounds = || VerifyError::PacketOutOfBounds {
        pc,
        offset: 0,
        size: u8::try_from(size_hi).unwrap_or(u8::MAX),
        packet_len: meta_len,
    };
    let (lo, hi) = match base_off {
        Range::Interval { lo, hi } => (*lo, *hi),
        Range::Top => (i64::MIN, i64::MAX),
        Range::Bottom => return Ok(()),
    };
    let size = u64::try_from(size_hi).map_err(|_| out_of_bounds())?;
    let end_hi = hi.checked_add_unsigned(size).ok_or_else(out_of_bounds)?;
    let cap = i64::try_from(ebpf_vm::memory::MAX_ADJUST_GROWTH).map_err(|_| out_of_bounds())?;
    let floor = cap
        .checked_sub(i64::try_from(meta_len).map_err(|_| out_of_bounds())?)
        .ok_or_else(out_of_bounds)?;
    if lo < floor || end_hi > cap {
        return Err(out_of_bounds());
    }
    Ok(())
}

/// Staged-data readable-range proof for `check_csum_buffer` (split out
/// for line length): mirrors `check_data_bounds` without the alignment
/// check, against the given staged length.
fn check_csum_data(
    base_off: &Range,
    size_hi: i64,
    pc: usize,
    len: Option<usize>,
) -> Result<(), VerifyError> {
    let Some(len) = len else {
        return Err(VerifyError::NoDataContext { pc });
    };
    if matches!(base_off, Range::Bottom) {
        return Ok(());
    }
    let out_of_bounds = || VerifyError::DataOutOfBounds {
        pc,
        offset: 0,
        size: u8::try_from(size_hi).unwrap_or(u8::MAX),
        data_len: len,
    };
    let (lo, hi) = match base_off {
        Range::Interval { lo, hi } => (*lo, *hi),
        Range::Top => (i64::MIN, i64::MAX),
        Range::Bottom => return Ok(()),
    };
    let size = u64::try_from(size_hi).map_err(|_| out_of_bounds())?;
    let end_hi = hi.checked_add_unsigned(size).ok_or_else(out_of_bounds)?;
    let len_i64 = i64::try_from(len).map_err(|_| out_of_bounds())?;
    if lo < 0 || end_hi > len_i64 {
        return Err(out_of_bounds());
    }
    Ok(())
}

/// Checksum-field offset proof for the `csum_replace` helpers (split out
/// for line length and sharing): the offset must be scalar, and the
/// 2-byte field `[off, off+2)` must sit inside the packet. No alignment
/// check (the VM moves bytes, like `check_csum_buffer`).
fn check_csum_replace_offset(
    state: &VerifierState,
    offset_reg: Reg,
    pc: usize,
) -> Result<(), VerifyError> {
    // `Top` degrades through its `hi` (fails bounds naturally);
    // `Bottom` is dead code and passes without checking.
    let (lo, hi) = match &state.regs[offset_reg.index()] {
        RegType::Scalar(Range::Interval { lo, hi }) => (*lo, *hi),
        RegType::Scalar(Range::Top) => (i64::MIN, i64::MAX),
        RegType::Scalar(Range::Bottom) => return Ok(()),
        RegType::NotInit => return Err(VerifyError::UninitRegister { pc, reg: offset_reg.0 }),
        _ => {
            return Err(VerifyError::TypeMismatch {
                pc,
                register: offset_reg.0,
                expected: "scalar offset",
                found: "pointer",
            });
        }
    };
    let Some(len) = state.packet_len else {
        return Err(VerifyError::NoPacketContext { pc });
    };
    let out_of_bounds =
        || VerifyError::PacketOutOfBounds { pc, offset: 0, size: 2, packet_len: len };
    let end_hi = hi.checked_add_unsigned(2).ok_or_else(out_of_bounds)?;
    let len_i64 = i64::try_from(len).map_err(|_| out_of_bounds())?;
    if lo < 0 || end_hi > len_i64 {
        return Err(out_of_bounds());
    }
    Ok(())
}

/// `bpf_l3_csum_replace` (func 10): `r2` = checksum offset, `r3`/`r4`
/// = old/new field values (init only — values flow into arithmetic,
/// never into memory), `r5` = field width, exactly 2 or 4. `r1` is
/// ignored (the machine never reads the context; redirect precedent).
/// Effect is exact `r0 = 0`; no `may_write_memory` override
/// (packet-only write: stack marks stay valid, packet loads are `Top`).
#[derive(Debug, Clone, Copy)]
pub struct L3CsumReplace;

impl HelperSignature for L3CsumReplace {
    fn effect(&self, state: &mut VerifierState, pc: usize) -> Result<RegType, VerifyError> {
        check_csum_replace_offset(state, Reg(2), pc)?;
        ensure_init(state, Reg(3), pc)?;
        ensure_init(state, Reg(4), pc)?;
        match &state.regs[Reg(5).index()] {
            RegType::Scalar(Range::Interval { lo, hi }) if *lo == 2 && *hi == 2 => {}
            RegType::Scalar(Range::Interval { lo, hi }) if *lo == 4 && *hi == 4 => {}
            _ => return Err(VerifyError::InvalidCsumReplace { pc }),
        }
        Ok(RegType::Scalar(Range::exact(0)))
    }
}

/// `bpf_l4_csum_replace` (func 11): like `l3`, but the width rides in
/// the low 4 bits of `flags` (`r5`); upper flag bits are ignored
/// (`PSEUDO_HDR`/`MANGLED_0` change kernel bookkeeping, not the replace
/// arithmetic the lab runs).
#[derive(Debug, Clone, Copy)]
pub struct L4CsumReplace;

impl HelperSignature for L4CsumReplace {
    fn effect(&self, state: &mut VerifierState, pc: usize) -> Result<RegType, VerifyError> {
        check_csum_replace_offset(state, Reg(2), pc)?;
        ensure_init(state, Reg(3), pc)?;
        ensure_init(state, Reg(4), pc)?;
        let flags = match &state.regs[Reg(5).index()] {
            RegType::Scalar(Range::Interval { lo, hi }) if lo == hi => *lo,
            _ => return Err(VerifyError::InvalidCsumReplace { pc }),
        };
        match flags & 0xF {
            2 | 4 => Ok(RegType::Scalar(Range::exact(0))),
            _ => Err(VerifyError::InvalidCsumReplace { pc }),
        }
    }
}

/// Checksum-style offset proof shared by the adjust helpers (split out
/// for line length and sharing with `check_csum_replace_offset`'s
/// shape): the delta must be an exact scalar; the adjusted length must
/// stay in `[0, packet_len + 256]`.
fn check_adjust_len_offset(
    state: &VerifierState,
    offset_reg: Reg,
    pc: usize,
) -> Result<i64, VerifyError> {
    let delta = match &state.regs[offset_reg.index()] {
        RegType::Scalar(Range::Interval { lo, hi }) if lo == hi => *lo,
        // A range or `Top` cannot name the exact length the model
        // needs: fail-closed with the size variant, not the type one.
        RegType::Scalar(_) => return Err(VerifyError::InvalidXdpAdjust { pc }),
        RegType::NotInit => return Err(VerifyError::UninitRegister { pc, reg: offset_reg.0 }),
        _ => {
            return Err(VerifyError::TypeMismatch {
                pc,
                register: offset_reg.0,
                expected: "scalar offset",
                found: "pointer",
            });
        }
    };
    let Some(len) = state.packet_len else {
        return Err(VerifyError::NoPacketContext { pc });
    };
    let len_i64 = i64::try_from(len).map_err(|_| VerifyError::InvalidXdpAdjust { pc })?;
    let new_len = len_i64.checked_sub(delta).ok_or(VerifyError::InvalidXdpAdjust { pc })?;
    // Growth is capped at the kernel headroom (256); shrink cannot
    // underflow. `Top`/range deltas cannot name an exact length, so
    // they reject above rather than degrading.
    if delta < -256 || new_len < 0 {
        return Err(VerifyError::InvalidXdpAdjust { pc });
    }
    Ok(new_len)
}

/// `bpf_xdp_adjust_head` (func 44): `r2` is the signed byte delta
/// (negative grows the front with zeros, positive shrinks it). `r1` is
/// ignored (the machine never reads the context; redirect precedent —
/// even `NotInit` passes). On success the packet length becomes
/// `len - delta` and every `PacketPtr` register degrades to `Top`
/// (kernel invalidation: absolute offsets shift, so prior derivations
/// are stale). `DataPtr`/`MutDataPtr`/`MetaPtr`/`XdpMdPtr` stay valid
/// (staged data, metadata, and the context are unchanged). Effect is
/// exact `r0 = 0`; no `may_write_memory` override (packet-only write:
/// stack stays valid, packet loads are already `Top`).
#[derive(Debug, Clone, Copy)]
pub struct XdpAdjustHead;

impl HelperSignature for XdpAdjustHead {
    fn effect(&self, state: &mut VerifierState, pc: usize) -> Result<RegType, VerifyError> {
        let new_len = check_adjust_len_offset(state, Reg(2), pc)?;
        state.packet_len = usize::try_from(new_len).ok();
        for reg in &mut state.regs {
            if matches!(reg, RegType::PacketPtr { .. }) {
                *reg = RegType::Scalar(Range::Top);
            }
        }
        Ok(RegType::Scalar(Range::exact(0)))
    }
}

/// `bpf_xdp_adjust_tail` (func 65): `r2` is the signed byte delta
/// (negative grows the tail with zeros, positive truncates it). `r1`
/// is ignored like head. On success the packet length becomes
/// `len - delta` and every `PacketPtr` register degrades to `Top`
/// (conservative like head: the end moves, so absolute derivations
/// are stale). `DataPtr`/`MutDataPtr`/`MetaPtr`/`XdpMdPtr` stay valid
/// (staged data, metadata, and the context are unchanged). Effect is
/// exact `r0 = 0`; no `may_write_memory` override (packet-only write:
/// stack stays valid, packet loads are already `Top`).
#[derive(Debug, Clone, Copy)]
pub struct XdpAdjustTail;

impl HelperSignature for XdpAdjustTail {
    fn effect(&self, state: &mut VerifierState, pc: usize) -> Result<RegType, VerifyError> {
        let new_len = check_adjust_len_offset(state, Reg(2), pc)?;
        state.packet_len = usize::try_from(new_len).ok();
        for reg in &mut state.regs {
            if matches!(reg, RegType::PacketPtr { .. }) {
                *reg = RegType::Scalar(Range::Top);
            }
        }
        Ok(RegType::Scalar(Range::exact(0)))
    }
}

/// Metadata-length proof shared by the adjust-meta helper: the delta
/// must be an exact scalar; the resulting length must stay in
/// `[0, 256]` (the meta window cap, mirroring the packet growth cap —
/// validity is suffix-relative, never packet-relative).
fn check_adjust_meta_offset(
    state: &VerifierState,
    offset_reg: Reg,
    pc: usize,
) -> Result<usize, VerifyError> {
    let delta = match &state.regs[offset_reg.index()] {
        RegType::Scalar(Range::Interval { lo, hi }) if lo == hi => *lo,
        // A range or `Top` cannot name the exact length the model
        // needs: fail-closed with the size variant, not the type one.
        RegType::Scalar(_) => return Err(VerifyError::InvalidXdpAdjust { pc }),
        RegType::NotInit => return Err(VerifyError::UninitRegister { pc, reg: offset_reg.0 }),
        _ => {
            return Err(VerifyError::TypeMismatch {
                pc,
                register: offset_reg.0,
                expected: "scalar offset",
                found: "pointer",
            });
        }
    };
    let Some(meta_len) = state.meta_len else {
        return Err(VerifyError::NoPacketContext { pc });
    };
    let len_i64 = i64::try_from(meta_len).map_err(|_| VerifyError::InvalidXdpAdjust { pc })?;
    let new_len = len_i64.checked_sub(delta).ok_or(VerifyError::InvalidXdpAdjust { pc })?;
    // Growth is capped at the meta window (256); shrink cannot
    // underflow. `Top`/range deltas cannot name an exact length, so
    // they reject above rather than degrading.
    if !(0..=256).contains(&new_len) {
        return Err(VerifyError::InvalidXdpAdjust { pc });
    }
    usize::try_from(new_len).map_err(|_| VerifyError::InvalidXdpAdjust { pc })
}

/// `bpf_xdp_adjust_meta` (func 54): `r2` is the signed byte delta
/// (negative pushes `data_meta` back, growing the metadata area;
/// positive pulls it forward, shrinking it). `r1` is ignored like the
/// head/tail siblings. On success the staged length becomes
/// `meta_len - delta` and every `MetaPtr` register degrades to `Top`
/// (the front moves, so prior derivations are stale). `PacketPtr`
/// deliberately survives: `data`/`data_end` never move, so packet
/// derivations stay valid — this differs from head/tail on purpose.
/// `DataPtr`/`MutDataPtr`/`XdpMdPtr` stay valid (staged data and the
/// context are unchanged). Effect is exact `r0 = 0`; no
/// `may_write_memory` override (meta-only write: stack stays valid).
#[derive(Debug, Clone, Copy)]
pub struct XdpAdjustMeta;

impl HelperSignature for XdpAdjustMeta {
    fn effect(&self, state: &mut VerifierState, pc: usize) -> Result<RegType, VerifyError> {
        let new_len = check_adjust_meta_offset(state, Reg(2), pc)?;
        state.meta_len = Some(new_len);
        for reg in &mut state.regs {
            if matches!(reg, RegType::MetaPtr { .. }) {
                *reg = RegType::Scalar(Range::Top);
            }
        }
        Ok(RegType::Scalar(Range::exact(0)))
    }
}

/// `bpf_ktime_get_ns` (func 5): monotonic nanoseconds, unbounded above.
#[derive(Debug, Clone, Copy)]
pub struct KtimeNs;

impl HelperSignature for KtimeNs {
    fn effect(&self, _state: &mut VerifierState, _pc: usize) -> Result<RegType, VerifyError> {
        Ok(RegType::Scalar(Range::Interval { lo: 0, hi: i64::MAX }))
    }
}

/// `bpf_trace_printk` (func 6): return value is undefined in the spec.
#[derive(Debug, Clone, Copy)]
pub struct TracePrintk;

impl HelperSignature for TracePrintk {
    fn effect(&self, _state: &mut VerifierState, _pc: usize) -> Result<RegType, VerifyError> {
        Ok(RegType::Scalar(Range::Top))
    }
}

/// Resolve `r1` to an exact fd, rejecting uninitialized registers.
///
/// Returns `Ok(None)` when the fd is a non-exact range that cannot be tied
/// to a descriptor (callers degrade to `Top`); `Ok(Some(fd))` for a single
/// concrete value, as produced by `ldimm64` in practice.
fn map_fd(state: &VerifierState, pc: usize) -> Result<Option<i64>, VerifyError> {
    map_fd_in(state, Reg(1), pc)
}

/// `map_fd` reading the descriptor from an arbitrary register (tail calls
/// take the map in `r2`, every other helper in `r1`).
fn map_fd_in(state: &VerifierState, reg: Reg, pc: usize) -> Result<Option<i64>, VerifyError> {
    match &state.regs[reg.index()] {
        RegType::Scalar(Range::Interval { lo, hi }) if lo == hi => Ok(Some(*lo)),
        RegType::Scalar(_) => Ok(None),
        RegType::NotInit => Err(VerifyError::UninitRegister { pc, reg: reg.0 }),
        RegType::StackPtr { .. }
        | RegType::MapPtr { .. }
        | RegType::MaybeMapPtr { .. }
        | RegType::XdpMdPtr
        | RegType::PacketPtr { .. }
        | RegType::DataPtr { .. }
        | RegType::MutDataPtr { .. }
        | RegType::MetaPtr { .. }
        | RegType::MapValuePtr { .. }
        | RegType::TypedGlobalPtr { .. } => Err(VerifyError::TypeMismatch {
            pc,
            register: reg.0,
            expected: "scalar file descriptor",
            found: "pointer",
        }),
    }
}

/// Resolve a map-value base register.
///
/// Proven pointers yield their fd plus the proven offset; nullable
/// pointers reject (a lookup miss leaves no value behind, so there is
/// nothing safe to access); anything else yields `None` so the caller
/// uses the stack/packet path.
const fn map_value_fd(
    state: &VerifierState,
    base: Reg,
    pc: usize,
) -> Result<Option<(i64, Range)>, VerifyError> {
    match state.regs[base.index()] {
        RegType::MapPtr { fd, offset } => Ok(Some((fd, offset))),
        RegType::MaybeMapPtr { fd } => {
            Err(VerifyError::NullMapPtrAccess { pc, register: base.0, fd })
        }
        RegType::NotInit
        | RegType::Scalar(_)
        | RegType::StackPtr { .. }
        | RegType::XdpMdPtr
        | RegType::PacketPtr { .. }
        | RegType::DataPtr { .. }
        | RegType::MutDataPtr { .. }
        | RegType::MetaPtr { .. }
        | RegType::MapValuePtr { .. }
        | RegType::TypedGlobalPtr { .. } => Ok(None),
    }
}

/// Look up `fd` in the state's map table.
fn map_desc(state: &VerifierState, fd: i64) -> Option<&MapDesc> {
    usize::try_from(fd).ok().and_then(|i| state.maps.get(i)).and_then(Option::as_ref)
}

/// Prove a `[lo, hi + size)` span lies inside `len` bytes, returning the
/// clamped report offset and the end. Fails closed on negative starts and
/// overflowing or past-the-end spans (mirrors `map_span_bounds` without
/// the map descriptor coupling).
fn span_in(lo: i64, hi: i64, size: usize, len: usize) -> Result<(i32, usize), i32> {
    let report = || i32::try_from(lo).unwrap_or(if lo < 0 { i32::MIN } else { i32::MAX });
    if lo < 0 {
        return Err(report());
    }
    let width = i64::try_from(size).map_err(|_| report())?;
    let end = usize::try_from(hi.checked_add(width).ok_or_else(report)?).map_err(|_| report())?;
    if end > len {
        return Err(report());
    }
    Ok((report(), end))
}

/// Metadata map-key span (split out for line length): keys read through
/// any readable region (the VM copies key bytes via `read_guest_bytes`);
/// the span must fit the valid suffix, shifted into `[0, meta_len)` for
/// `span_in`.
fn check_meta_key(
    state: &VerifierState,
    offset: Range,
    size: usize,
    width: u8,
    pc: usize,
) -> Result<(), VerifyError> {
    let Some(meta_len) = state.meta_len else {
        return Err(VerifyError::NoPacketContext { pc });
    };
    let Range::Interval { lo, hi } = offset else {
        return Err(VerifyError::PacketOutOfBounds {
            pc,
            offset: i32::MAX,
            size: width,
            packet_len: meta_len,
        });
    };
    let floor = i64::try_from(ebpf_vm::memory::MAX_ADJUST_GROWTH.checked_sub(meta_len).ok_or(
        VerifyError::PacketOutOfBounds { pc, offset: i32::MAX, size: width, packet_len: meta_len },
    )?)
    .map_err(|_| VerifyError::PacketOutOfBounds {
        pc,
        offset: i32::MAX,
        size: width,
        packet_len: meta_len,
    })?;
    let shift = |v: i64| {
        v.checked_sub(floor).ok_or(VerifyError::PacketOutOfBounds {
            pc,
            offset: i32::MAX,
            size: width,
            packet_len: meta_len,
        })
    };
    span_in(shift(lo)?, shift(hi)?, size, meta_len).map_err(|off| {
        VerifyError::PacketOutOfBounds { pc, offset: off, size: width, packet_len: meta_len }
    })?;
    Ok(())
}

/// Validate a map key/value pointer: its `size` bytes must be readable
/// from its region.
///
/// Stack pointers additionally prove per-byte initialization (only
/// stack tracks that); packet, staged-data, and map-value bytes are
/// fully initialized by construction, so region containment suffices
/// there. The VM reads key bytes from any region
/// (`read_guest_bytes`), so a region pointer verifies exactly when
/// its span fits. Everything else keeps the [`ensure_stack_ptr`]
/// errors (nullability still rejects at key position — only
/// dereference refines it away).
// Every readable region's key-span proof lives in this one match.
#[allow(clippy::too_many_lines)]
fn check_map_ptr(state: &VerifierState, r: Reg, size: usize, pc: usize) -> Result<(), VerifyError> {
    let width = u8::try_from(size).map_err(|_| VerifyError::StackOverflow { pc })?;
    match state.regs[r.index()].clone() {
        RegType::StackPtr { .. } => {
            ensure_stack_ptr(state, r, pc)?;
            let base_off = state.regs[r.index()].stack_offset().unwrap_or(0);
            let (start, lo, hi) = byte_range(base_off, 0, width, pc)?;
            if !state.stack_range_init(lo, hi) {
                return Err(VerifyError::UninitStackRead { pc, offset: start });
            }
            Ok(())
        }
        RegType::PacketPtr { offset } => {
            let Some(len) = state.packet_len else {
                return Err(VerifyError::NoPacketContext { pc });
            };
            let Range::Interval { lo, hi } = offset else {
                return Err(VerifyError::PacketOutOfBounds {
                    pc,
                    offset: i32::MAX,
                    size: width,
                    packet_len: len,
                });
            };
            span_in(lo, hi, size, len).map_err(|off| VerifyError::PacketOutOfBounds {
                pc,
                offset: off,
                size: width,
                packet_len: len,
            })?;
            Ok(())
        }
        RegType::DataPtr { offset } => {
            let Some(len) = state.data_len else {
                return Err(VerifyError::NoDataContext { pc });
            };
            let Range::Interval { lo, hi } = offset else {
                return Err(VerifyError::DataOutOfBounds {
                    pc,
                    offset: i32::MAX,
                    size: width,
                    data_len: len,
                });
            };
            span_in(lo, hi, size, len).map_err(|off| VerifyError::DataOutOfBounds {
                pc,
                offset: off,
                size: width,
                data_len: len,
            })?;
            Ok(())
        }
        RegType::MutDataPtr { offset } => {
            let Some(len) = state.writable_data_len else {
                return Err(VerifyError::NoDataContext { pc });
            };
            let Range::Interval { lo, hi } = offset else {
                return Err(VerifyError::DataOutOfBounds {
                    pc,
                    offset: i32::MAX,
                    size: width,
                    data_len: len,
                });
            };
            span_in(lo, hi, size, len).map_err(|off| VerifyError::DataOutOfBounds {
                pc,
                offset: off,
                size: width,
                data_len: len,
            })?;
            Ok(())
        }
        RegType::MetaPtr { offset } => check_meta_key(state, offset, size, width, pc),
        RegType::TypedGlobalPtr { btf_id, offset } => {
            let value_len = state
                .typed_global_lens
                .iter()
                .find(|(id, _)| *id == btf_id)
                .map_or(0, |(_, len)| *len);
            let Range::Interval { lo, hi } = offset else {
                return Err(VerifyError::TypedGlobalOutOfBounds {
                    pc,
                    offset: i32::MAX,
                    size: width,
                    data_len: value_len,
                });
            };
            span_in(lo, hi, size, value_len).map_err(|off| {
                VerifyError::TypedGlobalOutOfBounds {
                    pc,
                    offset: off,
                    size: width,
                    data_len: value_len,
                }
            })?;
            Ok(())
        }
        RegType::MapValuePtr { fd, offset } => {
            let value_size = state
                .map_value_lens
                .get(usize::try_from(fd).unwrap_or(usize::MAX))
                .copied()
                .unwrap_or(0);
            let Range::Interval { lo, hi } = offset else {
                return Err(VerifyError::MapValueOutOfBounds {
                    pc,
                    fd: i64::from(fd),
                    offset: i32::MAX,
                    size: width,
                    value_size,
                });
            };
            span_in(lo, hi, size, value_size).map_err(|off| VerifyError::MapValueOutOfBounds {
                pc,
                fd: i64::from(fd),
                offset: off,
                size: width,
                value_size,
            })?;
            Ok(())
        }
        RegType::MapPtr { fd, offset } => {
            let Some(desc) = map_desc(state, fd) else {
                return Err(VerifyError::BadMapFd { pc, fd });
            };
            // Huge key sizes fail closed (the span overflows everything).
            let extra = i64::try_from(size).unwrap_or(i64::MAX);
            // Scratch values share the map span proof (whole-span and
            // member checks included); the value image is fully
            // initialized, so no init tracking.
            let Range::Interval { lo, hi } = offset else {
                return Err(VerifyError::MapValueOutOfBounds {
                    pc,
                    fd,
                    offset: i32::MAX,
                    size: width,
                    value_size: desc.value_size,
                });
            };
            let _ = map_span_bounds(desc, fd, lo, hi, extra, width, pc)?;
            Ok(())
        }
        _ => ensure_stack_ptr(state, r, pc),
    }
}

/// `bpf_map_lookup_elem` (func 1): `r1` = fd, `r2` = key pointer.
///
/// Returns [`RegType::MaybeMapPtr`] on a known fd: a miss yields `0` at
/// runtime, so callers must prove non-null (immediate `== 0` / `!= 0`)
/// before dereferencing. A non-exact fd range cannot be tied to a
/// descriptor, so it degrades to `Top` (sound: the caller can do nothing
/// precise with it). Unknown exact fds reject.
#[derive(Debug, Clone, Copy)]
pub struct MapLookup;

impl HelperSignature for MapLookup {
    fn effect(&self, state: &mut VerifierState, pc: usize) -> Result<RegType, VerifyError> {
        let Some(fd) = map_fd(state, pc)? else {
            return Ok(RegType::Scalar(Range::Top));
        };
        let Some(desc) = map_desc(state, fd) else {
            return Err(VerifyError::BadMapFd { pc, fd });
        };

        check_map_ptr(state, Reg(2), desc.key_size, pc)?;
        Ok(RegType::MaybeMapPtr { fd })
    }
}

/// `bpf_map_update_elem` (func 2): `r1` = fd, `r2` = key, `r3` = value.
///
/// Returns exact `0` (success is modeled; width mismatches and flag
/// violations are runtime `r0 = -1` in the VM, which the verifier
/// over-approximates by accepting the call shape only).
#[derive(Debug, Clone, Copy)]
pub struct MapUpdate;

impl HelperSignature for MapUpdate {
    fn effect(&self, state: &mut VerifierState, pc: usize) -> Result<RegType, VerifyError> {
        let Some(fd) = map_fd(state, pc)? else {
            return Ok(RegType::Scalar(Range::Top));
        };
        let Some(desc) = map_desc(state, fd) else {
            return Err(VerifyError::BadMapFd { pc, fd });
        };

        check_map_ptr(state, Reg(2), desc.key_size, pc)?;
        check_map_ptr(state, Reg(3), desc.value_size, pc)?;
        Ok(RegType::Scalar(Range::exact(0)))
    }
}

/// `bpf_map_delete_elem` (func 3): `r1` = fd, `r2` = key.
///
/// Same contract as [`MapUpdate`].
#[derive(Debug, Clone, Copy)]
pub struct MapDelete;

impl HelperSignature for MapDelete {
    fn effect(&self, state: &mut VerifierState, pc: usize) -> Result<RegType, VerifyError> {
        let Some(fd) = map_fd(state, pc)? else {
            return Ok(RegType::Scalar(Range::Top));
        };
        let Some(desc) = map_desc(state, fd) else {
            return Err(VerifyError::BadMapFd { pc, fd });
        };

        check_map_ptr(state, Reg(2), desc.key_size, pc)?;
        Ok(RegType::Scalar(Range::exact(0)))
    }
}

/// `bpf_tail_call` (func 12): `r1` = ctx, `r2` = prog-array fd,
/// `r3` = index.
///
/// A hit never returns, so the fallthrough state is exactly `r0 = 0`
/// (the runtime miss value) — even for a fuzzy fd, since a taken jump
/// cannot reach the fallthrough. The target entries are verified
/// standalone, so the call site only pins the shapes that make the jump
/// land in a verified state: context in `r1`, a `ProgArray` fd, and an
/// initialized scalar index. Loop-contained tail calls are accepted: a
/// taken jump leaves the loop (the fallthrough trip bound still holds)
/// and the runtime 33-deep chain limit bounds ping-pong.
#[derive(Debug, Clone, Copy)]
pub struct TailCall;

impl HelperSignature for TailCall {
    fn effect(&self, state: &mut VerifierState, pc: usize) -> Result<RegType, VerifyError> {
        if !matches!(state.regs[Reg(1).index()], RegType::XdpMdPtr) {
            ensure_init(state, Reg(1), pc)?;
            return Err(VerifyError::InvalidTailCall { pc });
        }
        let Some(fd) = map_fd_in(state, Reg(2), pc)? else {
            return Ok(RegType::Scalar(Range::exact(0)));
        };
        let Some(desc) = map_desc(state, fd) else {
            return Err(VerifyError::BadMapFd { pc, fd });
        };
        if desc.map_type != ebpf_vm::MapType::ProgArray {
            return Err(VerifyError::InvalidTailCall { pc });
        }
        match &state.regs[Reg(3).index()] {
            RegType::Scalar(_) => {}
            RegType::NotInit => return Err(VerifyError::UninitRegister { pc, reg: 3 }),
            _ => return Err(VerifyError::InvalidTailCall { pc }),
        }
        Ok(RegType::Scalar(Range::exact(0)))
    }
}

/// `bpf_redirect_map` (func 51): `r1` = devmap fd, `r2` = index,
/// `r3` = flags.
///
/// A hit always redirects, so the fallthrough state is exactly
/// `XDP_REDIRECT` (4) — even for a fuzzy fd, since a taken redirect
/// cannot reach the fallthrough. The call site only pins the shapes
/// that make the redirect valid: a `DevMap` fd and initialized
/// scalar index/flags (flags stay lenient: the lab broadcasts
/// nothing, so every flag value executes identically).
#[derive(Debug, Clone, Copy)]
pub struct RedirectMap;

impl HelperSignature for RedirectMap {
    fn effect(&self, state: &mut VerifierState, pc: usize) -> Result<RegType, VerifyError> {
        // The runtime yields 4 unconditionally (no miss path: a bad
        // shape is a verifier-time rejection, not a runtime fork), so
        // the fallthrough is exact 4 even for a fuzzy fd — unlike a
        // tail-call miss, there is no 0-valued path to join.
        let Some(fd) = map_fd_in(state, Reg(1), pc)? else {
            return Ok(RegType::Scalar(Range::exact(4)));
        };
        let Some(desc) = map_desc(state, fd) else {
            return Err(VerifyError::BadMapFd { pc, fd });
        };
        if desc.map_type != ebpf_vm::MapType::DevMap {
            return Err(VerifyError::InvalidRedirectMap { pc });
        }
        match &state.regs[Reg(2).index()] {
            RegType::Scalar(_) => {}
            RegType::NotInit => return Err(VerifyError::UninitRegister { pc, reg: 2 }),
            _ => return Err(VerifyError::InvalidRedirectMap { pc }),
        }
        match &state.regs[Reg(3).index()] {
            RegType::Scalar(_) => {}
            RegType::NotInit => return Err(VerifyError::UninitRegister { pc, reg: 3 }),
            _ => return Err(VerifyError::InvalidRedirectMap { pc }),
        }
        Ok(RegType::Scalar(Range::exact(4)))
    }
}

/// `bpf_redirect_neigh` (func 152): `r1` = ifindex, `r2` = params
/// (must be null), `r3` = plen (must be 0 with null params), `r4` =
/// flags (reserved, must be 0). Only the uapi null-params form
/// verifies — the lab has no struct-pointer discipline, so any
/// non-null params reject fail-closed. On success the packet
/// redirects, so the fallthrough state is exact `XDP_REDIRECT` (4),
/// like the other redirect helpers. No `may_write_memory` override
/// (pure, like its neighbors).
#[derive(Debug, Clone, Copy)]
pub struct RedirectNeigh;

impl HelperSignature for RedirectNeigh {
    fn effect(&self, state: &mut VerifierState, pc: usize) -> Result<RegType, VerifyError> {
        match &state.regs[Reg(1).index()] {
            RegType::Scalar(_) => {}
            RegType::NotInit => return Err(VerifyError::UninitRegister { pc, reg: 1 }),
            _ => return Err(VerifyError::InvalidRedirectNeigh { pc }),
        }
        match &state.regs[Reg(2).index()] {
            RegType::Scalar(Range::Interval { lo, hi }) if lo == hi && *lo == 0 => {}
            RegType::NotInit => return Err(VerifyError::UninitRegister { pc, reg: 2 }),
            _ => return Err(VerifyError::InvalidRedirectNeigh { pc }),
        }
        match &state.regs[Reg(3).index()] {
            RegType::Scalar(Range::Interval { lo, hi }) if lo == hi && *lo == 0 => {}
            RegType::NotInit => return Err(VerifyError::UninitRegister { pc, reg: 3 }),
            _ => return Err(VerifyError::InvalidRedirectNeigh { pc }),
        }
        match &state.regs[Reg(4).index()] {
            RegType::Scalar(Range::Interval { lo, hi }) if lo == hi && *lo == 0 => {}
            RegType::NotInit => return Err(VerifyError::UninitRegister { pc, reg: 4 }),
            _ => return Err(VerifyError::InvalidRedirectNeigh { pc }),
        }
        Ok(RegType::Scalar(Range::exact(4)))
    }
}

/// `bpf_rdonly_cast` kfunc: pointer identity. The lab has no BTF-typed
/// pointer qualifiers, so the abstract transfer preserves `r1`'s type;
/// the VM returns the same register value.
#[derive(Debug, Clone, Copy)]
pub struct RdonlyCast;

impl HelperSignature for RdonlyCast {
    fn effect(&self, state: &mut VerifierState, pc: usize) -> Result<RegType, VerifyError> {
        match &state.regs[Reg(1).index()] {
            RegType::NotInit => Err(VerifyError::UninitRegister { pc, reg: 1 }),
            RegType::Scalar(_) => Err(VerifyError::TypeMismatch {
                pc,
                register: 1,
                expected: "pointer",
                found: "scalar",
            }),
            ty => Ok(ty.clone()),
        }
    }
}

/// `bpf_get_current_pid_tgid` (func 14): pure, returns the fixed
/// packed TGID/PID value shared with the VM.
#[derive(Debug, Clone, Copy)]
pub struct CurrentPidTgid;

impl HelperSignature for CurrentPidTgid {
    fn effect(&self, _state: &mut VerifierState, _pc: usize) -> Result<RegType, VerifyError> {
        Ok(RegType::Scalar(Range::exact(ebpf_vm::PID_TGID_RESULT)))
    }
}

/// `bpf_get_current_uid_gid` (func 15): pure, returns the fixed
/// packed GID/UID value shared with the VM.
#[derive(Debug, Clone, Copy)]
pub struct CurrentUidGid;

impl HelperSignature for CurrentUidGid {
    fn effect(&self, _state: &mut VerifierState, _pc: usize) -> Result<RegType, VerifyError> {
        Ok(RegType::Scalar(Range::exact(ebpf_vm::UID_GID_RESULT)))
    }
}

/// Registry of known helper signatures, keyed by helper id.
///
/// Zero-sized: lookups are a `match` over `&'static` instances, so there
/// is no `HashMap` allocation, no hashing, and no `Box` per helper.
/// Unknown ids still reject with [`VerifyError::UnknownHelper`].
#[derive(Debug, Clone, Copy, Default)]
pub struct HelperSignatureRegistry;

impl HelperSignatureRegistry {
    /// Registry with the built-in helpers (map lookup/update/delete,
    /// tail call, prandom, ktime, printk, smp id, redirect, redirect
    /// map, csum diff, csum replace, xdp adjust head, xdp adjust tail,
    /// redirect neigh, process identity, and the `bpf_rdonly_cast`
    /// kfunc).
    #[must_use]
    pub const fn built_in() -> Self {
        Self
    }

    /// Look up a helper by id.
    #[must_use]
    pub fn get(&self, func: u32) -> Option<&dyn HelperSignature> {
        static PRANDOM: PrandomU32 = PrandomU32;
        static KTIME: KtimeNs = KtimeNs;
        static PRINTK: TracePrintk = TracePrintk;
        static SMP: SmpProcessorId = SmpProcessorId;
        static REDIRECT: Redirect = Redirect;
        static CSUMDIFF: CsumDiff = CsumDiff;
        static L3REPLACE: L3CsumReplace = L3CsumReplace;
        static L4REPLACE: L4CsumReplace = L4CsumReplace;
        static ADJUSTHEAD: XdpAdjustHead = XdpAdjustHead;
        static ADJUSTTAIL: XdpAdjustTail = XdpAdjustTail;
        static ADJUSTMETA: XdpAdjustMeta = XdpAdjustMeta;
        static LOOKUP: MapLookup = MapLookup;
        static UPDATE: MapUpdate = MapUpdate;
        static DELETE: MapDelete = MapDelete;
        static TAILCALL: TailCall = TailCall;
        static REDIRECTMAP: RedirectMap = RedirectMap;
        static REDIRECTNEIGH: RedirectNeigh = RedirectNeigh;
        static RDONLYCAST: RdonlyCast = RdonlyCast;
        static PIDTGID: CurrentPidTgid = CurrentPidTgid;
        static UIDGID: CurrentUidGid = CurrentUidGid;
        match func {
            1 => Some(&LOOKUP),
            2 => Some(&UPDATE),
            3 => Some(&DELETE),
            12 => Some(&TAILCALL),
            7 => Some(&PRANDOM),
            5 => Some(&KTIME),
            6 => Some(&PRINTK),
            8 => Some(&SMP),
            14 => Some(&PIDTGID),
            15 => Some(&UIDGID),
            23 => Some(&REDIRECT),
            51 => Some(&REDIRECTMAP),
            152 => Some(&REDIRECTNEIGH),
            28 => Some(&CSUMDIFF),
            10 => Some(&L3REPLACE),
            11 => Some(&L4REPLACE),
            44 => Some(&ADJUSTHEAD),
            65 => Some(&ADJUSTTAIL),
            54 => Some(&ADJUSTMETA),
            ebpf_vm::KFUNC_RDONLY_CAST_ID => Some(&RDONLYCAST),
            _ => None,
        }
    }
}

/// Verify a decoded program against its CFG.
///
/// Fixed-point worklist with threshold widening: joins propagate states
/// forward, and blocks re-joined more than
/// [`VerifyConfig::widening_threshold`] times switch to
/// [`VerifierState::widen`] to guarantee convergence on loops.
/// Verdict-only verification with the default [`VerifyConfig`]
/// (widening 16, no maps); the returned trace is empty. See
/// [`verify_traced`] for the JSON-trace variant or [`verify_with_config`]
/// to tune widening/maps.
///
/// # Errors
///
/// Returns the first per-instruction safety violation.
pub fn verify(insns: &[Insn], cfg: &Cfg) -> Result<VerifiedProgram, VerifyError> {
    verify_with_config(insns, cfg, &VerifyConfig::default())
}

/// Build the fd-indexed map table (index 0 always `None`).
///
/// The table is capped at [`MAX_MAP_FD`]: oversized fds are simply absent
/// (lookups miss → [`VerifyError::BadMapFd`] at use), so a hostile
/// `--maps` file can never force a multi-gigabyte allocation here.
/// Duplicate fds were rejected when the descriptors were built, so a
/// second claim here keeps the first (defensive; unreachable through
/// [`build_stores`](ebpf_vm::maps::build_stores)).
fn build_map_table(config: &VerifyConfig) -> Vec<Option<MapDesc>> {
    let max_fd = config.maps.iter().map(|d| d.fd).max().unwrap_or(0);
    let capped = max_fd.clamp(0, MAX_MAP_FD);
    let table_len = usize::try_from(capped).unwrap_or(0) + 1;
    let mut table: Vec<Option<MapDesc>> = Vec::with_capacity(table_len);

    table.resize_with(table_len, || None);
    for desc in &config.maps {
        if let Ok(i) = usize::try_from(desc.fd)
            && i < table_len
            && table[i].is_none()
        {
            table[i] = Some(desc.clone());
        }
    }
    table
}

/// Verdict-only verification with an explicit [`VerifyConfig`] (e.g.
/// custom widening threshold or map descriptors). No trace is built —
/// use [`verify_traced`] for the JSON-trace variant.
///
/// # Errors
///
/// Returns the first per-instruction safety violation.
pub fn verify_with_config(
    insns: &[Insn],
    cfg: &Cfg,
    config: &VerifyConfig,
) -> Result<VerifiedProgram, VerifyError> {
    verify_core(insns, cfg, config, false)
}

/// Verify while collecting the per-PC trace (the JSON schema input).
///
/// The trace path costs several times the verdict path, so rendering is
/// an entry-point choice rather than a config knob: verdict-only callers
/// cannot pay for it by accident.
///
/// # Errors
///
/// Returns the first per-instruction safety violation.
pub fn verify_traced(
    insns: &[Insn],
    cfg: &Cfg,
    config: &VerifyConfig,
) -> Result<VerifiedProgram, VerifyError> {
    verify_core(insns, cfg, config, true)
}

/// Block-indexed worklist driver: the pending queue plus its
/// already-queued flags.
///
/// Items are CFG nodes, never raw PCs — every worklist array below is
/// sized by block count, not instruction count, so a single-block
/// program keeps one live slot per array instead of hundreds of dead ones.
/// The flag turns push-then-discard-late into push-only-if-pending: re-merges
///  into an already-queued block skip the redundant push/pop pair entirely.
struct BlockWorklist {
    queue: VecDeque<NodeIndex>,
    queued: Vec<bool>,
}

impl BlockWorklist {
    fn with_capacity(blocks: usize) -> Self {
        Self { queue: VecDeque::with_capacity(blocks), queued: vec![false; blocks] }
    }

    fn push(&mut self, node: NodeIndex) {
        if !self.queued[node.index()] {
            self.queued[node.index()] = true;
            self.queue.push_back(node);
        }
    }

    fn pop(&mut self) -> Option<NodeIndex> {
        self.queue.pop_front().inspect(|node| {
            self.queued[node.index()] = false;
        })
    }
}

/// Shared worklist core. `collect_trace` gates the disassembly render
/// and every per-PC allocation: verdict-only runs build no trace strings
/// at all (trace discipline).
fn verify_core(
    insns: &[Insn],
    cfg: &Cfg,
    config: &VerifyConfig,
    collect_trace: bool,
) -> Result<VerifiedProgram, VerifyError> {
    let mut entries = vec![0usize];
    for &pc in &config.call_sites {
        let Some(Insn::Call { func }) = insns.get(pc) else {
            return Err(VerifyError::CrossSubprogramJump { pc });
        };
        let Ok(target) = usize::try_from(*func) else {
            return Err(VerifyError::CrossSubprogramJump { pc });
        };
        if target >= insns.len() {
            return Err(VerifyError::CrossSubprogramJump { pc });
        }
        entries.push(target);
    }

    entries.sort_unstable();
    entries.dedup();
    let entries_pc: Vec<_> = entries.iter().copied().map(ebpf_cfg::Pc).collect();
    let linked_cfg = if config.call_sites.is_empty() {
        cfg.clone()
    } else {
        ebpf_cfg::build_cfg_with_entries(insns, &entries_pc).map_err(|_| {
            VerifyError::CrossSubprogramJump { pc: config.call_sites.first().copied().unwrap_or(0) }
        })?
    };

    let owners = subprogram_owners(&linked_cfg, &entries);
    // Per-entry invocation costs for loop-call composition (see
    // `bound.rs`): nested callee enforcement completes inside the
    // transfer before the caller's runs, so every body call site
    // hits this table; a miss fails closed as `UnboundedLoop`.
    let mut costs = Vec::new();
    let mut loop_costs = Vec::new();
    verify_from(
        insns,
        &linked_cfg,
        config,
        collect_trace,
        0,
        None,
        &mut Vec::new(),
        &entries,
        &owners,
        &mut costs,
        &mut loop_costs,
    )
    .map(|(verified, _)| verified)
}

/// Assigns each CFG block to the first subprogram entry that reaches it.
fn subprogram_owners(cfg: &Cfg, entries: &[usize]) -> Vec<usize> {
    let mut owners = vec![usize::MAX; cfg.graph.node_count()];
    for &entry_pc in entries {
        let entry_block = cfg.block_at(ebpf_cfg::Pc(entry_pc));
        let mut queue = VecDeque::from([entry_block]);
        while let Some(node) = queue.pop_front() {
            let block = node.index();
            let start = cfg.graph[node].start.0;
            if start != entry_pc && entries.binary_search(&start).is_ok() {
                continue;
            }
            if owners[block] != usize::MAX {
                continue;
            }

            owners[block] = entry_pc;
            for edge in cfg.graph.edges(node) {
                queue.push_back(edge.target());
            }
        }
    }
    owners
}

/// Verifies one subprogram entry and returns the join of its reachable exits.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn verify_from(
    insns: &[Insn],
    cfg: &Cfg,
    config: &VerifyConfig,
    collect_trace: bool,
    entry_pc: usize,
    initial: Option<VerifierState>,
    active_entries: &mut Vec<usize>,
    entries: &[usize],
    owners: &[usize],
    costs: &mut Vec<(usize, u64)>,
    loop_costs: &mut Vec<(usize, u64)>,
) -> Result<(VerifiedProgram, Option<VerifierState>), VerifyError> {
    let helpers = HelperSignatureRegistry::built_in();
    // The trace's disassembly is derived here from the same `Insn` stream
    // being verified, so a caller can never feed it a mismatched string.
    // Verdict-only runs pay nothing for this.
    let disasm = collect_trace.then(|| ebpf_disasm::disassemble(insns));
    let disasm_lines: Vec<&str> =
        disasm.as_deref().map_or_else(Vec::new, |text| text.lines().collect());

    let map_table = build_map_table(config);
    // Worklist bookkeeping is block-indexed (sized by block count, not
    // instruction count): only block starts ever carry states. `visited`
    // below stays per-PC — it counts instructions, not blocks.
    let block_count = cfg.graph.node_count();
    let entry = cfg.block_at(ebpf_cfg::Pc(entry_pc)).index();
    active_entries.push(entry_pc);
    let mut states: Vec<Option<VerifierState>> = vec![None; block_count];
    // XDP entry (`r1 = xdp_md`) exactly when a packet length is configured;
    // otherwise the legacy entry (`r1` uninitialized) so non-packet
    // programs verify exactly as before. Staged data length rides along
    // in both modes (data loads only need the length, not an entry type).
    let mut entry_state = initial.unwrap_or_else(|| {
        if entry_pc == 0 {
            if config.packet_len.is_some() {
                VerifierState::initial_xdp(config.packet_len, map_table)
            } else {
                VerifierState::initial_with_maps(map_table)
            }
        } else {
            let mut state = VerifierState::initial_with_maps(map_table);
            state.packet_len = config.packet_len;
            state.meta_len = config.packet_len.map(|_| 0);
            state
        }
    });

    entry_state.data_len = config.data_len;
    entry_state.writable_data_len = config.writable_data_len;
    entry_state.map_value_lens =
        vec![0; usize::try_from(ebpf_vm::maps::MAX_MAP_FD).unwrap_or(0) + 1];
    for (fd, len) in &config.map_value_fds {
        if let Some(slot) = usize::try_from(*fd).ok()
            && let Some(dst) = entry_state.map_value_lens.get_mut(slot)
        {
            *dst = *len;
        }
    }
    entry_state.typed_global_lens.clone_from(&config.typed_global_lens);
    entry_state.typed_global_layouts.clone_from(&config.typed_global_layouts);
    entry_state.rodata_layouts.clone_from(&config.rodata_layouts);
    entry_state.writable_data_layouts.clone_from(&config.writable_data_layouts);
    states[entry] = Some(entry_state);
    // First-visit register snapshots for iteration-bound inference (see
    // `bound.rs`): the registers on a loop header's first arrival are
    // pre-widening and entry-guard-refined by RPO-order construction —
    // recording here (arrival, not processing) is what keeps latch
    // feedback out, since a header always arrives before its latch can
    // propagate (dominance). Post-widening ranges would be useless as
    // init values. Allocated only when the graph can loop.
    let mut snapshots: Vec<Option<[RegType; 11]>> = vec![None; block_count];
    if ebpf_cfg::has_back_edge(cfg) {
        snapshots[entry] = states[entry].as_ref().map(|st| st.regs.clone());
    }

    // `states_gen[block]` bumps on every input change; `processed_gen[block]`
    // records the last generation processed. Equal generations mean the
    // block was already processed with this exact input
    // Terminates: joins are monotone, and widening after
    // `widening_threshold` re-joins forces finite ascent (each widening
    // strictly grows at least one register toward Top).
    let mut states_gen: Vec<u32> = vec![0; block_count];
    states_gen[entry] = 1;
    let mut processed_gen: Vec<u32> = vec![u32::MAX; block_count];
    let mut block_iterations: Vec<usize> = vec![0; block_count];
    let mut worklist = BlockWorklist::with_capacity(block_count);
    // Precomputed CFG RPO is rooted at the main entry and excludes
    // disconnected function sections. Compute this entry's postorder once,
    // then reverse it and retain only blocks owned by this subprogram.
    let mut dfs = petgraph::visit::DfsPostOrder::new(&cfg.graph, NodeIndex::new(entry));
    let mut entry_rpo = Vec::new();
    while let Some(node) = dfs.next(&cfg.graph) {
        entry_rpo.push(node);
    }

    entry_rpo.reverse();
    for node in entry_rpo {
        if owners.get(node.index()).copied() == Some(entry_pc) {
            worklist.push(node);
        }
    }

    let mut trace: Vec<TraceEntry> =
        if collect_trace { Vec::with_capacity(insns.len()) } else { Vec::new() };
    let mut visited = vec![false; insns.len()];
    let mut total_pc: usize = 0;
    let mut exit_state: Option<VerifierState> = None;
    while let Some(node) = worklist.pop() {
        let block = node.index();
        if processed_gen[block] == states_gen[block] {
            continue;
        }

        processed_gen[block] = states_gen[block];
        let bb = &cfg.graph[node];
        let block_start = bb.start.0;
        let block_end = bb.end.0;
        let Some(state) = states[block].clone() else { continue };
        let mut current = state;
        let last_jump = jump_info(&insns[block_end - 1]);
        let last_jump_reg = jump_info_reg(&insns[block_end - 1]);
        for (i, insn) in insns[block_start..block_end].iter().enumerate() {
            let pc = block_start + i;
            if matches!(insn, Insn::Call { .. }) && config.call_sites.contains(&pc) {
                verify_subprogram_call(
                    pc,
                    insn,
                    &mut current,
                    insns,
                    cfg,
                    config,
                    &mut trace,
                    &mut total_pc,
                    collect_trace,
                    active_entries,
                    entries,
                    owners,
                    costs,
                    loop_costs,
                )?;
            } else if matches!(insn, Insn::Call { func: 181 }) {
                verify_loop_call(
                    pc,
                    insn,
                    &mut current,
                    insns,
                    cfg,
                    config,
                    &mut trace,
                    &mut total_pc,
                    collect_trace,
                    active_entries,
                    entries,
                    costs,
                    loop_costs,
                )?;
            } else {
                check_and_transfer(pc, insn, &mut current, helpers)?;
            }
            if !visited[pc] {
                visited[pc] = true;
                total_pc += 1;
            }
            if collect_trace {
                trace.push(TraceEntry {
                    pc,
                    insns: disasm_lines.get(pc).unwrap_or(&"").trim().to_string(),
                    regs: std::array::from_fn(|i| format_reg(i, &current.regs[i])),
                    stack_init: format_stack(&current.stack_init),
                    action: describe_action(insn),
                });
            }
        }

        // Propagate to successor blocks. All but the last edge refine a
        // clone of the block-exit state; the last edge takes ownership of
        // `current` outright (the refined register is read from `out`
        // before it changes — still the unrefined block-exit state), so a
        // single-successor block propagates with zero full-state clones.
        // `edges(node)` is re-entrant (fresh iterator, stable order), so
        // count first and re-walk instead of collecting into a Vec — no
        // per-visit allocation.
        let n_succ = cfg.graph.edges(node).count();
        if n_succ == 0 {
            if matches!(insns.get(block_end.saturating_sub(1)), Some(Insn::Exit)) {
                match &mut exit_state {
                    Some(exit) => {
                        let _ = exit.join_assign(&current);
                    }
                    None => exit_state = Some(current),
                }
            }
            continue; // exit block: no successors
        }
        for edge in cfg.graph.edges(node).take(n_succ - 1) {
            if owners.get(edge.target().index()).copied() != Some(entry_pc) {
                return Err(VerifyError::CrossSubprogramJump { pc: block_end - 1 });
            }

            let mut out = current.clone();
            refine_edge(&mut out, *edge.weight(), last_jump, last_jump_reg);
            merge_successor(
                &mut MergeCtx {
                    states: &mut states,
                    states_gen: &mut states_gen,
                    block_iterations: &mut block_iterations,
                    worklist: &mut worklist,
                    snapshots: &mut snapshots,
                },
                edge.target(),
                out,
                config.widening_threshold,
            );
        }
        if let Some(edge) = cfg.graph.edges(node).nth(n_succ - 1) {
            if owners.get(edge.target().index()).copied() != Some(entry_pc) {
                return Err(VerifyError::CrossSubprogramJump { pc: block_end - 1 });
            }

            let mut out = current;
            refine_edge(&mut out, *edge.weight(), last_jump, last_jump_reg);
            merge_successor(
                &mut MergeCtx {
                    states: &mut states,
                    states_gen: &mut states_gen,
                    block_iterations: &mut block_iterations,
                    worklist: &mut worklist,
                    snapshots: &mut snapshots,
                },
                edge.target(),
                out,
                config.widening_threshold,
            );
        }
    }

    // Iteration bounds now that the fixed point holds: every natural
    // loop needs a proven trip count fitting the configured budget (see
    // `bound.rs` and the module-level bounded-loop contract). Acyclic
    // programs skip the trip math inside, but the invocation total is
    // still recorded for callers. Nested callee enforcements already ran
    // (their totals sit in `costs`), so body calls compose here.
    let (_, total) = crate::bound::enforce_loop_bounds_for_entry(
        cfg,
        insns,
        &snapshots,
        config.max_loop_steps,
        entry_pc,
        owners,
        &config.call_sites,
        costs,
        loop_costs,
    )?;
    if !costs.iter().any(|(entry, _)| *entry == entry_pc) {
        costs.push((entry_pc, total));
    }

    active_entries.pop();
    Ok((VerifiedProgram { trace, total_pc }, exit_state))
}

/// Verifies a call target with a fresh stack and joins its return state.
#[allow(clippy::too_many_arguments)]
fn verify_subprogram_call(
    pc: usize,
    insn: &Insn,
    caller: &mut VerifierState,
    insns: &[Insn],
    cfg: &Cfg,
    config: &VerifyConfig,
    trace: &mut Vec<TraceEntry>,
    total_pc: &mut usize,
    collect_trace: bool,
    active_entries: &mut Vec<usize>,
    entries: &[usize],
    owners: &[usize],
    costs: &mut Vec<(usize, u64)>,
    loop_costs: &mut Vec<(usize, u64)>,
) -> Result<(), VerifyError> {
    let Insn::Call { func } = insn else {
        return Err(VerifyError::CrossSubprogramJump { pc });
    };
    let Ok(target) = usize::try_from(*func) else {
        return Err(VerifyError::CrossSubprogramJump { pc });
    };
    if active_entries.contains(&target) {
        return Err(VerifyError::RecursiveCall { pc });
    }
    if target >= insns.len() || !entries.contains(&target) {
        return Err(VerifyError::CrossSubprogramJump { pc });
    }
    for (reg, ty) in caller.regs.iter().enumerate().take(10).skip(1) {
        if matches!(ty, RegType::StackPtr { .. }) {
            return Err(VerifyError::TypeMismatch {
                pc,
                register: u8::try_from(reg).unwrap_or(u8::MAX),
                expected: "pointer valid in the callee frame",
                found: "caller-frame stack pointer",
            });
        }
    }

    let mut entry = VerifierState::initial_with_maps(caller.maps.to_vec());
    entry.packet_len = caller.packet_len;
    entry.data_len = caller.data_len;
    entry.writable_data_len = caller.writable_data_len;
    entry.map_value_lens.clone_from(&caller.map_value_lens);
    entry.typed_global_lens.clone_from(&caller.typed_global_lens);
    entry.typed_global_layouts.clone_from(&caller.typed_global_layouts);
    entry.rodata_layouts.clone_from(&caller.rodata_layouts);
    entry.writable_data_layouts.clone_from(&caller.writable_data_layouts);
    for (reg, ty) in caller.regs.iter().enumerate().take(6).skip(1) {
        entry.regs[reg] = ty.clone();
    }
    for reg in 6..=9 {
        entry.regs[reg] = caller.regs[reg].clone();
    }

    entry.regs[0] = RegType::NotInit;
    entry.regs[10] = RegType::StackPtr { offset: 0 };
    let (callee_result, exit) = verify_from(
        insns,
        cfg,
        config,
        collect_trace,
        target,
        Some(entry),
        active_entries,
        entries,
        owners,
        costs,
        loop_costs,
    )?;
    if collect_trace {
        trace.extend(callee_result.trace);
    }

    *total_pc = (*total_pc).saturating_add(callee_result.total_pc);
    let Some(exit) = exit else {
        return Err(VerifyError::UninitRegister { pc, reg: 0 });
    };

    // Caller-saved registers become unspecified. Callee-saved r6-r9 retain
    // the caller values; r10 always names the caller's frame after return.
    for reg in 6..=9 {
        if exit.regs[reg] != caller.regs[reg] {
            return Err(VerifyError::CalleeSavedRegisterModified {
                pc,
                reg: u8::try_from(reg).unwrap_or(u8::MAX),
            });
        }
    }
    if matches!(exit.regs[0], RegType::StackPtr { .. }) {
        return Err(VerifyError::TypeMismatch {
            pc,
            register: 0,
            expected: "pointer valid in the caller frame",
            found: "callee-frame stack pointer",
        });
    }

    caller.regs[0] = exit.regs[0].clone();
    for ty in caller.regs.iter_mut().take(6).skip(1) {
        *ty = RegType::Scalar(Range::Top);
    }

    caller.regs[10] = RegType::StackPtr { offset: 0 };
    Ok(())
}

/// Kernel cap on `bpf_loop` iterations (`1 << 23`): the bound check below
/// multiplies the callback body cost by the trip count, so an unbounded
/// or over-cap count cannot name a finite budget.
const MAX_BPF_LOOP_NR: i64 = 1 << 23;

/// Verifies a `bpf_loop` call: validates flags/count/target/context,
/// verifies the callback entry with the iteration index range, and composes
/// `nr x body` into the caller's bound via `loop_costs`.
///
/// Unlike [`verify_subprogram_call`], the callback runs in the caller's
/// stack frame (same `r10`): the VM executes it without pushing a frame,
/// so a caller-frame context pointer stays valid. Register discipline
/// mirrors subprograms otherwise — `r0` is replaced by the loop count
/// (never the callee's exit value, so no escaping-pointer check applies),
/// `r1/r2/r4/r5` become `Top`, `r3` is unchanged, `r6-r9` must be
/// preserved by the callee.
#[allow(clippy::too_many_arguments)]
fn verify_loop_call(
    pc: usize,
    insn: &Insn,
    caller: &mut VerifierState,
    insns: &[Insn],
    cfg: &Cfg,
    config: &VerifyConfig,
    trace: &mut Vec<TraceEntry>,
    total_pc: &mut usize,
    collect_trace: bool,
    active_entries: &mut Vec<usize>,
    entries: &[usize],
    costs: &mut Vec<(usize, u64)>,
    loop_costs: &mut Vec<(usize, u64)>,
) -> Result<(), VerifyError> {
    let Insn::Call { func: 181 } = insn else {
        return Err(VerifyError::CrossSubprogramJump { pc });
    };
    // Flags must be exactly zero (kernel rejects anything else).
    match &caller.regs[4] {
        RegType::Scalar(Range::Interval { lo, hi }) if lo == hi && *lo == 0 => {}
        RegType::NotInit => return Err(VerifyError::UninitRegister { pc, reg: 4 }),
        _ => return Err(VerifyError::InvalidBpfLoop { pc }),
    }
    // Trip count: exact or bounded range, never negative or over the
    // kernel cap, never unbounded.
    let (lo, hi) = match &caller.regs[1] {
        RegType::Scalar(Range::Interval { lo, hi }) if *lo >= 0 && *hi <= MAX_BPF_LOOP_NR => {
            (*lo, *hi)
        }
        RegType::NotInit => return Err(VerifyError::UninitRegister { pc, reg: 1 }),
        _ => return Err(VerifyError::InvalidBpfLoop { pc }),
    };
    // Callback target: an exact linked static-function entry.
    let target = match &caller.regs[2] {
        RegType::Scalar(Range::Interval { lo, hi }) if lo == hi => usize::try_from(*lo)
            .ok()
            .filter(|target| config.func_entries.contains(target))
            .ok_or(VerifyError::InvalidBpfLoop { pc })?,
        RegType::NotInit => return Err(VerifyError::UninitRegister { pc, reg: 2 }),
        _ => return Err(VerifyError::InvalidBpfLoop { pc }),
    };
    if active_entries.contains(&target) {
        return Err(VerifyError::RecursiveCall { pc });
    }
    // The callback context must be a stack pointer: the callee runs in
    // this frame, so only frame-relative addresses stay valid.
    ensure_stack_ptr(caller, Reg(3), pc)?;
    // Zero iterations never invoke the callback: the count is exact 0
    // and no body needs proving.
    if hi == 0 {
        caller.regs[0] = RegType::Scalar(Range::exact(0));
        return Ok(());
    }

    let mut entry = VerifierState::initial_with_maps(caller.maps.to_vec());
    // Same frame: the callback reads caller spills through ctx, so it
    // starts from the caller's initialization (stores only set bits,
    // never clear them, so inheriting never hides an uninit read).
    entry.stack_init = caller.stack_init;
    entry.packet_len = caller.packet_len;
    entry.data_len = caller.data_len;
    entry.writable_data_len = caller.writable_data_len;
    entry.map_value_lens.clone_from(&caller.map_value_lens);
    entry.typed_global_lens.clone_from(&caller.typed_global_lens);
    entry.typed_global_layouts.clone_from(&caller.typed_global_layouts);
    entry.rodata_layouts.clone_from(&caller.rodata_layouts);
    entry.writable_data_layouts.clone_from(&caller.writable_data_layouts);
    entry.regs[1] = RegType::Scalar(Range::Interval { lo: 0, hi });
    entry.regs[2] = caller.regs[3].clone();
    for reg in [3, 4, 5, 0] {
        entry.regs[reg] = RegType::NotInit;
    }
    for reg in 6..=10 {
        entry.regs[reg] = caller.regs[reg].clone();
    }
    // Ownership for the callback body: recompute with the target added,
    // mirroring how linked entries own their blocks. Callback blocks are
    // CFG-unreachable from every linked entry (any future edge into them
    // fails as cross-entry), so this only claims previously unowned
    // blocks and never steals another entry's code.
    let mut callee_entries = entries.to_vec();
    callee_entries.push(target);
    callee_entries.sort_unstable();
    callee_entries.dedup();
    let callee_owners = subprogram_owners(cfg, &callee_entries);
    let (callee_result, exit) = verify_from(
        insns,
        cfg,
        config,
        collect_trace,
        target,
        Some(entry),
        active_entries,
        entries,
        &callee_owners,
        costs,
        loop_costs,
    )?;
    if collect_trace {
        trace.extend(callee_result.trace);
    }

    *total_pc = (*total_pc).saturating_add(callee_result.total_pc);
    let Some(exit) = exit else {
        return Err(VerifyError::UninitRegister { pc, reg: 0 });
    };

    // Callee-saved registers must survive the callback, like subprograms.
    for reg in 6..=9 {
        if exit.regs[reg] != caller.regs[reg] {
            return Err(VerifyError::CalleeSavedRegisterModified {
                pc,
                reg: u8::try_from(reg).unwrap_or(u8::MAX),
            });
        }
    }

    // Compose `nr x body` into the caller's bound: the callback total
    // landed in `costs` under its entry pc (a miss fails closed exactly
    // like the direct-call path in `bound.rs`).
    let Some((_, body)) = costs.iter().find(|(entry, _)| *entry == target) else {
        return Err(VerifyError::UnboundedLoop { pc });
    };
    let trips = u64::try_from(hi).unwrap_or(u64::MAX);
    loop_costs.push((pc, trips.saturating_mul(*body)));

    caller.regs[0] = RegType::Scalar(Range::Interval { lo: 0, hi });
    // Same frame, so stores persist: any byte initialized on every
    // callback path (the exit join is must-init) is initialized after
    // the loop — but only when it runs at least once (`lo >= 1`); a
    // zero-trip loop proves nothing about the body.
    if lo >= 1 {
        for (dst, src) in caller.stack_init.iter_mut().zip(exit.stack_init.iter()) {
            *dst |= src;
        }
    }
    // r3 keeps the caller's context pointer: same frame, still valid.
    let ctx = caller.regs[3].clone();
    for ty in caller.regs.iter_mut().take(6).skip(1) {
        *ty = RegType::Scalar(Range::Top);
    }
    caller.regs[3] = ctx;
    // r10 is untouched: the callback ran in this frame.
    Ok(())
}

/// Refine the propagated state `out` for one successor edge.
///
/// `out` is still the unrefined block-exit state (a fresh clone, or the
/// moved block-exit state on the final edge), so the compared register's
/// pre-edge value is read from `out` itself. Immediate comparisons refine
/// via [`refine_reg`]; register-register comparisons where exactly one
/// side is a [`RegType::PacketPtr`] and the other an exact scalar refine
/// the packet offset (the bound-check pattern — see
/// [`refine_packet_reg`]).
#[inline]
fn refine_edge(
    out: &mut VerifierState,
    kind: EdgeKind,
    last_jump: Option<(JumpOp, Reg, i64, Width)>,
    last_jump_reg: Option<(JumpOp, Reg, Reg, Width)>,
) {
    let taken = match kind {
        EdgeKind::BranchTrue => true,
        EdgeKind::BranchFalse => false,
        EdgeKind::Fallthrough | EdgeKind::Unconditional => return,
    };

    if let Some((op, dst, k, width)) = last_jump {
        let incoming = out.regs[dst.index()].clone();
        refine_reg(&mut out.regs[dst.index()], &incoming, op, k, width, taken);
        return;
    }
    if let Some((op, dst, src, width)) = last_jump_reg {
        refine_packet_edge(out, op, dst, src, width, taken);
        refine_scalar_edge(out, op, dst, src, width, taken);
    }
}

/// Refine a scalar-vs-scalar comparison `dst op src` where both sides
/// are `Scalar(Interval)`.
///
/// `Eq` taken (and `Ne` untaken, normalized the same way) meets both
/// sides with each other; order ops clamp ends with `checked`
/// arithmetic (`None` empties that edge to `Bottom`, which the
/// existing dead-edge handling already consumes). Anything else —
/// non-interval sides, negative intervals under order ops (unsigned
/// `u64` ordering diverges from `i64` below zero, so narrowing is
/// all-or-nothing), signed twins, inexpressible ops — leaves the
/// state unchanged (sound imprecision).
fn refine_scalar_edge(
    out: &mut VerifierState,
    op: JumpOp,
    dst: Reg,
    src: Reg,
    width: Width,
    taken: bool,
) {
    // `Gt`/`Ge` swap into `Lt`/`Le` (the rules below write to the
    // swapped roles, so swapping back is implicit); `Set` and the
    // non-comparison jumps have no swap and stay no-ops.
    let (op, dst, src) = match op {
        JumpOp::Gt | JumpOp::Ge => {
            let Some(swapped) = swap_op(op) else {
                return;
            };
            (swapped, src, dst)
        }
        _ => (op, dst, src),
    };
    // Normalize `Ne` to its `Eq` complement, mirroring `refine_reg`.
    let (op, taken) = match (op, taken) {
        (JumpOp::Ne, taken) => (JumpOp::Eq, !taken),
        other => other,
    };
    let dst_ty = out.regs[dst.index()].clone();
    let src_ty = out.regs[src.index()].clone();
    let (dlo, dhi, slo, shi) = match (&dst_ty, &src_ty) {
        (
            RegType::Scalar(Range::Interval { lo: dlo, hi: dhi }),
            RegType::Scalar(Range::Interval { lo: slo, hi: shi }),
        ) => (*dlo, *dhi, *slo, *shi),
        _ => return,
    };
    // A 32-bit compare observes low words only: a dirty side proves
    // nothing about the high word, so both sides degrade to `Top`
    // (fail-open, mirroring `refine`); clean sides run the meet logic
    // below, where `i64` order coincides with `u32` order.
    if matches!(width, Width::B32) && (dlo < 0 || dhi > 0xFFFF_FFFF || slo < 0 || shi > 0xFFFF_FFFF)
    {
        out.regs[dst.index()] = RegType::Scalar(Range::Top);
        out.regs[src.index()] = RegType::Scalar(Range::Top);
        return;
    }
    match op {
        JumpOp::Eq => {
            // Disequality is inexpressible in intervals; equality
            // meets both sides (exactness propagates when one side
            // is exact).
            if !taken {
                return;
            }
            let m = Range::Interval { lo: dlo, hi: dhi }.meet(Range::Interval { lo: slo, hi: shi });
            out.regs[dst.index()] = RegType::Scalar(m);
            out.regs[src.index()] = RegType::Scalar(m);
        }
        JumpOp::Lt | JumpOp::Le => {
            // Unsigned order only: a negative side makes the whole
            // edge a no-op (partial narrowing would keep values the
            // unsigned comparison already ruled out).
            if dlo < 0 || slo < 0 {
                return;
            }
            if taken {
                // `dst < src`: `dst` ends below `src.hi`,
                // `src` starts above `dst.lo`.
                let (d_cap, s_floor) = if matches!(op, JumpOp::Lt) {
                    let Some(hi) = shi.checked_sub(1) else {
                        out.regs[dst.index()] = RegType::Scalar(Range::Bottom);
                        return;
                    };
                    let Some(lo) = dlo.checked_add(1) else {
                        out.regs[src.index()] = RegType::Scalar(Range::Bottom);
                        return;
                    };
                    (hi, lo)
                } else {
                    (shi, dlo)
                };
                let d = Range::Interval { lo: dlo, hi: dhi }
                    .meet(Range::Interval { lo: i64::MIN, hi: d_cap });
                let s = Range::Interval { lo: slo, hi: shi }
                    .meet(Range::Interval { lo: s_floor, hi: i64::MAX });
                out.regs[dst.index()] = RegType::Scalar(d);
                out.regs[src.index()] = RegType::Scalar(s);
            } else {
                // `dst >= src`: `dst` starts at or above `src.lo`,
                // `src` ends at or below `dst.hi`. Dually for `Le`
                // untaken (`dst > src`), whose `+1`/`-1` can empty
                // the edge.
                let (d_floor, s_cap) = if matches!(op, JumpOp::Lt) {
                    (slo, dhi)
                } else {
                    let Some(lo) = slo.checked_add(1) else {
                        out.regs[dst.index()] = RegType::Scalar(Range::Bottom);
                        return;
                    };
                    let Some(hi) = dhi.checked_sub(1) else {
                        out.regs[src.index()] = RegType::Scalar(Range::Bottom);
                        return;
                    };
                    (lo, hi)
                };
                let d = Range::Interval { lo: dlo, hi: dhi }
                    .meet(Range::Interval { lo: d_floor, hi: i64::MAX });
                let s = Range::Interval { lo: slo, hi: shi }
                    .meet(Range::Interval { lo: i64::MIN, hi: s_cap });
                out.regs[dst.index()] = RegType::Scalar(d);
                out.regs[src.index()] = RegType::Scalar(s);
            }
        }
        _ => {}
    }
}

/// Refine a packet bound check `dst op src` where one side is a packet
/// pointer and the other an exact scalar (typically `data_end`).
///
/// Runtime compares absolute addresses (`PACKET_BASE + off` vs the scalar,
/// which for `data_end` is itself `PACKET_BASE + len`), so the scalar is
/// rebased by `PACKET_BASE` before narrowing the offset with [`refine`].
/// Non-exact scalars, two packet pointers, or inexpressible ops leave the
/// state unchanged (sound imprecision).
fn refine_packet_edge(
    out: &mut VerifierState,
    op: JumpOp,
    dst: Reg,
    src: Reg,
    width: Width,
    taken: bool,
) {
    let dst_ty = out.regs[dst.index()].clone();
    let src_ty = out.regs[src.index()].clone();
    // Packet on the left, scalar on the right: `off op k_rel`.
    if let (RegType::PacketPtr { offset }, RegType::Scalar(Range::Interval { lo, hi })) =
        (&dst_ty, &src_ty)
        && lo == hi
        && let Some(k_rel) = lo.checked_sub(ebpf_vm::memory::PACKET_BASE)
    {
        out.regs[dst.index()] =
            RegType::PacketPtr { offset: refine(*offset, op, k_rel, width, taken) };
        return;
    }
    // Scalar on the left, packet on the right: swap the comparison.
    if let (RegType::Scalar(Range::Interval { lo, hi }), RegType::PacketPtr { offset }) =
        (&dst_ty, &src_ty)
        && lo == hi
        && let Some(k_rel) = lo.checked_sub(ebpf_vm::memory::PACKET_BASE)
        && let Some(swapped) = swap_op(op)
    {
        out.regs[src.index()] =
            RegType::PacketPtr { offset: refine(*offset, swapped, k_rel, width, taken) };
    }
}

/// Swap a comparison's operands (`a op b` ⟺ `b swapped a`).
const fn swap_op(op: JumpOp) -> Option<JumpOp> {
    match op {
        JumpOp::Eq => Some(JumpOp::Eq),
        JumpOp::Ne => Some(JumpOp::Ne),
        JumpOp::Gt => Some(JumpOp::Lt),
        JumpOp::Ge => Some(JumpOp::Le),
        JumpOp::Lt => Some(JumpOp::Gt),
        JumpOp::Le => Some(JumpOp::Ge),
        JumpOp::Sgt => Some(JumpOp::Slt),
        JumpOp::Sge => Some(JumpOp::Sle),
        JumpOp::Slt => Some(JumpOp::Sgt),
        JumpOp::Sle => Some(JumpOp::Sge),
        JumpOp::Set | JumpOp::Always | JumpOp::Call | JumpOp::Exit => None,
    }
}

/// Merge a successor's entry state: first write, or join (widen after the
/// configured re-join threshold); bump the generation and requeue only
/// when the entry changed (and only if not already pending).
/// Mutable worklist bookkeeping for successor merges.
///
/// One bundle instead of parallel array params; the slices stay disjoint
/// borrows. `snapshots` parallels `states` 1:1 (empty on acyclic graphs —
/// see the guard in the first-arrival arm).
struct MergeCtx<'a> {
    states: &'a mut [Option<VerifierState>],
    states_gen: &'a mut [u32],
    block_iterations: &'a mut [usize],
    worklist: &'a mut BlockWorklist,
    snapshots: &'a mut [Option<[RegType; 11]>],
}

#[inline]
fn merge_successor(
    ctx: &mut MergeCtx<'_>,
    target: NodeIndex,
    incoming: VerifierState,
    widening_threshold: usize,
) {
    let block = target.index();
    match &mut ctx.states[block] {
        None => {
            // First arrival: snapshot registers before any merge can
            // pollute them (empty table on acyclic graphs skips this —
            // indexing a zero-length vec would panic, so guard).
            // Correctness note: `snapshots` is sized by block count
            // exactly when the graph can loop (see setup above).
            if block < ctx.snapshots.len() {
                ctx.snapshots[block] = Some(incoming.regs.clone());
            }

            ctx.states[block] = Some(incoming);
            ctx.states_gen[block] = ctx.states_gen[block].wrapping_add(1);
            ctx.worklist.push(target);
        }
        Some(existing) => {
            ctx.block_iterations[block] += 1;
            let changed = if ctx.block_iterations[block] > widening_threshold {
                existing.widen_assign(&incoming)
            } else {
                existing.join_assign(&incoming)
            };
            if changed {
                ctx.states_gen[block] = ctx.states_gen[block].wrapping_add(1);
                ctx.worklist.push(target);
            }
        }
    }
}

/// Pointer fast path for [`alu_transfer`]: `mov` copies pointer-ness,
/// `add`/`sub` by a constant shift stack offsets or packet ranges.
///
/// Returns true when the instruction was fully handled (caller returns
/// `Ok(())`); false means fall through to the generic scalar path (which
/// degrades pointers to `Top`). `r10` writes keep the frame pointer.
#[inline]
fn ptr_alu_transfer(state: &mut VerifierState, op: AluOp, dst: Reg, src: Operand) -> bool {
    match op {
        AluOp::Mov => {
            if let Operand::Reg(r) = src
                && !dst.is_frame_ptr()
            {
                match state.regs[r.index()] {
                    RegType::StackPtr { offset } => {
                        state.regs[dst.index()] = RegType::StackPtr { offset };
                        return true;
                    }
                    RegType::PacketPtr { offset } => {
                        state.regs[dst.index()] = RegType::PacketPtr { offset };
                        return true;
                    }
                    RegType::DataPtr { offset } => {
                        state.regs[dst.index()] = RegType::DataPtr { offset };
                        return true;
                    }
                    RegType::MutDataPtr { offset } => {
                        state.regs[dst.index()] = RegType::MutDataPtr { offset };
                        return true;
                    }
                    RegType::MapPtr { fd, offset } => {
                        // Copies of a proven pointer share its facts
                        // (same fd, same offset bounds), so the copy
                        // is exact — unlike `MaybeMapPtr`, which has
                        // no facts to share and still degrades.
                        state.regs[dst.index()] = RegType::MapPtr { fd, offset };
                        return true;
                    }
                    RegType::XdpMdPtr => {
                        state.regs[dst.index()] = RegType::XdpMdPtr;
                        return true;
                    }
                    _ => {}
                }
            }
            false
        }
        AluOp::Add | AluOp::Sub => {
            if let RegType::StackPtr { offset } = state.regs[dst.index()] {
                let delta: Option<i32> = match src {
                    Operand::Imm(v) => Some(v),
                    Operand::Reg(r) => match state.regs[r.index()] {
                        RegType::Scalar(Range::Interval { lo, hi }) if lo == hi => {
                            i32::try_from(lo).ok()
                        }
                        _ => None,
                    },
                };
                if let Some(k) = delta {
                    // Overflow (`sub` of `i32::MIN`) degrades to Top.
                    let k = if matches!(op, AluOp::Sub) { k.checked_neg() } else { Some(k) };
                    let next = k.and_then(|k| offset.checked_add(k)).map_or_else(
                        || RegType::Scalar(Range::Top),
                        |off| RegType::StackPtr { offset: off },
                    );

                    if !dst.is_frame_ptr() {
                        state.regs[dst.index()] = next;
                    }
                    return true;
                }
            }
            // One delta serves every range-tracked pointer: the offset
            // shift below only differs in the rebuilt variant. Ranged
            // deltas shift the whole interval (sound by the `Range`
            // operator laws); only exact scalars folded before.
            let delta: Option<Range> = match src {
                Operand::Imm(v) => Some(Range::exact(i64::from(v))),
                Operand::Reg(r) => match state.regs[r.index()] {
                    RegType::Scalar(range @ Range::Interval { .. }) => Some(range),
                    _ => None,
                },
            };
            if let Some(k) = delta {
                let shifted = |offset: Range| match op {
                    AluOp::Add => offset + k,
                    _ => offset - k,
                };
                let next = match state.regs[dst.index()] {
                    RegType::PacketPtr { offset } => {
                        Some(RegType::PacketPtr { offset: shifted(offset) })
                    }
                    RegType::DataPtr { offset } => {
                        Some(RegType::DataPtr { offset: shifted(offset) })
                    }
                    RegType::MutDataPtr { offset } => {
                        Some(RegType::MutDataPtr { offset: shifted(offset) })
                    }
                    RegType::MetaPtr { offset } => {
                        Some(RegType::MetaPtr { offset: shifted(offset) })
                    }
                    RegType::MapPtr { fd, offset } => {
                        Some(RegType::MapPtr { fd, offset: shifted(offset) })
                    }
                    _ => None,
                };
                if let Some(next) = next {
                    if !dst.is_frame_ptr() {
                        state.regs[dst.index()] = next;
                    }
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

/// Classify a wide immediate: a linked data address yields a data pointer
/// of the matching region (`RODATA_BASE` read-only, `DATA_BASE`
/// writable); every other immediate is a plain scalar. Each range check
/// doubles as the length proof the bound checks below rely on.
fn classify_linked_imm(state: &VerifierState, imm: i64) -> RegType {
    let writable_ptr = state.writable_data_len.and_then(|len| {
        let off = imm.checked_sub(ebpf_vm::memory::DATA_BASE)?;
        let len_i64 = i64::try_from(len).ok()?;
        (off >= 0 && off < len_i64).then(|| RegType::MutDataPtr { offset: Range::exact(off) })
    });
    let data_ptr = state.data_len.and_then(|len| {
        let off = imm.checked_sub(ebpf_vm::memory::RODATA_BASE)?;
        let len_i64 = i64::try_from(len).ok()?;
        (off >= 0 && off < len_i64).then(|| RegType::DataPtr { offset: Range::exact(off) })
    });
    writable_ptr
        .or(data_ptr)
        .or_else(|| {
            state.map_value_lens.iter().enumerate().find_map(|(fd, &len)| {
                let base = ebpf_vm::memory::MAP_VALUE_BASE
                    + i64::try_from(fd.checked_mul(ebpf_vm::memory::MAP_VALUE_STRIDE)?).ok()?;
                let end = base.checked_add(i64::try_from(len).ok()?)?;
                (imm >= base && imm < end).then(|| RegType::MapValuePtr {
                    fd: i32::try_from(fd).unwrap_or(i32::MAX),
                    offset: Range::exact(imm - base),
                })
            })
        })
        .or_else(|| {
            state.typed_global_lens.iter().find_map(|(id, len)| {
                let (id, len) = (*id, *len);
                let slot =
                    usize::try_from(id).ok()?.checked_mul(ebpf_vm::memory::TYPED_GLOBAL_STRIDE)?;
                let base = ebpf_vm::memory::TYPED_GLOBAL_BASE + i64::try_from(slot).ok()?;
                let end = base.checked_add(i64::try_from(len).ok()?)?;
                (imm >= base && imm < end).then(|| RegType::TypedGlobalPtr {
                    btf_id: id,
                    // Region-relative so `DataLayout` offsets agree.
                    offset: Range::exact(imm - ebpf_vm::memory::TYPED_GLOBAL_BASE),
                })
            })
        })
        .unwrap_or_else(|| RegType::Scalar(Range::exact(imm)))
}

/// Check one instruction and transfer the abstract state.
/// ALU transfer: validate `End` widths, check operand init, compute the
/// abstract result
fn alu_transfer(
    pc: usize,
    state: &mut VerifierState,
    width: Width,
    op: AluOp,
    dst: Reg,
    src: Operand,
) -> Result<(), VerifyError> {
    if let AluOp::End(_) = op {
        match src {
            Operand::Imm(16 | 32 | 64) => {}
            Operand::Imm(w) => {
                return Err(VerifyError::InvalidEndWidth { pc, width: i64::from(w) });
            }
            Operand::Reg(_) => return Err(VerifyError::IllegalInstruction { pc }),
        }
    }
    if let Operand::Reg(r) = src {
        ensure_init(state, r, pc)?;
    }
    // Pointer arithmetic (64-bit only; ALU32 truncates pointers to Top
    // via the generic path below): `mov` copies pointer-ness and
    // `add`/`sub` by a constant shift the offset. Without this,
    // `r2 = r10; r2 -= 8` degrades to `Scalar(Top)` and every later
    // stack access through `r2` misreports `TypeMismatch`. Packet
    // pointers shift their range; context pointers copy on `mov` only
    // (no offset arithmetic is meaningful on `xdp_md` itself).
    if matches!(width, Width::B64) && ptr_alu_transfer(state, op, dst, src) {
        return Ok(());
    }

    let lhs = state.regs[dst.index()].scalar_range();
    let rhs = match src {
        Operand::Reg(r) => state.regs[r.index()].scalar_range(),
        Operand::Imm(v) => Range::exact(i64::from(v)),
    };

    let result = match op {
        AluOp::Add => lhs + rhs,
        AluOp::Sub => lhs - rhs,
        AluOp::Mul => lhs * rhs,
        // Widened: division/modulo by zero yields zero at runtime
        // (no trap), so any divisor range is accepted; negation
        // and byte-swap likewise produce some unknown value.
        AluOp::Div | AluOp::Mod | AluOp::Neg | AluOp::End(_) => Range::Top,
        AluOp::Or => lhs | rhs,
        AluOp::And => lhs & rhs,
        AluOp::Xor => lhs ^ rhs,
        AluOp::Mov => rhs,
        AluOp::Lsh => lhs << rhs,
        AluOp::Rsh => lhs >> rhs,
        AluOp::Arsh => lhs.sar(rhs),
    };

    let result = match width {
        Width::B32 => result.trunc32(),
        Width::B64 => result,
    };

    // r10 is read-only: writes keep the frame pointer, mirroring
    // hardware that ignores the write
    if !dst.is_frame_ptr() {
        state.regs[dst.index()] = RegType::Scalar(result);
    }
    Ok(())
}

/// Transfer for `Insn::AtomicAdd` (split out of `check_and_transfer`
/// for line length): read-modify-write with the `Store` region
/// discipline — the addend must be initialized (like `Store`), and the
/// old value must be initialized (like `Load`).
fn check_atomic_add(
    state: &mut VerifierState,
    size: MemSize,
    base: Reg,
    offset: i16,
    src: Reg,
    pc: usize,
) -> Result<(), VerifyError> {
    ensure_init(state, src, pc)?;
    if let Some((fd, base_off)) = map_value_fd(state, base, pc)? {
        let start = base_off + Range::exact(i64::from(offset));
        check_map_value_bounds(state, fd, start, size, pc)?;
    } else if let RegType::MutDataPtr { offset: base_off } = state.regs[base.index()] {
        check_data_bounds(state, base_off, offset, size, pc, state.writable_data_len, &[])?;
    } else if matches!(
        state.regs[base.index()],
        RegType::XdpMdPtr | RegType::PacketPtr { .. } | RegType::DataPtr { .. }
    ) {
        return Err(store_readonly_error(state, base, offset, size, pc));
    } else {
        let (start, lo, hi) = check_mem_access(state, base, offset, size, pc)?;
        if !state.stack_range_init(lo, hi) {
            return Err(VerifyError::UninitStackRead { pc, offset: start });
        }
        state.mark_stack_range(lo, hi);
    }
    Ok(())
}

/// Transfer for `Insn::FetchAdd`: the `check_atomic_add` region
/// discipline, then the addend register is clobbered with the unknown
/// old value (the VM overwrites it; the frame pointer keeps its type).
fn check_fetch_add(
    state: &mut VerifierState,
    size: MemSize,
    base: Reg,
    offset: i16,
    src: Reg,
    pc: usize,
) -> Result<(), VerifyError> {
    check_atomic_add(state, size, base, offset, src, pc)?;
    if !src.is_frame_ptr() {
        state.regs[src.index()] = RegType::Scalar(Range::Top);
    }
    Ok(())
}

/// Transfer for `Insn::Xchg`: identical to [`check_fetch_add`] (the
/// exchange stores `src` and clobbers it with the unknown old value;
/// the same atomic region discipline applies).
fn check_xchg(
    state: &mut VerifierState,
    size: MemSize,
    base: Reg,
    offset: i16,
    src: Reg,
    pc: usize,
) -> Result<(), VerifyError> {
    check_fetch_add(state, size, base, offset, src, pc)
}

/// Transfer for `Insn::Cmpxchg`: `r0` is the compare input (must be
/// initialized before the region check), the atomic region discipline
/// applies to `base`/`src`, and `r0` is clobbered with the unknown old
/// value in both compare paths (`src` is never clobbered).
fn check_cmpxchg(
    state: &mut VerifierState,
    size: MemSize,
    base: Reg,
    offset: i16,
    src: Reg,
    pc: usize,
) -> Result<(), VerifyError> {
    ensure_init(state, Reg(0), pc)?;
    check_atomic_add(state, size, base, offset, src, pc)?;
    state.regs[Reg(0).index()] = RegType::Scalar(Range::Top);
    Ok(())
}

// Every region arm lives in this dispatch (same bend as `verify_from`).
#[allow(clippy::too_many_lines)]
fn check_and_transfer(
    pc: usize,
    insn: &Insn,
    state: &mut VerifierState,
    helpers: HelperSignatureRegistry,
) -> Result<(), VerifyError> {
    match insn {
        Insn::Alu { width, op, dst, src } => {
            alu_transfer(pc, state, *width, *op, *dst, *src)?;
        }
        Insn::LoadImm64 { dst, imm } => {
            if !dst.is_frame_ptr() {
                state.regs[dst.index()] = classify_linked_imm(state, *imm);
            }
        }
        Insn::Load { size, dst, base, offset } => {
            if let RegType::TypedGlobalPtr { btf_id, offset: base_off } = state.regs[base.index()] {
                check_typed_global_bounds(state, btf_id, base_off, *offset, *size, pc)?;
                if !dst.is_frame_ptr() {
                    state.regs[dst.index()] = RegType::Scalar(Range::Top);
                }
            } else if let RegType::MapValuePtr { fd, offset: base_off } = state.regs[base.index()] {
                check_map_value_direct_bounds(state, fd, base_off, *offset, *size, pc)?;
                if !dst.is_frame_ptr() {
                    state.regs[dst.index()] = RegType::Scalar(Range::Top);
                }
            } else if let Some((fd, base_off)) = map_value_fd(state, *base, pc)? {
                // Map value memory: the VM serves it from scratch, so an
                // in-bounds read succeeds; the descriptor bounds the
                // combined base-plus-immediate span.
                let start = base_off + Range::exact(i64::from(*offset));
                check_map_value_bounds(state, fd, start, *size, pc)?;
                if !dst.is_frame_ptr() {
                    state.regs[dst.index()] = RegType::Scalar(Range::Top);
                }
            } else if matches!(state.regs[base.index()], RegType::XdpMdPtr) {
                // Context loads: `+0` yields the packet base, `+4` the
                // packet end (absolute, matching the VM); anything else
                // in-bounds degrades to `Top`.
                let value = check_ctx_load(state, *offset, *size, pc)?;
                if !dst.is_frame_ptr() {
                    state.regs[dst.index()] = value;
                }
            } else if let RegType::PacketPtr { offset: base_off } = state.regs[base.index()] {
                check_packet_bounds(state, base_off, *offset, *size, pc)?;
                if !dst.is_frame_ptr() {
                    state.regs[dst.index()] = RegType::Scalar(Range::Top);
                }
            } else if let RegType::DataPtr { offset: base_off } = state.regs[base.index()] {
                check_data_bounds(
                    state,
                    base_off,
                    *offset,
                    *size,
                    pc,
                    state.data_len,
                    &state.rodata_layouts,
                )?;
                if !dst.is_frame_ptr() {
                    state.regs[dst.index()] = RegType::Scalar(Range::Top);
                }
            } else if let RegType::MutDataPtr { offset: base_off } = state.regs[base.index()] {
                check_data_bounds(
                    state,
                    base_off,
                    *offset,
                    *size,
                    pc,
                    state.writable_data_len,
                    &state.writable_data_layouts,
                )?;
                if !dst.is_frame_ptr() {
                    state.regs[dst.index()] = RegType::Scalar(Range::Top);
                }
            } else if let RegType::MetaPtr { offset: base_off } = state.regs[base.index()] {
                check_meta_load(state, base_off, *offset, *size, *dst, pc)?;
            } else {
                let (start, lo, hi) = check_mem_access(state, *base, *offset, *size, pc)?;
                // Every spanned byte must be initialized — a partial store
                // must not satisfy a later wide load (the VM faults there).
                if !state.stack_range_init(lo, hi) {
                    return Err(VerifyError::UninitStackRead { pc, offset: start });
                }
                if !dst.is_frame_ptr() {
                    state.regs[dst.index()] = RegType::Scalar(Range::Top);
                }
            }
        }
        Insn::Store { size, base, offset, src } => {
            // Storing an uninitialized register would launder garbage into
            // an initialized slot; reject it like the kernel does.
            match src {
                Operand::Reg(r) => ensure_init(state, *r, pc)?,
                Operand::Imm(_) => {}
            }
            if let RegType::TypedGlobalPtr { btf_id, offset: base_off } = state.regs[base.index()] {
                let start = match base_off {
                    Range::Interval { lo, .. } => lo.saturating_add(i64::from(*offset)),
                    Range::Bottom | Range::Top => i64::MAX,
                };
                return Err(VerifyError::TypedGlobalReadOnlyStore {
                    pc,
                    btf_id,
                    offset: i32::try_from(start).unwrap_or(i32::MAX),
                    size: size.bytes(),
                });
            } else if let RegType::MapValuePtr { fd, offset: base_off } = state.regs[base.index()] {
                let start = match base_off {
                    Range::Interval { lo, .. } => lo.saturating_add(i64::from(*offset)),
                    Range::Bottom | Range::Top => i64::MAX,
                };
                return Err(VerifyError::MapValueReadOnlyStore {
                    pc,
                    fd,
                    offset: i32::try_from(start).unwrap_or(i32::MAX),
                    size: size.bytes(),
                });
            } else if let Some((fd, base_off)) = map_value_fd(state, *base, pc)? {
                // Scratch is always readable/writable; the descriptor
                // bounds the combined span and alignment still matches
                // the VM.
                let start = base_off + Range::exact(i64::from(*offset));
                check_map_value_bounds(state, fd, start, *size, pc)?;
            } else if let RegType::MetaPtr { offset: base_off } = state.regs[base.index()] {
                check_meta_store(state, base_off, *offset, *size, pc)?;
            } else if let RegType::MutDataPtr { offset: base_off } = state.regs[base.index()] {
                // Staged writable data accepts in-bounds stores (bounds
                // before alignment, same priority as the VM); the image
                // stays fully initialized, so no init marking is needed.
                // Stores intentionally keep length-only bounds: the BTF
                // refinement applies to loads, matching the map rule.
                check_data_bounds(
                    state,
                    base_off,
                    *offset,
                    *size,
                    pc,
                    state.writable_data_len,
                    &[],
                )?;
            } else if matches!(
                state.regs[base.index()],
                RegType::XdpMdPtr | RegType::PacketPtr { .. } | RegType::DataPtr { .. }
            ) {
                // Packet, context, and staged read-only data are
                // read-only: the VM faults every store there, so the
                // verifier rejects with the matching bound (bounds before
                // alignment, same priority).
                return Err(store_readonly_error(state, *base, *offset, *size, pc));
            } else {
                let (_, lo, hi) = check_mem_access(state, *base, *offset, *size, pc)?;
                state.mark_stack_range(lo, hi);
            }
        }
        Insn::AtomicAdd { size, base, offset, src } => {
            check_atomic_add(state, *size, *base, *offset, *src, pc)?;
        }
        Insn::FetchAdd { size, base, offset, src } => {
            check_fetch_add(state, *size, *base, *offset, *src, pc)?;
        }
        Insn::Xchg { size, base, offset, src } => {
            check_xchg(state, *size, *base, *offset, *src, pc)?;
        }
        Insn::Cmpxchg { size, base, offset, src } => {
            check_cmpxchg(state, *size, *base, *offset, *src, pc)?;
        }
        Insn::Jump { op: JumpOp::Always, .. } => {
            // Unconditional: the decoder fills dummy operands that the
            // VM never reads (`JumpAlways` carries only a target), so
            // there is nothing to check. Refinement happens on edges.
        }
        Insn::Jump { dst, src, .. } => {
            // Check operands are initialized.
            ensure_init(state, *dst, pc)?;
            match src {
                Operand::Reg(r) => ensure_init(state, *r, pc)?,
                Operand::Imm(_) => {}
            }
            // Range refinement happens on edges in verify(), not here.
        }
        Insn::Call { func } => match helpers.get(*func) {
            Some(helper) => {
                state.regs[0] = helper.effect(state, pc)?;
                if helper.may_write_memory() {
                    state.clear_stack_init();
                }
            }
            None => {
                return Err(VerifyError::UnknownHelper { pc, func: *func });
            }
        },
        Insn::Exit => {
            ensure_init(state, Reg(0), pc)?;
        }
        Insn::Unknown { .. } => {
            return Err(VerifyError::IllegalInstruction { pc });
        }
    }

    Ok(())
}

/// Refine a register on a branch edge, preserving pointer provenance.
///
/// Nullable map pointers refine only on immediate `== 0` / `!= 0` tests:
/// the null edge becomes an exact-zero scalar, the non-null edge a proven
/// [`RegType::MapPtr`]. Proven map pointers survive untouched (a second
/// null check must not degrade them). Everything else keeps the existing
/// scalar behavior.
fn refine_reg(
    reg: &mut RegType,
    incoming: &RegType,
    op: JumpOp,
    k: i64,
    width: Width,
    taken: bool,
) {
    if let RegType::MaybeMapPtr { fd } = *incoming {
        // Normalize `Ne` to its `Eq` complement, mirroring `refine`.
        let (op, taken) = match (op, taken) {
            (JumpOp::Ne, taken) => (JumpOp::Eq, !taken),
            other => other,
        };
        if matches!(op, JumpOp::Eq) && k == 0 {
            // The non-null edge is the lookup base itself, so the
            // proven offset starts exact at 0.
            *reg = if taken {
                RegType::Scalar(Range::exact(0))
            } else {
                RegType::MapPtr { fd, offset: Range::exact(0) }
            };
        }
        return;
    }
    if matches!(incoming, RegType::MapPtr { .. }) {
        return;
    }
    *reg = RegType::Scalar(refine(incoming.scalar_range(), op, k, width, taken));
}

/// Extract the comparison op, compared register, immediate, and width from a jump.
fn jump_info(insn: &Insn) -> Option<(JumpOp, Reg, i64, Width)> {
    match insn {
        Insn::Jump { op, dst, src: Operand::Imm(k), width, .. } => {
            Some((*op, *dst, i64::from(*k), *width))
        }
        _ => None,
    }
}

/// Extract the comparison op, both registers, and width from a reg-reg jump.
const fn jump_info_reg(insn: &Insn) -> Option<(JumpOp, Reg, Reg, Width)> {
    match insn {
        Insn::Jump { op, dst, src: Operand::Reg(r), width, .. } => Some((*op, *dst, *r, *width)),
        _ => None,
    }
}

/// Prove a `[lo, hi + extra)` span lies inside a map value, returning
/// both bounds as `usize`. Shared by fixed-width accesses and dynamic
/// bulk helpers: negative starts, negative extents, overflowing ends,
/// and past-the-value spans all reject with `MapValueOutOfBounds`
/// (error offset reports the clamped span start). Bounds before
/// everything, like the VM.
fn map_span_bounds(
    desc: &MapDesc,
    fd: i64,
    lo: i64,
    hi: i64,
    extra: i64,
    size: u8,
    pc: usize,
) -> Result<(usize, usize), VerifyError> {
    let report = i32::try_from(lo).unwrap_or(if lo < 0 { i32::MIN } else { i32::MAX });
    let out_of_bounds = || VerifyError::MapValueOutOfBounds {
        pc,
        fd,
        offset: report,
        size,
        value_size: desc.value_size,
    };
    if lo < 0 || extra < 0 {
        return Err(out_of_bounds());
    }
    let hi_end = hi.checked_add(extra).ok_or_else(out_of_bounds)?;
    let Ok(end_u) = usize::try_from(hi_end) else {
        return Err(out_of_bounds());
    };
    if end_u > desc.value_size {
        return Err(out_of_bounds());
    }
    let Ok(lo_u) = usize::try_from(lo) else {
        return Err(out_of_bounds());
    };
    Ok((lo_u, end_u))
}

/// Check a map-value access against the descriptor's `value_size`.
///
/// `start` is the combined `[base_lo + imm, base_hi + imm]` span, so
/// ranged base offsets shift the whole window. Bounds before alignment
/// mirrors the VM (`scratch_load` / `scratch_store`): a straddling
/// access reports out-of-bounds, not misalignment. A missing
/// descriptor rejects as `BadMapFd` (defensive: validated configs
/// install the descriptor before any pointer to it can exist).
/// Alignment runs last: byte accesses always pass, wider ones require
/// an exact aligned start (a ranged start cannot prove alignment
/// without stride tracking — fail closed, not silent).
fn check_map_value_bounds(
    state: &VerifierState,
    fd: i64,
    start: Range,
    size: MemSize,
    pc: usize,
) -> Result<(), VerifyError> {
    let desc = map_desc(state, fd).ok_or(VerifyError::BadMapFd { pc, fd })?;
    // `Top`/`Bottom` starts name no concrete span: fail closed (a
    // `Top` offset is unprovable by construction, and `Bottom` is
    // unreachable).
    let Range::Interval { lo, hi } = start else {
        return Err(VerifyError::MapValueOutOfBounds {
            pc,
            fd,
            offset: i32::MAX,
            size: size.bytes(),
            value_size: desc.value_size,
        });
    };
    let width_i64 = i64::from(size.bytes());
    let (lo_u, hi_end_u) = map_span_bounds(desc, fd, lo, hi, width_i64, size.bytes(), pc)?;
    // Span bounds succeeded, so `lo` is a non-negative `i32`-range
    // value; the clamp only satisfies the type checker.
    let report = || i32::try_from(lo).unwrap_or(i32::MAX);
    // BTF member containment runs in the bounds phase (before the
    // alignment check below): when a layout is staged and the access
    // is not whole-value, the whole span must sit inside a single
    // member. Unions satisfy this through overlap, nested structs
    // through the outer member — any cross-boundary span fails every
    // top member, no recursion.
    if let Some(layout) = desc.btf_value.as_ref()
        && !layout.members.is_empty()
        && (lo_u != 0 || hi_end_u != desc.value_size)
        && !layout.members.iter().any(|member| {
            member.offset <= lo_u && hi_end_u <= member.offset.saturating_add(member.size)
        })
    {
        return Err(VerifyError::MapMemberOutOfBounds {
            pc,
            fd,
            offset: report(),
            size: size.bytes(),
            value_size: desc.value_size,
        });
    }
    // Alignment runs after bounds, like the stack path: the scratch
    // base is 8-aligned, so the span start's alignment coincides with
    // the absolute address's. A ranged start cannot prove alignment
    // without stride tracking — fail closed, not silent.
    if width_i64 > 1 && (lo != hi || lo.rem_euclid(width_i64) != 0) {
        return Err(VerifyError::MisalignedAccess { pc, offset: report(), size: size.bytes() });
    }
    Ok(())
}

/// Check a typed kernel-global access with the shared data bounds rule,
/// translating its errors to the typed-global variants.
fn check_typed_global_bounds(
    state: &VerifierState,
    btf_id: u32,
    base_off: Range,
    offset: i16,
    size: MemSize,
    pc: usize,
) -> Result<(), VerifyError> {
    let data_len =
        state.typed_global_lens.iter().find(|(id, _)| *id == btf_id).map_or(0, |(_, len)| *len);
    if data_len == 0 {
        return Err(VerifyError::NoTypedGlobalContext { pc });
    }
    let Some((_, layout)) = state.typed_global_layouts.iter().find(|(id, _)| *id == btf_id) else {
        return Err(VerifyError::NoTypedGlobalContext { pc });
    };
    let slot = usize::try_from(btf_id)
        .ok()
        .and_then(|id| id.checked_mul(ebpf_vm::memory::TYPED_GLOBAL_STRIDE))
        .and_then(|slot| i64::try_from(slot).ok())
        .ok_or(VerifyError::NoTypedGlobalContext { pc })?;
    let relative = match base_off {
        Range::Interval { lo, hi } => {
            Range::Interval { lo: lo.saturating_sub(slot), hi: hi.saturating_sub(slot) }
        }
        other => other,
    };
    let result = check_data_bounds(
        state,
        relative,
        offset,
        size,
        pc,
        Some(data_len),
        std::slice::from_ref(layout),
    );
    result.map_err(|error| match error {
        VerifyError::NoDataContext { pc } => VerifyError::NoTypedGlobalContext { pc },
        VerifyError::DataOutOfBounds { pc, offset, size, .. } => {
            VerifyError::TypedGlobalOutOfBounds { pc, offset, size, data_len }
        }
        VerifyError::DataMemberOutOfBounds { pc, offset, size, .. } => {
            VerifyError::TypedGlobalMemberOutOfBounds { pc, offset, size, data_len }
        }
        other => other,
    })
}

/// Check a direct map-value load against the staged snapshot length.
///
/// Uses the same `span_in`/`MapValueOutOfBounds` shape as lookup-derived
/// map pointers, then the same alignment rule (bounds before alignment).
/// `Bottom` offsets (dead branches) pass.
fn check_map_value_direct_bounds(
    state: &VerifierState,
    fd: i32,
    base_off: Range,
    offset: i16,
    size: MemSize,
    pc: usize,
) -> Result<(), VerifyError> {
    let fd_usize = usize::try_from(fd).unwrap_or(usize::MAX);
    let value_size = state.map_value_lens.get(fd_usize).copied().unwrap_or(0);
    let out_of_bounds = || VerifyError::MapValueOutOfBounds {
        pc,
        fd: i64::from(fd),
        offset: i32::from(offset),
        size: size.bytes(),
        value_size,
    };
    if matches!(base_off, Range::Bottom) {
        return Ok(());
    }
    let Range::Interval { lo, hi } = base_off else {
        return Err(out_of_bounds());
    };
    let span = Range::Interval { lo, hi } + Range::exact(i64::from(offset));
    let Range::Interval { lo: start, hi: end } = span else {
        return Err(out_of_bounds());
    };
    let report = i32::try_from(start).unwrap_or(i32::MAX);
    span_in(start, end, usize::from(size.bytes()), value_size).map_err(|off| {
        VerifyError::MapValueOutOfBounds {
            pc,
            fd: i64::from(fd),
            offset: off,
            size: size.bytes(),
            value_size,
        }
    })?;
    let width = i64::from(size.bytes());
    if width > 1 && (start != end || start.rem_euclid(width) != 0) {
        return Err(VerifyError::MisalignedAccess { pc, offset: report, size: size.bytes() });
    }
    Ok(())
}

/// Check a context (`xdp_md`) load and compute the abstract result.
///
/// Bounds before alignment mirrors the VM (`xdp_md_load`). Requires a
/// packet context (`None` → [`VerifyError::NoPacketContext`], strict by
/// design). `W @+0` yields the packet base
/// ([`RegType::PacketPtr`] at offset 0); `W @+4` yields the packet end as
/// an exact absolute scalar (`PACKET_BASE + len`, matching the VM so the
/// bound-check refinement can subtract the base back off). Any other
/// in-bounds width/offset degrades to `Scalar(Top)`.
fn check_ctx_load(
    state: &VerifierState,
    offset: i16,
    size: MemSize,
    pc: usize,
) -> Result<RegType, VerifyError> {
    let Some(len) = state.packet_len else {
        return Err(VerifyError::NoPacketContext { pc });
    };

    let width = usize::from(size.bytes());
    let out_of_bounds = || VerifyError::PacketOutOfBounds {
        pc,
        offset: i32::from(offset),
        size: size.bytes(),
        packet_len: len,
    };

    let start = usize::try_from(offset).map_err(|_| out_of_bounds())?;
    let end = start.checked_add(width).ok_or_else(out_of_bounds)?;
    if end > ebpf_vm::memory::XDP_MD_LEN {
        return Err(out_of_bounds());
    }
    // Alignment after bounds (VM priority). `XDP_MD_BASE` is 8-aligned so
    // relative ≡ absolute.
    if width > 1 && i64::from(offset).rem_euclid(i64::from(size.bytes())) != 0 {
        return Err(VerifyError::MisalignedAccess {
            pc,
            offset: i32::from(offset),
            size: size.bytes(),
        });
    }
    if offset == 0 && matches!(size, MemSize::W) {
        return Ok(RegType::PacketPtr { offset: Range::exact(0) });
    }
    if offset == 4 && matches!(size, MemSize::W) {
        let end_abs =
            ebpf_vm::memory::PACKET_BASE.saturating_add(i64::try_from(len).unwrap_or(i64::MAX));
        return Ok(RegType::Scalar(Range::exact(end_abs)));
    }
    if offset == 8 && matches!(size, MemSize::W) {
        // `data_meta`, top-anchored: the window base never moves, so the
        // offset is exact whenever the staged length is.
        let Some(meta_len) = state.meta_len else {
            return Err(VerifyError::NoPacketContext { pc });
        };
        let rel = ebpf_vm::memory::MAX_ADJUST_GROWTH
            .checked_sub(meta_len)
            .ok_or(VerifyError::NoPacketContext { pc })?;
        return Ok(RegType::MetaPtr { offset: Range::exact(i64::try_from(rel).unwrap_or(0)) });
    }
    Ok(RegType::Scalar(Range::Top))
}

/// Check a packet load against the concrete packet length.
///
/// Bounds before alignment mirrors the VM (`PacketBuffer::load`). `Bottom`
/// offsets (dead branches) pass without checking. Alignment is
/// conservative: multi-byte accesses require an exact aligned offset —
/// any range spanning a misaligned address rejects.
fn check_packet_bounds(
    state: &VerifierState,
    base_off: Range,
    offset: i16,
    size: MemSize,
    pc: usize,
) -> Result<(), VerifyError> {
    let Some(len) = state.packet_len else {
        return Err(VerifyError::NoPacketContext { pc });
    };

    if matches!(base_off, Range::Bottom) {
        return Ok(());
    }

    let width = usize::from(size.bytes());
    let out_of_bounds = || VerifyError::PacketOutOfBounds {
        pc,
        offset: i32::from(offset),
        size: size.bytes(),
        packet_len: len,
    };
    let (lo, hi) = match base_off {
        Range::Interval { lo, hi } => (lo, hi),
        Range::Top => (i64::MIN, i64::MAX),
        Range::Bottom => return Ok(()),
    };

    let imm = i64::from(offset);
    let start_lo = lo.checked_add(imm).ok_or_else(out_of_bounds)?;
    let start_hi = hi.checked_add(imm).ok_or_else(out_of_bounds)?;
    let end_hi = start_hi
        .checked_add(i64::try_from(width).map_err(|_| out_of_bounds())?)
        .ok_or_else(out_of_bounds)?;

    let len_i64 = i64::try_from(len).map_err(|_| out_of_bounds())?;
    if start_lo < 0 || end_hi > len_i64 {
        return Err(out_of_bounds());
    }
    if width > 1
        && (start_lo != start_hi
            || start_lo.rem_euclid(i64::try_from(width).map_err(|_| out_of_bounds())?) != 0)
    {
        return Err(VerifyError::MisalignedAccess {
            pc,
            offset: i32::try_from(start_lo).unwrap_or(i32::MAX),
            size: size.bytes(),
        });
    }
    Ok(())
}

/// Check a metadata load/store against the valid suffix.
///
/// Window-relative offsets must land in `[256 - meta_len, 256)`
/// (top-anchored: `data_meta` moves while the window base stays fixed,
/// so no re-derivation is needed across adjusts). `Bottom` passes (dead
/// edge); `Top` and past-suffix spans fail closed with
/// `PacketOutOfBounds` (the window is packet-adjacent staging, so the
/// packet diagnostic names the image). Alignment mirrors
/// [`check_packet_bounds`].
fn check_meta_bounds(
    state: &VerifierState,
    base_off: Range,
    offset: i16,
    size: MemSize,
    pc: usize,
) -> Result<(), VerifyError> {
    let Some(meta_len) = state.meta_len else {
        return Err(VerifyError::NoPacketContext { pc });
    };

    if matches!(base_off, Range::Bottom) {
        return Ok(());
    }

    let width = usize::from(size.bytes());
    let out_of_bounds = || VerifyError::PacketOutOfBounds {
        pc,
        offset: i32::from(offset),
        size: size.bytes(),
        packet_len: meta_len,
    };
    let (lo, hi) = match base_off {
        Range::Interval { lo, hi } => (lo, hi),
        Range::Top => (i64::MIN, i64::MAX),
        Range::Bottom => return Ok(()),
    };

    let imm = i64::from(offset);
    let start_lo = lo.checked_add(imm).ok_or_else(out_of_bounds)?;
    let start_hi = hi.checked_add(imm).ok_or_else(out_of_bounds)?;
    let end_hi = start_hi
        .checked_add(i64::try_from(width).map_err(|_| out_of_bounds())?)
        .ok_or_else(out_of_bounds)?;

    let cap = i64::try_from(ebpf_vm::memory::MAX_ADJUST_GROWTH).map_err(|_| out_of_bounds())?;
    let floor = cap
        .checked_sub(i64::try_from(meta_len).map_err(|_| out_of_bounds())?)
        .ok_or_else(out_of_bounds)?;
    if start_lo < floor || end_hi > cap {
        return Err(out_of_bounds());
    }
    if width > 1
        && (start_lo != start_hi
            || start_lo.rem_euclid(i64::try_from(width).map_err(|_| out_of_bounds())?) != 0)
    {
        return Err(VerifyError::MisalignedAccess {
            pc,
            offset: i32::try_from(start_lo).unwrap_or(i32::MAX),
            size: size.bytes(),
        });
    }
    Ok(())
}

/// Metadata load: bounds then `Top` (loads observe unknown bytes).
/// Split out for line length like the data arms it mirrors.
fn check_meta_load(
    state: &mut VerifierState,
    base_off: Range,
    offset: i16,
    size: MemSize,
    dst: Reg,
    pc: usize,
) -> Result<(), VerifyError> {
    check_meta_bounds(state, base_off, offset, size, pc)?;
    if !dst.is_frame_ptr() {
        state.regs[dst.index()] = RegType::Scalar(Range::Top);
    }
    Ok(())
}

/// Metadata store: bounds only (the suffix stays fully initialized, so
/// no init marking is needed). Split out for line length.
fn check_meta_store(
    state: &VerifierState,
    base_off: Range,
    offset: i16,
    size: MemSize,
    pc: usize,
) -> Result<(), VerifyError> {
    check_meta_bounds(state, base_off, offset, size, pc)
}

/// Error for stores through packet/context pointers (read-only memory).
///
/// The VM faults every such store as `OutOfBounds`; the verifier reports
/// [`VerifyError::PacketOutOfBounds`] with the concrete length when known
/// (bounds-shaped diagnostics), or [`VerifyError::NoPacketContext`] when
/// no packet is configured.
fn packet_store_error(state: &VerifierState, offset: i16, size: MemSize, pc: usize) -> VerifyError {
    state.packet_len.map_or_else(
        || VerifyError::NoPacketContext { pc },
        |packet_len| VerifyError::PacketOutOfBounds {
            pc,
            offset: i32::from(offset),
            size: size.bytes(),
            packet_len,
        },
    )
}

/// Error for stores through a staged-data pointer (read-only memory).
///
/// Mirrors [`packet_store_error`]: [`VerifyError::DataOutOfBounds`] with
/// the staged length when known, or [`VerifyError::NoDataContext`].
fn data_store_error(state: &VerifierState, offset: i16, size: MemSize, pc: usize) -> VerifyError {
    state.data_len.map_or_else(
        || VerifyError::NoDataContext { pc },
        |data_len| VerifyError::DataOutOfBounds {
            pc,
            offset: i32::from(offset),
            size: size.bytes(),
            data_len,
        },
    )
}

/// Error for stores through any read-only base: packet/context shape
/// keeps the packet diagnostic, staged data keeps the data diagnostic.
fn store_readonly_error(
    state: &VerifierState,
    base: Reg,
    offset: i16,
    size: MemSize,
    pc: usize,
) -> VerifyError {
    if matches!(state.regs[base.index()], RegType::DataPtr { .. }) {
        data_store_error(state, offset, size, pc)
    } else {
        packet_store_error(state, offset, size, pc)
    }
}

/// Check a staged-data access against the staged length and, for loads
/// with a typed global's layout, its BTF members.
///
/// Bounds before member containment before alignment mirrors the map
/// rule and the VM (`rodata_load`). `Bottom` offsets (dead branches)
/// pass without checking. Alignment is conservative like
/// [`check_packet_bounds`]: multi-byte accesses require an exact
/// aligned offset. Pass `layouts: &[]` for stores and atomic writes,
/// which keep length+alignment only.
fn check_data_bounds(
    _state: &VerifierState,
    base_off: Range,
    offset: i16,
    size: MemSize,
    pc: usize,
    len: Option<usize>,
    layouts: &[DataLayout],
) -> Result<(), VerifyError> {
    let Some(len) = len else {
        return Err(VerifyError::NoDataContext { pc });
    };
    if matches!(base_off, Range::Bottom) {
        return Ok(());
    }

    let width = usize::from(size.bytes());
    let out_of_bounds = || VerifyError::DataOutOfBounds {
        pc,
        offset: i32::from(offset),
        size: size.bytes(),
        data_len: len,
    };
    let (lo, hi) = match base_off {
        Range::Interval { lo, hi } => (lo, hi),
        Range::Top => (i64::MIN, i64::MAX),
        Range::Bottom => return Ok(()),
    };

    let imm = i64::from(offset);
    let start_lo = lo.checked_add(imm).ok_or_else(out_of_bounds)?;
    let start_hi = hi.checked_add(imm).ok_or_else(out_of_bounds)?;
    let end_hi = start_hi
        .checked_add(i64::try_from(width).map_err(|_| out_of_bounds())?)
        .ok_or_else(out_of_bounds)?;

    let len_i64 = i64::try_from(len).map_err(|_| out_of_bounds())?;
    if start_lo < 0 || end_hi > len_i64 {
        return Err(out_of_bounds());
    }
    // A staged layout covers one typed global. Its span is relative to
    // the concatenated image, so translate to the global's coordinates
    // before applying the same containment rule map values use. A
    // whole-layout access (the `memset` shape) stays legal, and a
    // layout with no byte-granular members keeps length-only bounds.
    if let Some(entry) = layouts.iter().find(|entry| {
        let base = i64::try_from(entry.offset).unwrap_or(i64::MAX);
        let end =
            i64::try_from(entry.layout.size).map_or(i64::MAX, |size| base.saturating_add(size));
        base <= start_lo && end_hi <= end
    }) && !entry.layout.members.is_empty()
    {
        let base = i64::try_from(entry.offset).unwrap_or(i64::MAX);
        let rel_lo = start_lo.saturating_sub(base);
        let rel_end = end_hi.saturating_sub(base);
        let whole = rel_lo == 0 && rel_end == i64::try_from(entry.layout.size).unwrap_or(0);
        if !whole
            && !entry.layout.members.iter().any(|member| {
                let from = i64::try_from(member.offset).unwrap_or(i64::MAX);
                let to = from.saturating_add(i64::try_from(member.size).unwrap_or(i64::MAX));
                from <= rel_lo && rel_end <= to
            })
        {
            return Err(VerifyError::DataMemberOutOfBounds {
                pc,
                offset: i32::try_from(start_lo).unwrap_or(i32::MAX),
                size: size.bytes(),
                data_len: len,
            });
        }
    }
    if width > 1
        && (start_lo != start_hi
            || start_lo.rem_euclid(i64::try_from(width).map_err(|_| out_of_bounds())?) != 0)
    {
        return Err(VerifyError::MisalignedAccess {
            pc,
            offset: i32::try_from(start_lo).unwrap_or(i32::MAX),
            size: size.bytes(),
        });
    }
    Ok(())
}

/// Shared memory-access prologue for `Load`/`Store`.
///
/// Resolves the r10-relative byte range, then enforces bounds before
/// alignment — mirroring the VM. Absolute address is `STACK_BASE` plus
/// the relative offset with `STACK_BASE` 8-aligned, so relative
/// alignment coincides with absolute alignment.
///
/// Returns `(start, first, last)`: the signed start offset plus the
/// inclusive bitmap indices. See [`byte_range`].
fn check_mem_access(
    state: &VerifierState,
    base: Reg,
    offset: i16,
    size: MemSize,
    pc: usize,
) -> Result<(i32, usize, usize), VerifyError> {
    ensure_stack_ptr(state, base, pc)?;
    let base_off = state.regs[base.index()].stack_offset().unwrap_or(0);
    let (start, lo, hi) = byte_range(base_off, offset, size.bytes(), pc)?;
    let width = i64::from(size.bytes());
    let addr = i64::from(base_off) + i64::from(offset);
    if width > 1 && addr.rem_euclid(width) != 0 {
        return Err(VerifyError::MisalignedAccess { pc, offset: start, size: size.bytes() });
    }
    Ok((start, lo, hi))
}

/// r10-relative byte range → `(start, first, last)`.
///
/// `start` is the signed start offset; `first`/`last` are the inclusive
/// bitmap indices covering `[start, start + width)`. The valid window is
/// `[-STACK_BYTES, 0)`; every failure mode reports `StackOverflow`.
/// All arithmetic is checked or provably in-range — no `as` casts.
fn byte_range(
    base_off: i32,
    offset: i16,
    width: u8,
    pc: usize,
) -> Result<(i32, usize, usize), VerifyError> {
    let start = base_off.checked_add(i32::from(offset)).ok_or(VerifyError::StackOverflow { pc })?;
    let end = start.checked_add(i32::from(width)).ok_or(VerifyError::StackOverflow { pc })?;
    let bytes = i64::try_from(STACK_BYTES).map_err(|_| VerifyError::StackOverflow { pc })?;
    if i64::from(start) < -bytes || i64::from(end) > 0 {
        return Err(VerifyError::StackOverflow { pc });
    }

    // start ∈ [-512, -1], end ∈ [start + 1, 0]: both shifts stay ≥ 0,
    // so these conversions cannot fail in practice; `map_err` keeps
    // them total regardless.
    let lo =
        usize::try_from(i64::from(start) + bytes).map_err(|_| VerifyError::StackOverflow { pc })?;
    let hi = usize::try_from(i64::from(end) - 1 + bytes)
        .map_err(|_| VerifyError::StackOverflow { pc })?;
    Ok((start, lo, hi))
}

/// Require a register to be initialized.
const fn ensure_init(state: &VerifierState, r: Reg, pc: usize) -> Result<(), VerifyError> {
    if matches!(state.regs[r.index()], RegType::NotInit) {
        Err(VerifyError::UninitRegister { pc, reg: r.0 })
    } else {
        Ok(())
    }
}

/// Require a register to be a stack pointer.
const fn ensure_stack_ptr(state: &VerifierState, r: Reg, pc: usize) -> Result<(), VerifyError> {
    match &state.regs[r.index()] {
        RegType::StackPtr { .. } => Ok(()),
        RegType::NotInit => Err(VerifyError::UninitRegister { pc, reg: r.0 }),
        RegType::Scalar(_) => Err(VerifyError::TypeMismatch {
            pc,
            register: r.0,
            expected: "stack pointer",
            found: "scalar",
        }),
        RegType::MapPtr { .. } => Err(VerifyError::TypeMismatch {
            pc,
            register: r.0,
            expected: "stack pointer",
            found: "map pointer",
        }),
        RegType::MaybeMapPtr { .. } => Err(VerifyError::TypeMismatch {
            pc,
            register: r.0,
            expected: "stack pointer",
            found: "nullable map pointer",
        }),
        RegType::XdpMdPtr => Err(VerifyError::TypeMismatch {
            pc,
            register: r.0,
            expected: "stack pointer",
            found: "xdp context pointer",
        }),
        RegType::PacketPtr { .. } => Err(VerifyError::TypeMismatch {
            pc,
            register: r.0,
            expected: "stack pointer",
            found: "packet pointer",
        }),
        RegType::DataPtr { .. } => Err(VerifyError::TypeMismatch {
            pc,
            register: r.0,
            expected: "stack pointer",
            found: "data pointer",
        }),
        RegType::MutDataPtr { .. } => Err(VerifyError::TypeMismatch {
            pc,
            register: r.0,
            expected: "stack pointer",
            found: "writable data pointer",
        }),
        RegType::MetaPtr { .. } => Err(VerifyError::TypeMismatch {
            pc,
            register: r.0,
            expected: "stack pointer",
            found: "metadata pointer",
        }),
        RegType::MapValuePtr { .. } => Err(VerifyError::TypeMismatch {
            pc,
            register: r.0,
            expected: "stack pointer",
            found: "map value pointer",
        }),
        RegType::TypedGlobalPtr { .. } => Err(VerifyError::TypeMismatch {
            pc,
            register: r.0,
            expected: "stack pointer",
            found: "typed global pointer",
        }),
    }
}

/// Describe what an instruction does.
fn describe_action(insn: &Insn) -> String {
    match insn {
        Insn::Alu { op, dst, src, .. } => {
            format!("{dst} {}= {src}", op.mnemonic())
        }
        Insn::LoadImm64 { dst, imm } => format!("{dst} = {imm:#x}"),
        Insn::Load { size, dst, base, offset } => {
            format!("{dst} = *({} *)({base} + {offset})", size.mnemonic())
        }
        Insn::Store { size, base, offset, src } => {
            format!("*({} *)({base} + {offset}) = {src}", size.mnemonic())
        }
        Insn::AtomicAdd { size, base, offset, src } => {
            format!("lock *({} *)({base} + {offset}) += {src}", size.mnemonic())
        }
        Insn::FetchAdd { size, base, offset, src } => {
            format!("{src} = lock *({} *)({base} + {offset}) += {src}", size.mnemonic())
        }
        Insn::Xchg { size, base, offset, src } => {
            format!("{src} = lock xchg *({} *)({base} + {offset}), {src}", size.mnemonic())
        }
        Insn::Cmpxchg { size, base, offset, src } => {
            format!("r0 = lock cmpxchg *({} *)({base} + {offset}), {src}", size.mnemonic())
        }
        Insn::Jump { op, dst, src, offset, .. } => {
            format!("{} {dst}, {src}, +{offset}", op.mnemonic())
        }
        Insn::Call { func, .. } => format!("call {func}"),
        Insn::Exit => "exit".to_string(),
        Insn::Unknown { .. } => "unknown".to_string(),
    }
}

impl RegType {
    /// Extract the scalar range, or Top for pointer types.
    const fn scalar_range(&self) -> Range {
        match self {
            Self::Scalar(r) => *r,
            Self::StackPtr { .. }
            | Self::MapPtr { .. }
            | Self::MaybeMapPtr { .. }
            | Self::XdpMdPtr
            | Self::PacketPtr { .. }
            | Self::DataPtr { .. }
            | Self::MutDataPtr { .. }
            | Self::MetaPtr { .. }
            | Self::MapValuePtr { .. }
            | Self::TypedGlobalPtr { .. } => Range::Top,
            Self::NotInit => Range::Bottom,
        }
    }

    /// Extract the stack offset, or None.
    const fn stack_offset(&self) -> Option<i32> {
        match self {
            Self::StackPtr { offset } => Some(*offset),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use ebpf_isa::insn::{AluOp, JumpOp, Reg, Width};

    use super::{refine_packet_edge, refine_reg, refine_scalar_edge, swap_op};
    use crate::VerifyError;
    use crate::state::{Range, RegType, VerifierState};
    use std::assert_matches;

    /// Refine on one successor edge the way `verify` does: `out` starts as
    /// a clone of the block-exit state, `incoming` is the pre-edge state.
    fn edge(incoming: &RegType, op: JumpOp, k: i64, width: Width, taken: bool) -> RegType {
        let mut out = incoming.clone();
        refine_reg(&mut out, incoming, op, k, width, taken);
        out
    }

    /// Packet edge the way `verify` does: `out` holds both registers at
    /// block exit; the compared pair is `(dst, src)`.
    fn packet_edge(
        dst_ty: &RegType,
        src_ty: &RegType,
        op: JumpOp,
        width: Width,
        taken: bool,
    ) -> (RegType, RegType) {
        let mut out = VerifierState::initial_xdp(Some(64), Vec::new());
        out.regs[2] = dst_ty.clone();
        out.regs[3] = src_ty.clone();
        refine_packet_edge(&mut out, op, Reg(2), Reg(3), width, taken);
        (out.regs[2].clone(), out.regs[3].clone())
    }

    /// Scalar edge the way `verify` does: `out` holds both registers
    /// at block exit; the compared pair is `(dst, src)`.
    fn scalar_edge(
        dst_ty: &RegType,
        src_ty: &RegType,
        op: JumpOp,
        width: Width,
        taken: bool,
    ) -> (RegType, RegType) {
        let mut out = VerifierState::initial_xdp(Some(64), Vec::new());
        out.regs[2] = dst_ty.clone();
        out.regs[3] = src_ty.clone();
        refine_scalar_edge(&mut out, op, Reg(2), Reg(3), width, taken);
        (out.regs[2].clone(), out.regs[3].clone())
    }

    /// An acyclic linked subprogram verifies its entry and caller paths.
    #[test]
    fn linked_subprogram_verifies_separately() {
        use ebpf_isa::insn::{Insn, Operand, Width};

        let insns = vec![
            Insn::Alu { width: Width::B64, op: AluOp::Mov, dst: Reg(0), src: Operand::Imm(7) },
            Insn::Call { func: 4 },
            Insn::Exit,
            Insn::Exit,
            Insn::Alu { width: Width::B64, op: AluOp::Mov, dst: Reg(0), src: Operand::Imm(9) },
            Insn::Exit,
        ];
        let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
        let config = super::VerifyConfig::default().with_call_sites(vec![1]);
        assert!(super::verify_with_config(&insns, &cfg, &config).is_ok());
    }

    /// A jump from the main entry into a separate subprogram block rejects.
    #[test]
    fn cross_subprogram_jump_rejects() {
        use ebpf_isa::insn::{Insn, Operand, Width};

        let insns = vec![
            Insn::Jump {
                width: Width::B64,
                op: JumpOp::Always,
                dst: Reg(0),
                src: Operand::Imm(0),
                offset: 2,
            },
            Insn::Call { func: 3 },
            Insn::Exit,
            Insn::Alu { width: Width::B64, op: AluOp::Mov, dst: Reg(0), src: Operand::Imm(1) },
            Insn::Exit,
        ];
        let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
        let config = super::VerifyConfig::default().with_call_sites(vec![1]);
        assert_eq!(
            super::verify_with_config(&insns, &cfg, &config).unwrap_err(),
            VerifyError::CrossSubprogramJump { pc: 0 }
        );
    }

    /// A caller-frame stack pointer cannot be passed to a private callee stack.
    #[test]
    fn linked_subprogram_rejects_caller_stack_pointer_argument() {
        use ebpf_isa::insn::{Insn, Operand, Width};

        let insns = vec![
            Insn::Alu {
                width: Width::B64,
                op: AluOp::Mov,
                dst: Reg(1),
                src: Operand::Reg(Reg(10)),
            },
            Insn::Call { func: 4 },
            Insn::Exit,
            Insn::Exit,
            Insn::Alu { width: Width::B64, op: AluOp::Mov, dst: Reg(0), src: Operand::Imm(0) },
            Insn::Exit,
        ];
        let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
        let config = super::VerifyConfig::default().with_call_sites(vec![1]);
        assert!(matches!(
            super::verify_with_config(&insns, &cfg, &config),
            Err(VerifyError::TypeMismatch { register: 1, .. })
        ));
    }

    /// A callee must initialize r0 on every return path.
    #[test]
    fn linked_subprogram_uninitialized_return_rejects() {
        use ebpf_isa::insn::Insn;

        let insns = vec![Insn::Call { func: 3 }, Insn::Exit, Insn::Exit, Insn::Exit];
        let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
        let config = super::VerifyConfig::default().with_call_sites(vec![0]);
        assert_eq!(
            super::verify_with_config(&insns, &cfg, &config).unwrap_err(),
            VerifyError::UninitRegister { pc: 3, reg: 0 }
        );
    }

    /// A linked call back to an active subprogram entry rejects recursion.
    #[test]
    fn linked_subprogram_recursion_rejects() {
        use ebpf_isa::insn::{Insn, Operand, Width};

        let insns = vec![Insn::Call { func: 2 }, Insn::Exit, Insn::Call { func: 2 }, Insn::Exit];
        let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
        let config = super::VerifyConfig::default().with_call_sites(vec![0, 2]);
        assert_eq!(
            super::verify_with_config(&insns, &cfg, &config).unwrap_err(),
            VerifyError::RecursiveCall { pc: 2 }
        );
        let _ = (Operand::Imm(0), Width::B64);
    }

    /// A call in a natural-loop body composes: the callee's two
    /// straight-line steps join the per-visit body, and the proven
    /// trip count covers the total. The counter lives in callee-saved
    /// `r6` — a call-clobbered `r1`–`r5` counter would (correctly)
    /// stay unprovable.
    #[test]
    fn loop_containing_subprogram_call_composes() {
        use ebpf_isa::insn::{Insn, Operand, Width};

        let insns = vec![
            Insn::Alu { width: Width::B64, op: AluOp::Mov, dst: Reg(6), src: Operand::Imm(0) },
            Insn::Call { func: 5 },
            Insn::Alu { width: Width::B64, op: AluOp::Add, dst: Reg(6), src: Operand::Imm(1) },
            Insn::Jump {
                width: Width::B64,
                op: JumpOp::Lt,
                dst: Reg(6),
                src: Operand::Imm(3),
                offset: -3,
            },
            Insn::Exit,
            Insn::Alu { width: Width::B64, op: AluOp::Mov, dst: Reg(0), src: Operand::Imm(0) },
            Insn::Exit,
        ];
        let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
        let config = super::VerifyConfig::default().with_call_sites(vec![1]);
        super::verify_with_config(&insns, &cfg, &config)
            .unwrap_or_else(|err| panic!("loop with call should verify: {err}"));
        // Same loop under a tight budget (limit one below the proven
        // total must fail at the latch with the inferred trip count).
        let config = super::VerifyConfig::with_loop_steps(19).with_call_sites(vec![1]);
        assert_eq!(
            super::verify_with_config(&insns, &cfg, &config).unwrap_err(),
            VerifyError::LoopBudgetExceeded { pc: 3, trip: 4, limit: 19 }
        );
    }

    #[test]
    fn refine_reg_maybe_map_ptr_truth_table() {
        let maybe = RegType::MaybeMapPtr { fd: 1 };
        // Immediate `== 0` / `!= 0` are the only refining comparisons:
        // null edge → exact-zero scalar, non-null edge → proven pointer.
        assert_eq!(edge(&maybe, JumpOp::Eq, 0, Width::B64, true), RegType::Scalar(Range::exact(0)));
        assert_eq!(
            edge(&maybe, JumpOp::Eq, 0, Width::B64, false),
            RegType::MapPtr { fd: 1, offset: Range::exact(0) }
        );
        assert_eq!(
            edge(&maybe, JumpOp::Ne, 0, Width::B64, true),
            RegType::MapPtr { fd: 1, offset: Range::exact(0) }
        );
        assert_eq!(
            edge(&maybe, JumpOp::Ne, 0, Width::B64, false),
            RegType::Scalar(Range::exact(0))
        );
        // Non-zero k against a null check, and every other comparison,
        // leave the nullable pointer unchanged on both edges.
        for (op, k) in [(JumpOp::Eq, 5), (JumpOp::Ne, 5), (JumpOp::Gt, 0), (JumpOp::Sle, 0)] {
            for taken in [true, false] {
                assert_eq!(
                    edge(&maybe, op, k, Width::B64, taken),
                    maybe,
                    "op {op:?} k {k} taken {taken} should not refine"
                );
            }
        }
    }

    #[test]
    fn refine_reg_preserves_proven_map_ptr() {
        // A second null check (or any comparison) on a proven pointer must
        // not collapse it to a scalar — the guard already happened, and a
        // later block terminator comparing this register would otherwise
        // destroy provenance.
        let proven = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        for (op, k, taken) in [
            (JumpOp::Eq, 0, true),
            (JumpOp::Eq, 0, false),
            (JumpOp::Ne, 0, true),
            (JumpOp::Gt, 5, false),
        ] {
            assert_eq!(
                edge(&proven, op, k, Width::B64, taken),
                proven,
                "op {op:?} k {k} taken {taken} should not degrade a proven pointer"
            );
        }
    }

    #[test]
    fn refine_reg_scalar_keeps_interval_refinement() {
        // A scalar refines by interval meet through `refine`, not by
        // degrading to `Top`.
        let scalar = RegType::Scalar(Range::Interval { lo: 0, hi: 10 });
        assert_eq!(
            edge(&scalar, JumpOp::Lt, 5, Width::B64, true),
            RegType::Scalar(Range::Interval { lo: 0, hi: 4 })
        );
    }

    #[test]
    fn swap_op_table() {
        assert_eq!(swap_op(JumpOp::Eq), Some(JumpOp::Eq));
        assert_eq!(swap_op(JumpOp::Gt), Some(JumpOp::Lt));
        assert_eq!(swap_op(JumpOp::Ge), Some(JumpOp::Le));
        assert_eq!(swap_op(JumpOp::Lt), Some(JumpOp::Gt));
        assert_eq!(swap_op(JumpOp::Sgt), Some(JumpOp::Slt));
        assert_eq!(swap_op(JumpOp::Set), None);
        assert_eq!(swap_op(JumpOp::Always), None);
    }

    #[test]
    fn refine_packet_edge_narrows_offset() {
        // `r2 = pkt+[0,100]`, `r3 = PACKET_BASE + 64` (data_end): the
        // bound-check `jgt r2, r3` proves `off <= 64` on the fallthrough.
        let base = ebpf_vm::memory::PACKET_BASE;
        let pkt = RegType::PacketPtr { offset: Range::Interval { lo: 0, hi: 100 } };
        let end = RegType::Scalar(Range::exact(base + 64));
        let (false_pkt, _) = packet_edge(&pkt, &end, JumpOp::Gt, Width::B64, false);
        assert_eq!(false_pkt, RegType::PacketPtr { offset: Range::Interval { lo: 0, hi: 64 } });
        // Taken edge proves `off > 64`.
        let (taken_pkt, _) = packet_edge(&pkt, &end, JumpOp::Gt, Width::B64, true);
        assert_eq!(taken_pkt, RegType::PacketPtr { offset: Range::Interval { lo: 65, hi: 100 } });
        // Swapped operands (`jlt end, pkt`) refine the packet register.
        let (_, swapped) = packet_edge(&end, &pkt, JumpOp::Lt, Width::B64, false);
        assert_eq!(swapped, RegType::PacketPtr { offset: Range::Interval { lo: 0, hi: 64 } });
        // Non-exact scalars do not refine (sound imprecision).
        let fuzzy = RegType::Scalar(Range::Interval { lo: base, hi: base + 128 });
        let (untouched, _) = packet_edge(&pkt, &fuzzy, JumpOp::Gt, Width::B64, false);
        assert_eq!(untouched, pkt);
    }

    /// Scalar-vs-scalar reg-reg refinement: `Eq` meets, order ops
    /// clamp both ends, and inexpressible shapes are identities.
    #[test]
    fn refine_scalar_edge_narrows_intervals() {
        let wide = || RegType::Scalar(Range::Interval { lo: 0, hi: 10 });
        let narrow = || RegType::Scalar(Range::Interval { lo: 0, hi: 7 });
        // `Eq` taken meets both sides; untaken is an identity.
        let (met_dst, met_src) =
            scalar_edge(&wide(), &RegType::Scalar(Range::exact(5)), JumpOp::Eq, Width::B64, true);
        assert_eq!(met_dst, RegType::Scalar(Range::exact(5)));
        assert_eq!(met_src, RegType::Scalar(Range::exact(5)));
        let (same_dst, same_src) = scalar_edge(&wide(), &narrow(), JumpOp::Eq, Width::B64, false);
        assert_eq!((same_dst, same_src), (wide(), narrow()));
        // `Ne` taken is an identity; untaken meets like `Eq` taken.
        let (ne_dst, ne_src) = scalar_edge(&wide(), &narrow(), JumpOp::Ne, Width::B64, true);
        assert_eq!((ne_dst, ne_src), (wide(), narrow()));
        let (ne_met, _) =
            scalar_edge(&wide(), &RegType::Scalar(Range::exact(5)), JumpOp::Ne, Width::B64, false);
        assert_eq!(ne_met, RegType::Scalar(Range::exact(5)));
        // `Lt` taken clamps both ends; untaken is the dual.
        let (lt_dst, lt_src) = scalar_edge(&wide(), &narrow(), JumpOp::Lt, Width::B64, true);
        assert_eq!(lt_dst, RegType::Scalar(Range::Interval { lo: 0, hi: 6 }));
        assert_eq!(lt_src, RegType::Scalar(Range::Interval { lo: 1, hi: 7 }));
        let (dual_dst, dual_src) = scalar_edge(
            &RegType::Scalar(Range::Interval { lo: 2, hi: 9 }),
            &narrow(),
            JumpOp::Lt,
            Width::B64,
            false,
        );
        assert_eq!(dual_dst, RegType::Scalar(Range::Interval { lo: 2, hi: 9 }));
        assert_eq!(dual_src, RegType::Scalar(Range::Interval { lo: 0, hi: 7 }));
        // `Gt` swaps into `Lt`.
        let four = RegType::Scalar(Range::exact(4));
        let (swap_dst, swap_src) = scalar_edge(&wide(), &four, JumpOp::Gt, Width::B64, true);
        assert_eq!(swap_dst, RegType::Scalar(Range::Interval { lo: 5, hi: 10 }));
        assert_eq!(swap_src, four);
        // Negative sides make order edges identities (unsigned
        // ordering diverges from `i64` below zero).
        let neg = RegType::Scalar(Range::Interval { lo: -5, hi: 5 });
        let (below_dst, below_src) = scalar_edge(&neg, &narrow(), JumpOp::Lt, Width::B64, true);
        assert_eq!((below_dst, below_src), (neg, narrow()));
        // `Top` and `Set` stay put.
        let top = RegType::Scalar(Range::Top);
        let (top_dst, top_src) = scalar_edge(&top, &narrow(), JumpOp::Lt, Width::B64, true);
        assert_eq!((top_dst, top_src), (top, narrow()));
        let (set_dst, set_src) = scalar_edge(&wide(), &narrow(), JumpOp::Set, Width::B64, true);
        assert_eq!((set_dst, set_src), (wide(), narrow()));
        // Underflow empties the taken edge.
        let zero = RegType::Scalar(Range::exact(0));
        let (empty, _) = scalar_edge(&zero, &zero, JumpOp::Lt, Width::B64, true);
        assert_eq!(empty, RegType::Scalar(Range::Bottom));
    }

    /// Data-pointer transfer coverage: linked immediates, bounded loads,
    /// read-only stores, and arithmetic preservation.
    #[test]
    fn data_transfers() {
        use ebpf_isa::insn::Insn;
        use ebpf_isa::{MemSize, Reg};
        use ebpf_vm::memory::RODATA_BASE;

        let helpers = super::HelperSignatureRegistry::built_in();
        let mut state = VerifierState::initial();
        state.data_len = Some(16);

        // Linked immediate yields an exact data pointer …
        let ld = Insn::LoadImm64 { dst: Reg(1), imm: RODATA_BASE + 4 };
        super::check_and_transfer(0, &ld, &mut state, helpers).unwrap();
        assert_eq!(state.regs[1], RegType::DataPtr { offset: Range::Interval { lo: 4, hi: 4 } });
        // … outside the staged length it stays a scalar …
        let ld = Insn::LoadImm64 { dst: Reg(1), imm: RODATA_BASE + 64 };
        super::check_and_transfer(0, &ld, &mut state, helpers).unwrap();
        assert_eq!(state.regs[1], RegType::Scalar(Range::exact(RODATA_BASE + 64)));
        // … and without staged data every immediate is a scalar.
        state.data_len = None;
        let ld = Insn::LoadImm64 { dst: Reg(1), imm: RODATA_BASE };
        super::check_and_transfer(0, &ld, &mut state, helpers).unwrap();
        assert_eq!(state.regs[1], RegType::Scalar(Range::exact(RODATA_BASE)));
        state.data_len = Some(16);

        // In-bounds load succeeds and yields Top …
        state.regs[1] = RegType::DataPtr { offset: Range::exact(0) };
        let load = Insn::Load { size: MemSize::W, dst: Reg(2), base: Reg(1), offset: 0 };
        super::check_and_transfer(0, &load, &mut state, helpers).unwrap();
        assert_eq!(state.regs[2], RegType::Scalar(Range::Top));
        // … past-the-end rejects with the staged length …
        let load = Insn::Load { size: MemSize::W, dst: Reg(2), base: Reg(1), offset: 14 };
        assert_eq!(
            super::check_and_transfer(0, &load, &mut state, helpers).unwrap_err(),
            VerifyError::DataOutOfBounds { pc: 0, offset: 14, size: 4, data_len: 16 }
        );
        // … unaligned in-range access rejects …
        let load = Insn::Load { size: MemSize::W, dst: Reg(2), base: Reg(1), offset: 1 };
        assert_matches!(
            super::check_and_transfer(0, &load, &mut state, helpers).unwrap_err(),
            VerifyError::MisalignedAccess { .. }
        );
        // … and stores reject read-only with the staged length.
        let store = Insn::Store {
            size: MemSize::W,
            base: Reg(1),
            offset: 0,
            src: ebpf_isa::Operand::Imm(0),
        };
        assert_eq!(
            super::check_and_transfer(0, &store, &mut state, helpers).unwrap_err(),
            VerifyError::DataOutOfBounds { pc: 0, offset: 0, size: 4, data_len: 16 }
        );
        // Without staged data the same load names the missing context.
        state.data_len = None;
        let load = Insn::Load { size: MemSize::W, dst: Reg(2), base: Reg(1), offset: 0 };
        assert_eq!(
            super::check_and_transfer(0, &load, &mut state, helpers).unwrap_err(),
            VerifyError::NoDataContext { pc: 0 }
        );
    }

    #[test]
    fn typed_global_bounds() {
        use crate::state::DataLayout;
        use ebpf_isa::insn::Insn;
        use ebpf_isa::{BtfMemberLayout, BtfValueLayout, MemSize, Operand, Reg};

        let slot = 10 * i64::try_from(ebpf_vm::memory::TYPED_GLOBAL_STRIDE).unwrap();
        let helpers = super::HelperSignatureRegistry::built_in();
        let mut state = VerifierState::initial();
        state.typed_global_lens = vec![(10, 8)];
        state.typed_global_layouts = vec![(
            10,
            DataLayout {
                offset: 0,
                layout: BtfValueLayout {
                    size: 8,
                    members: vec![
                        BtfMemberLayout { offset: 0, size: 2 },
                        BtfMemberLayout { offset: 2, size: 2 },
                        BtfMemberLayout { offset: 4, size: 4 },
                    ],
                },
            },
        )];
        state.regs[1] = RegType::TypedGlobalPtr { btf_id: 10, offset: Range::exact(slot) };
        let load = |offset| Insn::Load { size: MemSize::W, dst: Reg(2), base: Reg(1), offset };
        super::check_and_transfer(0, &load(4), &mut state, helpers).unwrap();
        let whole = Insn::Load { size: MemSize::Dw, dst: Reg(2), base: Reg(1), offset: 0 };
        super::check_and_transfer(0, &whole, &mut state, helpers).unwrap();
        assert!(matches!(
            super::check_and_transfer(0, &load(0), &mut state, helpers).unwrap_err(),
            VerifyError::TypedGlobalMemberOutOfBounds { .. }
        ));
        assert!(matches!(
            super::check_and_transfer(0, &load(8), &mut state, helpers).unwrap_err(),
            VerifyError::TypedGlobalOutOfBounds { .. }
        ));
        let store = Insn::Store { size: MemSize::W, base: Reg(1), offset: 0, src: Operand::Imm(0) };
        assert!(matches!(
            super::check_and_transfer(0, &store, &mut state, helpers).unwrap_err(),
            VerifyError::TypedGlobalReadOnlyStore { .. }
        ));
    }

    /// The kfunc signature is pointer identity; direct map values are
    /// read-only snapshots bounded by `value_size`.
    #[test]
    fn kfunc_and_direct_map_value() {
        use ebpf_isa::insn::Insn;
        use ebpf_isa::{MemSize, Operand, Reg};

        let helpers = super::HelperSignatureRegistry::built_in();
        let call = Insn::Call { func: ebpf_vm::KFUNC_RDONLY_CAST_ID };
        let mut state = VerifierState::initial();
        state.regs[1] = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        super::check_and_transfer(0, &call, &mut state, helpers).unwrap();
        assert_eq!(state.regs[0], RegType::MapPtr { fd: 1, offset: Range::exact(0) });
        let mut scalar = VerifierState::initial();
        scalar.regs[1] = RegType::Scalar(Range::exact(0));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut scalar, helpers).unwrap_err(),
            VerifyError::TypeMismatch { .. }
        ));
        let mut bare = VerifierState::initial();
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut bare, helpers).unwrap_err(),
            VerifyError::UninitRegister { .. }
        ));

        let mut state = VerifierState::initial();
        state.map_value_lens = vec![0, 8];
        state.regs[1] = RegType::MapValuePtr { fd: 1, offset: Range::exact(0) };
        let load = Insn::Load { size: MemSize::W, dst: Reg(2), base: Reg(1), offset: 0 };
        super::check_and_transfer(0, &load, &mut state, helpers).unwrap();
        let past = Insn::Load { size: MemSize::W, dst: Reg(2), base: Reg(1), offset: 8 };
        assert!(matches!(
            super::check_and_transfer(0, &past, &mut state, helpers).unwrap_err(),
            VerifyError::MapValueOutOfBounds { .. }
        ));
        let store = Insn::Store { size: MemSize::W, base: Reg(1), offset: 0, src: Operand::Imm(0) };
        assert!(matches!(
            super::check_and_transfer(0, &store, &mut state, helpers).unwrap_err(),
            VerifyError::MapValueReadOnlyStore { .. }
        ));

        let addr = ebpf_vm::memory::MAP_VALUE_BASE
            + i64::try_from(ebpf_vm::memory::MAP_VALUE_STRIDE).unwrap();
        assert_eq!(
            super::classify_linked_imm(&state, addr),
            RegType::MapValuePtr { fd: 1, offset: Range::exact(0) }
        );
    }

    /// Staged data layouts refine loads, never stores or atomic writes.
    #[test]
    fn btf_data_member_bounds() {
        use crate::state::DataLayout;
        use ebpf_isa::insn::Insn;
        use ebpf_isa::{BtfMemberLayout, BtfValueLayout, MemSize, Operand, Reg};

        let layout = BtfValueLayout {
            size: 8,
            members: vec![
                BtfMemberLayout { offset: 0, size: 2 },
                BtfMemberLayout { offset: 2, size: 2 },
                BtfMemberLayout { offset: 4, size: 4 },
            ],
        };
        let helpers = super::HelperSignatureRegistry::built_in();
        let mut state = VerifierState::initial();
        state.data_len = Some(8);
        state.rodata_layouts = vec![DataLayout { offset: 0, layout: layout.clone() }];
        state.regs[1] = RegType::DataPtr { offset: Range::exact(0) };
        let load = |offset| Insn::Load { size: MemSize::W, dst: Reg(2), base: Reg(1), offset };
        // A word at offset 0 spans the two u16 members: rejected before
        // alignment, with the new data-specific variant.
        assert_eq!(
            super::check_and_transfer(0, &load(0), &mut state, helpers).unwrap_err(),
            VerifyError::DataMemberOutOfBounds { pc: 0, offset: 0, size: 4, data_len: 8 }
        );
        // `big` at offset 4 fits one member; a whole-layout load keeps
        // the `memset` exemption even though it spans members.
        super::check_and_transfer(0, &load(4), &mut state, helpers).unwrap();
        let whole = Insn::Load { size: MemSize::Dw, dst: Reg(2), base: Reg(1), offset: 0 };
        super::check_and_transfer(0, &whole, &mut state, helpers).unwrap();
        // Without a staged layout the old length-only verdict returns:
        // the offset-2 word fails at alignment, not at the member rule.
        let mut plain = VerifierState::initial();
        plain.data_len = Some(8);
        plain.regs[1] = RegType::DataPtr { offset: Range::exact(0) };
        assert!(matches!(
            super::check_and_transfer(0, &load(2), &mut plain, helpers).unwrap_err(),
            VerifyError::MisalignedAccess { .. }
        ));
        // The same cross-member shape stays legal for a writable store:
        // the refinement is load-only.
        let mut writable = VerifierState::initial();
        writable.writable_data_len = Some(8);
        writable.writable_data_layouts = vec![DataLayout { offset: 0, layout }];
        writable.regs[1] = RegType::MutDataPtr { offset: Range::exact(0) };
        let store = Insn::Store { size: MemSize::W, base: Reg(1), offset: 0, src: Operand::Imm(0) };
        super::check_and_transfer(0, &store, &mut writable, helpers).unwrap();
    }

    #[test]
    fn data_pointer_arithmetic_preserved() {
        use ebpf_isa::insn::Insn;
        use ebpf_isa::{AluOp, Operand, Reg, Width};

        let helpers = super::HelperSignatureRegistry::built_in();
        let mut state = VerifierState::initial();
        state.data_len = Some(16);
        state.regs[1] = RegType::DataPtr { offset: Range::exact(0) };
        // `mov` copies provenance …
        let mov =
            Insn::Alu { width: Width::B64, op: AluOp::Mov, dst: Reg(2), src: Operand::Reg(Reg(1)) };
        super::check_and_transfer(0, &mov, &mut state, helpers).unwrap();
        assert_eq!(state.regs[2], RegType::DataPtr { offset: Range::exact(0) });
        // … `add` by a constant shifts the range …
        let add =
            Insn::Alu { width: Width::B64, op: AluOp::Add, dst: Reg(2), src: Operand::Imm(4) };
        super::check_and_transfer(0, &add, &mut state, helpers).unwrap();
        assert_eq!(state.regs[2], RegType::DataPtr { offset: Range::Interval { lo: 4, hi: 4 } });
        // … anything else degrades to Top.
        let or = Insn::Alu { width: Width::B64, op: AluOp::Or, dst: Reg(2), src: Operand::Imm(4) };
        super::check_and_transfer(0, &or, &mut state, helpers).unwrap();
        assert_eq!(state.regs[2], RegType::Scalar(Range::Top));
    }

    /// BTF member containment: an access wholly inside one member
    /// verifies, a cross-member access fails with the member
    /// variant (even though it fits `value_size`), and a whole-value
    /// access always passes. Past-the-value stays the old variant.
    #[test]
    fn btf_member_bounds() {
        use ebpf_isa::insn::Insn;
        use ebpf_isa::{BtfMemberLayout, BtfValueLayout, MemSize, Operand, Reg};

        let layout = BtfValueLayout {
            size: 8,
            members: vec![
                BtfMemberLayout { offset: 0, size: 4 },
                BtfMemberLayout { offset: 4, size: 4 },
            ],
        };
        let desc = |layout: Option<BtfValueLayout>| ebpf_vm::MapDesc {
            fd: 1,
            map_type: ebpf_vm::MapType::Hash,
            key_size: 4,
            value_size: 8,
            max_entries: 16,
            initial: std::collections::BTreeMap::new(),
            name: None,
            btf_value: layout,
        };
        let state = VerifierState::initial_with_maps(vec![None, Some(desc(Some(layout)))]);
        // Inside member `a`: fine.
        super::check_map_value_bounds(&state, 1, Range::exact(0), MemSize::W, 0).unwrap();
        // Straddling `a`/`b`: member error, not whole-value-OK.
        assert_eq!(
            super::check_map_value_bounds(&state, 1, Range::exact(2), MemSize::W, 0).unwrap_err(),
            VerifyError::MapMemberOutOfBounds { pc: 0, fd: 1, offset: 2, size: 4, value_size: 8 }
        );
        // Whole value (memset shape): always passes.
        super::check_map_value_bounds(&state, 1, Range::exact(0), MemSize::Dw, 0).unwrap();
        // Past the value entirely: the old variant, unchanged.
        assert_eq!(
            super::check_map_value_bounds(&state, 1, Range::exact(8), MemSize::W, 0).unwrap_err(),
            VerifyError::MapValueOutOfBounds { pc: 0, fd: 1, offset: 8, size: 4, value_size: 8 }
        );
        // No staged layout: whole-value bounds pass (alignment still
        // applies, proving the fallback reached the alignment stage).
        let mut plain = VerifierState::initial_with_maps(vec![None, Some(desc(None))]);
        plain.regs[1] = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        assert!(matches!(
            super::check_map_value_bounds(&plain, 1, Range::exact(2), MemSize::W, 0),
            Err(VerifyError::MisalignedAccess { .. })
        ));
        // Ranged start inside one member verifies; a span past the
        // value end rejects out-of-bounds (bounds before alignment
        // and membership, same priority as the VM).
        super::check_map_value_bounds(&state, 1, Range::Interval { lo: 0, hi: 3 }, MemSize::B, 0)
            .unwrap();
        assert_eq!(
            super::check_map_value_bounds(
                &state,
                1,
                Range::Interval { lo: 0, hi: 8 },
                MemSize::B,
                0
            )
            .unwrap_err(),
            VerifyError::MapValueOutOfBounds { pc: 0, fd: 1, offset: 0, size: 1, value_size: 8 }
        );
        // The store path funnels through the same check.
        let mut filled = VerifierState::initial_with_maps(vec![
            None,
            Some(desc(Some(BtfValueLayout {
                size: 8,
                members: vec![
                    BtfMemberLayout { offset: 0, size: 4 },
                    BtfMemberLayout { offset: 4, size: 4 },
                ],
            }))),
        ]);
        filled.regs[1] = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        filled.regs[2] = RegType::Scalar(Range::exact(0));
        let store =
            Insn::Store { size: MemSize::W, base: Reg(1), offset: 2, src: Operand::Reg(Reg(2)) };
        let helpers = super::HelperSignatureRegistry::built_in();
        assert_eq!(
            super::check_and_transfer(0, &store, &mut filled, helpers).unwrap_err(),
            VerifyError::MapMemberOutOfBounds { pc: 0, fd: 1, offset: 2, size: 4, value_size: 8 }
        );
    }

    /// A `B32`-compared dirty index degrades to `Top`, and the map span
    /// check fails closed on `Top`: the old narrowing to `exact(5)`
    /// would have admitted `0x1_0000_0005` past a `[5, 5]` span, while
    /// the gate keeps the high word unproven and the access rejects.
    #[test]
    fn b32_dirty_index_rejects_map_span() {
        use ebpf_isa::{BtfValueLayout, MemSize};

        let desc = |layout: Option<BtfValueLayout>| ebpf_vm::MapDesc {
            fd: 1,
            map_type: ebpf_vm::MapType::Hash,
            key_size: 4,
            value_size: 8,
            max_entries: 16,
            initial: std::collections::BTreeMap::new(),
            name: None,
            btf_value: layout,
        };
        let state = VerifierState::initial_with_maps(vec![None, Some(desc(None))]);
        // Old code narrowed this to `exact(5)`; the gate degrades.
        let refined = super::refine(Range::Top, JumpOp::Eq, 5, Width::B32, true);
        assert_eq!(refined, Range::Top);
        assert_eq!(
            super::check_map_value_bounds(&state, 1, refined, MemSize::B, 0).unwrap_err(),
            VerifyError::MapValueOutOfBounds {
                pc: 0,
                fd: 1,
                offset: i32::MAX,
                size: 1,
                value_size: 8
            }
        );
    }

    /// Ranged-delta pointer arithmetic: `Add`/`Sub` on a range-tracked
    /// pointer with an `Interval` delta shifts the whole offset
    /// interval (sound by the `Range` operator laws); exact deltas
    /// keep folding as before, and `Top` deltas still degrade.
    #[test]
    fn packet_ptr_add_ranged_delta() {
        use ebpf_isa::insn::{AluOp, Insn, Operand};
        use ebpf_isa::{Reg, Width};

        let helpers = super::HelperSignatureRegistry::built_in();
        let add =
            Insn::Alu { width: Width::B64, op: AluOp::Add, dst: Reg(3), src: Operand::Reg(Reg(2)) };
        // `PacketPtr{0} + [0,7]` verifies to the shifted interval.
        let mut state = VerifierState::initial_xdp(Some(64), Vec::new());
        state.regs[3] = RegType::PacketPtr { offset: Range::exact(0) };
        state.regs[2] = RegType::Scalar(Range::Interval { lo: 0, hi: 7 });
        super::check_and_transfer(0, &add, &mut state, helpers).unwrap();
        assert_eq!(state.regs[3], RegType::PacketPtr { offset: Range::Interval { lo: 0, hi: 7 } });
        // `Sub` mirrors with interval subtraction.
        let sub =
            Insn::Alu { width: Width::B64, op: AluOp::Sub, dst: Reg(3), src: Operand::Reg(Reg(2)) };
        let mut down = VerifierState::initial_xdp(Some(64), Vec::new());
        down.regs[3] = RegType::PacketPtr { offset: Range::exact(10) };
        down.regs[2] = RegType::Scalar(Range::Interval { lo: 0, hi: 7 });
        super::check_and_transfer(0, &sub, &mut down, helpers).unwrap();
        assert_eq!(down.regs[3], RegType::PacketPtr { offset: Range::Interval { lo: 3, hi: 10 } });
        // A `DataPtr` base rides the same shift.
        let mut staged = VerifierState::initial_with_maps(Vec::new());
        staged.data_len = Some(64);
        staged.regs[3] = RegType::DataPtr { offset: Range::exact(4) };
        staged.regs[2] = RegType::Scalar(Range::Interval { lo: 0, hi: 2 });
        super::check_and_transfer(0, &add, &mut staged, helpers).unwrap();
        assert_eq!(staged.regs[3], RegType::DataPtr { offset: Range::Interval { lo: 4, hi: 6 } });
        // A `Top` delta still degrades instead of shifting.
        let mut fuzzy = VerifierState::initial_xdp(Some(64), Vec::new());
        fuzzy.regs[3] = RegType::PacketPtr { offset: Range::exact(0) };
        fuzzy.regs[2] = RegType::Scalar(Range::Top);
        super::check_and_transfer(0, &add, &mut fuzzy, helpers).unwrap();
        assert_eq!(fuzzy.regs[3], RegType::Scalar(Range::Top));
    }

    /// Atomic-add transfer: the addend must be initialized, the old
    /// value must be initialized, and the region discipline is the
    /// `Store` one (member bounds included).
    #[test]
    fn atomic_add_transfer() {
        use ebpf_isa::insn::Insn;
        use ebpf_isa::{BtfMemberLayout, BtfValueLayout, MemSize, Reg};

        let layout = BtfValueLayout {
            size: 8,
            members: vec![
                BtfMemberLayout { offset: 0, size: 4 },
                BtfMemberLayout { offset: 4, size: 4 },
            ],
        };
        let desc = ebpf_vm::MapDesc {
            fd: 1,
            map_type: ebpf_vm::MapType::Hash,
            key_size: 4,
            value_size: 8,
            max_entries: 16,
            initial: std::collections::BTreeMap::new(),
            name: None,
            btf_value: Some(layout),
        };
        let helpers = super::HelperSignatureRegistry::built_in();
        // In-member add verifies.
        let mut mapped = VerifierState::initial_with_maps(vec![None, Some(desc)]);
        mapped.regs[1] = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        mapped.regs[2] = RegType::Scalar(Range::exact(1));
        let add = Insn::AtomicAdd { size: MemSize::W, base: Reg(1), offset: 0, src: Reg(2) };
        super::check_and_transfer(0, &add, &mut mapped, helpers).unwrap();
        // Cross-member add rejects with the member variant.
        let cross = Insn::AtomicAdd { size: MemSize::W, base: Reg(1), offset: 2, src: Reg(2) };
        assert_eq!(
            super::check_and_transfer(0, &cross, &mut mapped, helpers).unwrap_err(),
            VerifyError::MapMemberOutOfBounds { pc: 0, fd: 1, offset: 2, size: 4, value_size: 8 }
        );
        // Uninitialized addend rejects before touching memory.
        mapped.regs[2] = RegType::NotInit;
        assert!(matches!(
            super::check_and_transfer(0, &add, &mut mapped, helpers).unwrap_err(),
            VerifyError::UninitRegister { .. }
        ));
        // Stack add over never-written bytes rejects like `Load`.
        let mut stack = VerifierState::initial();
        stack.regs[1] = RegType::Scalar(Range::exact(1));
        let stack_add =
            Insn::AtomicAdd { size: MemSize::W, base: Reg(10), offset: -8, src: Reg(1) };
        assert!(matches!(
            super::check_and_transfer(0, &stack_add, &mut stack, helpers).unwrap_err(),
            VerifyError::UninitStackRead { .. }
        ));
    }

    /// Fetch-add transfer: the region discipline is the atomic one, and
    /// the addend register is clobbered with the unknown old value.
    #[test]
    fn fetch_add_transfer() {
        use ebpf_isa::insn::Insn;
        use ebpf_isa::{BtfMemberLayout, BtfValueLayout, MemSize, Reg};

        let layout = BtfValueLayout {
            size: 8,
            members: vec![
                BtfMemberLayout { offset: 0, size: 4 },
                BtfMemberLayout { offset: 4, size: 4 },
            ],
        };
        let desc = ebpf_vm::MapDesc {
            fd: 1,
            map_type: ebpf_vm::MapType::Hash,
            key_size: 4,
            value_size: 8,
            max_entries: 16,
            initial: std::collections::BTreeMap::new(),
            name: None,
            btf_value: Some(layout),
        };
        let helpers = super::HelperSignatureRegistry::built_in();
        // In-member fetch verifies and clobbers the addend to `Top`.
        let mut mapped = VerifierState::initial_with_maps(vec![None, Some(desc)]);
        mapped.regs[1] = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        mapped.regs[2] = RegType::Scalar(Range::exact(1));
        let fetch = Insn::FetchAdd { size: MemSize::W, base: Reg(1), offset: 0, src: Reg(2) };
        super::check_and_transfer(0, &fetch, &mut mapped, helpers).unwrap();
        assert_eq!(mapped.regs[2], RegType::Scalar(Range::Top));
        // Cross-member fetch rejects with the member variant.
        mapped.regs[2] = RegType::Scalar(Range::exact(1));
        let cross = Insn::FetchAdd { size: MemSize::W, base: Reg(1), offset: 2, src: Reg(2) };
        assert_eq!(
            super::check_and_transfer(0, &cross, &mut mapped, helpers).unwrap_err(),
            VerifyError::MapMemberOutOfBounds { pc: 0, fd: 1, offset: 2, size: 4, value_size: 8 }
        );
        // Uninitialized old value rejects before the clobber.
        let mut stack = VerifierState::initial();
        stack.regs[1] = RegType::Scalar(Range::exact(1));
        let stack_fetch =
            Insn::FetchAdd { size: MemSize::W, base: Reg(10), offset: -8, src: Reg(1) };
        assert!(matches!(
            super::check_and_transfer(0, &stack_fetch, &mut stack, helpers).unwrap_err(),
            VerifyError::UninitStackRead { .. }
        ));
        assert_eq!(stack.regs[1], RegType::Scalar(Range::exact(1)));
    }

    /// Xchg transfer: the atomic region discipline plus clobbering
    /// `src` to `Top`; every region rejects with its own variant and a
    /// fault leaves `src` untouched.
    #[test]
    fn xchg_transfer() {
        use ebpf_isa::insn::Insn;
        use ebpf_isa::{BtfMemberLayout, BtfValueLayout, MemSize, Reg};

        let layout = BtfValueLayout {
            size: 8,
            members: vec![
                BtfMemberLayout { offset: 0, size: 4 },
                BtfMemberLayout { offset: 4, size: 4 },
            ],
        };
        let desc = ebpf_vm::MapDesc {
            fd: 1,
            map_type: ebpf_vm::MapType::Hash,
            key_size: 4,
            value_size: 8,
            max_entries: 16,
            initial: std::collections::BTreeMap::new(),
            name: None,
            btf_value: Some(layout),
        };
        let helpers = super::HelperSignatureRegistry::built_in();
        let mut mapped = VerifierState::initial_with_maps(vec![None, Some(desc)]);
        mapped.regs[1] = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        mapped.regs[2] = RegType::Scalar(Range::exact(1));
        let xchg = Insn::Xchg { size: MemSize::W, base: Reg(1), offset: 0, src: Reg(2) };
        super::check_and_transfer(0, &xchg, &mut mapped, helpers).unwrap();
        assert_eq!(mapped.regs[2], RegType::Scalar(Range::Top));
        mapped.regs[2] = RegType::Scalar(Range::exact(1));
        let cross = Insn::Xchg { size: MemSize::W, base: Reg(1), offset: 2, src: Reg(2) };
        assert_eq!(
            super::check_and_transfer(0, &cross, &mut mapped, helpers).unwrap_err(),
            VerifyError::MapMemberOutOfBounds { pc: 0, fd: 1, offset: 2, size: 4, value_size: 8 }
        );
        let mut packet = VerifierState::initial_xdp(Some(64), Vec::new());
        packet.regs[1] = RegType::XdpMdPtr;
        packet.regs[2] = RegType::Scalar(Range::exact(1));
        let pkt = Insn::Xchg { size: MemSize::W, base: Reg(1), offset: 0, src: Reg(2) };
        assert_eq!(
            super::check_and_transfer(0, &pkt, &mut packet, helpers).unwrap_err(),
            VerifyError::PacketOutOfBounds { pc: 0, offset: 0, size: 4, packet_len: 64 }
        );
        let mut stack = VerifierState::initial();
        stack.regs[1] = RegType::Scalar(Range::exact(1));
        let stack_xchg = Insn::Xchg { size: MemSize::W, base: Reg(10), offset: -8, src: Reg(1) };
        assert!(matches!(
            super::check_and_transfer(0, &stack_xchg, &mut stack, helpers).unwrap_err(),
            VerifyError::UninitStackRead { .. }
        ));
        assert_eq!(stack.regs[1], RegType::Scalar(Range::exact(1)));
        stack.mark_stack_range(504, 511);
        super::check_and_transfer(0, &stack_xchg, &mut stack, helpers).unwrap();
        assert_eq!(stack.regs[1], RegType::Scalar(Range::Top));
        let mut fp = VerifierState::initial();
        fp.mark_stack_range(504, 511);
        let fp_xchg = Insn::Xchg { size: MemSize::W, base: Reg(10), offset: -8, src: Reg(10) };
        super::check_and_transfer(0, &fp_xchg, &mut fp, helpers).unwrap();
        assert_eq!(fp.regs[10], RegType::StackPtr { offset: 0 });
    }

    /// Cmpxchg transfer: `r0` must be initialized before the region
    /// check; on success `r0` becomes `Top` while `src` stays intact.
    #[test]
    fn cmpxchg_transfer() {
        use ebpf_isa::insn::Insn;
        use ebpf_isa::{BtfMemberLayout, BtfValueLayout, MemSize, Reg};

        let helpers = super::HelperSignatureRegistry::built_in();
        let mut stack = VerifierState::initial();
        stack.regs[1] = RegType::Scalar(Range::exact(1));
        stack.regs[0] = RegType::Scalar(Range::exact(5));
        stack.mark_stack_range(504, 511);
        let cmp = Insn::Cmpxchg { size: MemSize::W, base: Reg(10), offset: -8, src: Reg(1) };
        super::check_and_transfer(0, &cmp, &mut stack, helpers).unwrap();
        assert_eq!(stack.regs[0], RegType::Scalar(Range::Top));
        assert_eq!(stack.regs[1], RegType::Scalar(Range::exact(1)));
        // Uninitialized compare value rejects before the region check.
        let mut uninit_r0 = VerifierState::initial();
        uninit_r0.regs[0] = RegType::NotInit;
        uninit_r0.regs[1] = RegType::Scalar(Range::exact(5));
        uninit_r0.mark_stack_range(504, 511);
        assert_eq!(
            super::check_and_transfer(0, &cmp, &mut uninit_r0, helpers).unwrap_err(),
            VerifyError::UninitRegister { pc: 0, reg: 0 }
        );
        assert_eq!(uninit_r0.regs[0], RegType::NotInit);
        // Uninitialized stack old value rejects with `r0` untouched.
        let mut stack_uninit = VerifierState::initial();
        stack_uninit.regs[0] = RegType::Scalar(Range::exact(5));
        stack_uninit.regs[1] = RegType::Scalar(Range::exact(1));
        assert!(matches!(
            super::check_and_transfer(0, &cmp, &mut stack_uninit, helpers).unwrap_err(),
            VerifyError::UninitStackRead { .. }
        ));
        assert_eq!(stack_uninit.regs[0], RegType::Scalar(Range::exact(5)));
        let layout = BtfValueLayout {
            size: 8,
            members: vec![
                BtfMemberLayout { offset: 0, size: 4 },
                BtfMemberLayout { offset: 4, size: 4 },
            ],
        };
        let desc = ebpf_vm::MapDesc {
            fd: 1,
            map_type: ebpf_vm::MapType::Hash,
            key_size: 4,
            value_size: 8,
            max_entries: 16,
            initial: std::collections::BTreeMap::new(),
            name: None,
            btf_value: Some(layout),
        };
        let mut mapped = VerifierState::initial_with_maps(vec![None, Some(desc)]);
        mapped.regs[0] = RegType::Scalar(Range::exact(5));
        mapped.regs[1] = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        mapped.regs[2] = RegType::Scalar(Range::exact(1));
        let cross = Insn::Cmpxchg { size: MemSize::W, base: Reg(1), offset: 2, src: Reg(2) };
        assert_eq!(
            super::check_and_transfer(0, &cross, &mut mapped, helpers).unwrap_err(),
            VerifyError::MapMemberOutOfBounds { pc: 0, fd: 1, offset: 2, size: 4, value_size: 8 }
        );
    }

    /// Tail-call transfer: context plus prog-array fd plus scalar index
    /// verifies with `r0` exact 0 (a hit never returns); every malformed
    /// shape rejects with its own variant.
    #[test]
    fn tail_call_transfer() {
        use ebpf_isa::insn::Insn;

        let prog_desc = || ebpf_vm::MapDesc {
            fd: 1,
            map_type: ebpf_vm::MapType::ProgArray,
            key_size: 4,
            value_size: 4,
            max_entries: 8,
            initial: std::collections::BTreeMap::new(),
            name: None,
            btf_value: None,
        };
        let hash_desc = || ebpf_vm::MapDesc { map_type: ebpf_vm::MapType::Hash, ..prog_desc() };
        let helpers = super::HelperSignatureRegistry::built_in();
        let call = Insn::Call { func: 12 };
        // Valid shape: fallthrough `r0` is exact 0.
        let mut state = VerifierState::initial_xdp(Some(64), vec![None, Some(prog_desc())]);
        state.regs[2] = RegType::Scalar(Range::exact(1));
        state.regs[3] = RegType::Scalar(Range::exact(0));
        super::check_and_transfer(0, &call, &mut state, helpers).unwrap();
        assert_eq!(state.regs[0], RegType::Scalar(Range::exact(0)));
        // Scalar `r1` is not a context: invalid, not uninitialized.
        state.regs[1] = RegType::Scalar(Range::exact(0));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut state, helpers).unwrap_err(),
            VerifyError::InvalidTailCall { .. }
        ));
        // Uninitialized `r1` reads as uninitialized.
        let mut plain = VerifierState::initial_with_maps(vec![None, Some(prog_desc())]);
        plain.regs[2] = RegType::Scalar(Range::exact(1));
        plain.regs[3] = RegType::Scalar(Range::exact(0));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut plain, helpers).unwrap_err(),
            VerifyError::UninitRegister { reg: 1, .. }
        ));
        // Non-prog-array fd and pointer index are malformed calls.
        let mut hashy = VerifierState::initial_xdp(Some(64), vec![None, Some(hash_desc())]);
        hashy.regs[2] = RegType::Scalar(Range::exact(1));
        hashy.regs[3] = RegType::Scalar(Range::exact(0));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut hashy, helpers).unwrap_err(),
            VerifyError::InvalidTailCall { .. }
        ));
        let mut ptr_idx = VerifierState::initial_xdp(Some(64), vec![None, Some(prog_desc())]);
        ptr_idx.regs[2] = RegType::Scalar(Range::exact(1));
        ptr_idx.regs[3] = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut ptr_idx, helpers).unwrap_err(),
            VerifyError::InvalidTailCall { .. }
        ));
        // Unknown exact fd rejects like the other map helpers.
        let mut bad_fd = VerifierState::initial_xdp(Some(64), vec![None, Some(prog_desc())]);
        bad_fd.regs[2] = RegType::Scalar(Range::exact(99));
        bad_fd.regs[3] = RegType::Scalar(Range::exact(0));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut bad_fd, helpers).unwrap_err(),
            VerifyError::BadMapFd { .. }
        ));
    }

    /// Redirect-map transfer: exact devmap fd plus initialized scalar
    /// index/flags falls through `r0` exact 4; every other fd shape
    /// rejects with its own variant (fuzzy fd still yields 4 — the
    /// runtime has no miss path, so there is no 0 to join).
    #[test]
    fn redirect_map_transfer() {
        use ebpf_isa::insn::Insn;

        let prog_desc = || ebpf_vm::MapDesc {
            fd: 1,
            map_type: ebpf_vm::MapType::DevMap,
            key_size: 4,
            value_size: 4,
            max_entries: 2,
            initial: std::collections::BTreeMap::new(),
            name: None,
            btf_value: None,
        };
        let hash_desc = || ebpf_vm::MapDesc { map_type: ebpf_vm::MapType::Hash, ..prog_desc() };
        let helpers = super::HelperSignatureRegistry::built_in();
        let call = Insn::Call { func: 51 };
        // Valid shape: fallthrough `r0` is exact 4.
        let mut state = VerifierState::initial_xdp(Some(64), vec![None, Some(prog_desc())]);
        state.regs[1] = RegType::Scalar(Range::exact(1));
        state.regs[2] = RegType::Scalar(Range::exact(0));
        state.regs[3] = RegType::Scalar(Range::exact(0));
        super::check_and_transfer(0, &call, &mut state, helpers).unwrap();
        assert_eq!(state.regs[0], RegType::Scalar(Range::exact(4)));
        // Non-devmap fd and pointer index are malformed calls.
        let mut hashy = VerifierState::initial_xdp(Some(64), vec![None, Some(hash_desc())]);
        hashy.regs[1] = RegType::Scalar(Range::exact(1));
        hashy.regs[2] = RegType::Scalar(Range::exact(0));
        hashy.regs[3] = RegType::Scalar(Range::exact(0));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut hashy, helpers).unwrap_err(),
            VerifyError::InvalidRedirectMap { .. }
        ));
        let mut ptr_idx = VerifierState::initial_xdp(Some(64), vec![None, Some(prog_desc())]);
        ptr_idx.regs[1] = RegType::Scalar(Range::exact(1));
        ptr_idx.regs[2] = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        ptr_idx.regs[3] = RegType::Scalar(Range::exact(0));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut ptr_idx, helpers).unwrap_err(),
            VerifyError::InvalidRedirectMap { .. }
        ));
        // Uninitialized fd reads as uninitialized.
        let mut plain = VerifierState::initial_with_maps(vec![None, Some(prog_desc())]);
        plain.regs[2] = RegType::Scalar(Range::exact(0));
        plain.regs[3] = RegType::Scalar(Range::exact(0));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut plain, helpers).unwrap_err(),
            VerifyError::UninitRegister { reg: 1, .. }
        ));
        // Unknown exact fd rejects like the other map helpers.
        let mut bad_fd = VerifierState::initial_xdp(Some(64), vec![None, Some(prog_desc())]);
        bad_fd.regs[1] = RegType::Scalar(Range::exact(99));
        bad_fd.regs[2] = RegType::Scalar(Range::exact(0));
        bad_fd.regs[3] = RegType::Scalar(Range::exact(0));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut bad_fd, helpers).unwrap_err(),
            VerifyError::BadMapFd { .. }
        ));
        // Fuzzy fd still falls through exact 4: every runtime path
        // yields 4, so there is no miss value to join.
        let mut fuzzy = VerifierState::initial_xdp(Some(64), vec![None, Some(prog_desc())]);
        fuzzy.regs[1] = RegType::Scalar(Range::Top);
        fuzzy.regs[2] = RegType::Scalar(Range::exact(0));
        fuzzy.regs[3] = RegType::Scalar(Range::exact(0));
        super::check_and_transfer(0, &call, &mut fuzzy, helpers).unwrap();
        assert_eq!(fuzzy.regs[0], RegType::Scalar(Range::exact(4)));
    }

    /// Non-stack map keys: packet, staged-data, and scratch bases
    /// verify exactly when their span fits the region; every other
    /// shape keeps its existing error.
    #[test]
    fn map_ptr_key_regions() {
        let desc = || ebpf_vm::MapDesc {
            fd: 1,
            map_type: ebpf_vm::MapType::Hash,
            key_size: 4,
            value_size: 8,
            max_entries: 16,
            initial: std::collections::BTreeMap::new(),
            name: None,
            btf_value: None,
        };
        // Stack path unchanged: uninitialized bytes still reject.
        let mut plain = VerifierState::initial_with_maps(vec![None, Some(desc())]);
        plain.regs[2] = RegType::StackPtr { offset: -8 };
        assert!(matches!(
            super::check_map_ptr(&plain, Reg(2), 4, 0),
            Err(VerifyError::UninitStackRead { .. })
        ));
        // Packet base: in-bounds accepts, past-the-end and missing
        // packet reject with the packet errors.
        let mut pkt = VerifierState::initial_xdp(Some(64), vec![None, Some(desc())]);
        pkt.regs[2] = RegType::PacketPtr { offset: Range::Interval { lo: 0, hi: 4 } };
        super::check_map_ptr(&pkt, Reg(2), 4, 0).unwrap();
        let mut pkt_oob = VerifierState::initial_xdp(Some(64), vec![None, Some(desc())]);
        pkt_oob.regs[2] = RegType::PacketPtr { offset: Range::Interval { lo: 60, hi: 61 } };
        assert_eq!(
            super::check_map_ptr(&pkt_oob, Reg(2), 4, 0).unwrap_err(),
            VerifyError::PacketOutOfBounds { pc: 0, offset: 60, size: 4, packet_len: 64 }
        );
        let mut no_pkt = VerifierState::initial_with_maps(vec![None, Some(desc())]);
        no_pkt.regs[2] = RegType::PacketPtr { offset: Range::exact(0) };
        assert!(matches!(
            super::check_map_ptr(&no_pkt, Reg(2), 4, 0),
            Err(VerifyError::NoPacketContext { .. })
        ));
        // Staged-data base: in-bounds accepts, missing data and
        // overrun reject with the data errors.
        let mut data = VerifierState::initial_with_maps(vec![None, Some(desc())]);
        data.data_len = Some(64);
        data.regs[2] = RegType::DataPtr { offset: Range::Interval { lo: 0, hi: 4 } };
        super::check_map_ptr(&data, Reg(2), 4, 0).unwrap();
        let mut no_data = VerifierState::initial_with_maps(vec![None, Some(desc())]);
        no_data.regs[2] = RegType::DataPtr { offset: Range::exact(0) };
        assert!(matches!(
            super::check_map_ptr(&no_data, Reg(2), 4, 0),
            Err(VerifyError::NoDataContext { .. })
        ));
        let mut data_oob = VerifierState::initial_with_maps(vec![None, Some(desc())]);
        data_oob.data_len = Some(64);
        data_oob.regs[2] = RegType::DataPtr { offset: Range::exact(61) };
        assert!(matches!(
            super::check_map_ptr(&data_oob, Reg(2), 4, 0),
            Err(VerifyError::DataOutOfBounds { .. })
        ));
        // Scratch base (a proven map value): in-bounds accepts
        // against the value size, past-the-value rejects.
        let mut scratch = VerifierState::initial_with_maps(vec![None, Some(desc())]);
        scratch.regs[2] = RegType::MapPtr { fd: 1, offset: Range::Interval { lo: 0, hi: 4 } };
        super::check_map_ptr(&scratch, Reg(2), 4, 0).unwrap();
        let mut scratch_oob = VerifierState::initial_with_maps(vec![None, Some(desc())]);
        scratch_oob.regs[2] = RegType::MapPtr { fd: 1, offset: Range::exact(8) };
        assert!(matches!(
            super::check_map_ptr(&scratch_oob, Reg(2), 4, 0),
            Err(VerifyError::MapValueOutOfBounds { .. })
        ));
        // Everything else keeps its existing error: scalars and the
        // context pointer are type mismatches, nullable pointers
        // stay nullable, uninitialized stays uninitialized.
        let mut other = VerifierState::initial_with_maps(vec![None, Some(desc())]);
        other.regs[2] = RegType::Scalar(Range::exact(1));
        assert!(matches!(
            super::check_map_ptr(&other, Reg(2), 4, 0),
            Err(VerifyError::TypeMismatch { .. })
        ));
        let mut null = VerifierState::initial_with_maps(vec![None, Some(desc())]);
        null.regs[2] = RegType::MaybeMapPtr { fd: 1 };
        assert!(matches!(
            super::check_map_ptr(&null, Reg(2), 4, 0),
            Err(VerifyError::TypeMismatch { .. })
        ));
        let mut uninit = VerifierState::initial_with_maps(vec![None, Some(desc())]);
        uninit.regs[2] = RegType::NotInit;
        assert!(matches!(
            super::check_map_ptr(&uninit, Reg(2), 4, 0),
            Err(VerifyError::UninitRegister { .. })
        ));
    }

    /// Map-pointer arithmetic: `Mov` copies fd and offset whole, and
    /// `Add`/`Sub` with an `Interval` delta shift the offset window
    /// (mirroring the packet-pointer rule); a `Top` delta still
    /// degrades to a scalar.
    #[test]
    fn map_ptr_add_ranged_delta() {
        use ebpf_isa::insn::{AluOp, Insn, Operand};
        use ebpf_isa::{Reg, Width};

        let helpers = super::HelperSignatureRegistry::built_in();
        let add =
            Insn::Alu { width: Width::B64, op: AluOp::Add, dst: Reg(3), src: Operand::Reg(Reg(2)) };
        let sub =
            Insn::Alu { width: Width::B64, op: AluOp::Sub, dst: Reg(3), src: Operand::Reg(Reg(2)) };
        // `MapPtr{2,[0,0]} + [0,7]` shifts to `[0,7]`.
        let mut state = VerifierState::initial_xdp(Some(64), Vec::new());
        state.regs[3] = RegType::MapPtr { fd: 2, offset: Range::exact(0) };
        state.regs[2] = RegType::Scalar(Range::Interval { lo: 0, hi: 7 });
        super::check_and_transfer(0, &add, &mut state, helpers).unwrap();
        assert_eq!(
            state.regs[3],
            RegType::MapPtr { fd: 2, offset: Range::Interval { lo: 0, hi: 7 } }
        );
        // `Sub` mirrors with interval subtraction.
        let mut down = VerifierState::initial_xdp(Some(64), Vec::new());
        down.regs[3] = RegType::MapPtr { fd: 2, offset: Range::exact(10) };
        down.regs[2] = RegType::Scalar(Range::Interval { lo: 0, hi: 7 });
        super::check_and_transfer(0, &sub, &mut down, helpers).unwrap();
        assert_eq!(
            down.regs[3],
            RegType::MapPtr { fd: 2, offset: Range::Interval { lo: 3, hi: 10 } }
        );
        // `Mov` copies fd and offset whole (no alias class is created:
        // both registers share the same proven facts).
        let mov =
            Insn::Alu { width: Width::B64, op: AluOp::Mov, dst: Reg(4), src: Operand::Reg(Reg(3)) };
        super::check_and_transfer(0, &mov, &mut state, helpers).unwrap();
        assert_eq!(
            state.regs[4],
            RegType::MapPtr { fd: 2, offset: Range::Interval { lo: 0, hi: 7 } }
        );
        // A `Top` delta still degrades instead of shifting.
        let mut fuzzy = VerifierState::initial_xdp(Some(64), Vec::new());
        fuzzy.regs[3] = RegType::MapPtr { fd: 2, offset: Range::exact(0) };
        fuzzy.regs[2] = RegType::Scalar(Range::Top);
        super::check_and_transfer(0, &add, &mut fuzzy, helpers).unwrap();
        assert_eq!(fuzzy.regs[3], RegType::Scalar(Range::Top));
    }

    /// Generic `Sub`/`Mul` transfer: interval operands compose
    /// through the lattice operators (`[0,1] * exact(2)` widens to
    /// `[0,2]`); `Div` on the same inputs stays `Top`, locking the
    /// precision boundary — division needs its own zero-guard
    /// reasoning and is not this slice.
    #[test]
    fn generic_sub_mul_intervals() {
        use ebpf_isa::insn::{AluOp, Insn, Operand};
        use ebpf_isa::{Reg, Width};

        let helpers = super::HelperSignatureRegistry::built_in();
        let mul =
            Insn::Alu { width: Width::B64, op: AluOp::Mul, dst: Reg(3), src: Operand::Imm(2) };
        // `[0,1] * exact(2)` yields `[0,2]`.
        let mut state = VerifierState::initial();
        state.regs[3] = RegType::Scalar(Range::Interval { lo: 0, hi: 1 });
        super::check_and_transfer(0, &mul, &mut state, helpers).unwrap();
        assert_eq!(state.regs[3], RegType::Scalar(Range::Interval { lo: 0, hi: 2 }));
        // `[10,20] - [1,5]` yields `[5,19]`.
        let sub =
            Insn::Alu { width: Width::B64, op: AluOp::Sub, dst: Reg(3), src: Operand::Reg(Reg(2)) };
        let mut down = VerifierState::initial();
        down.regs[3] = RegType::Scalar(Range::Interval { lo: 10, hi: 20 });
        down.regs[2] = RegType::Scalar(Range::Interval { lo: 1, hi: 5 });
        super::check_and_transfer(0, &sub, &mut down, helpers).unwrap();
        assert_eq!(down.regs[3], RegType::Scalar(Range::Interval { lo: 5, hi: 19 }));
        // `Div` on the same inputs stays `Top`.
        let div =
            Insn::Alu { width: Width::B64, op: AluOp::Div, dst: Reg(3), src: Operand::Imm(2) };
        super::check_and_transfer(0, &div, &mut state, helpers).unwrap();
        assert_eq!(state.regs[3], RegType::Scalar(Range::Top));
    }

    /// Redirect-neigh transfer: scalar ifindex plus exact-0
    /// params/plen/flags falls through `r0` exact 4; every other
    /// shape rejects with its own variant (non-null params have no
    /// struct-pointer discipline, nonzero flags contradict the uapi
    /// reservation).
    #[test]
    fn redirect_neigh_transfer() {
        use ebpf_isa::insn::Insn;

        let helpers = super::HelperSignatureRegistry::built_in();
        let call = Insn::Call { func: 152 };
        // Valid shape: fallthrough `r0` is exact 4.
        let mut state = VerifierState::initial_xdp(Some(64), Vec::new());
        state.regs[1] = RegType::Scalar(Range::exact(1));
        state.regs[2] = RegType::Scalar(Range::exact(0));
        state.regs[3] = RegType::Scalar(Range::exact(0));
        state.regs[4] = RegType::Scalar(Range::exact(0));
        super::check_and_transfer(0, &call, &mut state, helpers).unwrap();
        assert_eq!(state.regs[0], RegType::Scalar(Range::exact(4)));
        // Non-null params have no struct discipline: reject.
        let mut params = VerifierState::initial_xdp(Some(64), Vec::new());
        params.regs[1] = RegType::Scalar(Range::exact(1));
        params.regs[2] = RegType::StackPtr { offset: -8 };
        params.regs[3] = RegType::Scalar(Range::exact(24));
        params.regs[4] = RegType::Scalar(Range::exact(0));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut params, helpers).unwrap_err(),
            VerifyError::InvalidRedirectNeigh { .. }
        ));
        // Nonzero flags contradict the uapi reservation: reject.
        let mut flags = VerifierState::initial_xdp(Some(64), Vec::new());
        flags.regs[1] = RegType::Scalar(Range::exact(1));
        flags.regs[2] = RegType::Scalar(Range::exact(0));
        flags.regs[3] = RegType::Scalar(Range::exact(0));
        flags.regs[4] = RegType::Scalar(Range::exact(1));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut flags, helpers).unwrap_err(),
            VerifyError::InvalidRedirectNeigh { .. }
        ));
        // Uninitialized ifindex reads as uninitialized.
        let mut plain = VerifierState::initial();
        plain.regs[2] = RegType::Scalar(Range::exact(0));
        plain.regs[3] = RegType::Scalar(Range::exact(0));
        plain.regs[4] = RegType::Scalar(Range::exact(0));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut plain, helpers).unwrap_err(),
            VerifyError::UninitRegister { reg: 1, .. }
        ));
    }

    /// `bpf_loop` with an exact trip count verifies the callback with the
    /// index range, composes `nr x body` into `loop_costs`, and returns
    /// the count range: `r0` is `[0, nr]`, the stack context passes
    /// through, everything else caller-saved is clobbered.
    #[test]
    fn bpf_loop_verifies_exact_trip_count() {
        use ebpf_isa::insn::Insn;
        use ebpf_isa::{AluOp, Operand};

        // Caller at 0: `call 181`; exit at 1; callback `r0 = 1; exit`
        // at 2-3 (exits require an initialized return value).
        let insns = vec![
            Insn::Call { func: 181 },
            Insn::Exit,
            Insn::Alu {
                width: ebpf_isa::Width::B64,
                op: AluOp::Mov,
                dst: ebpf_isa::Reg(0),
                src: Operand::Imm(1),
            },
            Insn::Exit,
        ];
        let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
        let config = super::VerifyConfig::default().with_func_entries(vec![3]);
        let mut costs = Vec::new();
        let mut loop_costs = Vec::new();
        let mut active = Vec::new();
        let mut trace = Vec::new();
        let mut total_pc = 0usize;
        let mut caller = VerifierState::initial();
        caller.regs[1] = RegType::Scalar(Range::exact(4));
        caller.regs[2] = RegType::Scalar(Range::exact(3));
        caller.regs[3] = RegType::StackPtr { offset: -8 };
        caller.regs[4] = RegType::Scalar(Range::exact(0));
        caller.regs[6] = RegType::Scalar(Range::exact(9));
        super::verify_loop_call(
            0,
            &insns[0],
            &mut caller,
            &insns,
            &cfg,
            &config,
            &mut trace,
            &mut total_pc,
            false,
            &mut active,
            &[0, 3],
            &mut costs,
            &mut loop_costs,
        )
        .unwrap();
        assert_eq!(caller.regs[0], RegType::Scalar(Range::Interval { lo: 0, hi: 4 }));
        assert!(matches!(caller.regs[1], RegType::Scalar(Range::Top)));
        assert!(matches!(caller.regs[2], RegType::Scalar(Range::Top)));
        assert!(matches!(caller.regs[3], RegType::StackPtr { offset: -8 }));
        assert_eq!(caller.regs[6], RegType::Scalar(Range::exact(9)));
        assert_eq!(caller.regs[10], RegType::StackPtr { offset: 0 });
        // Two-insn body: 4 iterations compose to 8.
        assert_eq!(loop_costs, vec![(0usize, 8u64)]);
        assert!(costs.iter().any(|(entry, _)| *entry == 3));
    }

    /// `bpf_loop` rejects every malformed shape with the precise variant:
    /// bad flags, unbounded or over-cap or negative counts, unlinked or
    /// fuzzy targets, non-stack context, and direct recursion.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn bpf_loop_rejects_malformed_calls() {
        use ebpf_isa::insn::Insn;

        // (r1, r2, r3, r4, active) -> expected variant name.
        type RejectCase<'a> = (RegType, RegType, RegType, RegType, Vec<usize>, &'a str);
        let insns = vec![Insn::Call { func: 181 }, Insn::Exit, Insn::Exit];
        let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
        let config = super::VerifyConfig::default().with_func_entries(vec![2]);
        let call = &insns[0];
        let cases: Vec<RejectCase<'_>> = vec![
            // Nonzero flags.
            (
                RegType::Scalar(Range::exact(4)),
                RegType::Scalar(Range::exact(2)),
                RegType::StackPtr { offset: -8 },
                RegType::Scalar(Range::exact(1)),
                Vec::new(),
                "InvalidBpfLoop",
            ),
            // Unbounded trip count.
            (
                RegType::Scalar(Range::Top),
                RegType::Scalar(Range::exact(2)),
                RegType::StackPtr { offset: -8 },
                RegType::Scalar(Range::exact(0)),
                Vec::new(),
                "InvalidBpfLoop",
            ),
            // Over the kernel cap.
            (
                RegType::Scalar(Range::exact(1 << 24)),
                RegType::Scalar(Range::exact(2)),
                RegType::StackPtr { offset: -8 },
                RegType::Scalar(Range::exact(0)),
                Vec::new(),
                "InvalidBpfLoop",
            ),
            // Negative bound.
            (
                RegType::Scalar(Range::Interval { lo: -3, hi: 4 }),
                RegType::Scalar(Range::exact(2)),
                RegType::StackPtr { offset: -8 },
                RegType::Scalar(Range::exact(0)),
                Vec::new(),
                "InvalidBpfLoop",
            ),
            // Unlinked target.
            (
                RegType::Scalar(Range::exact(4)),
                RegType::Scalar(Range::exact(7)),
                RegType::StackPtr { offset: -8 },
                RegType::Scalar(Range::exact(0)),
                Vec::new(),
                "InvalidBpfLoop",
            ),
            // Fuzzy target.
            (
                RegType::Scalar(Range::exact(4)),
                RegType::Scalar(Range::Top),
                RegType::StackPtr { offset: -8 },
                RegType::Scalar(Range::exact(0)),
                Vec::new(),
                "InvalidBpfLoop",
            ),
            // Non-stack context.
            (
                RegType::Scalar(Range::exact(4)),
                RegType::Scalar(Range::exact(2)),
                RegType::Scalar(Range::exact(0)),
                RegType::Scalar(Range::exact(0)),
                Vec::new(),
                "TypeMismatch",
            ),
            // Direct recursion.
            (
                RegType::Scalar(Range::exact(4)),
                RegType::Scalar(Range::exact(2)),
                RegType::StackPtr { offset: -8 },
                RegType::Scalar(Range::exact(0)),
                vec![2],
                "RecursiveCall",
            ),
            // Uninitialized registers.
            (
                RegType::NotInit,
                RegType::Scalar(Range::exact(2)),
                RegType::StackPtr { offset: -8 },
                RegType::Scalar(Range::exact(0)),
                Vec::new(),
                "UninitRegister",
            ),
        ];
        for (r1, r2, r3, r4, active, expected) in cases {
            let mut caller = VerifierState::initial();
            caller.regs[1] = r1.clone();
            caller.regs[2] = r2;
            caller.regs[3] = r3;
            caller.regs[4] = r4;
            let mut costs = Vec::new();
            let mut loop_costs = Vec::new();
            let mut trace = Vec::new();
            let mut total_pc = 0usize;
            let mut active_entries = active;
            let err = super::verify_loop_call(
                0,
                call,
                &mut caller,
                &insns,
                &cfg,
                &config,
                &mut trace,
                &mut total_pc,
                false,
                &mut active_entries,
                &[0, 2],
                &mut costs,
                &mut loop_costs,
            )
            .unwrap_err();
            let name = match err {
                VerifyError::InvalidBpfLoop { .. } => "InvalidBpfLoop",
                VerifyError::TypeMismatch { .. } => "TypeMismatch",
                VerifyError::RecursiveCall { .. } => "RecursiveCall",
                VerifyError::UninitRegister { .. } => "UninitRegister",
                _ => "other",
            };
            assert_eq!(name, expected, "wrong variant for r1={r1:?}");
        }
    }

    #[test]
    fn identity_helper_signatures() {
        let registry = super::HelperSignatureRegistry::built_in();
        let mut state = VerifierState::initial();
        let pid = registry.get(14).expect("pid/tgid helper registered");
        let uid = registry.get(15).expect("uid/gid helper registered");
        assert_eq!(
            pid.effect(&mut state, 0).unwrap(),
            RegType::Scalar(Range::exact(0x0000_1001_0000_0007))
        );
        assert_eq!(
            uid.effect(&mut state, 0).unwrap(),
            RegType::Scalar(Range::exact(0x0000_1002_0000_0008))
        );
    }

    /// Registered helper ids match the kernel uapi table
    /// (`linux/bpf.h`): prandom is 7 (43 is `skb_change_head`), smp id
    /// is 8, redirect is 23, redirect map is 51, csum diff is 28,
    /// csum replace is 10/11, xdp adjust head is 44, xdp adjust tail
    /// is 65, xdp adjust meta is 54, redirect neigh is 152, pid/tgid
    /// is 14, uid/gid is 15. The stale
    /// 43 stays dead so a
    /// typo'd id cannot silently revive the old numbering.
    #[test]
    fn helper_ids_match_kernel() {
        let registry = super::HelperSignatureRegistry::built_in();
        for func in [1u32, 2, 3, 5, 6, 7, 8, 10, 11, 12, 14, 15, 23, 28, 44, 51, 54, 65, 152] {
            assert!(registry.get(func).is_some(), "helper {func} unregistered");
        }
        assert!(registry.get(43).is_none(), "stale prandom id still registered");
    }

    /// Csum-diff transfer: two initialized stack buffers verify with
    /// `r0` in `[0, u32::MAX]`; every unreadable shape rejects with
    /// its region's own variant, and null+0 buffers skip.
    #[test]
    fn csum_diff_transfer() {
        use ebpf_isa::insn::Insn;

        let helpers = super::HelperSignatureRegistry::built_in();
        let call = Insn::Call { func: 28 };
        let mut state = VerifierState::initial();
        // Seed only: buffers are null+empty, so the call verifies.
        state.regs[1] = RegType::Scalar(Range::exact(0));
        state.regs[2] = RegType::Scalar(Range::exact(0));
        state.regs[3] = RegType::Scalar(Range::exact(0));
        state.regs[4] = RegType::Scalar(Range::exact(0));
        state.regs[5] = RegType::Scalar(Range::exact(7));
        super::check_and_transfer(0, &call, &mut state, helpers).unwrap();
        assert_eq!(
            state.regs[0],
            RegType::Scalar(Range::Interval { lo: 0, hi: i64::from(u32::MAX) })
        );
        // Initialized stack buffers verify.
        state.regs[1] = RegType::StackPtr { offset: -8 };
        state.regs[2] = RegType::Scalar(Range::exact(4));
        state.regs[3] = RegType::StackPtr { offset: -8 };
        state.regs[4] = RegType::Scalar(Range::exact(4));
        state.mark_stack_range(504, 511);
        super::check_and_transfer(0, &call, &mut state, helpers).unwrap();
        // 600-byte stack buffer overflows the frame.
        state.regs[2] = RegType::Scalar(Range::exact(600));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut state, helpers).unwrap_err(),
            VerifyError::StackOverflow { .. }
        ));
        state.regs[2] = RegType::Scalar(Range::exact(4));
        // Unmarked bytes reject like `Load`.
        let mut fresh = VerifierState::initial();
        fresh.regs[1] = RegType::StackPtr { offset: -8 };
        fresh.regs[2] = RegType::Scalar(Range::exact(4));
        fresh.regs[3] = RegType::Scalar(Range::exact(0));
        fresh.regs[4] = RegType::Scalar(Range::exact(0));
        fresh.regs[5] = RegType::Scalar(Range::exact(0));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut fresh, helpers).unwrap_err(),
            VerifyError::UninitStackRead { .. }
        ));
        // Pointer size rejects.
        let mut ptr_size = VerifierState::initial();
        ptr_size.regs[1] = RegType::StackPtr { offset: -8 };
        ptr_size.regs[2] = RegType::StackPtr { offset: -16 };
        ptr_size.regs[3] = RegType::Scalar(Range::exact(0));
        ptr_size.regs[4] = RegType::Scalar(Range::exact(0));
        ptr_size.regs[5] = RegType::Scalar(Range::exact(0));
        ptr_size.mark_stack_range(496, 511);
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut ptr_size, helpers).unwrap_err(),
            VerifyError::TypeMismatch { .. }
        ));
    }

    /// Csum-diff region coverage beyond the stack: packet bounds,
    /// map-value bounds, and staged-data bounds each reject past the
    /// end with their own variant.
    #[test]
    fn csum_diff_regions() {
        use ebpf_isa::insn::Insn;

        let helpers = super::HelperSignatureRegistry::built_in();
        let call = Insn::Call { func: 28 };
        // Packet buffer: in-bounds verifies, past-`packet_len` rejects.
        let mut packet = VerifierState::initial_xdp(Some(64), Vec::new());
        packet.regs[1] = RegType::PacketPtr { offset: Range::exact(60) };
        packet.regs[2] = RegType::Scalar(Range::exact(4));
        packet.regs[3] = RegType::Scalar(Range::exact(0));
        packet.regs[4] = RegType::Scalar(Range::exact(0));
        packet.regs[5] = RegType::Scalar(Range::exact(0));
        super::check_and_transfer(0, &call, &mut packet, helpers).unwrap();
        packet.regs[2] = RegType::Scalar(Range::exact(5));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut packet, helpers).unwrap_err(),
            VerifyError::PacketOutOfBounds { .. }
        ));
        // Map value: in-bounds verifies, past-`value_size` rejects.
        let desc = ebpf_vm::MapDesc {
            fd: 1,
            map_type: ebpf_vm::MapType::Hash,
            key_size: 4,
            value_size: 8,
            max_entries: 16,
            initial: std::collections::BTreeMap::new(),
            name: None,
            btf_value: None,
        };
        let mut mapped = VerifierState::initial_with_maps(vec![None, Some(desc)]);
        mapped.regs[1] = RegType::MapPtr { fd: 1, offset: Range::exact(0) };
        mapped.regs[2] = RegType::Scalar(Range::exact(8));
        mapped.regs[3] = RegType::Scalar(Range::exact(0));
        mapped.regs[4] = RegType::Scalar(Range::exact(0));
        mapped.regs[5] = RegType::Scalar(Range::exact(0));
        super::check_and_transfer(0, &call, &mut mapped, helpers).unwrap();
        mapped.regs[2] = RegType::Scalar(Range::exact(9));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut mapped, helpers).unwrap_err(),
            VerifyError::MapValueOutOfBounds { .. }
        ));
    }

    /// Csum-replace transfer: in-bounds offset with exact size 2
    /// verifies with `r0` exact 0; past-the-end, `Top` offset, and bad
    /// sizes reject with the region's or the size variant.
    #[test]
    fn csum_replace_transfer() {
        use ebpf_isa::insn::Insn;

        let helpers = super::HelperSignatureRegistry::built_in();
        let placed = |func: u32, offset: i64, size: i64| {
            let mut state = VerifierState::initial_xdp(Some(64), Vec::new());
            state.regs[2] = RegType::Scalar(Range::Interval { lo: offset, hi: offset });
            state.regs[3] = RegType::Scalar(Range::exact(1));
            state.regs[4] = RegType::Scalar(Range::exact(2));
            state.regs[5] = RegType::Scalar(Range::Interval { lo: size, hi: size });
            (state, Insn::Call { func })
        };
        // Both widths verify in-bounds with `r0` exact 0.
        for (func, size) in [(10u32, 2i64), (11u32, 2i64)] {
            let (mut state, call) = placed(func, 24, size);
            super::check_and_transfer(0, &call, &mut state, helpers).unwrap();
            assert_eq!(state.regs[0], RegType::Scalar(Range::exact(0)));
        }
        // `l4` flags carry the size in the low 4 bits (upper ignored).
        let (mut state, call) = placed(11, 50, 0x12);
        super::check_and_transfer(0, &call, &mut state, helpers).unwrap();
        // Offset 63 leaves 1 byte: the 2-byte field rejects.
        let (mut state, call) = placed(10, 63, 2);
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut state, helpers).unwrap_err(),
            VerifyError::PacketOutOfBounds { .. }
        ));
        // `Top` offset cannot be bounded: rejects.
        let mut top = VerifierState::initial_xdp(Some(64), Vec::new());
        top.regs[2] = RegType::Scalar(Range::Top);
        top.regs[3] = RegType::Scalar(Range::exact(1));
        top.regs[4] = RegType::Scalar(Range::exact(2));
        top.regs[5] = RegType::Scalar(Range::exact(2));
        assert!(matches!(
            super::check_and_transfer(0, &Insn::Call { func: 10 }, &mut top, helpers).unwrap_err(),
            VerifyError::PacketOutOfBounds { .. }
        ));
        // Range crossing below zero rejects even though the top fits.
        let mut crossing = VerifierState::initial_xdp(Some(64), Vec::new());
        crossing.regs[2] = RegType::Scalar(Range::Interval { lo: -5, hi: 10 });
        crossing.regs[3] = RegType::Scalar(Range::exact(1));
        crossing.regs[4] = RegType::Scalar(Range::exact(2));
        crossing.regs[5] = RegType::Scalar(Range::exact(2));
        assert!(matches!(
            super::check_and_transfer(0, &Insn::Call { func: 10 }, &mut crossing, helpers)
                .unwrap_err(),
            VerifyError::PacketOutOfBounds { .. }
        ));
        // Bad sizes (`3`, and `l4` flags `3`) reject fail-closed.
        for (func, size) in [(10u32, 3i64), (11u32, 3i64)] {
            let (mut state, call) = placed(func, 24, size);
            assert!(matches!(
                super::check_and_transfer(0, &call, &mut state, helpers).unwrap_err(),
                VerifyError::InvalidCsumReplace { .. }
            ));
        }
        // Pointer offset rejects with a type error, not bounds.
        let (mut state, call) = placed(10, 24, 2);
        state.regs[2] = RegType::StackPtr { offset: -8 };
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut state, helpers).unwrap_err(),
            VerifyError::TypeMismatch { .. }
        ));
    }

    /// Adjust-head transfer: exact in-bounds delta updates the staged
    /// length and clobbers prior packet pointers to `Top`; `r0` is
    /// exact 0. Everything else rejects with its own variant.
    #[test]
    fn adjust_head_transfer() {
        use ebpf_isa::insn::Insn;

        let helpers = super::HelperSignatureRegistry::built_in();
        let call = Insn::Call { func: 44 };
        // Grow by 4 on a 54-byte packet: length 58, `r0` exact 0.
        let mut state = VerifierState::initial_xdp(Some(54), Vec::new());
        state.regs[2] = RegType::Scalar(Range::exact(-4));
        state.regs[3] = RegType::PacketPtr { offset: Range::exact(10) };
        super::check_and_transfer(0, &call, &mut state, helpers).unwrap();
        assert_eq!(state.packet_len, Some(58));
        assert_eq!(state.regs[0], RegType::Scalar(Range::exact(0)));
        // The pre-existing packet pointer is stale (absolute offsets
        // shifted) and degrades to `Top`, so a load through it rejects
        // on the stack path (a `Top` scalar is no region pointer).
        assert_eq!(state.regs[3], RegType::Scalar(Range::Top));
        let load = Insn::Load {
            size: ebpf_isa::MemSize::H,
            dst: ebpf_isa::Reg(0),
            base: ebpf_isa::Reg(3),
            offset: 0,
        };
        assert!(matches!(
            super::check_and_transfer(1, &load, &mut state, helpers).unwrap_err(),
            VerifyError::TypeMismatch { .. }
        ));
        // Shrink to exactly empty verifies (length 0).
        let mut empty = VerifierState::initial_xdp(Some(54), Vec::new());
        empty.regs[2] = RegType::Scalar(Range::exact(54));
        super::check_and_transfer(0, &call, &mut empty, helpers).unwrap();
        assert_eq!(empty.packet_len, Some(0));
        // Non-exact, over-shrink, and over-growth deltas reject.
        for delta in [i64::MIN, -257, 55, 100] {
            let mut bad = VerifierState::initial_xdp(Some(54), Vec::new());
            bad.regs[2] = RegType::Scalar(Range::Interval { lo: delta, hi: delta });
            assert!(
                matches!(
                    super::check_and_transfer(0, &call, &mut bad, helpers).unwrap_err(),
                    VerifyError::InvalidXdpAdjust { .. }
                ),
                "delta {delta} should reject"
            );
        }
        // A ranged delta cannot name an exact length: rejects.
        let mut fuzzy = VerifierState::initial_xdp(Some(54), Vec::new());
        fuzzy.regs[2] = RegType::Scalar(Range::Interval { lo: -4, hi: 4 });
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut fuzzy, helpers).unwrap_err(),
            VerifyError::InvalidXdpAdjust { .. }
        ));
        // No packet context rejects before the delta is even read.
        let mut bare = VerifierState::initial();
        bare.regs[2] = RegType::Scalar(Range::exact(-4));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut bare, helpers).unwrap_err(),
            VerifyError::NoPacketContext { .. }
        ));
    }

    /// Adjust-tail transfer: exact in-bounds delta updates the staged
    /// length and clobbers prior packet pointers to `Top`; `r0` is
    /// exact 0. Everything else rejects with its own variant.
    #[test]
    fn adjust_tail_transfer() {
        use ebpf_isa::insn::Insn;

        let helpers = super::HelperSignatureRegistry::built_in();
        let call = Insn::Call { func: 65 };
        // Grow by 4 on a 54-byte packet: length 58, `r0` exact 0.
        let mut state = VerifierState::initial_xdp(Some(54), Vec::new());
        state.regs[2] = RegType::Scalar(Range::exact(-4));
        state.regs[3] = RegType::PacketPtr { offset: Range::exact(10) };
        super::check_and_transfer(0, &call, &mut state, helpers).unwrap();
        assert_eq!(state.packet_len, Some(58));
        assert_eq!(state.regs[0], RegType::Scalar(Range::exact(0)));
        // The pre-existing packet pointer is stale conservatively and
        // degrades to `Top`, so a load through it rejects on the stack
        // path (a `Top` scalar is no region pointer).
        assert_eq!(state.regs[3], RegType::Scalar(Range::Top));
        let load = Insn::Load {
            size: ebpf_isa::MemSize::H,
            dst: ebpf_isa::Reg(0),
            base: ebpf_isa::Reg(3),
            offset: 0,
        };
        assert!(matches!(
            super::check_and_transfer(1, &load, &mut state, helpers).unwrap_err(),
            VerifyError::TypeMismatch { .. }
        ));
        // Shrink to exactly empty verifies (length 0).
        let mut empty = VerifierState::initial_xdp(Some(54), Vec::new());
        empty.regs[2] = RegType::Scalar(Range::exact(54));
        super::check_and_transfer(0, &call, &mut empty, helpers).unwrap();
        assert_eq!(empty.packet_len, Some(0));
        // Non-exact, over-shrink, and over-growth deltas reject.
        for delta in [i64::MIN, -257, 55, 100] {
            let mut bad = VerifierState::initial_xdp(Some(54), Vec::new());
            bad.regs[2] = RegType::Scalar(Range::Interval { lo: delta, hi: delta });
            assert!(
                matches!(
                    super::check_and_transfer(0, &call, &mut bad, helpers).unwrap_err(),
                    VerifyError::InvalidXdpAdjust { .. }
                ),
                "delta {delta} should reject"
            );
        }
        // A ranged delta cannot name an exact length: rejects.
        let mut fuzzy = VerifierState::initial_xdp(Some(54), Vec::new());
        fuzzy.regs[2] = RegType::Scalar(Range::Interval { lo: -4, hi: 4 });
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut fuzzy, helpers).unwrap_err(),
            VerifyError::InvalidXdpAdjust { .. }
        ));
        // No packet context rejects before the delta is even read.
        let mut bare = VerifierState::initial();
        bare.regs[2] = RegType::Scalar(Range::exact(-4));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut bare, helpers).unwrap_err(),
            VerifyError::NoPacketContext { .. }
        ));
    }

    /// Adjust-meta transfer: exact in-bounds delta updates the staged
    /// metadata length and clobbers prior metadata pointers to `Top`;
    /// `r0` is exact 0. Packet pointers deliberately survive (`data`
    /// never moves). Everything else rejects with its own variant.
    #[test]
    fn adjust_meta_transfer() {
        use ebpf_isa::insn::Insn;

        let helpers = super::HelperSignatureRegistry::built_in();
        let call = Insn::Call { func: 54 };
        // Grow by 8 on a 54-byte packet: meta length 8, `r0` exact 0.
        let mut state = VerifierState::initial_xdp(Some(54), Vec::new());
        state.regs[2] = RegType::Scalar(Range::exact(-8));
        state.regs[3] = RegType::MetaPtr { offset: Range::Interval { lo: 250, hi: 255 } };
        state.regs[4] = RegType::PacketPtr { offset: Range::exact(10) };
        super::check_and_transfer(0, &call, &mut state, helpers).unwrap();
        assert_eq!(state.meta_len, Some(8));
        assert_eq!(state.regs[0], RegType::Scalar(Range::exact(0)));
        // The pre-existing metadata pointer is stale (front moved) and
        // degrades to `Top`, while the packet pointer survives (data
        // never moves) — this asymmetry is the point of the helper.
        assert_eq!(state.regs[3], RegType::Scalar(Range::Top));
        assert_eq!(state.regs[4], RegType::PacketPtr { offset: Range::exact(10) });
        // Context `+8` loads the top-anchored `data_meta`: 256 - 8.
        let ctx_load = Insn::Load {
            size: ebpf_isa::MemSize::W,
            dst: ebpf_isa::Reg(5),
            base: ebpf_isa::Reg(1),
            offset: 8,
        };
        super::check_and_transfer(1, &ctx_load, &mut state, helpers).unwrap();
        assert_eq!(state.regs[5], RegType::MetaPtr { offset: Range::exact(248) });
        // Shrink to exactly empty verifies (length 0).
        let mut empty = VerifierState::initial_xdp(Some(54), Vec::new());
        empty.meta_len = Some(8);
        empty.regs[2] = RegType::Scalar(Range::exact(8));
        super::check_and_transfer(0, &call, &mut empty, helpers).unwrap();
        assert_eq!(empty.meta_len, Some(0));
        // Non-exact, over-growth, and shrink-past-zero deltas reject.
        for delta in [i64::MIN, -257, 1] {
            let mut bad = VerifierState::initial_xdp(Some(54), Vec::new());
            bad.regs[2] = RegType::Scalar(Range::Interval { lo: delta, hi: delta });
            assert!(
                matches!(
                    super::check_and_transfer(0, &call, &mut bad, helpers).unwrap_err(),
                    VerifyError::InvalidXdpAdjust { .. }
                ),
                "delta {delta} should reject"
            );
        }
        // A ranged delta cannot name an exact length: rejects.
        let mut fuzzy = VerifierState::initial_xdp(Some(54), Vec::new());
        fuzzy.regs[2] = RegType::Scalar(Range::Interval { lo: -8, hi: 8 });
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut fuzzy, helpers).unwrap_err(),
            VerifyError::InvalidXdpAdjust { .. }
        ));
        // No packet context rejects before the delta is even read.
        let mut bare = VerifierState::initial();
        bare.regs[2] = RegType::Scalar(Range::exact(-8));
        assert!(matches!(
            super::check_and_transfer(0, &call, &mut bare, helpers).unwrap_err(),
            VerifyError::NoPacketContext { .. }
        ));
    }

    /// Redirect transfer: exact `XDP_REDIRECT` with no register
    /// requirements — the machine ignores the arguments, so even a bare
    /// initial state (no packet, no maps, uninitialized regs) verifies.
    #[test]
    fn redirect_transfer() {
        use ebpf_isa::insn::Insn;

        let helpers = super::HelperSignatureRegistry::built_in();
        let mut state = VerifierState::initial();
        let call = Insn::Call { func: 23 };
        super::check_and_transfer(0, &call, &mut state, helpers).unwrap();
        assert_eq!(state.regs[0], RegType::Scalar(Range::exact(4)));
    }

    /// Writable-pointer transfer coverage: linked immediates classify by
    /// region, in-bounds stores accept, and bounds reject past the
    /// writable length (never the read-only one).
    #[test]
    fn writable_data_transfers() {
        use ebpf_isa::insn::Insn;
        use ebpf_isa::{MemSize, Reg};
        use ebpf_vm::memory::DATA_BASE;

        let helpers = super::HelperSignatureRegistry::built_in();
        let mut state = VerifierState::initial();
        state.writable_data_len = Some(16);

        // Linked writable immediate yields an exact mutable pointer …
        let ld = Insn::LoadImm64 { dst: Reg(1), imm: DATA_BASE + 4 };
        super::check_and_transfer(0, &ld, &mut state, helpers).unwrap();
        assert_eq!(state.regs[1], RegType::MutDataPtr { offset: Range::Interval { lo: 4, hi: 4 } });
        // … outside the staged length it stays a scalar …
        let ld = Insn::LoadImm64 { dst: Reg(1), imm: DATA_BASE + 64 };
        super::check_and_transfer(0, &ld, &mut state, helpers).unwrap();
        assert_eq!(state.regs[1], RegType::Scalar(Range::exact(DATA_BASE + 64)));
        // … and without staged writable data every immediate is a scalar.
        state.writable_data_len = None;
        let ld = Insn::LoadImm64 { dst: Reg(1), imm: DATA_BASE };
        super::check_and_transfer(0, &ld, &mut state, helpers).unwrap();
        assert_eq!(state.regs[1], RegType::Scalar(Range::exact(DATA_BASE)));
        state.writable_data_len = Some(16);

        // In-bounds store accepts (no init marking needed: the image is
        // fully initialized by construction) …
        state.regs[1] = RegType::MutDataPtr { offset: Range::exact(0) };
        let store = Insn::Store {
            size: MemSize::W,
            base: Reg(1),
            offset: 0,
            src: ebpf_isa::Operand::Imm(0),
        };
        super::check_and_transfer(0, &store, &mut state, helpers).unwrap();
        // … past-the-end rejects with the writable length …
        let store = Insn::Store {
            size: MemSize::W,
            base: Reg(1),
            offset: 14,
            src: ebpf_isa::Operand::Imm(0),
        };
        assert_eq!(
            super::check_and_transfer(0, &store, &mut state, helpers).unwrap_err(),
            VerifyError::DataOutOfBounds { pc: 0, offset: 14, size: 4, data_len: 16 }
        );
        // … and without staged data the same store names the missing context.
        state.writable_data_len = None;
        let store = Insn::Store {
            size: MemSize::W,
            base: Reg(1),
            offset: 0,
            src: ebpf_isa::Operand::Imm(0),
        };
        assert_eq!(
            super::check_and_transfer(0, &store, &mut state, helpers).unwrap_err(),
            VerifyError::NoDataContext { pc: 0 }
        );
    }

    #[test]
    fn packet_store_error_names_context() {
        let some = VerifierState::initial_xdp(Some(54), Vec::new());
        assert_matches!(
            super::packet_store_error(&some, 0, ebpf_isa::MemSize::W, 0),
            VerifyError::PacketOutOfBounds { packet_len: 54, .. }
        );
        let none = VerifierState::initial();
        assert_matches!(
            super::packet_store_error(&none, 0, ebpf_isa::MemSize::W, 0),
            VerifyError::NoPacketContext { .. }
        );
    }
}
