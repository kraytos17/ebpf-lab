//! Concrete eBPF interpreter.
//!
//! [`Vm`] executes a decoded [`Insn`] stream with real register,
//! program-counter, and stack state. Memory goes through
//! [`memory::MemoryView`]; helper calls dispatch through
//! [`HelperRegistry`] (map helpers plus time/prandom built in, everything
//! else faults with [`VmError::UnknownHelper`]).
//!
//! # Semantics
//!
//! Kernel-faithful where it matters:
//!
//! - 32-bit ALU results are zero-extended; shift amounts are masked.
//! - Division or modulo by zero yields zero (no trap), like the kernel.
//! - Jumps were pre-resolved to absolute indices by [`exec::load`]; the
//!   per-step fetch bounds-check subsumes target safety (the CFG crate owns
//!   the slot-space translation for static analysis).
//!
//! # Documented divergences from the kernel
//!
//! Two behaviours are deliberately simplified; both are load-bearing for the
//! equivalence oracles, so do not "fix" them without a matching verifier and
//! SSA counterpart:
//!
//! - `r10` is the read-only frame pointer; a write to it is silently ignored
//!   (the value stays [`STACK_BASE`]) rather than trapping.
//! - Deleting from an array map zeroes the slot instead of returning the
//!   kernel's `EINVAL` (see [`MapStore::delete`]).

pub mod exec;
pub mod maps;
pub mod memory;
pub mod xdp;

use ebpf_isa::insn::{Insn, JumpOp, MemSize, Reg, Width};
use exec::{ExecInsn, load, load_with_subprogram_calls};
use maps::build_stores;
use thiserror::Error;

pub use maps::{MapDesc, MapError, MapStore, MapType};

/// Deterministic packed result of `bpf_get_current_pid_tgid`: TGID
/// `0x1001` in the high word, PID `7` in the low word.
pub const PID_TGID_RESULT: i64 = 0x0000_1001_0000_0007;

/// Deterministic packed result of `bpf_get_current_uid_gid`: GID
/// `0x1002` in the high word, UID `8` in the low word.
pub const UID_GID_RESULT: i64 = 0x0000_1002_0000_0008;

/// Lab-local synthetic helper id for `bpf_rdonly_cast`.
///
/// The ELF linker patches kfunc calls to this id; the kernel BTF id is
/// not used because the lab models one kfunc with a fixed identity
/// transfer. Keep in sync with `ebpf_elf::KFUNC_RDONLY_CAST_ID`.
pub const KFUNC_RDONLY_CAST_ID: u32 = 1001;
pub use memory::{
    DATA_BASE, MAP_SCRATCH_BASE, MAP_VALUE_BASE, MAP_VALUE_STRIDE, MAX_TYPED_GLOBAL_ID, MemError,
    MemRegion, MemoryView, PACKET_BASE, PacketBuffer, RODATA_BASE, STACK_BASE, STACK_SIZE,
    TYPED_GLOBAL_BASE, TYPED_GLOBAL_STRIDE, XDP_MD_BASE, XDP_MD_LEN,
};
pub use xdp::{XdpAction, annotate_packet_load, parse_eth, parse_ipv4, run_xdp};

/// Number of general-purpose registers (`r0`–`r10`).
pub const NUM_REGS: usize = 11;

/// Maximum nested subprogram calls supported by this interpreter.
///
/// The kernel uses a different frame-counting convention. The local stack
/// region includes one entry frame plus this many nested frames;
/// `call_frames_match_stack_region` pins the local constants together.
pub const MAX_CALL_FRAMES: usize = 8;

/// Maximum chained tail calls before the interpreter stops.
///
/// Kernel parity (`MAX_TAIL_CALL_CNT`): each jump reuses the single entry
/// frame, so unlike [`MAX_CALL_FRAMES`] this bounds a counter, not stack
/// memory.
pub const MAX_TAIL_CALLS: usize = 33;

/// Execution failure.
///
/// `#[non_exhaustive]` so later stages can add variants without breaking
/// downstream matches.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum VmError {
    /// Unknown opcode word (decoder preserved it, the VM rejects it).
    #[error("illegal instruction at pc {pc}")]
    IllegalInstruction {
        /// Decoded index of the offending instruction.
        pc: usize,
    },
    /// Jump target outside the program.
    #[error("jump at pc {pc} targets out-of-bounds index {target}")]
    JumpOutOfBounds {
        /// Decoded index of the jumping instruction.
        pc: usize,
        /// Computed target index.
        target: i64,
    },
    /// Helper id with no registered implementation.
    #[error("unknown helper function {func} (no helpers registered yet)")]
    UnknownHelper {
        /// Helper id from the `call` immediate.
        func: u32,
    },
    /// Invalid `BPF_END` width (must be 16, 32, or 64).
    #[error("invalid BPF_END width {width} at pc {pc}")]
    InvalidEndWidth {
        /// Decoded index of the instruction.
        pc: usize,
        /// Requested width (the `end` immediate).
        width: i64,
    },
    /// Step budget exhausted (possible infinite loop).
    #[error("instruction limit of {limit} steps exceeded")]
    StepsExceeded {
        /// Configured step budget.
        limit: usize,
    },
    /// Nested subprogram call depth exceeded.
    #[error("subprogram call depth exceeds {limit} frames")]
    CallDepthExceeded {
        /// Maximum number of nested subprogram frames.
        limit: usize,
    },
    /// Chained tail call depth exceeded.
    #[error("tail call depth exceeds {limit} jumps")]
    TailCallDepthExceeded {
        /// Maximum number of chained tail calls.
        limit: usize,
    },
    /// Memory fault.
    #[error(transparent)]
    Memory(#[from] MemError),
}

/// Payload for a statically-invalid instruction (see [`ExecInsn::Trap`]).
///
/// Produced once by [`load`]; [`step`](Vm::step) rebuilds the
/// full [`VmError`] with the firing program counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapKind {
    /// Jump target outside the program (slot-space number).
    OobJump {
        /// Computed target slot.
        target: i64,
    },
    /// Invalid `BPF_END` width (the immediate).
    BadEndWidth {
        /// Requested width.
        width: i64,
    },
    /// Unknown opcode, or a decoder-invariant violation (e.g. `End` with a
    /// register source, which the decoder never emits).
    Illegal,
}

/// One interpreter step's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepResult {
    /// Execution continues.
    Continue,
    /// Program exited with `r0`.
    Exit(i64),
    /// Execution failed.
    Error(VmError),
}

/// Terminal outcome of [`Vm::run`]: the exit code or the fatal error.
///
/// Unlike [`StepResult`], `Continue` is unrepresentable here — `run` only
/// ever terminates — so callers match exhaustively with no `unreachable!`.
pub type RunOutcome = Result<i64, VmError>;

/// Helper function signature: reads args from `r1`–`r5`, writes `r0`,
/// advances `pc` past the `call` on success.
pub type HelperFn = fn(&mut Vm) -> StepResult;

/// Registry of helper implementations, keyed by helper id.
///
/// Ids `0..=3` (the kernel's built-in range) live in dense slots — a direct
/// index, no hashing on the dispatch path — while higher ids use a small
/// sorted slice with binary search. [`insert`](Self::insert) routes by id,
/// so inserting an id in `0..=3` overrides that built-in.
#[derive(Debug, Default)]
pub struct HelperRegistry {
    /// Dense slots for ids `0..=3` (`None` = unknown helper).
    low: [Option<HelperFn>; 4],
    /// Custom helpers for ids `>= 4`, sorted by key for binary search.
    high: Vec<(u32, HelperFn)>,
}

impl HelperRegistry {
    /// Empty registry. Unknown helpers fault with [`VmError::UnknownHelper`].
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Registry with every built-in helper: the map helpers
    /// (`bpf_map_lookup_elem` = 1, `bpf_map_update_elem` = 2,
    /// `bpf_map_delete_elem` = 3, `bpf_tail_call` = 12) plus the pure
    /// helpers (`bpf_ktime_get_ns` = 5, `bpf_trace_printk` = 6,
    /// `bpf_get_prandom_u32` = 7, `bpf_get_smp_processor_id` = 8,
    /// `bpf_get_current_pid_tgid` = 14, `bpf_get_current_uid_gid` = 15,
    /// `bpf_redirect` = 23, `bpf_redirect_map` = 51,
    /// `bpf_redirect_neigh` = 152, `bpf_csum_diff` = 28,
    /// `bpf_l3_csum_replace` = 10, `bpf_l4_csum_replace` = 11,
    /// `bpf_xdp_adjust_head` = 44, `bpf_xdp_adjust_tail` = 65,
    /// `bpf_xdp_adjust_meta` = 54, `bpf_loop` = 181, and the kfunc
    /// `bpf_rdonly_cast` = 1001 (lab-local synthetic id).
    /// Time, randomness, and process identity are deterministic (a
    /// per-`Vm` tick, a fixed-seed xorshift, and fixed lab identities),
    /// so runs are reproducible and agree across optimization. Ids
    /// follow the kernel uapi table (`linux/bpf.h`).
    #[must_use]
    pub fn with_builtins() -> Self {
        let mut r = Self::default();
        r.insert(1, helper_map_lookup);
        r.insert(2, helper_map_update);
        r.insert(3, helper_map_delete);
        r.insert(5, helper_ktime_get_ns);
        r.insert(6, helper_trace_printk);
        r.insert(7, helper_get_prandom_u32);
        r.insert(8, helper_get_smp_processor_id);
        r.insert(14, helper_current_pid_tgid);
        r.insert(15, helper_current_uid_gid);
        r.insert(10, helper_l3_csum_replace);
        r.insert(11, helper_l4_csum_replace);
        r.insert(12, helper_tail_call);
        r.insert(181, helper_bpf_loop);
        r.insert(23, helper_bpf_redirect);
        r.insert(51, helper_bpf_redirect_map);
        r.insert(152, helper_bpf_redirect_neigh);
        r.insert(28, helper_csum_diff);
        r.insert(44, helper_xdp_adjust_head);
        r.insert(65, helper_xdp_adjust_tail);
        r.insert(54, helper_xdp_adjust_meta);
        r.insert(KFUNC_RDONLY_CAST_ID, helper_rdonly_cast);
        r
    }

    /// Look up a helper implementation (direct index for ids `0..=3`,
    /// binary search for the rest).
    #[must_use]
    pub fn get(&self, func: u32) -> Option<HelperFn> {
        usize::try_from(func).ok().filter(|&i| i < self.low.len()).map_or_else(
            || self.high.binary_search_by_key(&func, |&(k, _)| k).ok().map(|i| self.high[i].1),
            |i| self.low[i],
        )
    }

    /// Register one helper implementation.
    pub fn insert(&mut self, func: u32, helper: HelperFn) {
        match usize::try_from(func) {
            Ok(i) if i < self.low.len() => self.low[i] = Some(helper),
            _ => match self.high.binary_search_by_key(&func, |&(k, _)| k) {
                Ok(i) => self.high[i].1 = helper,
                Err(i) => self.high.insert(i, (func, helper)),
            },
        }
    }
}

/// `bpf_map_lookup_elem` (func 1): `r1` = fd, `r2` = key pointer.
///
/// Hit: value bytes are copied to the map scratch area and `r0` gets
/// [`MAP_SCRATCH_BASE`]. Miss or bad fd: `r0 = 0` (NULL), kernel-style.
/// Bad key pointers fault with [`VmError::Memory`].
fn helper_map_lookup(vm: &mut Vm) -> StepResult {
    let fd = vm.regs[Reg(1)];
    let key_ptr = vm.regs[Reg(2)];
    let Some(key_size) = vm.map_store(fd).map(|s| s.desc().key_size) else {
        vm.regs[Reg(0)] = 0;
        vm.pc += 1;
        return StepResult::Continue;
    };
    let key = match vm.read_guest_bytes(key_ptr, key_size) {
        Ok(key) => key,
        Err(e) => return StepResult::Error(e),
    };
    let hit: Option<Vec<u8>> = vm
        .map_store_mut(fd)
        .and_then(|store| store.lookup(&key).ok().flatten())
        .map(<[u8]>::to_vec);

    match hit {
        Some(value) => {
            vm.memory.set_map_scratch(value);
            vm.regs[Reg(0)] = MAP_SCRATCH_BASE;
        }
        None => vm.regs[Reg(0)] = 0,
    }
    vm.pc += 1;
    StepResult::Continue
}

/// `bpf_map_update_elem` (func 2): `r1` = fd, `r2` = key pointer,
/// `r3` = value pointer, `r4` = flags.
///
/// `r0 = 0` on success, `-1` on any failure (bad fd, width mismatch,
/// full, flag violation), kernel-style. Bad guest pointers fault.
fn helper_map_update(vm: &mut Vm) -> StepResult {
    let fd = vm.regs[Reg(1)];
    let key_ptr = vm.regs[Reg(2)];
    let val_ptr = vm.regs[Reg(3)];
    let flags = vm.regs[Reg(4)];
    let Some((key_size, value_size)) =
        vm.map_store(fd).map(|s| (s.desc().key_size, s.desc().value_size))
    else {
        vm.regs[Reg(0)] = -1;
        vm.pc += 1;
        return StepResult::Continue;
    };
    let key = match vm.read_guest_bytes(key_ptr, key_size) {
        Ok(key) => key,
        Err(e) => return StepResult::Error(e),
    };
    let value = match vm.read_guest_bytes(val_ptr, value_size) {
        Ok(value) => value,
        Err(e) => return StepResult::Error(e),
    };

    let flags = u64::try_from(flags).unwrap_or(u64::MAX);
    let ok = vm.map_store_mut(fd).is_some_and(|store| store.update(&key, &value, flags).is_ok());
    vm.regs[Reg(0)] = if ok { 0 } else { -1 };
    vm.pc += 1;
    StepResult::Continue
}

/// `bpf_map_delete_elem` (func 3): `r1` = fd, `r2` = key pointer.
///
/// Same `r0` convention as [`helper_map_update`].
fn helper_map_delete(vm: &mut Vm) -> StepResult {
    let fd = vm.regs[Reg(1)];
    let key_ptr = vm.regs[Reg(2)];
    let Some(key_size) = vm.map_store(fd).map(|s| s.desc().key_size) else {
        vm.regs[Reg(0)] = -1;
        vm.pc += 1;
        return StepResult::Continue;
    };
    let key = match vm.read_guest_bytes(key_ptr, key_size) {
        Ok(key) => key,
        Err(e) => return StepResult::Error(e),
    };

    let ok = vm.map_store_mut(fd).is_some_and(|store| store.delete(&key).is_ok());
    vm.regs[Reg(0)] = if ok { 0 } else { -1 };
    vm.pc += 1;
    StepResult::Continue
}

/// `bpf_tail_call` (func 12): `r1` = ctx (preserved), `r2` = prog-array
/// fd, `r3` = index.
///
/// Hit: the machine jumps to the indexed entry (same object, staged by
/// [`Vm::install_tail_programs`]), reusing the entry frame — the call
/// stack unwinds, `r10` resets to [`STACK_BASE`], and chained jumps stop
/// at [`MAX_TAIL_CALLS`]. Miss (bad fd, wrong map type, OOB index, empty
/// slot, unknown target): `r0 = 0` and execution falls through,
/// kernel-style. Never errors on the map shape itself.
fn helper_tail_call(vm: &mut Vm) -> StepResult {
    let fd = vm.regs[Reg(2)];
    let index = vm.regs[Reg(3)];
    // The store borrow ends before the jump below mutates the machine.
    let entry = vm
        .map_store_mut(fd)
        .and_then(|store| (store.desc().map_type == MapType::ProgArray).then_some(store))
        .and_then(|store| {
            let index = u32::try_from(index).ok()?;
            let value = store.lookup(&index.to_le_bytes()).ok()??;
            let target = u32::from_le_bytes(value.try_into().ok()?);
            usize::try_from(target).ok()
        });
    let Some(target) = entry.filter(|&t| t < vm.tail_programs.len()) else {
        vm.regs[Reg(0)] = 0;
        vm.pc += 1;
        return StepResult::Continue;
    };
    if vm.tail_depth == MAX_TAIL_CALLS {
        return StepResult::Error(VmError::TailCallDepthExceeded { limit: MAX_TAIL_CALLS });
    }
    let staged = vm.tail_programs[target].clone();
    vm.call_stack.clear();
    vm.loop_states.clear();
    vm.regs[Reg::FRAME_PTR] = STACK_BASE;
    vm.insns = staged.insns;
    vm.exec = staged.exec;
    vm.pc = 0;
    vm.memory.set_rodata(staged.rodata);
    vm.memory.set_data(staged.writable);
    vm.tail_depth += 1;
    StepResult::Continue
}

/// `bpf_loop` (func 181): `r1` = count, `r2` = callback entry index,
/// `r3` = ctx, `r4` = flags (must be 0).
///
/// Runs the callback inline on the shared frame: each pass sets
/// `r1` to the iteration index and `r2` back to ctx. A nonzero callback
/// return breaks early; the exit code counts invocations executed
/// (breaker included), matching the verifier's `[0, hi]` post-state. The
/// count is read as `u32` and capped at `1 << 23` like the kernel, so
/// flags violations exit `-22` (`EINVAL`) and over-cap counts exit `-7`
/// (`E2BIG`). An unresolvable target exits `0` (empty loop): the verifier
/// rejects such shapes statically, so only unverified runs land here —
/// fail soft, never fault. Self-recursive callbacks trip the shared
/// [`MAX_CALL_FRAMES`] guard via [`VmError::CallDepthExceeded`].
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn helper_bpf_loop(vm: &mut Vm) -> StepResult {
    if vm.regs[Reg(4)] != 0 {
        vm.regs[Reg(0)] = -22;
        vm.pc += 1;
        return StepResult::Continue;
    }
    // The kernel views the count as `u32`: a negative register wraps
    // huge here, then the cap below rejects it exactly like the verifier.
    let nr = vm.regs[Reg(1)] as u32;
    if nr > (1u32 << 23) {
        vm.regs[Reg(0)] = -7;
        vm.pc += 1;
        return StepResult::Continue;
    }
    if nr == 0 {
        vm.regs[Reg(0)] = 0;
        vm.pc += 1;
        return StepResult::Continue;
    }
    let target = usize::try_from(vm.regs[Reg(2)]).ok().filter(|&t| t < vm.exec.len());
    let Some(target) = target else {
        vm.regs[Reg(0)] = 0;
        vm.pc += 1;
        return StepResult::Continue;
    };
    if vm.loop_states.len() == MAX_CALL_FRAMES {
        return StepResult::Error(VmError::CallDepthExceeded { limit: MAX_CALL_FRAMES });
    }
    vm.loop_states.push(LoopState {
        target,
        next: 0,
        end: nr,
        ctx: vm.regs[Reg(3)],
        depth: vm.call_stack.len(),
        return_pc: vm.pc + 1,
    });
    vm.regs[Reg(1)] = 0;
    vm.regs[Reg(2)] = vm.regs[Reg(3)];
    vm.pc = target;
    StepResult::Continue
}

/// `bpf_ktime_get_ns` (func 5): no wall clock in the lab — returns the
/// per-`Vm` tick (starting at 0) and advances it, so runs are
/// reproducible and agree across optimization. Ticks stay inside the
/// verifier's `[0, i64::MAX]` until the heat death of the test suite.
fn helper_ktime_get_ns(vm: &mut Vm) -> StepResult {
    vm.regs[Reg(0)] = i64::try_from(vm.clock).unwrap_or(i64::MAX);
    vm.clock = vm.clock.wrapping_add(1);
    vm.pc += 1;
    StepResult::Continue
}

/// `bpf_get_current_pid_tgid` (func 14): returns a fixed packed TGID/PID.
///
/// The lab has no host process context; the constant is part of the
/// verifier/VM contract, not a real credential.
fn helper_current_pid_tgid(vm: &mut Vm) -> StepResult {
    vm.regs[Reg(0)] = PID_TGID_RESULT;
    vm.pc += 1;
    StepResult::Continue
}

/// `bpf_get_current_uid_gid` (func 15): returns a fixed packed GID/UID.
fn helper_current_uid_gid(vm: &mut Vm) -> StepResult {
    vm.regs[Reg(0)] = UID_GID_RESULT;
    vm.pc += 1;
    StepResult::Continue
}

/// `bpf_rdonly_cast` kfunc: pointer identity. The lab has no BTF-typed
/// pointer qualifiers, so the cast returns `r1` unchanged; the verifier
/// models the same transfer.
fn helper_rdonly_cast(vm: &mut Vm) -> StepResult {
    vm.regs[Reg(0)] = vm.regs[Reg(1)];
    vm.pc += 1;
    StepResult::Continue
}

/// `bpf_trace_printk` (func 6): no trace pipe in the lab — silent,
/// returns 0. The verifier already models the return as `Top`.
fn helper_trace_printk(vm: &mut Vm) -> StepResult {
    vm.regs[Reg(0)] = 0;
    vm.pc += 1;
    StepResult::Continue
}

/// `bpf_get_smp_processor_id` (func 8): single-CPU lab — always 0,
/// matching the verifier's exact-0 range.
fn helper_get_smp_processor_id(vm: &mut Vm) -> StepResult {
    vm.regs[Reg(0)] = 0;
    vm.pc += 1;
    StepResult::Continue
}

/// `bpf_redirect` (func 23): no interfaces in the lab — any
/// ifindex/flags succeed with `XDP_REDIRECT`, matching the verifier's
/// exact-4 range. Arguments are ignored (never read).
fn helper_bpf_redirect(vm: &mut Vm) -> StepResult {
    vm.regs[Reg(0)] = 4;
    vm.pc += 1;
    StepResult::Continue
}

/// `bpf_redirect_map` (func 51): no interfaces or DMA in the lab — any
/// map/index/flags succeed with `XDP_REDIRECT`, matching the
/// verifier's exact-4 range. Arguments are ignored (never read): the
/// verifier proves the devmap-fd shape, so unverified runs fail soft
/// with 4, never fault.
fn helper_bpf_redirect_map(vm: &mut Vm) -> StepResult {
    vm.regs[Reg(0)] = 4;
    vm.pc += 1;
    StepResult::Continue
}

/// `bpf_redirect_neigh` (func 152): no interfaces or neighbour
/// subsystem in the lab — any ifindex/params/len/flags succeed with
/// `XDP_REDIRECT`, matching the verifier's exact-4 range. Arguments
/// are ignored (never read): the verifier proves the null-params
/// shape, so unverified runs fail soft with 4, never fault.
fn helper_bpf_redirect_neigh(vm: &mut Vm) -> StepResult {
    vm.regs[Reg(0)] = 4;
    vm.pc += 1;
    StepResult::Continue
}

/// Ones-complement word sum over big-endian 32-bit words, trailing
/// bytes left-justified and zero-padded: kernel-inspired, but
/// documented as not bit-identical (only the `u32` range is promised).
fn csum_words(bytes: &[u8]) -> u32 {
    let (words, tail) = bytes.as_chunks::<4>();
    let mut acc = 0u32;
    for word in words {
        acc = acc.wrapping_add(u32::from_be_bytes(*word));
    }
    if !tail.is_empty() {
        let mut pad = [0u8; 4];
        pad[..tail.len()].copy_from_slice(tail);
        acc = acc.wrapping_add(u32::from_be_bytes(pad));
    }
    acc
}

/// `bpf_csum_diff` (func 28): `r1`/`r2` and `r3`/`r4` are
/// pointer/size buffer pairs, `r5` is the seed; returns
/// `seed + sum(to) - sum(from)` as a `u32` (zero-extended, matching
/// the verifier's `[0, u32::MAX]`). Sizes keep the kernel's `u32` view
/// (`u32::try_from` with a huge fallback faults `OutOfBounds` on
/// read, exactly like a wrapped length would).
fn helper_csum_diff(vm: &mut Vm) -> StepResult {
    let from_size = u32::try_from(vm.regs[Reg(2)]).unwrap_or(u32::MAX);
    let to_size = u32::try_from(vm.regs[Reg(4)]).unwrap_or(u32::MAX);
    let seed = u32::try_from(vm.regs[Reg(5)] & 0xFFFF_FFFF).unwrap_or(0);
    let outcome = (|| {
        let from =
            vm.read_guest_bytes(vm.regs[Reg(1)], usize::try_from(from_size).unwrap_or(usize::MAX))?;
        let to =
            vm.read_guest_bytes(vm.regs[Reg(3)], usize::try_from(to_size).unwrap_or(usize::MAX))?;
        Ok(i64::from(seed.wrapping_add(csum_words(&to)).wrapping_sub(csum_words(&from))))
    })();
    match outcome {
        Ok(value) => {
            vm.regs[Reg(0)] = value;
            vm.pc += 1;
            StepResult::Continue
        }
        Err(e) => StepResult::Error(e),
    }
}

/// Incremental 16-bit checksum replace over a `u64` accumulator:
/// `old + !from + to` with wrapping add, folded to 16 bits.
/// Kernel-inspired (three folds cover the widest 34-bit sum), documented
/// as not bit-identical; only the `u16` range is promised.
fn csum_replace(old: u16, from: u64, to: u64, size: u32) -> u16 {
    let part = |v: u64| u32::try_from(v & 0xFFFF_FFFF).unwrap_or(0);
    let narrow = |v: u32| u16::try_from(v & 0xFFFF).unwrap_or(0);
    let (from, to) = if size == 4 {
        (part(from), part(to))
    } else {
        (u32::from(narrow(part(from))), u32::from(narrow(part(to))))
    };
    let mut acc = u64::from(old) + u64::from(!from) + u64::from(to);
    acc = (acc & 0xFFFF) + (acc >> 16);
    acc = (acc & 0xFFFF) + (acc >> 16);
    acc = (acc & 0xFFFF) + (acc >> 16);
    u16::try_from(acc & 0xFFFF).unwrap_or(0)
}

/// Shared body for the `csum_replace` helpers: `offset` is the checksum
/// location, `from`/`to` the field values, `size` the field width (2 or
/// 4 — anything else is `EINVAL`, kernel-faithful, with no new error).
fn csum_replace_store(vm: &mut Vm, offset: u32, from: u64, to: u64, size: u32) -> StepResult {
    if size != 2 && size != 4 {
        // Kernel `EINVAL`: the verifier rejects these statically, so
        // accepted programs never land here; unverified runs continue.
        vm.regs[Reg(0)] = -22;
        vm.pc += 1;
        return StepResult::Continue;
    }
    let outcome: Result<i64, VmError> = (|| {
        let at = i64::from(offset).checked_add(PACKET_BASE).ok_or_else(|| {
            VmError::Memory(MemError::OutOfBounds { addr: i64::from(offset), size: 2 })
        })?;
        let bytes = vm.read_guest_bytes(at, 2)?;
        let old = u16::from_be_bytes([bytes[0], bytes[1]]);
        vm.memory.packet_store(at, &csum_replace(old, from, to, size).to_be_bytes())?;
        Ok(0)
    })();
    match outcome {
        Ok(value) => {
            vm.regs[Reg(0)] = value;
            vm.pc += 1;
            StepResult::Continue
        }
        Err(e) => StepResult::Error(e),
    }
}

/// `bpf_l3_csum_replace` (func 10): `r2` = checksum offset, `r3`/`r4` =
/// old/new field values, `r5` = field width (2 or 4).
fn helper_l3_csum_replace(vm: &mut Vm) -> StepResult {
    let offset = u32::try_from(vm.regs[Reg(2)]).unwrap_or(u32::MAX);
    let from = u64::try_from(vm.regs[Reg(3)] & 0xFFFF_FFFF).unwrap_or(0);
    let to = u64::try_from(vm.regs[Reg(4)] & 0xFFFF_FFFF).unwrap_or(0);
    let size = u32::try_from(vm.regs[Reg(5)] & 0xFFFF_FFFF).unwrap_or(0);
    csum_replace_store(vm, offset, from, to, size)
}

/// `bpf_xdp_adjust_head` (func 44): `r2` is the signed byte delta
/// (negative grows the front with zeros, positive shrinks it).
/// `r1` is ignored (the machine never reads the context; redirect
/// precedent — even `NotInit` passes).
fn helper_xdp_adjust_head(vm: &mut Vm) -> StepResult {
    let delta = i32::try_from(vm.regs[Reg(2)]).unwrap_or(i32::MAX);
    // Kernel `EINVAL` on failure: the verifier proves bounds
    // statically, so accepted programs never land there; unverified
    // runs continue with the error code, never faulting.
    vm.regs[Reg(0)] = if vm.memory.packet_resize(delta).is_ok() { 0 } else { -22 };
    vm.pc += 1;
    StepResult::Continue
}

/// `bpf_xdp_adjust_tail` (func 65): `r2` is the signed byte delta
/// (negative grows the tail with zeros, positive truncates it).
/// `r1` is ignored (the machine never reads the context; redirect
/// precedent — even `NotInit` passes).
fn helper_xdp_adjust_tail(vm: &mut Vm) -> StepResult {
    let delta = i32::try_from(vm.regs[Reg(2)]).unwrap_or(i32::MAX);
    // Kernel `EINVAL` on failure: the verifier proves bounds
    // statically, so accepted programs never land there; unverified
    // runs continue with the error code, never faulting.
    vm.regs[Reg(0)] = if vm.memory.packet_resize_tail(delta).is_ok() { 0 } else { -22 };
    vm.pc += 1;
    StepResult::Continue
}

/// `bpf_xdp_adjust_meta` (func 54): `r2` is the signed byte delta
/// (negative pushes `data_meta` back, growing the metadata area with
/// zeros; positive pulls it forward, shrinking it). `r1` is ignored
/// (the machine never reads the context; redirect precedent — even
/// `NotInit` passes). The packet itself never moves, only the window
/// below it.
fn helper_xdp_adjust_meta(vm: &mut Vm) -> StepResult {
    let delta = i32::try_from(vm.regs[Reg(2)]).unwrap_or(i32::MAX);
    // Kernel `EINVAL` on failure: the verifier proves bounds
    // statically, so accepted programs never land there; unverified
    // runs continue with the error code, never faulting.
    vm.regs[Reg(0)] = if vm.memory.packet_resize_meta(delta).is_ok() { 0 } else { -22 };
    vm.pc += 1;
    StepResult::Continue
}

/// `bpf_l4_csum_replace` (func 11): like `l3`, but the width rides in
/// the low 4 bits of `flags` (`r5`); upper flag bits are ignored
/// (`PSEUDO_HDR`/`MANGLED_0` change kernel bookkeeping, not the replace
/// arithmetic the lab runs).
fn helper_l4_csum_replace(vm: &mut Vm) -> StepResult {
    let offset = u32::try_from(vm.regs[Reg(2)]).unwrap_or(u32::MAX);
    let from = u64::try_from(vm.regs[Reg(3)] & 0xFFFF_FFFF).unwrap_or(0);
    let to = u64::try_from(vm.regs[Reg(4)] & 0xFFFF_FFFF).unwrap_or(0);
    let flags = u32::try_from(vm.regs[Reg(5)] & 0xFFFF_FFFF).unwrap_or(0);
    csum_replace_store(vm, offset, from, to, flags & 0xF)
}

/// `bpf_get_prandom_u32` (func 7): fixed-seed xorshift64* masked to
/// `[0, i32::MAX]`, matching the verifier's range. Deterministic across
/// VMs, so runs are reproducible and agree across optimization.
fn helper_get_prandom_u32(vm: &mut Vm) -> StepResult {
    let mut x = vm.rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    vm.rng = x;
    // Truncation is the hash: keep 31 bits, zero-extended like `alu32`.
    #[allow(clippy::cast_possible_truncation)]
    let value = (x >> 33) as u32 & 0x7FFF_FFFF;
    vm.regs[Reg(0)] = i64::from(value);
    vm.pc += 1;
    StepResult::Continue
}

/// Register file `r0`–`r10`.
///
/// Indexed only by [`Reg`], so an out-of-range access is
/// unrepresentable past decode: the single bounds-checked conversion lives
/// in [`Reg::index`], not scattered across the interpreter.
#[derive(Debug, Clone, Copy)]
pub struct Regs([i64; NUM_REGS]);

impl Regs {
    /// Zeroed registers with the frame pointer installed at `r10`.
    fn zeroed_with_frame_pointer() -> Self {
        let mut regs = Self([0i64; NUM_REGS]);
        regs[Reg::FRAME_PTR] = STACK_BASE;
        regs
    }

    /// Borrow the raw array (for whole-file snapshots such as traces).
    #[must_use]
    pub const fn as_array(&self) -> &[i64; NUM_REGS] {
        &self.0
    }

    /// Iterate over all eleven registers in order.
    pub fn iter(&self) -> std::slice::Iter<'_, i64> {
        self.0.iter()
    }
}

impl<'a> IntoIterator for &'a Regs {
    type Item = &'a i64;
    type IntoIter = std::slice::Iter<'a, i64>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl std::ops::Index<Reg> for Regs {
    type Output = i64;

    #[inline]
    fn index(&self, r: Reg) -> &i64 {
        &self.0[r.index()]
    }
}

impl std::ops::IndexMut<Reg> for Regs {
    #[inline]
    fn index_mut(&mut self, r: Reg) -> &mut i64 {
        &mut self.0[r.index()]
    }
}

/// The interpreter: registers, program counter, memory, and helpers.
///
/// Holds both the decoded [`Insn`] stream (for the [`insns`](Vm::insns)
/// getter and traces) and the pre-resolved [`ExecInsn`] stream it actually
/// steps. Lowering happens once in [`Vm::new`]; see [`exec::load`].
#[derive(Debug)]
pub struct Vm {
    regs: Regs,
    pc: usize,
    insns: Vec<Insn>,
    exec: Vec<ExecInsn>,
    memory: MemoryView,
    helpers: HelperRegistry,
    maps: Vec<Option<MapStore>>,
    call_stack: Vec<usize>,
    call_sites: Vec<usize>,
    tail_depth: usize,
    tail_programs: Vec<TailEntry>,
    loop_states: Vec<LoopState>,
    clock: u64,
    rng: u64,
}

/// One tail-call target staged by [`Vm::install_tail_programs`]: the
/// entry's instructions plus its data images, lowered once at install.
#[derive(Debug, Clone)]
pub struct TailProgram {
    /// Entry instructions (decoded).
    pub insns: Vec<Insn>,
    /// Staged read-only data image (empty when the entry carries none).
    pub rodata: Vec<u8>,
    /// Staged writable data image (empty when the entry carries none).
    pub writable: Vec<u8>,
}

/// Lowered tail-call target (private: built by `install_tail_programs`).
#[derive(Debug, Clone)]
struct TailEntry {
    insns: Vec<Insn>,
    exec: Vec<ExecInsn>,
    rodata: Vec<u8>,
    writable: Vec<u8>,
}

/// One in-flight `bpf_loop` invocation: the callback entry, the next
/// iteration index to run, the trip count, the ctx word restored into
/// `r2` each pass, the call-stack depth at entry (distinguishing a
/// callback `exit` from a nested subprogram return), and where the
/// finished loop resumes. The callback shares the caller frame — no
/// `call_stack` entry is pushed — so `depth` is the only exit routing.
#[derive(Debug, Clone, Copy)]
struct LoopState {
    target: usize,
    next: u32,
    end: u32,
    ctx: i64,
    depth: usize,
    return_pc: usize,
}

impl Vm {
    /// New machine over `insns`: registers zeroed, `r10 = STACK_BASE`.
    ///
    /// Lowering (jump resolution, operand splitting, `End` validation) runs
    /// once here; statically-invalid instructions become
    /// [`ExecInsn::Trap`]s that fire if — and only if — execution reaches
    /// them, exactly as the old runtime checks did.
    #[must_use]
    pub fn new(insns: Vec<Insn>) -> Self {
        let exec = load(&insns);
        Self {
            regs: Regs::zeroed_with_frame_pointer(),
            pc: 0,
            insns,
            exec,
            memory: MemoryView::default(),
            helpers: HelperRegistry::empty(),
            maps: Vec::new(),
            call_stack: Vec::new(),
            call_sites: Vec::new(),
            tail_depth: 0,
            tail_programs: Vec::new(),
            loop_states: Vec::new(),
            clock: 0,
            rng: 0x9E37_79B9_7F4A_7C15,
        }
    }

    /// New machine with built-in helpers registered and `descs` installed.
    ///
    /// # Errors
    ///
    /// Returns [`MapError`] on duplicate fds or invalid descriptors.
    pub fn new_with_maps(insns: Vec<Insn>, descs: Vec<MapDesc>) -> Result<Self, MapError> {
        Ok(Self::new_with_stores(insns, build_stores(descs)?))
    }

    /// New machine with built-in helpers and no maps (for mapless runs:
    /// map helpers miss gracefully on the empty table).
    #[must_use]
    pub fn new_with_builtins(insns: Vec<Insn>) -> Self {
        let exec = load(&insns);
        Self {
            regs: Regs::zeroed_with_frame_pointer(),
            pc: 0,
            insns,
            exec,
            memory: MemoryView::default(),
            helpers: HelperRegistry::with_builtins(),
            maps: Vec::new(),
            call_stack: Vec::new(),
            call_sites: Vec::new(),
            tail_depth: 0,
            tail_programs: Vec::new(),
            loop_states: Vec::new(),
            clock: 0,
            rng: 0x9E37_79B9_7F4A_7C15,
        }
    }

    /// New machine with prebuilt map stores installed (plus builtins).
    ///
    /// Prefer this over [`new_with_maps`](Self::new_with_maps) when running
    /// several programs against one `--maps` file: descriptors are
    /// validated once by the caller instead of per program. Each machine
    /// still gets its own storage (cloned by the caller), so updates never
    /// leak across programs.
    #[must_use]
    pub fn new_with_stores(insns: Vec<Insn>, maps: Vec<Option<MapStore>>) -> Self {
        let exec = load(&insns);
        Self {
            regs: Regs::zeroed_with_frame_pointer(),
            pc: 0,
            insns,
            exec,
            memory: MemoryView::default(),
            helpers: HelperRegistry::with_builtins(),
            maps,
            call_stack: Vec::new(),
            call_sites: Vec::new(),
            tail_depth: 0,
            tail_programs: Vec::new(),
            loop_states: Vec::new(),
            clock: 0,
            rng: 0x9E37_79B9_7F4A_7C15,
        }
    }

    /// Build from a pre-lowered instruction stream (see [`load`]).
    ///
    /// Used by benchmarks to exclude one-time lowering from steady-state
    /// measurement. Prefer [`Vm::new`] unless you are measuring.
    #[must_use]
    pub fn from_exec(insns: Vec<Insn>, exec: Vec<ExecInsn>) -> Self {
        Self {
            regs: Regs::zeroed_with_frame_pointer(),
            pc: 0,
            insns,
            exec,
            memory: MemoryView::default(),
            helpers: HelperRegistry::empty(),
            maps: Vec::new(),
            call_stack: Vec::new(),
            call_sites: Vec::new(),
            tail_depth: 0,
            tail_programs: Vec::new(),
            loop_states: Vec::new(),
            clock: 0,
            rng: 0x9E37_79B9_7F4A_7C15,
        }
    }

    /// Attach a helper registry (builder-style).
    #[must_use]
    pub fn with_helpers(mut self, helpers: HelperRegistry) -> Self {
        self.helpers = helpers;
        self
    }

    /// Current register file (`r0`–`r10`).
    #[must_use]
    pub const fn regs(&self) -> &Regs {
        &self.regs
    }

    /// Mutable memory (XDP entry setup).
    pub(crate) const fn memory_mut(&mut self) -> &mut MemoryView {
        &mut self.memory
    }

    /// Set a register (XDP entry setup).
    pub(crate) fn set_reg(&mut self, r: Reg, value: i64) {
        self.regs[r] = value;
    }

    /// Install `packet` and point `r1` at the staged `xdp_md` context.
    ///
    /// The XDP calling convention: `r1` holds the context pointer whose
    /// `+0`/`+4` loads yield `data`/`data_end`. Public so the CLI's `xdp`
    /// subcommand can stage packets for `--trace` stepping; prefer
    /// [`run_xdp`] for one-shot execution.
    pub fn install_xdp_packet(&mut self, packet: PacketBuffer) {
        self.memory.set_packet(packet);
        self.regs[Reg(1)] = XDP_MD_BASE;
    }

    /// Stage read-only data (`.rodata` from the object file).
    ///
    /// Called once at load time after linking; the linker resolves data
    /// relocations against [`RODATA_BASE`] plus the section offset.
    pub fn install_rodata(&mut self, data: Vec<u8>) {
        self.memory.set_rodata(data);
    }

    /// Stage one snapshot per direct map-value descriptor.
    ///
    /// Only the first initial value per map is modeled: the linker's
    /// pseudo map-value address names `map[0]`. Helper maps remain the
    /// authoritative runtime state; direct snapshots are read-only.
    pub fn install_map_values(&mut self, descs: &[MapDesc]) {
        for desc in descs {
            self.memory.stage_map_value(desc);
        }
    }

    /// Stage one read-only typed kernel-global snapshot by BTF id.
    pub fn install_typed_global(&mut self, btf_id: u32, bytes: &[u8]) {
        self.memory.stage_typed_global(btf_id, bytes);
    }

    /// Stage writable data (`.data`/`.bss` from the object file).
    ///
    /// Called once at load time after linking; the linker resolves data
    /// relocations against [`DATA_BASE`] plus the section offset. Runs
    /// are one-shot, so kernel cross-invocation persistence of globals
    /// is unobservable here — the staged bytes simply start from the
    /// linked image on every run.
    pub fn install_writable_data(&mut self, data: Vec<u8>) {
        self.memory.set_data(data);
    }

    /// Stages linked subprogram call sites and lowers them to absolute targets.
    ///
    /// A call site must point to an `Insn::Call` whose immediate is a valid
    /// decoded instruction index. Programs without this method retain helper
    /// call semantics at every `Insn::Call`.
    pub fn install_subprogram_calls(&mut self, calls: &[usize]) {
        self.call_sites.clear();
        self.call_sites.extend_from_slice(calls);
        self.exec = load_with_subprogram_calls(&self.insns, &self.call_sites);
    }

    /// Stage tail-call targets: every entry of the running object, lowered
    /// once, plus its data images (empty when an entry carries none).
    ///
    /// A taken tail call swaps these in wholesale (instructions, data,
    /// frame); indices are positions in this table.
    pub fn install_tail_programs(&mut self, programs: Vec<TailProgram>) {
        self.tail_programs = programs
            .into_iter()
            .map(|target| {
                let exec = load(&target.insns);
                TailEntry {
                    insns: target.insns,
                    exec,
                    rodata: target.rodata,
                    writable: target.writable,
                }
            })
            .collect();
        self.tail_depth = 0;
    }

    /// Current program counter (decoded index).
    #[must_use]
    pub const fn pc(&self) -> usize {
        self.pc
    }

    /// The program under execution.
    #[must_use]
    pub fn insns(&self) -> &[Insn] {
        &self.insns
    }

    #[cold]
    fn dispatch_helper(&mut self, func: u32) -> StepResult {
        // Dense slot for built-in ids 0..=3 (no hashing), hash only for
        // custom ids — see `HelperRegistry::get`.
        self.helpers.get(func).map_or_else(
            || StepResult::Error(VmError::UnknownHelper { func }),
            |helper| helper(self),
        )
    }

    /// Resolve `fd` to its live store (shared by all map helpers).
    fn map_store(&self, fd: i64) -> Option<&MapStore> {
        usize::try_from(fd).ok().and_then(|i| self.maps.get(i)).and_then(Option::as_ref)
    }

    /// Mutable twin of [`map_store`](Self::map_store).
    fn map_store_mut(&mut self, fd: i64) -> Option<&mut MapStore> {
        usize::try_from(fd).ok().and_then(|i| self.maps.get_mut(i)).and_then(Option::as_mut)
    }

    /// Read `len` bytes from guest memory (byte-wise, so arbitrary key
    /// pointers never trip alignment). Bad pointers fault honestly.
    ///
    /// Bulk path ([`MemoryView::load_bytes`]): one classify plus one
    /// whole-range bounds check and copy; failures fall back to the
    /// byte-wise loop there so diagnostics name the exact byte.
    fn read_guest_bytes(&self, addr: i64, len: usize) -> Result<Vec<u8>, VmError> {
        Ok(self.memory.load_bytes(addr, len)?)
    }

    /// Execute one instruction.
    ///
    /// `inline` so the hot `run()` loop fuses with the dispatch
    /// match instead of paying call/ret per step.
    #[inline]
    #[allow(clippy::too_many_lines)]
    pub fn step(&mut self) -> StepResult {
        // The fetch bounds-check doubles as jump-target safety: every
        // target was validated at load, so a bad `pc` can only come from
        // a corrupted machine, never from a well-formed jump.
        let Some(insn) = self.exec.get(self.pc).copied() else {
            let target = i64::try_from(self.pc).unwrap_or(i64::MAX);
            return StepResult::Error(VmError::JumpOutOfBounds { pc: self.pc, target });
        };
        match insn {
            ExecInsn::AluReg { width, op, dst, src } => {
                let result = op.apply(self.regs[dst], self.regs[src], width);
                // r10 is read-only: silently keep the frame pointer,
                // mirroring hardware that ignores the write. (The
                // verifier rejects such programs statically.)
                if !dst.is_frame_ptr() {
                    self.regs[dst] = result;
                }

                self.pc += 1;
                StepResult::Continue
            }
            ExecInsn::AluImm { width, op, dst, imm } => {
                let result = op.apply(self.regs[dst], i64::from(imm), width);
                if !dst.is_frame_ptr() {
                    self.regs[dst] = result;
                }

                self.pc += 1;
                StepResult::Continue
            }
            ExecInsn::LoadImm64 { dst, imm } => {
                if !dst.is_frame_ptr() {
                    self.regs[dst] = imm;
                }

                self.pc += 1;
                StepResult::Continue
            }
            ExecInsn::Load { size, dst, base, offset } => {
                let addr = self.regs[base].wrapping_add(i64::from(offset));
                match self.memory.load(addr, size) {
                    Ok(v) => {
                        if !dst.is_frame_ptr() {
                            self.regs[dst] = v;
                        }

                        self.pc += 1;
                        StepResult::Continue
                    }
                    Err(e) => StepResult::Error(VmError::Memory(e)),
                }
            }
            ExecInsn::StoreReg { size, base, offset, src } => {
                let addr = self.regs[base].wrapping_add(i64::from(offset));
                match self.memory.store(addr, size, self.regs[src]) {
                    Ok(()) => {
                        self.pc += 1;
                        StepResult::Continue
                    }
                    Err(e) => StepResult::Error(VmError::Memory(e)),
                }
            }
            ExecInsn::StoreImm { size, base, offset, imm } => {
                let addr = self.regs[base].wrapping_add(i64::from(offset));
                match self.memory.store(addr, size, i64::from(imm)) {
                    Ok(()) => {
                        self.pc += 1;
                        StepResult::Continue
                    }
                    Err(e) => StepResult::Error(VmError::Memory(e)),
                }
            }
            ExecInsn::AtomicAdd { size, base, offset, src } => {
                let addr = self.regs[base].wrapping_add(i64::from(offset));
                // Same region routing and bounds-before-alignment
                // priority as `StoreReg`, twice: the `load` faults
                // first on an unreadable address, the `store` on an
                // unwritable one. The `W` sum keeps the low 32 bits
                // whatever the load's extension convention is.
                let outcome = (|| {
                    let old = self.memory.load(addr, size)?;
                    // Double words add whole registers; words wrap the
                    // low 32 bits like `alu32` (truncation is the ISA
                    // semantic, and the result zero-extends).
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let sum = if size == MemSize::Dw {
                        old.wrapping_add(self.regs[src])
                    } else {
                        let (old32, add32) = (old as u32, self.regs[src] as u32);
                        i64::from(old32.wrapping_add(add32))
                    };
                    self.memory.store(addr, size, sum)
                })();
                match outcome {
                    Ok(()) => {
                        self.pc += 1;
                        StepResult::Continue
                    }
                    Err(e) => StepResult::Error(VmError::Memory(e)),
                }
            }
            ExecInsn::FetchAdd { size, base, offset, src } => {
                let addr = self.regs[base].wrapping_add(i64::from(offset));
                // Same RMW as `AtomicAdd`, plus the old value lands in
                // `src` (narrowed like the sum: `W` zero-extends). The
                // frame pointer keeps its value, mirroring ALU writes.
                let outcome = (|| {
                    let old = self.memory.load(addr, size)?;
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let (sum, fetched) = if size == MemSize::Dw {
                        (old.wrapping_add(self.regs[src]), old)
                    } else {
                        let (old32, add32) = (old as u32, self.regs[src] as u32);
                        (i64::from(old32.wrapping_add(add32)), i64::from(old32))
                    };
                    self.memory.store(addr, size, sum)?;
                    if !src.is_frame_ptr() {
                        self.regs[src] = fetched;
                    }
                    Ok(())
                })();
                match outcome {
                    Ok(()) => {
                        self.pc += 1;
                        StepResult::Continue
                    }
                    Err(e) => StepResult::Error(VmError::Memory(e)),
                }
            }
            ExecInsn::Xchg { size, base, offset, src } => {
                let addr = self.regs[base].wrapping_add(i64::from(offset));
                // Same RMW region path as `FetchAdd`, then the old value
                // lands in `src` (narrowed like the sum: `W` zero-extends).
                // A fault leaves `src` untouched.
                let outcome = (|| {
                    let old = self.memory.load(addr, size)?;
                    self.memory.store(addr, size, self.regs[src])?;
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let fetched = if size == MemSize::Dw { old } else { i64::from(old as u32) };
                    if !src.is_frame_ptr() {
                        self.regs[src] = fetched;
                    }
                    Ok(())
                })();
                match outcome {
                    Ok(()) => {
                        self.pc += 1;
                        StepResult::Continue
                    }
                    Err(e) => StepResult::Error(VmError::Memory(e)),
                }
            }
            ExecInsn::Cmpxchg { size, base, offset, src } => {
                let addr = self.regs[base].wrapping_add(i64::from(offset));
                // Read the replacement before any write to `r0` (so
                // `src == r0` stores the compare value, matching kernel
                // operand order). Compare is low-word for `W`; the old
                // value lands in `r0` in both paths, zero-extended for
                // `W`. A fault leaves `r0` and memory untouched.
                let replacement = self.regs[src];
                let outcome = (|| {
                    let old = self.memory.load(addr, size)?;
                    let expected = self.regs[Reg(0)];
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let (equal, fetched) = if size == MemSize::Dw {
                        (old == expected, old)
                    } else {
                        (old as u32 == expected as u32, i64::from(old as u32))
                    };
                    if equal {
                        self.memory.store(addr, size, replacement)?;
                    }
                    Ok(fetched)
                })();
                match outcome {
                    Ok(fetched) => {
                        self.regs[Reg(0)] = fetched;
                        self.pc += 1;
                        StepResult::Continue
                    }
                    Err(e) => StepResult::Error(VmError::Memory(e)),
                }
            }
            ExecInsn::JumpReg { width, op, dst, src, target } => {
                if op == JumpOp::Always {
                    self.pc = target as usize;
                    return StepResult::Continue;
                }
                if jump_taken(op, self.regs[dst], self.regs[src], width) {
                    self.pc = target as usize;
                } else {
                    self.pc += 1;
                }
                StepResult::Continue
            }
            ExecInsn::JumpImm { width, op, dst, imm, target } => {
                if jump_taken(op, self.regs[dst], i64::from(imm), width) {
                    self.pc = target as usize;
                } else {
                    self.pc += 1;
                }
                StepResult::Continue
            }
            ExecInsn::JumpAlways { target } => {
                self.pc = target as usize;
                StepResult::Continue
            }
            ExecInsn::Call { func } => self.dispatch_helper(func),
            ExecInsn::SubCall { target } => {
                if self.call_stack.len() == MAX_CALL_FRAMES {
                    return StepResult::Error(VmError::CallDepthExceeded {
                        limit: MAX_CALL_FRAMES,
                    });
                }

                self.call_stack.push(self.pc + 1);
                let frame_pointer = self.memory.push_stack_frame();
                self.regs[Reg(10)] = frame_pointer;
                self.pc = usize::try_from(target).unwrap_or(usize::MAX);
                StepResult::Continue
            }
            ExecInsn::Exit => {
                if let Some(state) =
                    self.loop_states.last().filter(|s| s.depth == self.call_stack.len())
                {
                    // Callback exit (nested subprogram returns run deeper
                    // and take the normal path below): break on any nonzero
                    // return, else run the next index or finish with the count.
                    let state = *state;
                    self.loop_states.pop();
                    if self.regs[Reg(0)] != 0 || state.next + 1 == state.end {
                        self.regs[Reg(0)] = i64::from(state.next) + 1;
                        self.pc = state.return_pc;
                    } else {
                        let next = state.next + 1;
                        self.loop_states.push(LoopState { next, ..state });
                        self.regs[Reg(1)] = i64::from(next);
                        self.regs[Reg(2)] = state.ctx;
                        self.pc = state.target;
                    }
                    StepResult::Continue
                } else if let Some(return_pc) = self.call_stack.pop() {
                    if let Some(frame_pointer) = self.memory.pop_stack_frame() {
                        self.regs[Reg(10)] = frame_pointer;
                    }

                    self.pc = return_pc;
                    StepResult::Continue
                } else {
                    StepResult::Exit(self.regs[Reg(0)])
                }
            }
            ExecInsn::Trap(kind) => StepResult::Error(kind.into_error(self.pc)),
        }
    }

    /// Run to completion or error, with a step budget against infinite loops.
    ///
    /// # Errors
    ///
    /// Returns the fatal [`VmError`] when the program faults, hits an
    /// unknown helper, or exhausts `max_steps`.
    #[tracing::instrument(skip(self), fields(max_steps))]
    pub fn run(&mut self, max_steps: usize) -> RunOutcome {
        for _ in 0..max_steps {
            match self.step() {
                StepResult::Continue => {}
                StepResult::Exit(code) => return Ok(code),
                StepResult::Error(e) => return Err(e),
            }
        }
        Err(VmError::StepsExceeded { limit: max_steps })
    }
}

/// Evaluate a conditional jump on concrete values.
///
/// Thin dispatcher over [`jump_taken_64`]/[`jump_taken_32`].
/// `BPF_JSET` is taken iff `(lhs & rhs) != 0`. Bit-pattern reinterprets in
/// the halves are the defined comparison semantics (see
/// [`AluOp::apply`]).
#[inline]
const fn jump_taken(op: JumpOp, lhs: i64, rhs: i64, width: Width) -> bool {
    match width {
        Width::B64 => jump_taken_64(op, lhs, rhs),
        Width::B32 => jump_taken_32(op, lhs, rhs),
    }
}

/// 64-bit comparisons.
#[inline]
const fn jump_taken_64(op: JumpOp, lhs: i64, rhs: i64) -> bool {
    let (l, r) = (lhs.cast_unsigned(), rhs.cast_unsigned());
    match op {
        JumpOp::Always => true,
        JumpOp::Eq => l == r,
        JumpOp::Ne => l != r,
        JumpOp::Gt => l > r,
        JumpOp::Ge => l >= r,
        JumpOp::Lt => l < r,
        JumpOp::Le => l <= r,
        JumpOp::Sgt => lhs > rhs,
        JumpOp::Sge => lhs >= rhs,
        JumpOp::Slt => lhs < rhs,
        JumpOp::Sle => lhs <= rhs,
        JumpOp::Set => l & r != 0,
        JumpOp::Call | JumpOp::Exit => false,
    }
}

/// 32-bit comparisons over the low words.
#[inline]
const fn jump_taken_32(op: JumpOp, lhs: i64, rhs: i64) -> bool {
    // Low words: BPF_JMP32 compares the low 32 bits, so truncation here
    // is the ISA semantic, not a bug.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let (l, r) = (lhs as u32, rhs as u32);
    match op {
        JumpOp::Always => true,
        JumpOp::Eq => l == r,
        JumpOp::Ne => l != r,
        JumpOp::Gt => l > r,
        JumpOp::Ge => l >= r,
        JumpOp::Lt => l < r,
        JumpOp::Le => l <= r,
        JumpOp::Sgt => l.cast_signed() > r.cast_signed(),
        JumpOp::Sge => l.cast_signed() >= r.cast_signed(),
        JumpOp::Slt => l.cast_signed() < r.cast_signed(),
        JumpOp::Sle => l.cast_signed() <= r.cast_signed(),
        JumpOp::Set => l & r != 0,
        JumpOp::Call | JumpOp::Exit => false,
    }
}

/// Build a one-shot VM over raw bytes and run it (test/performance helper).
///
/// # Errors
///
/// Returns [`ebpf_isa::DecodeError`] on malformed bytecode; the inner
/// [`RunOutcome`] carries the runtime result.
pub fn run_bytes(bytes: &[u8], max_steps: usize) -> Result<RunOutcome, ebpf_isa::DecodeError> {
    let insns = ebpf_isa::decode_program(bytes)?;
    Ok(Vm::new(insns).run(max_steps))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ebpf_isa::decode::decode_program;
    use std::assert_matches;

    fn run_asm(words: &[[u8; 8]]) -> RunOutcome {
        let bytes: Vec<u8> = words.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        Vm::new(insns).run(10_000)
    }

    const fn w(opcode: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
        ebpf_isa::RawInsn { opcode, regs: (src << 4) | dst, offset: off, imm }.to_bytes()
    }

    /// Single-entry hash for helper tests: fd 1, 4-byte keys, 8-byte
    /// values, key `[1,0,0,0]` → value `10` (LE).
    fn helper_test_maps() -> Vec<MapDesc> {
        use std::collections::BTreeMap;
        let mut initial = BTreeMap::new();
        initial.insert(vec![1, 0, 0, 0], vec![10, 0, 0, 0, 0, 0, 0, 0]);
        vec![MapDesc {
            fd: 1,
            map_type: MapType::Hash,
            key_size: 4,
            value_size: 8,
            max_entries: 8,
            initial,
            name: None,
            btf_value: None,
        }]
    }

    /// Run with maps installed: `r1` = fd, `r2` = key pointer baked by the
    /// caller, then `call func`, then exit. A value slot and zeroed flags
    /// are always prepared so `update` (r3/r4) works too; lookup/delete
    /// ignore the extras.
    fn run_map_call(fd: i64, key_bytes: &[u8], func: u32) -> RunOutcome {
        // stw keys little-endian into [r10-8); key len ≤ 8 in these tests.
        assert!(key_bytes.len() <= 8);
        let mut key_imm = [0u8; 4];
        let n = key_bytes.len().min(4);
        key_imm[..n].copy_from_slice(&key_bytes[..n]);
        let key_lo = i32::from_le_bytes(key_imm);
        let prog = [
            w(0xb7, 1, 0, 0, i32::try_from(fd).expect("test fd fits")),
            w(0xbf, 2, 10, 0, 0),                 // r2 = r10
            w(0x07, 2, 0, 0, -8),                 // r2 -= 8
            w(0x62, 10, 0, -8, key_lo),           // stw [r10-8], key
            w(0xbf, 3, 10, 0, 0),                 // r3 = r10
            w(0x07, 3, 0, 0, -16),                // r3 -= 16
            w(0x62, 10, 0, -16, 42),              // stw [r10-16], 42 (value lo)
            w(0x62, 10, 0, -12, 0),               // stw [r10-12], 0 (value hi)
            w(0xb7, 4, 0, 0, 0),                  // r4 = 0 (BPF_ANY)
            w(0x85, 0, 0, 0, func.cast_signed()), // call func
            w(0x95, 0, 0, 0, 0),
        ];
        let bytes: Vec<u8> = prog.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        Vm::new_with_maps(insns, helper_test_maps()).expect("maps install").run(10_000)
    }

    #[test]
    fn map_lookup_hit_returns_scratch() {
        assert_eq!(run_map_call(1, &[1, 0, 0, 0], 1), Ok(MAP_SCRATCH_BASE));
    }

    #[test]
    fn map_lookup_miss_returns_null() {
        assert_eq!(run_map_call(1, &[9, 0, 0, 0], 1), Ok(0));
    }

    #[test]
    fn map_lookup_bad_fd_returns_null() {
        assert_eq!(run_map_call(99, &[1, 0, 0, 0], 1), Ok(0));
    }

    #[test]
    fn map_update_then_lookup_roundtrip() {
        // Update key 7 → value is opaque to r0 (0 on success); a following
        // lookup in the same VM would hit. Here we only pin the r0 = 0
        // success convention plus bad-fd -1.
        assert_eq!(run_map_call(1, &[7, 0, 0, 0], 2), Ok(0));
        assert_eq!(run_map_call(99, &[7, 0, 0, 0], 2), Ok(-1));
    }

    #[test]
    fn map_delete_missing_returns_neg1() {
        assert_eq!(run_map_call(1, &[9, 0, 0, 0], 3), Ok(-1));
        assert_eq!(run_map_call(99, &[9, 0, 0, 0], 3), Ok(-1));
    }

    #[test]
    fn atomic_add_word_wraps() {
        // `stw [r10-8], -1; xaddw [r10-8], r1(1)` reads back `0`.
        let prog = [
            w(0x62, 10, 0, -8, -1),
            w(0xb7, 1, 0, 0, 1),
            w(0xc3, 10, 1, -8, 0),
            w(0x61, 0, 10, -8, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&prog), Ok(0));
    }

    #[test]
    fn atomic_add_dword() {
        // `stdw [r10-16], 100; xadddw [r10-16], r1(23)` reads back `123`.
        let prog = [
            w(0x7a, 10, 0, -16, 100),
            w(0xb7, 1, 0, 0, 23),
            w(0xdb, 10, 1, -16, 0),
            w(0x79, 0, 10, -16, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&prog), Ok(123));
    }

    #[test]
    fn atomic_add_fault_parity_with_store() {
        use crate::memory::MemError;
        // Misaligned address faults before any write, like `StoreReg`.
        let misaligned = [
            w(0x62, 10, 0, -8, 1),
            w(0xb7, 1, 0, 0, 1),
            w(0xc3, 10, 1, -7, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert!(matches!(run_asm(&misaligned), Err(VmError::Memory(MemError::Misaligned { .. }))));
        // Reading never-written stack faults like `Load`.
        let uninit = [w(0xb7, 1, 0, 0, 1), w(0xc3, 10, 1, -8, 0), w(0x95, 0, 0, 0, 0)];
        assert!(matches!(
            run_asm(&uninit),
            Err(VmError::Memory(MemError::UninitializedRead { .. }))
        ));
    }

    #[test]
    fn xchg_word_swaps_and_zero_extends() {
        use crate::memory::MemError;
        // `stw [r10-8], -1; mov r2, 5; xchgw [r10-8], r2` leaves 5 in
        // memory and the old word (zero-extended) in `r2`.
        let mem = [
            w(0x62, 10, 0, -8, -1),
            w(0xb7, 2, 0, 0, 5),
            w(0xc3, 10, 2, -8, 0xE1),
            w(0x61, 0, 10, -8, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&mem), Ok(5));
        let old = [
            w(0x62, 10, 0, -8, -1),
            w(0xb7, 2, 0, 0, 5),
            w(0xc3, 10, 2, -8, 0xE1),
            w(0xbf, 0, 2, 0, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&old), Ok(0xFFFF_FFFF));
        // Faults leave `src` untouched (parity with `FetchAdd`): a
        // misaligned address faults with `Misaligned`, never writing.
        let misaligned = [
            w(0x62, 10, 0, -8, 1),
            w(0xb7, 2, 0, 0, 5),
            w(0xc3, 10, 2, -7, 0xE1),
            w(0x95, 0, 0, 0, 0),
        ];
        assert!(matches!(run_asm(&misaligned), Err(VmError::Memory(MemError::Misaligned { .. }))));
        let uninit = [w(0xb7, 2, 0, 0, 5), w(0xc3, 10, 2, -8, 0xE1), w(0x95, 0, 0, 0, 0)];
        assert!(matches!(
            run_asm(&uninit),
            Err(VmError::Memory(MemError::UninitializedRead { .. }))
        ));
    }

    #[test]
    fn xchg_dword_swaps() {
        let mem = [
            w(0x7a, 10, 0, -16, 100),
            w(0xb7, 2, 0, 0, 7),
            w(0xdb, 10, 2, -16, 0xE1),
            w(0x79, 0, 10, -16, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&mem), Ok(7));
        let old = [
            w(0x7a, 10, 0, -16, 100),
            w(0xb7, 2, 0, 0, 7),
            w(0xdb, 10, 2, -16, 0xE1),
            w(0xbf, 0, 2, 0, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&old), Ok(100));
    }

    #[test]
    fn cmpxchg_swaps_on_equal_and_reports_old() {
        // Memory 100, compare `r0` = 100, replacement 7: swap happens,
        // `r0` gets old 100; exit = 7 (memory) + 100 (old).
        let prog = [
            w(0x7a, 10, 0, -16, 100),
            w(0xb7, 0, 0, 0, 100),
            w(0xb7, 1, 0, 0, 7),
            w(0xdb, 10, 1, -16, 0xF1),
            w(0xbf, 3, 0, 0, 0),
            w(0x79, 0, 10, -16, 0),
            w(0x0f, 0, 3, 0, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&prog), Ok(107));
    }

    #[test]
    fn cmpxchg_mismatch_leaves_memory_and_returns_old() {
        // Compare `r0` = 5 against memory 100: no store, `r0` gets old
        // 100; exit = 100 (unchanged memory) + 100 (old).
        let prog = [
            w(0x7a, 10, 0, -16, 100),
            w(0xb7, 0, 0, 0, 5),
            w(0xb7, 1, 0, 0, 7),
            w(0xdb, 10, 1, -16, 0xF1),
            w(0xbf, 3, 0, 0, 0),
            w(0x79, 0, 10, -16, 0),
            w(0x0f, 0, 3, 0, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&prog), Ok(200));
    }

    #[test]
    fn cmpxchg_word_compares_low32_and_zero_extends_old() {
        // Memory word `-1`, `r0` sign-extended `-1`: low words match,
        // so the swap happens and `r0` receives the zero-extended old.
        let ret = [
            w(0x62, 10, 0, -8, -1),
            w(0xb7, 0, 0, 0, -1),
            w(0xb7, 1, 0, 0, 42),
            w(0xc3, 10, 1, -8, 0xF1),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&ret), Ok(0xFFFF_FFFF));
        let mem = [
            w(0x62, 10, 0, -8, -1),
            w(0xb7, 0, 0, 0, -1),
            w(0xb7, 1, 0, 0, 42),
            w(0xc3, 10, 1, -8, 0xF1),
            w(0x61, 0, 10, -8, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&mem), Ok(42));
    }

    #[test]
    fn cmpxchg_fault_parity_with_store() {
        use crate::memory::MemError;
        let misaligned = [
            w(0x62, 10, 0, -8, 1),
            w(0xb7, 0, 0, 0, 1),
            w(0xb7, 1, 0, 0, 2),
            w(0xc3, 10, 1, -7, 0xF1),
            w(0x95, 0, 0, 0, 0),
        ];
        assert!(matches!(run_asm(&misaligned), Err(VmError::Memory(MemError::Misaligned { .. }))));
        let uninit = [
            w(0xb7, 0, 0, 0, 0),
            w(0xb7, 1, 0, 0, 2),
            w(0xc3, 10, 1, -8, 0xF1),
            w(0x95, 0, 0, 0, 0),
        ];
        assert!(matches!(
            run_asm(&uninit),
            Err(VmError::Memory(MemError::UninitializedRead { .. }))
        ));
    }

    #[test]
    fn fetch_add_returns_old_and_wraps() {
        // `stw [r10-8], -1; xaddw [r10-8], r1(1)` leaves `0` in memory
        // and the old `-1` (zero-extended) in `r1`; exit with `r1`.
        let prog = [
            w(0x62, 10, 0, -8, -1),
            w(0xb7, 1, 0, 0, 1),
            w(0xc3, 10, 1, -8, 1),
            w(0xbf, 0, 1, 0, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&prog), Ok(0xFFFF_FFFF));
    }

    #[test]
    fn fetch_add_dword() {
        // `stdw [r10-16], 100; xadddw [r10-16], r1(23)` leaves `123` in
        // memory and `100` in `r1`; exit with the sum of both.
        let prog = [
            w(0x7a, 10, 0, -16, 100),
            w(0xb7, 1, 0, 0, 23),
            w(0xdb, 10, 1, -16, 1),
            w(0x79, 0, 10, -16, 0),
            w(0x0f, 0, 1, 0, 0), // r0 += r1: 123 + 100
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&prog), Ok(223));
    }

    #[test]
    fn fetch_add_keeps_frame_pointer() {
        // `r10` as addend still updates memory; the frame pointer keeps
        // its value and the exit reads back the sum.
        let prog = [
            w(0x62, 10, 0, -8, 7),
            w(0xc3, 10, 10, -8, 1),
            w(0x61, 0, 10, -8, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&prog), Ok(7 + STACK_BASE));
    }

    /// Prog-array map for tail-call tests: fd 1, 4×4, `initial` maps
    /// keys to entry indices.
    fn tail_test_maps(initial: Vec<(u8, u8)>) -> Vec<MapDesc> {
        use std::collections::BTreeMap;
        let mut entries = BTreeMap::new();
        for (key, target) in initial {
            entries.insert(vec![key, 0, 0, 0], vec![target, 0, 0, 0]);
        }
        vec![MapDesc {
            fd: 1,
            map_type: MapType::ProgArray,
            key_size: 4,
            value_size: 4,
            max_entries: 4,
            initial: entries,
            name: None,
            btf_value: None,
        }]
    }

    fn tail_prog(words: &[[u8; 8]]) -> TailProgram {
        let bytes: Vec<u8> = words.iter().flatten().copied().collect();
        TailProgram {
            insns: decode_program(&bytes).expect("test prog decodes"),
            rodata: Vec::new(),
            writable: Vec::new(),
        }
    }

    /// Caller shape: `r2` = fd, `r3` = index, `call 12`, fallthrough
    /// returns 1. The `mov r2, 1` keeps every test on fd 1.
    fn tail_caller(index: i32) -> Vec<[u8; 8]> {
        vec![
            w(0xb7, 2, 0, 0, 1),
            w(0xb7, 3, 0, 0, index),
            w(0x85, 0, 0, 0, 12),
            w(0xb7, 0, 0, 0, 1),
            w(0x95, 0, 0, 0, 0),
        ]
    }

    #[test]
    fn tail_call_jumps_to_target() {
        let target = vec![w(0xb7, 0, 0, 0, 7), w(0x95, 0, 0, 0, 0)];
        let caller = tail_caller(0);
        let bytes: Vec<u8> = caller.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let mut vm = Vm::new_with_maps(insns, tail_test_maps(vec![(0, 0)])).expect("maps install");
        vm.install_tail_programs(vec![tail_prog(&target), tail_prog(&caller)]);
        assert_eq!(vm.run(10_000), Ok(7));
    }

    #[test]
    fn tail_call_miss_falls_through() {
        // Each miss shape (OOB index, past-the-table target, bad fd)
        // falls through with `r0 = 0` overwritten by the next mov to 1.
        let target = vec![w(0xb7, 0, 0, 0, 7), w(0x95, 0, 0, 0, 0)];
        for (index, initial, fd) in
            [(5, vec![(0, 0)], 1), (0, vec![(0, 9)], 1), (0, vec![(0, 0)], 99)]
        {
            let mut caller = tail_caller(index);
            caller[0] = w(0xb7, 2, 0, 0, fd);
            let bytes: Vec<u8> = caller.iter().flatten().copied().collect();
            let insns = decode_program(&bytes).expect("test prog decodes");
            let mut vm = Vm::new_with_maps(insns, tail_test_maps(initial)).expect("maps install");
            vm.install_tail_programs(vec![tail_prog(&target), tail_prog(&caller)]);
            assert_eq!(vm.run(10_000), Ok(1));
        }
    }

    #[test]
    fn tail_call_depth_exceeded() {
        // Self-tail program: 33 jumps succeed, the 34th faults.
        let caller = tail_caller(0);
        let bytes: Vec<u8> = caller.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let mut vm = Vm::new_with_maps(insns, tail_test_maps(vec![(0, 0)])).expect("maps install");
        let entry = tail_prog(&caller);
        vm.install_tail_programs(vec![entry]);
        assert_eq!(vm.run(10_000), Err(VmError::TailCallDepthExceeded { limit: MAX_TAIL_CALLS }));
    }

    /// Caller shape: `r1` = count, `r2` = callback index, `r3` = ctx,
    /// `r4` = flags, `call 181`. The callback lands at index 6.
    fn loop_caller(nr: i32, target: i32, flags: i32) -> Vec<[u8; 8]> {
        vec![
            w(0xb7, 1, 0, 0, nr),
            w(0xb7, 2, 0, 0, target),
            w(0xb7, 3, 0, 0, 0),
            w(0xb7, 4, 0, 0, flags),
            w(0x85, 0, 0, 0, 181),
            w(0x95, 0, 0, 0, 0),
        ]
    }

    fn run_loop(caller: Vec<[u8; 8]>, callback: Vec<[u8; 8]>) -> RunOutcome {
        let words: Vec<[u8; 8]> = caller.into_iter().chain(callback).collect();
        let bytes: Vec<u8> = words.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        Vm::new_with_builtins(insns).run(10_000)
    }

    #[test]
    fn loop_counts_breaking_invocation() {
        // Callback returns the index: iterations 0,1 run, 1 breaks, count is 2.
        let callback = vec![w(0xbf, 0, 1, 0, 0), w(0x95, 0, 0, 0, 0)];
        assert_eq!(run_loop(loop_caller(3, 6, 0), callback), Ok(2));
    }

    #[test]
    fn loop_immediate_break_counts_one() {
        let callback = vec![w(0xb7, 0, 0, 0, 1), w(0x95, 0, 0, 0, 0)];
        assert_eq!(run_loop(loop_caller(3, 6, 0), callback), Ok(1));
    }

    #[test]
    fn loop_nonzero_flags_exits_einval() {
        let callback = vec![w(0xb7, 0, 0, 0, 0), w(0x95, 0, 0, 0, 0)];
        assert_eq!(run_loop(loop_caller(3, 6, 1), callback), Ok(-22));
    }

    #[test]
    fn loop_over_cap_exits_e2big() {
        let callback = vec![w(0xb7, 0, 0, 0, 0), w(0x95, 0, 0, 0, 0)];
        assert_eq!(run_loop(loop_caller((1 << 23) + 1, 6, 0), callback), Ok(-7));
    }

    #[test]
    fn loop_unresolvable_target_exits_zero() {
        let callback = vec![w(0xb7, 0, 0, 0, 0), w(0x95, 0, 0, 0, 0)];
        assert_eq!(run_loop(loop_caller(3, 99, 0), callback), Ok(0));
    }

    #[test]
    fn loop_self_recursion_errors_depth() {
        // Target 0 re-enters the caller: each pass pushes loop state,
        // the 9th trips the shared frame guard instead of hanging.
        let caller = [
            w(0xb7, 1, 0, 0, 100),
            w(0xb7, 2, 0, 0, 0),
            w(0xb7, 3, 0, 0, 0),
            w(0xb7, 4, 0, 0, 0),
            w(0x85, 0, 0, 0, 181),
            w(0x95, 0, 0, 0, 0),
        ];
        let bytes: Vec<u8> = caller.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let mut vm = Vm::new_with_builtins(insns);
        assert_eq!(vm.run(10_000), Err(VmError::CallDepthExceeded { limit: MAX_CALL_FRAMES }));
    }

    #[test]
    fn from_exec_matches_new() {
        let prog = [w(0xb7, 0, 0, 0, 7), w(0x95, 0, 0, 0, 0)];
        let bytes: Vec<u8> = prog.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let exec = exec::load(&insns);
        let mut vm = Vm::from_exec(insns.clone(), exec);
        assert_eq!(vm.run(10_000), Ok(7));
        // Same program through the normal constructor agrees.
        assert_eq!(Vm::new(insns).run(10_000), Ok(7));
    }

    #[test]
    fn with_helpers_serves_registered_call() {
        use crate::StepResult;
        fn ret42(vm: &mut Vm) -> StepResult {
            vm.regs[Reg(0)] = 42;
            vm.pc += 1;
            StepResult::Continue
        }
        let prog = [w(0x85, 0, 0, 0, 9), w(0x95, 0, 0, 0, 0)];
        let bytes: Vec<u8> = prog.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let mut registry = HelperRegistry::empty();
        registry.insert(9, ret42);
        let mut vm = Vm::new(insns).with_helpers(registry);
        assert_eq!(vm.run(10_000), Ok(42));
    }

    #[test]
    fn arithmetic_exits_with_sum() {
        // r1=10; r2=20; r3=r1; r3+=r2; r0=r3; exit
        let prog = [
            w(0xb7, 1, 0, 0, 10),
            w(0xb7, 2, 0, 0, 20),
            w(0xbf, 3, 1, 0, 0),
            w(0x0f, 3, 2, 0, 0),
            w(0xbf, 0, 3, 0, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&prog), Ok(30));
    }

    #[test]
    fn branch_taken_and_not_taken() {
        // r1=10; r0=1; jeq r1,10,+1; r0=2; exit → taken, r0 stays 1
        let taken = [
            w(0xb7, 1, 0, 0, 10),
            w(0xb7, 0, 0, 0, 1),
            w(0x15, 1, 0, 1, 10),
            w(0xb7, 0, 0, 0, 2),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&taken), Ok(1));
        // r1=9 → not taken, r0 becomes 2
        let not_taken = [
            w(0xb7, 1, 0, 0, 9),
            w(0xb7, 0, 0, 0, 1),
            w(0x15, 1, 0, 1, 10),
            w(0xb7, 0, 0, 0, 2),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&not_taken), Ok(2));
    }

    #[test]
    fn bounded_loop_counts_to_ten() {
        // r0=0; r1=0; add r0,1; add r1,1; jlt r1,10,-3; exit (0xa5 = JLT)
        let prog = [
            w(0xb7, 0, 0, 0, 0),
            w(0xb7, 1, 0, 0, 0),
            w(0x07, 0, 0, 0, 1),
            w(0x07, 1, 0, 0, 1),
            w(0xa5, 1, 0, -3, 10),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&prog), Ok(10));
    }

    #[test]
    fn jlt_and_jle_differ_at_boundary() {
        // r0=0; r1=10; jlt r1,10,+1 (0xa5, not taken); r0=1; exit → 1
        let lt = [
            w(0xb7, 0, 0, 0, 0),
            w(0xb7, 1, 0, 0, 10),
            w(0xa5, 1, 0, 1, 10),
            w(0xb7, 0, 0, 0, 1),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&lt), Ok(1));
        // Same with jle (0xb5, taken) → skips the mov → 0
        let le = [
            w(0xb7, 0, 0, 0, 0),
            w(0xb7, 1, 0, 0, 10),
            w(0xb5, 1, 0, 1, 10),
            w(0xb7, 0, 0, 0, 1),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&le), Ok(0));
    }

    #[test]
    fn stack_store_load_roundtrip() {
        // r1=42; stxdw [r10-8], r1; ldxdw r0, [r10-8]; exit
        let prog = [
            w(0xb7, 1, 0, 0, 42),
            w(0x7b, 10, 1, -8, 0),
            w(0x79, 0, 10, -8, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_asm(&prog), Ok(42));
    }

    /// Run with builtins registered and no maps installed.
    fn run_builtins(words: &[[u8; 8]]) -> RunOutcome {
        let bytes: Vec<u8> = words.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        Vm::new_with_builtins(insns).run(10_000)
    }

    #[test]
    fn ktime_ticks_from_zero() {
        // Two ticks in one program return 0 then 1 (exit pins the sum).
        let prog = [
            w(0x85, 0, 0, 0, 5),
            w(0xbf, 1, 0, 0, 0),
            w(0x85, 0, 0, 0, 5),
            w(0x0f, 0, 1, 0, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_builtins(&prog), Ok(1));
    }

    #[test]
    fn prandom_is_deterministic_and_ranged() {
        // `call 7; exit` twice on fresh machines: identical exits, and
        // the value lands in the verifier's `[0, i32::MAX]`.
        let prog = [w(0x85, 0, 0, 0, 7), w(0x95, 0, 0, 0, 0)];
        let first = run_builtins(&prog);
        let second = run_builtins(&prog);
        assert_eq!(first, second);
        assert!(matches!(first, Ok(v) if (0..=i64::from(i32::MAX)).contains(&v)));
    }

    #[test]
    fn printk_returns_zero_silently() {
        let prog = [w(0x85, 0, 0, 0, 6), w(0x95, 0, 0, 0, 0)];
        assert_eq!(run_builtins(&prog), Ok(0));
    }

    #[test]
    fn redirect_returns_xdp_redirect() {
        // `call 23; exit` on zeroed regs yields 4: arguments are ignored,
        // and the lab has no interfaces, so every redirect succeeds.
        let prog = [w(0x85, 0, 0, 0, 23), w(0x95, 0, 0, 0, 0)];
        assert_eq!(run_builtins(&prog), Ok(4));
    }

    #[test]
    fn redirect_map_returns_xdp_redirect() {
        // `call 51; exit` on zeroed regs yields 4: the devmap shape is
        // a verifier-time check, so the runtime ignores arguments and
        // fails soft exactly like `redirect`.
        let prog = [w(0x85, 0, 0, 0, 51), w(0x95, 0, 0, 0, 0)];
        assert_eq!(run_builtins(&prog), Ok(4));
    }

    #[test]
    fn redirect_neigh_returns_xdp_redirect() {
        // `call 152; exit` on zeroed regs yields 4: the null-params
        // shape is a verifier-time check, so the runtime ignores
        // arguments and fails soft exactly like `redirect`.
        let prog = [w(0x85, 0, 0, 0, 152), w(0x95, 0, 0, 0, 0)];
        assert_eq!(run_builtins(&prog), Ok(4));
    }

    #[test]
    fn csum_diff_cancels_identical_buffers() {
        // `sth [r10-4], 0xBBAA; from = to = [r10-4, +2); seed 5`:
        // both sums cancel, exit pins the seed.
        let prog = [
            w(0x6a, 10, 0, -4, 0xBBAA),
            w(0xbf, 1, 10, 0, 0),
            w(0x17, 1, 0, 0, 4),
            w(0xb7, 2, 0, 0, 2),
            w(0xbf, 3, 10, 0, 0),
            w(0x17, 3, 0, 0, 4),
            w(0xb7, 4, 0, 0, 2),
            w(0xb7, 5, 0, 0, 5),
            w(0x85, 0, 0, 0, 28),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_builtins(&prog), Ok(5));
    }

    #[test]
    fn csum_diff_faults_on_unreadable_buffer() {
        // Never-written stack buffer faults like `Load`.
        let prog = [
            w(0xb7, 1, 0, 0, 0),
            w(0x0f, 1, 10, 0, 0),
            w(0x17, 1, 0, 0, 8),
            w(0xb7, 2, 0, 0, 8),
            w(0xb7, 3, 0, 0, 0),
            w(0xb7, 4, 0, 0, 0),
            w(0xb7, 5, 0, 0, 0),
            w(0x85, 0, 0, 0, 28),
            w(0x95, 0, 0, 0, 0),
        ];
        assert!(matches!(run_builtins(&prog), Err(VmError::Memory(_))));
    }

    #[test]
    fn csum_diff_null_buffers_return_seed() {
        // All-zero buffers skip: exit pins the seed untouched.
        let prog = [
            w(0xb7, 1, 0, 0, 0),
            w(0xb7, 2, 0, 0, 0),
            w(0xb7, 3, 0, 0, 0),
            w(0xb7, 4, 0, 0, 0),
            w(0xb7, 5, 0, 0, 7),
            w(0x85, 0, 0, 0, 28),
            w(0x95, 0, 0, 0, 0),
        ];
        assert_eq!(run_builtins(&prog), Ok(7));
    }

    /// Run `words` on a zeroed `len`-byte packet; returns the machine
    /// for post-run byte assertions.
    fn run_packet(words: &[[u8; 8]], len: usize) -> (Vm, RunOutcome) {
        let bytes: Vec<u8> = words.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let mut vm = Vm::new_with_builtins(insns);
        vm.install_xdp_packet(PacketBuffer::from(vec![0u8; len]));
        let outcome = vm.run(10_000);
        (vm, outcome)
    }

    #[test]
    fn csum_l3_replace_updates_packet() {
        // `call 10` at offset 10 (`from=1, to=2, size=2`) on zeroed
        // bytes: `0 + ~1 + 2` folds to 1, stored big-endian.
        let prog = [
            w(0xb7, 2, 0, 0, 10),
            w(0xb7, 3, 0, 0, 1),
            w(0xb7, 4, 0, 0, 2),
            w(0xb7, 5, 0, 0, 2),
            w(0x85, 0, 0, 0, 10),
            w(0x95, 0, 0, 0, 0),
        ];
        let (vm, outcome) = run_packet(&prog, 64);
        assert_eq!(outcome, Ok(0));
        assert_eq!(vm.read_guest_bytes(PACKET_BASE + 10, 2), Ok(vec![0, 1]));
    }

    #[test]
    fn csum_l4_replace_ignores_upper_flags() {
        // `flags=0x12` carries size 2 in the low 4 bits; `call 11`
        // behaves like `l3` and exits 0.
        let prog = [
            w(0xb7, 2, 0, 0, 20),
            w(0xb7, 3, 0, 0, 3),
            w(0xb7, 4, 0, 0, 4),
            w(0xb7, 5, 0, 0, 0x12),
            w(0x85, 0, 0, 0, 11),
            w(0x95, 0, 0, 0, 0),
        ];
        let (vm, outcome) = run_packet(&prog, 64);
        assert_eq!(outcome, Ok(0));
        assert_eq!(vm.read_guest_bytes(PACKET_BASE + 20, 2), Ok(vec![0, 1]));
    }

    #[test]
    fn csum_replace_faults_past_end() {
        // Offset 63 leaves 1 byte of a 64-byte packet: the 2-byte read
        // faults instead of writing.
        let prog = [
            w(0xb7, 2, 0, 0, 63),
            w(0xb7, 3, 0, 0, 1),
            w(0xb7, 4, 0, 0, 2),
            w(0xb7, 5, 0, 0, 2),
            w(0x85, 0, 0, 0, 10),
            w(0x95, 0, 0, 0, 0),
        ];
        let (_, outcome) = run_packet(&prog, 64);
        assert!(matches!(outcome, Err(VmError::Memory(_))));
    }

    /// `call 44` with `delta` on a packet of `content`; returns the
    /// machine for post-run byte assertions.
    fn run_adjust_head(delta: i32, content: &[u8]) -> (Vm, RunOutcome) {
        let prog = [w(0xb7, 2, 0, 0, delta), w(0x85, 0, 0, 0, 44), w(0x95, 0, 0, 0, 0)];
        let bytes: Vec<u8> = prog.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let mut vm = Vm::new_with_builtins(insns);
        vm.install_xdp_packet(PacketBuffer::from(content.to_vec()));
        let outcome = vm.run(10_000);
        (vm, outcome)
    }

    #[test]
    fn adjust_head_shrink_drops_front() {
        // `delta=2` on `[1,2,3,4]`: exit 0, bytes `[3,4]`, len 2.
        let (vm, outcome) = run_adjust_head(2, &[1, 2, 3, 4]);
        assert_eq!(outcome, Ok(0));
        assert_eq!(vm.read_guest_bytes(PACKET_BASE, 2), Ok(vec![3, 4]));
        assert_eq!(vm.memory.packet_len(), Some(2));
    }

    #[test]
    fn adjust_head_grow_prepends_zeros() {
        // `delta=-2` on `[1,2]`: exit 0, bytes `[0,0,1,2]`, len 4.
        let (vm, outcome) = run_adjust_head(-2, &[1, 2]);
        assert_eq!(outcome, Ok(0));
        assert_eq!(vm.read_guest_bytes(PACKET_BASE, 4), Ok(vec![0, 0, 1, 2]));
        assert_eq!(vm.memory.packet_len(), Some(4));
    }

    #[test]
    fn adjust_head_rejects_unbounded_deltas() {
        // Over-shrink (`delta=5` on len 4) and over-growth
        // (`delta=-300`) both exit `-22` with the packet untouched.
        let (vm, outcome) = run_adjust_head(5, &[1, 2, 3, 4]);
        assert_eq!(outcome, Ok(-22));
        assert_eq!(vm.read_guest_bytes(PACKET_BASE, 4), Ok(vec![1, 2, 3, 4]));
        let (vm, outcome) = run_adjust_head(-300, &[1, 2, 3, 4]);
        assert_eq!(outcome, Ok(-22));
        assert_eq!(vm.read_guest_bytes(PACKET_BASE, 4), Ok(vec![1, 2, 3, 4]));
    }

    /// `call 65` with `delta` on a packet of `content`; returns the
    /// machine for post-run byte assertions.
    fn run_adjust_tail(delta: i32, content: &[u8]) -> (Vm, RunOutcome) {
        let prog = [w(0xb7, 2, 0, 0, delta), w(0x85, 0, 0, 0, 65), w(0x95, 0, 0, 0, 0)];
        let bytes: Vec<u8> = prog.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let mut vm = Vm::new_with_builtins(insns);
        vm.install_xdp_packet(PacketBuffer::from(content.to_vec()));
        let outcome = vm.run(10_000);
        (vm, outcome)
    }

    #[test]
    fn adjust_tail_shrink_drops_tail() {
        // `delta=2` on `[1,2,3,4]`: exit 0, bytes `[1,2]`, len 2.
        let (vm, outcome) = run_adjust_tail(2, &[1, 2, 3, 4]);
        assert_eq!(outcome, Ok(0));
        assert_eq!(vm.read_guest_bytes(PACKET_BASE, 2), Ok(vec![1, 2]));
        assert_eq!(vm.memory.packet_len(), Some(2));
    }

    #[test]
    fn adjust_tail_grow_appends_zeros() {
        // `delta=-2` on `[1,2]`: exit 0, bytes `[1,2,0,0]`, len 4.
        let (vm, outcome) = run_adjust_tail(-2, &[1, 2]);
        assert_eq!(outcome, Ok(0));
        assert_eq!(vm.read_guest_bytes(PACKET_BASE, 4), Ok(vec![1, 2, 0, 0]));
        assert_eq!(vm.memory.packet_len(), Some(4));
    }

    #[test]
    fn adjust_tail_rejects_unbounded_deltas() {
        // Over-shrink (`delta=5` on len 4) and over-growth
        // (`delta=-300`) both exit `-22` with the packet untouched.
        let (vm, outcome) = run_adjust_tail(5, &[1, 2, 3, 4]);
        assert_eq!(outcome, Ok(-22));
        assert_eq!(vm.read_guest_bytes(PACKET_BASE, 4), Ok(vec![1, 2, 3, 4]));
        let (vm, outcome) = run_adjust_tail(-300, &[1, 2, 3, 4]);
        assert_eq!(outcome, Ok(-22));
        assert_eq!(vm.read_guest_bytes(PACKET_BASE, 4), Ok(vec![1, 2, 3, 4]));
    }

    /// `call 54` with `delta` on a packet of `content`; returns the
    /// machine for post-run byte assertions.
    fn run_adjust_meta(delta: i32, content: &[u8]) -> (Vm, RunOutcome) {
        let prog = [w(0xb7, 2, 0, 0, delta), w(0x85, 0, 0, 0, 54), w(0x95, 0, 0, 0, 0)];
        let bytes: Vec<u8> = prog.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let mut vm = Vm::new_with_builtins(insns);
        vm.install_xdp_packet(PacketBuffer::from(content.to_vec()));
        let outcome = vm.run(10_000);
        (vm, outcome)
    }

    #[test]
    fn adjust_meta_grow_moves_data_meta() {
        // `delta=-4` on `[1,2,3,4]`: exit 0, `data_meta` backs up 4,
        // new bytes zero-filled, packet untouched.
        let (vm, outcome) = run_adjust_meta(-4, &[1, 2, 3, 4]);
        assert_eq!(outcome, Ok(0));
        assert_eq!(
            vm.read_guest_bytes(XDP_MD_BASE + 8, 4),
            Ok(u32::try_from(PACKET_BASE - 4).expect("data_meta fits u32").to_le_bytes().to_vec())
        );
        assert_eq!(vm.read_guest_bytes(PACKET_BASE - 4, 4), Ok(vec![0, 0, 0, 0]));
        assert_eq!(vm.read_guest_bytes(PACKET_BASE, 4), Ok(vec![1, 2, 3, 4]));
    }

    #[test]
    fn adjust_meta_shrink_pulls_data_meta_forward() {
        // Grow by 4 then shrink by 2 in one program: `data_meta` ends
        // 2 below the packet, earlier bytes kept.
        let prog = [
            w(0xb7, 2, 0, 0, -4),
            w(0x85, 0, 0, 0, 54),
            w(0xb7, 2, 0, 0, 2),
            w(0x85, 0, 0, 0, 54),
            w(0x95, 0, 0, 0, 0),
        ];
        let bytes: Vec<u8> = prog.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let mut vm = Vm::new_with_builtins(insns);
        vm.install_xdp_packet(PacketBuffer::from(vec![1, 2, 3, 4]));
        assert_eq!(vm.run(10_000), Ok(0));
        assert_eq!(
            vm.read_guest_bytes(XDP_MD_BASE + 8, 4),
            Ok(u32::try_from(PACKET_BASE - 2).expect("data_meta fits u32").to_le_bytes().to_vec())
        );
    }

    #[test]
    fn adjust_meta_rejects_over_growth_and_shrink_past_zero() {
        // Growth past the window and shrink past zero both fail with
        // `-22`, leaving prior metadata staged.
        let (vm, outcome) = run_adjust_meta(-257, &[1, 2, 3, 4]);
        assert_eq!(outcome, Ok(-22));
        assert_eq!(
            vm.read_guest_bytes(XDP_MD_BASE + 8, 4),
            Ok(u32::try_from(PACKET_BASE).expect("data_meta fits u32").to_le_bytes().to_vec())
        );
        let (vm, outcome) = run_adjust_meta(1, &[1, 2, 3, 4]);
        assert_eq!(outcome, Ok(-22));
        assert_eq!(vm.read_guest_bytes(PACKET_BASE, 4), Ok(vec![1, 2, 3, 4]));
    }

    #[test]
    fn adjust_meta_without_packet_is_einval() {
        // No packet staged: `r0 = -22` like the head/tail siblings,
        // never a silent success.
        let prog = [w(0xb7, 2, 0, 0, -4), w(0x85, 0, 0, 0, 54), w(0x95, 0, 0, 0, 0)];
        let bytes: Vec<u8> = prog.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let mut vm = Vm::new_with_builtins(insns);
        assert_eq!(vm.run(10_000), Ok(-22));
    }

    #[test]
    fn current_pid_tgid_returns_packed_identity() {
        let prog = [w(0x85, 0, 0, 0, 14), w(0x95, 0, 0, 0, 0)];
        let bytes: Vec<u8> = prog.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let mut vm = Vm::new_with_builtins(insns);
        assert_eq!(vm.run(10_000), Ok(PID_TGID_RESULT));
    }

    #[test]
    fn current_uid_gid_returns_packed_identity() {
        let prog = [w(0x85, 0, 0, 0, 15), w(0x95, 0, 0, 0, 0)];
        let bytes: Vec<u8> = prog.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let mut vm = Vm::new_with_builtins(insns);
        assert_eq!(vm.run(10_000), Ok(UID_GID_RESULT));
    }

    #[test]
    fn typed_global_load_and_readonly_store() {
        let stride = i64::try_from(TYPED_GLOBAL_STRIDE).expect("stride fits i64");
        let base = TYPED_GLOBAL_BASE + 10 * stride;
        let mut mem = MemoryView::default();
        mem.stage_typed_global(10, &[1, 0, 0, 0, 2, 0, 0, 0]);
        assert_eq!(mem.load(base, MemSize::W), Ok(1));
        assert_eq!(mem.load(base + 4, MemSize::W), Ok(2));
        assert_eq!(
            mem.load(base + 8, MemSize::W),
            Err(MemError::OutOfBounds { addr: base + 8, size: 4 })
        );
        assert_eq!(
            mem.store(base, MemSize::W, 3),
            Err(MemError::ReadOnlyRegion { addr: base, size: 4 })
        );
    }

    #[test]
    fn rdonly_cast_returns_first_argument() {
        let prog = [
            w(0xb7, 1, 0, 0, 42),
            w(0x85, 0, 0, 0, i32::try_from(KFUNC_RDONLY_CAST_ID).expect("kfunc id fits i32")),
            w(0x95, 0, 0, 0, 0),
        ];
        let bytes: Vec<u8> = prog.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let mut vm = Vm::new_with_builtins(insns);
        assert_eq!(vm.run(10_000), Ok(42));
    }

    #[test]
    fn direct_map_value_load_and_readonly_store() {
        use std::collections::BTreeMap;
        let desc = MapDesc {
            fd: 1,
            map_type: MapType::Hash,
            key_size: 4,
            value_size: 8,
            max_entries: 4,
            initial: BTreeMap::from([(vec![0u8; 4], vec![10, 0, 0, 0, 20, 0, 0, 0])]),
            name: None,
            btf_value: None,
        };
        let addr = MAP_VALUE_BASE + i64::try_from(MAP_VALUE_STRIDE).expect("stride fits i64") + 4;
        let le = addr.to_le_bytes();
        let wide = [
            ebpf_isa::RawInsn {
                opcode: 0x18,
                regs: 0x21,
                offset: 0,
                imm: i32::from_le_bytes([le[0], le[1], le[2], le[3]]),
            }
            .to_bytes(),
            ebpf_isa::RawInsn {
                opcode: 0,
                regs: 0,
                offset: 0,
                imm: i32::from_le_bytes([le[4], le[5], le[6], le[7]]),
            }
            .to_bytes(),
        ];
        let load = [wide[0], wide[1], w(0x61, 0, 1, 0, 0), w(0x95, 0, 0, 0, 0)];
        let bytes: Vec<u8> = load.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("test prog decodes");
        let mut vm = Vm::new_with_builtins(insns);
        vm.install_map_values(&[desc]);
        assert_eq!(vm.run(10_000), Ok(20));
        let base = MAP_VALUE_BASE + i64::try_from(MAP_VALUE_STRIDE).expect("stride fits i64");
        assert_eq!(
            vm.memory.load(base + 8, MemSize::W),
            Err(MemError::OutOfBounds { addr: base + 8, size: 4 })
        );
        assert_eq!(
            vm.memory.store(base, MemSize::W, 1),
            Err(MemError::ReadOnlyRegion { addr: base, size: 4 })
        );
    }

    #[test]
    fn csum_replace_bad_size_returns_einval() {
        // `size=3` is not executable: `r0 = -22`, packet untouched.
        let prog = [
            w(0xb7, 2, 0, 0, 10),
            w(0xb7, 3, 0, 0, 1),
            w(0xb7, 4, 0, 0, 2),
            w(0xb7, 5, 0, 0, 3),
            w(0x85, 0, 0, 0, 10),
            w(0x95, 0, 0, 0, 0),
        ];
        let (vm, outcome) = run_packet(&prog, 64);
        assert_eq!(outcome, Ok(-22));
        assert_eq!(vm.read_guest_bytes(PACKET_BASE + 10, 2), Ok(vec![0, 0]));
    }

    #[test]
    fn div_by_zero_yields_zero() {
        // r0=7; r0/=0; exit
        let prog = [w(0xb7, 0, 0, 0, 7), w(0x37, 0, 0, 0, 0), w(0x95, 0, 0, 0, 0)];
        assert_eq!(run_asm(&prog), Ok(0));
    }

    /// Subprogram calls return through the call stack and isolate stack
    /// initialization state from the caller's frame.
    #[test]
    fn subprogram_call_returns_with_private_stack() {
        let prog = [
            w(0xb7, 1, 0, 0, 42),
            w(0x7b, 10, 1, -8, 0),
            w(0x85, 1, 0, 0, 6),
            w(0x79, 0, 10, -8, 0),
            w(0x95, 0, 0, 0, 0),
            w(0x95, 0, 0, 0, 0),
            w(0xb7, 1, 0, 0, 99),
            w(0x7b, 10, 1, -8, 0),
            w(0x79, 0, 10, -8, 0),
            w(0x95, 0, 0, 0, 0),
        ];
        let bytes: Vec<u8> = prog.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("program decodes");
        let mut vm = Vm::new(insns);
        vm.install_subprogram_calls(&[2]);
        assert_eq!(vm.run(100), Ok(42));
    }

    /// The ninth nested frame faults before changing the return stack.
    #[test]
    fn subprogram_call_depth_is_bounded() {
        let mut words = Vec::new();
        for target in 1..=9 {
            words.push(w(0x85, 1, 0, 0, target));
        }
        words.push(w(0x95, 0, 0, 0, 0));
        let bytes: Vec<u8> = words.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("program decodes");
        let mut vm = Vm::new(insns);
        vm.install_subprogram_calls(&(0..9).collect::<Vec<_>>());
        assert_eq!(vm.run(100), Err(VmError::CallDepthExceeded { limit: MAX_CALL_FRAMES }));
    }

    #[test]
    fn unknown_helper_errors() {
        let prog = [w(0x85, 0, 0, 0, 1), w(0x95, 0, 0, 0, 0)];
        assert_eq!(run_asm(&prog), Err(VmError::UnknownHelper { func: 1 }));
    }

    #[test]
    fn oob_stack_access_errors() {
        // ldxdw r0, [r10+8]; exit (above the frame pointer)
        let prog = [w(0x79, 0, 10, 8, 0), w(0x95, 0, 0, 0, 0)];
        assert_matches!(run_asm(&prog), Err(VmError::Memory(_)));
    }

    #[test]
    fn infinite_loop_hits_step_budget() {
        let prog = [w(0x05, 0, 0, -1, 0)]; // ja -1 (self)
        let bytes: Vec<u8> = prog.iter().flatten().copied().collect();
        let insns = decode_program(&bytes).expect("decodes");
        assert_eq!(Vm::new(insns).run(100), Err(VmError::StepsExceeded { limit: 100 }));
    }

    #[test]
    fn alu32_zero_extends() {
        // r0=-1; add32 r0,1 → low word wraps to 0, upper zeroed → 0
        let prog = [w(0xb7, 0, 0, 0, -1), w(0x04, 0, 0, 0, 1), w(0x95, 0, 0, 0, 0)];
        assert_eq!(run_asm(&prog), Ok(0));
    }

    #[test]
    fn endian_swap_be16() {
        // r0=0x1234; end be16 → r0=0x3412
        let prog = [w(0xb7, 0, 0, 0, 0x1234), w(0xdc, 0, 0, 0, 16), w(0x95, 0, 0, 0, 0)];
        assert_eq!(run_asm(&prog), Ok(0x3412));
    }
}
