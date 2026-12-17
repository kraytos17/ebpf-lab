//! eBPF verifier: interval abstract interpretation with threshold widening.
//!
//! Walks every reachable instruction without executing it and proves (or
//! refutes) memory safety. Register values are tracked in the [`Range`]
//! interval lattice; bounded loops converge via threshold widening (see
//! [`VerifyConfig`]); known helpers are typed through [`HelperSignature`],
//! and unknown helpers are rejected.
//!
//! # Quick start
//!
//! ```
//! use ebpf_verifier::verify;
//!
//! // mov64 r0, 1; exit
//! let bytes = [0xb7u8, 0x00, 0, 0, 1, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0];
//! let insns = ebpf_isa::decode_program(&bytes).unwrap();
//! let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
//! let result = verify(&insns, &cfg).unwrap();
//! assert_eq!(result.total_pc, 2);
//! ```

pub mod bound;
pub mod refine;
pub mod state;
pub mod trace;
mod verify;

use thiserror::Error;

pub use ebpf_vm::maps::{MapDesc, MapError, MapType};
pub use refine::refine;
pub use state::{DataLayout, Range, RegType, StackSlot, VerifierState};
pub use trace::{RegSummary, StackSummary, TraceEntry};
pub use verify::{
    HelperSignature, HelperSignatureRegistry, KtimeNs, MapDelete, MapLookup, MapUpdate, PrandomU32,
    TracePrintk, VerifyConfig, verify, verify_traced, verify_with_config,
};

/// A successfully verified program: visited-PC count plus, when verified
/// through [`verify_traced`], the per-PC trace entries (empty otherwise).
#[derive(Debug)]
pub struct VerifiedProgram {
    /// Per-PC trace entries (in instruction order). Empty for the
    /// verdict-only entry points.
    pub trace: Vec<trace::TraceEntry>,
    /// Number of unique PCs visited.
    pub total_pc: usize,
}

/// Verification failure.
///
/// `#[non_exhaustive]` so later verifier stages can add variants without
/// breaking matches. Each variant is a distinct, pinned diagnostic — the
/// display strings are part of the CLI contract.
#[derive(Debug, Error, PartialEq)]
#[non_exhaustive]
pub enum VerifyError {
    /// Register used before initialization.
    #[error("uninitialized register r{reg} at pc {pc}")]
    UninitRegister {
        /// PC of the offending instruction.
        pc: usize,
        /// Register index (0–10).
        reg: u8,
    },

    /// Register used as the wrong type (e.g. scalar where stack pointer expected).
    #[error("type mismatch at pc {pc}: r{register} is {found}, expected {expected}")]
    TypeMismatch {
        /// PC of the offending instruction.
        pc: usize,
        /// Register index.
        register: u8,
        /// What was expected.
        expected: &'static str,
        /// What was found.
        found: &'static str,
    },

    /// Stack access out of bounds.
    #[error("stack overflow at pc {pc}")]
    StackOverflow {
        /// PC of the offending instruction.
        pc: usize,
    },

    /// Reading uninitialized stack memory.
    #[error("uninitialized stack read at pc {pc} (offset {offset})")]
    UninitStackRead {
        /// PC of the offending instruction.
        pc: usize,
        /// Byte offset from frame pointer.
        offset: i32,
    },

    /// A subprogram calls itself, directly or through another active entry.
    #[error("recursive subprogram call at pc {pc}")]
    RecursiveCall {
        /// PC of the recursive call.
        pc: usize,
    },

    /// A subprogram changes a callee-saved register without restoring it.
    #[error("subprogram at pc {pc} modifies callee-saved r{reg}")]
    CalleeSavedRegisterModified {
        /// PC of the call site.
        pc: usize,
        /// Callee-saved register index (6–9).
        reg: u8,
    },

    /// A control-flow edge crosses a subprogram boundary.
    #[error("cross-subprogram jump at pc {pc}")]
    CrossSubprogramJump {
        /// PC whose outgoing edge enters another subprogram.
        pc: usize,
    },

    /// Helper function called (not in the built-in registry).
    #[error("unknown helper function {func} at pc {pc}")]
    UnknownHelper {
        /// PC of the call instruction.
        pc: usize,
        /// Helper function id.
        func: u32,
    },

    /// Map file descriptor is unknown (not in the `--maps` table).
    #[error("bad map fd {fd} at pc {pc}")]
    BadMapFd {
        /// PC of the call instruction.
        pc: usize,
        /// Offending descriptor value.
        fd: i64,
    },
    /// Malformed tail call: initialized non-context `r1`, a non-`ProgArray`
    /// exact fd, or a non-`Scalar` index. A runtime miss would fall through
    /// safely, but these shapes can never take a valid jump, so they are
    /// rejected fail-closed rather than blessing dead config.
    #[error("invalid tail call at pc {pc}")]
    InvalidTailCall {
        /// PC of the call instruction.
        pc: usize,
    },
    /// Malformed redirect: a non-`DevMap` exact fd or a non-`Scalar`
    /// index/flags. The runtime always succeeds, but these shapes can
    /// never name a valid redirect target, so they reject fail-closed
    /// rather than blessing dead config.
    #[error("invalid redirect_map at pc {pc}")]
    InvalidRedirectMap {
        /// PC of the call instruction.
        pc: usize,
    },
    /// Malformed neighbour redirect: a non-scalar ifindex, non-null
    /// params, non-zero plen, or non-zero flags. The null-params form
    /// is the only shape the lab models, so everything else rejects
    /// fail-closed rather than blessing dead config.
    #[error("invalid redirect_neigh at pc {pc}")]
    InvalidRedirectNeigh {
        /// PC of the call instruction.
        pc: usize,
    },
    /// Malformed `bpf_loop` call: nonzero `flags`, a non-exact or
    /// unbounded iteration count, an unlinked callback target, or a
    /// non-stack callback context. The loop must name a statically
    /// known trip count and entry, so anything else rejects fail-closed
    /// rather than speculating at verification time.
    #[error("invalid bpf_loop call at pc {pc}")]
    InvalidBpfLoop {
        /// PC of the call instruction.
        pc: usize,
    },

    /// Loop with no provable trip count.
    ///
    /// Widening proves the analysis converges, not that the loop
    /// terminates: exitless loops, non-counter conditions, and shapes
    /// the induction analysis cannot attribute reject here instead of
    /// executing on hope. Returned by the post-convergence bound check,
    /// never by the transfer functions.
    #[error("unbounded loop at pc {pc}: no trip count infers")]
    UnboundedLoop {
        /// PC of the condition (or latch) carrying the failed bound.
        pc: usize,
    },

    /// Loop with a proven trip count that does not fit the step budget.
    #[error("loop at pc {pc} runs {trip} trips exceeding budget {limit}")]
    LoopBudgetExceeded {
        /// PC of the condition carrying the bound.
        pc: usize,
        /// Proven latch executions.
        trip: u64,
        /// Configured step budget.
        limit: u64,
    },

    /// Map value accessed through a possibly-null lookup result.
    #[error("null map pointer access at pc {pc}: r{register} may be null (fd {fd})")]
    NullMapPtrAccess {
        /// PC of the offending instruction.
        pc: usize,
        /// Base register holding the nullable pointer.
        register: u8,
        /// File descriptor of the map the pointer belongs to.
        fd: i64,
    },

    /// Map value access outside the descriptor's `value_size`.
    #[error(
        "map value out of bounds at pc {pc}: fd {fd} offset {offset} size {size} exceeds value size {value_size}"
    )]
    MapValueOutOfBounds {
        /// PC of the offending instruction.
        pc: usize,
        /// File descriptor of the map the pointer belongs to.
        fd: i64,
        /// Byte offset from the value start.
        offset: i32,
        /// Access width in bytes.
        size: u8,
        /// Descriptor's value width in bytes.
        value_size: usize,
    },

    /// Map value access crossing a BTF member boundary. The access
    /// fits the descriptor's `value_size`, but no single struct or
    /// union member contains it — usually a type confusion or a
    /// wrong member offset. Whole-value accesses (offset 0, width
    /// equal to `value_size`, e.g. `memset`-shaped clears) always
    /// pass; maps without a staged BTF layout keep whole-value
    /// bounds.
    #[error(
        "map member out of bounds at pc {pc}: fd {fd} offset {offset} size {size} crosses a member boundary (value size {value_size})"
    )]
    MapMemberOutOfBounds {
        /// PC of the offending instruction.
        pc: usize,
        /// File descriptor of the map the pointer belongs to.
        fd: i64,
        /// Byte offset from the value start.
        offset: i32,
        /// Access width in bytes.
        size: u8,
        /// Descriptor's value width in bytes.
        value_size: usize,
    },

    /// Packet access outside the loaded packet (`data + offset + size`).
    #[error(
        "packet out of bounds at pc {pc}: offset {offset} size {size} exceeds packet length {packet_len}"
    )]
    PacketOutOfBounds {
        /// PC of the offending instruction.
        pc: usize,
        /// Byte offset from the packet start.
        offset: i32,
        /// Access width in bytes.
        size: u8,
        /// Concrete packet length.
        packet_len: usize,
    },

    /// Packet-base or context access with no packet length configured.
    ///
    /// The verifier is strict by design: `verify` without `--packet` or
    /// `--packet-len` rejects packet programs instead of guessing a length.
    #[error("packet access with no packet context at pc {pc}")]
    NoPacketContext {
        /// PC of the offending instruction.
        pc: usize,
    },

    /// Data access outside the staged read-only bytes.
    #[error(
        "data out of bounds at pc {pc}: offset {offset} size {size} exceeds data length {data_len}"
    )]
    DataOutOfBounds {
        /// PC of the offending instruction.
        pc: usize,
        /// Byte offset from the staged data start.
        offset: i32,
        /// Access width in bytes.
        size: u8,
        /// Staged data length.
        data_len: usize,
    },

    /// Direct map-value store. The staged snapshot is read-only so
    /// helper map state stays the single source of truth.
    #[error("direct map value store at pc {pc}: fd {fd} offset {offset} size {size} is read-only")]
    MapValueReadOnlyStore {
        /// PC of the offending instruction.
        pc: usize,
        /// Map fd owning the snapshot.
        fd: i32,
        /// Byte offset from the value start.
        offset: i32,
        /// Access width in bytes.
        size: u8,
    },

    /// Typed kernel-global access with no staged snapshot.
    #[error("typed global access with no staged context at pc {pc}")]
    NoTypedGlobalContext {
        /// PC of the offending instruction.
        pc: usize,
    },
    /// Typed kernel-global access outside its staged byte length.
    #[error(
        "typed global out of bounds at pc {pc}: offset {offset} size {size} exceeds length {data_len}"
    )]
    TypedGlobalOutOfBounds {
        /// PC of the offending instruction.
        pc: usize,
        /// Byte offset from the staged value start.
        offset: i32,
        /// Access width in bytes.
        size: u8,
        /// Staged value length.
        data_len: usize,
    },
    /// Typed kernel-global load crossing a BTF member boundary.
    #[error(
        "typed global member out of bounds at pc {pc}: offset {offset} size {size} crosses a member boundary (value length {data_len})"
    )]
    TypedGlobalMemberOutOfBounds {
        /// PC of the offending instruction.
        pc: usize,
        /// Byte offset from the staged value start.
        offset: i32,
        /// Access width in bytes.
        size: u8,
        /// Staged value length.
        data_len: usize,
    },
    /// Store through a read-only typed kernel-global snapshot.
    #[error(
        "typed global store at pc {pc}: btf id {btf_id} offset {offset} size {size} is read-only"
    )]
    TypedGlobalReadOnlyStore {
        /// PC of the offending instruction.
        pc: usize,
        /// Target BTF id.
        btf_id: u32,
        /// Byte offset from the staged value start.
        offset: i32,
        /// Access width in bytes.
        size: u8,
    },

    /// Data load crossing a BTF member boundary. The access fits the
    /// staged section, but no single struct or union member contains
    /// it. Whole-layout accesses always pass; sections without a
    /// staged BTF layout keep length bounds.
    #[error(
        "data member out of bounds at pc {pc}: offset {offset} size {size} crosses a member boundary (data length {data_len})"
    )]
    DataMemberOutOfBounds {
        /// PC of the offending instruction.
        pc: usize,
        /// Byte offset from the staged data start.
        offset: i32,
        /// Access width in bytes.
        size: u8,
        /// Staged data length.
        data_len: usize,
    },

    /// Data access with no staged data length configured.
    ///
    /// Like [`VerifyError::NoPacketContext`]: strict by design, the
    /// verifier rejects instead of guessing a length.
    #[error("data access with no data context at pc {pc}")]
    NoDataContext {
        /// PC of the offending instruction.
        pc: usize,
    },

    /// Multi-byte access at a naturally-unaligned address.
    #[error("misaligned {size}-byte access at pc {pc} (offset {offset})")]
    MisalignedAccess {
        /// PC of the offending instruction.
        pc: usize,
        /// Pointer-relative byte offset of the access.
        offset: i32,
        /// Access width in bytes.
        size: u8,
    },

    /// Invalid `BPF_END` width (must be 16, 32, or 64).
    #[error("invalid BPF_END width {width} at pc {pc}")]
    InvalidEndWidth {
        /// PC of the offending instruction.
        pc: usize,
        /// Requested width (the `end` immediate).
        width: i64,
    },
    /// Malformed `csum_replace` size: `l3` needs the width itself to be 2
    /// or 4, `l4` needs the low 4 bits of `flags` to be 2 or 4. Anything
    /// else cannot execute, so it rejects fail-closed.
    #[error("invalid csum_replace size at pc {pc}")]
    InvalidCsumReplace {
        /// PC of the call instruction.
        pc: usize,
    },
    /// Malformed `xdp_adjust_head` delta: not exact, or outside
    /// `[-256, packet_len]`. Anything else cannot execute, so it rejects
    /// fail-closed.
    #[error("invalid xdp_adjust_head delta at pc {pc}")]
    InvalidXdpAdjust {
        /// PC of the call instruction.
        pc: usize,
    },

    /// Illegal/unrecognized instruction.
    #[error("illegal instruction at pc {pc}")]
    IllegalInstruction {
        /// PC of the unknown instruction.
        pc: usize,
    },
}

impl VerifiedProgram {
    /// Serialize the trace to JSON.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if serialization fails (unreachable
    /// for our own `Serialize` impls, which cannot fail — the `Result`
    /// exists so callers, not the library, decide how to handle it).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(&self.trace)
    }
}
