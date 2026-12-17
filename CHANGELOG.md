# Changelog

All notable changes to this project will be documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

## [1.0.0] - 2026-12-17

### Added

- `ebpf-isa`: `Insn::Xchg` and `Insn::Cmpxchg` decode, encode, and
  disassemble non-add `BPF_ATOMIC` modes; unsupported atomic forms
  still fail with `DecodeError::UnsupportedAtomic`.
- `ebpf-vm`: execute `Xchg`/`Cmpxchg` as read-modify-write with the old
  value returned in `r0` and the compare input restored for `Cmpxchg`.
- `ebpf-verifier`: `Xchg`/`Cmpxchg` transfers mirror the atomic region
  discipline with the result clobbered into `r0`.
- `ebpf-ssa`: lower `SsaInsn::Xchg`/`SsaInsn::Cmpxchg` through DCE roots,
  uses, and allocation with `Cmpxchg` treated as an `r0` clobber.
- `ebpf-vm`: helpers `bpf_redirect_map` (51), `bpf_redirect_neigh`
  (152), `bpf_xdp_adjust_tail` (65), and `bpf_xdp_adjust_meta` (54),
  plus deterministic `bpf_get_current_pid_tgid` (14) and
  `bpf_get_current_uid_gid` (15).
- `ebpf-verifier`: `RedirectMap`, `RedirectNeigh`, `XdpAdjustTail`,
  `XdpAdjustMeta`, and process-identity signatures with the new
  `InvalidRedirectMap`, `InvalidRedirectNeigh`, and `MetaPtr` bounds
  rejections.
- `ebpf-elf`: `parse_btf_ext` decodes `func_info` and `line_info`
  records against local BTF.
- CLI: `inspect` prints decoded BTF function and source-line records.
- `ebpf-elf`: resolve `bpf_rdonly_cast` kfunc calls and
  `BPF_PSEUDO_MAP_VALUE` loads to staged read-only snapshots.
- `ebpf-verifier`: `MapValuePtr` and BTF member bounds for staged
  map-value snapshots, rejecting stores and cross-member loads.
- `ebpf-verifier`: BTF-driven member bounds for staged data with the
  new `DataMemberOutOfBounds` rejection.
- CLI: fixtures `redirect_map.o`, `maps_redirect.json`,
  `redirect_neigh.o`, `adjust_tail.bin`, `adjust_meta.bin`,
  `pkt_var_offset.bin`, `map_ranged_value_access.bin`,
  `map_stride_value_access.bin`, `map_cmp_reg_index.bin`,
  `map_pkt_key_access.bin`, `jmp32_clean_index.bin`,
  `identity_pid_tgid.bin`, `identity_uid_gid.bin`,
  `atomic_xchg_cmpxchg.bin`, `btf_typed_data.o`,
  `kfunc_rdonly_cast.o`, `map_value_direct.o`, `maps_kfunc.json`,
  and `btf_id_global.o` with disasm, verify, run, xdp, or CLI error
  pins as appropriate.
- `ebpf-elf`: BTF `VAR` lookup APIs (`var_by_name`, `var_type_size`,
  `var_offset`, `var_name_in_section`) and `R_BPF_64_64` classification
  of `BPF_PSEUDO_BTF_ID` loads, resolved against a target BTF's types.
- `ebpf-vm`: a typed-global region at `TYPED_GLOBAL_BASE + btf_id *
  TYPED_GLOBAL_STRIDE`, staged through `Vm::install_typed_global`, with
  read-only bounds and alignment checks.
- `ebpf-verifier`: `RegType::TypedGlobalPtr` and typed-global config
  lengths/layouts, checking staged snapshots against read-only and
  writable BTF member layouts.
- CLI: stage local BTF globals from `.rodata`/`.data`/`.bss` and require
  `--target-btf` for BTF-ID relocations; fixture `btf_id_global.o`
  pins disasm, verify, run, and the missing-target error.

### Changed

- `ebpf-elf`: `resolve_all_relocs` now takes a target BTF and returns
  BTF-ID call sites alongside map, data, kfunc, and subprogram relocs.
- `ebpf-verifier`: `MapPtr` carries an `offset: Range` that joins and
  widens by fd; bounds, alignment, and BTF checks use the combined
  span, and non-stack packet/data/scratch keys verify.
- `ebpf-verifier`: pointer arithmetic accepts interval deltas for
  `PacketPtr`, `DataPtr`, and `MutDataPtr`, and register-register
  comparisons refine scalar edge intervals.
- `ebpf-verifier`: `Range::mul` computes corner products with overflow
  to `Top`, and `trunc32` keeps full-range spans bounded.
- `ebpf-verifier`: `JMP32` branch refinement threads `Width` so
  dirty high bits degrade to `Top` and clean ranges narrow against
  the low 32-bit constant.

### Fixed

- `ebpf-verifier`: clip typed-global pointer offsets at zero before
  bounds checks so low-range pointers cannot wrap into negative offsets.
- `ebpf-verifier`: bitwise `And`/`Or` widen to `Top` on overlapping
  intervals instead of under-approximating with endpoint min/max.
- `ebpf-verifier`: `widen_assign` widens same-fd `MapPtr` offsets,
  ending the non-terminating worklist fixpoint on loop-carried map
  pointers.
- `ebpf-ssa`: `Cmpxchg` clobbers `r0`, so live sources are no longer
  homed to a stale compare value.

- `ebpf-verifier`/`ebpf-vm`: `bpf_redirect_map` (func 51) with the new
  `InvalidRedirectMap` rejection (non-devmap fd, non-scalar index/flags;
  fuzzy fd still falls through exact 4 — the runtime has no miss path)
  plus `MapType::DevMap` sharing array storage; fixtures
  `redirect_map.o` (exit 4 both entries) and `maps_redirect.json` with
  disasm, verify, run, and xdp pins.

## [0.13.0] - 2026-12-13

### Added

- `ebpf-vm`: `MapType::ProgArray` with array-shared storage
  (4-byte keys and values enforced) plus `Vm::TailProgram` staging.
- `ebpf-vm`: `bpf_tail_call` (func 12) jumping across staged entries
  with the entry frame reused and a 33-deep chain limit
  (`TailCallDepthExceeded`); misses fall through with `r0 = 0`.
- `ebpf-verifier`: `TailCall` transfer (context `r1`, prog-array fd,
  scalar index; fallthrough `r0` exact 0) with the new
  `InvalidTailCall` rejection for malformed shapes.
- CLI: stage every linked entry for tail calls in `run` and `xdp`;
  fixtures `tail_call.o` (taken exit 7, miss-fallthrough exit 1) and
  `maps_tail.json` with disasm, verify, and run pins.
- `ebpf-isa`: `Insn::FetchAdd` for `STX` fetch-returning atomic adds
  (opcodes `0xC3`/`0xDB` with `imm 1`); non-add atomic ops still fail
  with `DecodeError::UnsupportedAtomic`.
- `ebpf-vm`: execute fetch-adds as read-modify-write plus the old
  value clobbered into the addend register (`ExecInsn::FetchAdd`;
  `r10` keeps the frame pointer).
- `ebpf-verifier`: `FetchAdd` transfer mirroring the atomic region
  discipline with the addend clobbered to `Top`.
- `ebpf-ssa`: `SsaInsn::FetchAdd` threaded through construction
  (`r10` drops the define like `Load`), DCE roots, uses, and lowering
  (emits `Mov` + `FetchAdd` when homes split).
- CLI: fixtures `fetch_add.o` (clang-built double-fetch probes, exits
  5 and 7) with disasm, verify, and run pins.
- `ebpf-isa`: `Insn::AtomicAdd` for `STX` atomic mode (opcodes
  `0xC3`/`0xDB`, plain add only); every other atomic form fails loudly
  with the new `DecodeError::UnsupportedAtomic` instead of misdecoding
  as a plain store. Narrow widths refuse encoding with
  `EncodeError::InvalidAtomicWidth`.
- `ebpf-vm`: execute atomic adds as read-modify-write through the store
  region path (`ExecInsn::AtomicAdd`; `W` keeps the low 32 bits).
- `ebpf-verifier`: `AtomicAdd` transfer mirroring the `Store` region
  discipline (member bounds included) plus load-side initialization of
  the old value; fixtures `atomic_add.bin` (exit 123) with disasm,
  verify, and run pins.
- `ebpf-ssa`: `SsaInsn::AtomicAdd` threaded through construction,
  DCE roots, uses, and lowering (always kept, no definition).
- `ebpf-verifier`: compose subprogram calls inside loops (callee
  invocation cost × caller trips, memoized per entry, fail-closed on
  missing targets); previously rejected loop-call shapes now verify,
  with fixtures `subprog_loop_call.o` (accept, `xdp` exit 100).
- `ebpf-ssa`: optimize linked subprogram programs (`SubCall` IR,
  callee fill with unknown entry parameters, DCE/lower call-target
  seeding, remapped sidecar from `lower`); `optimize` prints
  `subprogram calls at: …`, and `run`/`verify`/`xdp` restage flat
  output via `--call-sites`.
- `ebpf-elf`: capture `.bss` (zero-filled from the header size),
  split writable `.data`/`.bss` from read-only `.rodata`, and normalize
  variable-named data relocations to their section (folding `st_value`
  into the placeholder immediate) before resolution.
- `ebpf-vm`: writable data region at `DATA_BASE` (bounds before
  alignment, in-bounds stores mutate the staged image).
- `ebpf-verifier`: `MutDataPtr` with `writable_data_len` (region-checked
  classification, loads, accepted in-bounds stores, arithmetic, and
  trace rendering).
- CLI: stage and thread writable data through `verify`, `run`, and
  `xdp`; `inspect` marks writable sections; fixtures
  `writable_data.o` (exit 42) and `bss_zero.o` (exit 0) with
  verify/run/optimize pins.
- `ebpf-elf`: parse BTF and resolve CO-RE relocations against target BTF;
  `run`, `verify`, and `xdp` accept `--target-btf` for relocatable programs.
- `ebpf-elf`: link `R_BPF_64_32` pseudo-call relocations against captured
  `.text*` sections and convert direct relative calls to absolute decoded
  targets before decode; `resolve_all_relocs` reports call sites alongside
  the restored relocation list.
- `ebpf-vm`: execute linked subprogram calls with return PCs and private
  512-byte stack frames; `CallDepthExceeded` reports the eight-call limit.
- `ebpf-verifier`: verify linked subprogram entries with fresh stack state,
  return-value propagation, callee-saved register checks, recursion and
  cross-boundary jump diagnostics; reject cross-frame stack pointers and
  conservatively reject calls inside loops.
- `ebpf-isa`: `btf_layout` module with `BtfValueLayout`/`BtfMemberLayout`
  plus variable and struct/union resolution over local `.BTF` types
  (bitfields and old-style map definitions unresolvable by design).
- `ebpf-vm`: `MapDesc.btf_value` with `with_btf_value`/`refines_bounds`
  and typed-map test literals (size agreement enforced at construction).
- `ebpf-elf`: `Btf::map_value_layout` resolving a map name to its staged
  value layout through the section-name convention (`my_map` → `my_val`).
- `ebpf-verifier`: `MapMemberOutOfBounds` with a bounds-phase member
  containment rule (whole-value accesses always pass, maps without a
  staged layout keep value-size bounds).
- CLI: stage local-BTF value layouts onto named `--maps` descriptors in
  `verify`, `run`, and `xdp` (size mismatch with `value_size` is a fatal
  config error); fixtures `btf_typed_map.o` (accept in-member entry,
  reject cross-member entry) with verify/run/mismatch pins.
- Fixtures: add clang-built `subprog_call.o` and `subprog_recursive.o` with
  link, verify/run, recursion, and CLI optimization pins.
- `ebpf-elf`: link function-address relocs (`R_BPF_64_64` on `ld_imm64`
  slots naming `.text`) to decoded entry indices, threading the targets
  as `DecodedProgram.func_entries` for loop-callback shapes.
- `ebpf-verifier`: `bpf_loop` (func 181) transfer with the new
  `InvalidBpfLoop` rejection (nonzero flags, unbounded or over-cap trip
  count, unlinked callback target, non-stack ctx); the callback verifies
  in the caller frame (inherited stack initialization, callee-saved
  `r6`-`r9` check) and the trip count composes into the bound tables.
- `ebpf-vm`: execute `bpf_loop` through a `LoopState` machine on the
  shared frame (per-iteration index/ctx reset, break-on-nonzero with the
  count including the breaker, `-22`/`-7` for flags/over-cap failures);
  `bpf_tail_call` abandons pending loops on the jump.
- CLI: fixture `loop.o` (clang-built accept exit 6, flags-reject exit
  -22) with disasm, verify, and run pins.
- `ebpf-verifier`/`ebpf-vm`: match kernel helper numbers
  (`bpf_get_prandom_u32` 43 → 7, stale 43 stays dead) and add
  `bpf_get_smp_processor_id` (func 8, exact 0); fixture
  `helper_prandom.bin` retargeted, new `helper_smp.bin` with pins.
- `ebpf-verifier`/`ebpf-vm`: `bpf_redirect` (func 23, exact `r0` 4,
  always succeeds); fixture `redirect.o` (exit 4) with disasm, verify,
  run, and xdp pins.
- `ebpf-verifier`/`ebpf-vm`: `bpf_csum_diff` (func 28, buffer checks
  mirroring `load_bytes`); fixture `csum_diff.bin` (exit 5) with
  disasm, verify, and run pins.
- `ebpf-verifier`/`ebpf-vm`: `bpf_l3_csum_replace`/`bpf_l4_csum_replace`
  (funcs 10/11); fixture `csum_replace.bin` with disasm, verify, and
  xdp pins.
- `ebpf-verifier`/`ebpf-vm`: `bpf_xdp_adjust_head` (func 44, resizable
  packet, packet-pointer invalidation, `InvalidXdpAdjust`); fixture
  `adjust_head.bin` with disasm, verify, and xdp pins.

### Changed

- Workspace: raise the Rust toolchain pin and minimum supported Rust version
  from 1.99 to 1.100.1 across local config, CI and README; update SSA folding
  and verifier register walks for Rust 1.100.1 Clippy.
- Workspace: remove unused package metadata and the cfg crate's disassembler
  dependency; describe the DOT gutter without a doc-only crate reference.

### Fixed

- Dependencies: bump `serde_json` to 1.0.157 for RUSTSEC-2026-0649,
  RUSTSEC-2026-0650, and RUSTSEC-2026-0659 (`cargo deny check`
  advisories green).
- `ebpf-ssa`: exclude shuffle destinations from call save temporaries;
  a temp colliding with a later shuffle write destroyed the saved
  value before its restore read it.
- `ebpf-ssa`: track call liveness strictly before the call position;
  the call's own result version no longer triggers a spurious
  save/restore of its not-yet-written home.
- `ebpf-verifier`: scrub caller-saved registers to `Top` (not
  `NotInit`) across subprogram calls; optimized code reuses argument
  homes after calls, and reads there must stay accepted.

## [0.12.0] - 2026-12-12

### Added

- `ebpf-verifier`: iteration-bound enforcement (`bound.rs`, post-convergence).
  Every natural loop (back-edges by dominance) needs a proven trip count:
  single-counter loops with a constant bound/stride infer via first-visit
  snapshots (latch- and header-conditioned shapes, signed and unsigned);
  anything else rejects with the new `UnboundedLoop` error. With
  `VerifyConfig::max_loop_steps` set, proven trips must also fit, else
  the new `LoopBudgetExceeded` error. New `with_loop_steps` constructor
  and CLI `--max-loop-steps` (default 1M, matching the run budget).

- `ebpf-elf`: data-section capture (`.rodata*`/`.data*`, with the section
  name falling back to the section header for unnamed section symbols)
  plus `resolve_data_relocs` (patches `base + addend` across both halves
  of the wide immediate) and the `resolve_all_relocs` dispatcher (map
  vs data by table membership, ambiguous dual-table symbols reject).
  New `UnresolvedDataSymbol` error for names matching no section.
- `ebpf-vm`: read-only data region at `RODATA_BASE` (bounds before
  alignment, stores fault, fully initialized by construction) with
  `install_rodata` staging.
- `ebpf-verifier`: range-tracked `DataPtr` (same arithmetic discipline
  as `PacketPtr`, no guard refinement), `with_data_len` configuration,
  and `DataOutOfBounds` / `NoDataContext` errors with a `data_ptr`
  trace rendering.
- CLI: `verify`/`run`/`xdp` stage linked data and thread its length
  into verification (unresolvable data relocs are fatal); `inspect`
  lists data sections.
- Fixtures: `rodata_lookup.o` (clang `-O2` const-table probe, one
  `R_BPF_64_64` reloc for `.rodata.cst16`), with `verify` (packet
  context), `xdp` exit 30, unresolved-`inspect`, and differential
  verify/run agreement pins.
- Fixtures: `data_lookup.o` (clang `-O0` mutable-table probe, one
  `R_BPF_64_64` reloc for `.data`), with `verify` (packet context),
  `xdp` exit 33, `inspect` section listing, and an `optimize` pin
  proving data addresses link with no `--maps` table.

### Changed

- **BREAKING** `ebpf-verifier`: `loop_unbounded.bin` now rejects with
  `UnboundedLoop` (accepted through v0.11 on widening convergence alone;
  acceptance is now memory-safety plus termination, per the updated
  bounded-loop contract). `loop_over_budget.bin` still verifies by
  default and rejects under the CLI budget with `LoopBudgetExceeded`.

### Fixed

- **BREAKING** `ebpf-verifier`: iteration-bound counter provenance
  (`bound.rs`). The stride must sit on every header-to-latch path (a
  skippable stride never terminates, yet body-scan math counted it —
  an infinite loop verified with 11 trips), and no write outside the
  stride site may sit inside any loop body (a sibling loop mutating
  the counter invalidates the entry snapshot). Both reject as
  `UnboundedLoop`, pinned by `stride_off_path_rejects` and
  `sibling_counter_write_rejects`; loopless writes (preheader init,
  post-loop reuse) stay legal. No committed fixture changes verdict.

## [0.11.0] - 2026-10-10

### Added

- `ebpf-elf`: map-fd relocation resolution. `load_bytes` fills each
  `Relocation`'s symbol name (via the relocation target), raw ELF `r_type`
  (`Some(1)` = `R_BPF_64_64`, `Some(10)` = `R_BPF_64_32`), and addend; the
  new `ElfProgram::resolve_map_relocs` patches `ld_imm_dw` immediates from
  a symbol-name → fd table before decode (misaligned/out-of-range offsets,
  non-`ld_imm_dw` targets, and unknown raw codes reject instead of
  silently linking fd 0).
- `ebpf-vm`: `MapDesc.name` (optional `.maps` symbol name, `#[serde(default)]`
  so old `--maps` JSON keeps parsing) as the link-time key for relocation
  resolution; never consulted at runtime.
- CLI: `verify`/`run`/`xdp` link `.o` relocations against `--maps` names
  before decode (unresolvable relocs are a fatal `linking program ...`
  error); `inspect` lists each relocation
  (`reloc <offset>: <symbol> (r_type <t>, addend <a>)`); `optimize`
  rejects relocated programs without a map table instead of running on
  placeholder immediates.
- Fixtures: `reloc_map_lookup.o` (clang-built XDP prog, one `R_BPF_64_64`
  reloc for `my_map`) plus `maps_named.json`, with `verify` accept, `run`
  exit 1 (empty-map miss → `XDP_DROP`), and unresolved/optimize error pins.
- `ebpf-elf`: `BtfSection` + `btf_sections` (presence-only listing of
  `.BTF`/`.BTF.ext` names and sizes; no type parsing). CLI `inspect`
  prints one `BTF: <name> (<n> bytes)` line per section, or `BTF: none`
  for BTF-less objects and flat `.bin` (never an error).
- Fixtures: `reloc_btf.o` (the reloc probe rebuilt with `clang -target bpf
  -O2 -g`: identical 11-insn program and `my_map` reloc, plus 401 B
  `.BTF` and 112 B `.BTF.ext`), with `inspect` presence/absence pins and
  `verify` accept / `run` exit 1 pins proving debug sections disturb
  nothing.
- `ebpf-verifier`: bounded-loop contract (widening bounds the analysis,
  not the program) stated in `verify.rs` docs and echoed in CLI help.
  New `bounded` test target: accepted loops terminate with stated step
  arithmetic (`loop` in 34 steps, `loop_1000_iters` in 3004),
  `loop_1000_iters` accepts at widening thresholds 0/1/16/32, and the
  `loop_unbounded` / `loop_over_budget` fixture pair pins the accepted-
  but-over-budget gap (`StepsExceeded` at run, a `VmError` rather than
  a `MemError`, so the differential oracle holds).

### Fixed

- `ebpf-ssa`: self-edge phi moves ride edge trampolines so they execute
  after the block's own terminator commits to the edge; previously they
  ran first and clobbered branch sources sharing the phi's home, turning
  a fall-off exit into an infinite loop (found by `ssa_pipeline`
  fuzzing, pinned in `fuzz_crashers_agree` as `self_edge_phi_clobber`).
- `ebpf-ssa`: copy-propagation ignores dead-predecessor phi inputs
  instead of forwarding unreachable placeholders into live positions,
  and lowering materializes anchorless phis as zero; previously orphaned
  versions shared a live home and a store faulted at the wrong address
  (found by `ssa_pipeline` fuzzing, pinned as `undefined_loop_addrs`).

## [0.10.0] - 2026-09-27

### Added

- **v0.10 Part A — Packet/XDP simulator.** `MemoryView` stages an 8-byte
  `xdp_md` context (`data` at `+0`, `data_end` at `+4`, `XDP_MD_BASE`,
  read-only) when a packet is installed; `ebpf-vm::xdp` adds `XdpAction`,
  hand-rolled Ethernet/IPv4 parsers, the `run_xdp` entry point (which sets
  `r1` to the `xdp_md` pointer), and `Vm::install_xdp_packet`.
- Verifier packet bounds: `RegType::XdpMdPtr` (the entry type of `r1`) and
  the range-tracked `RegType::PacketPtr { offset }` (joins keep precision;
  `mov` and `add`/`sub` by a constant preserve it). Context loads yield the
  packet base or an absolute `data_end`; packet loads are bounds-checked
  before alignment against `VerifyConfig::packet_len`; register-to-register
  bound checks (`pkt` vs `data_end`) refine the offset. New
  `VerifyError::PacketOutOfBounds`, and `VerifyError::NoPacketContext` for
  the strict case: `verify` without `--packet` or `--packet-len` rejects
  packet programs rather than guessing a length. The trace renders
  `xdp_md_ptr` and `packet_ptr`.
- CLI: `xdp <program> <packet> [--trace]` verifies then runs, printing
  `xdp: <ACTION> (<code>)`; `--trace` annotates ethertype/protocol loads.
  `verify --packet <file> --packet-len <n>` supplies a packet context (the
  file wins when both are given).
- Fixtures: `xdp_pass`, `xdp_drop`, `xdp_ethertype_pass` (little-endian
  `jeq 8` / `htons` shape), `xdp_unguarded_access`, `xdp_store_rejected`,
  plus raw packets `pkt_ipv4_tcp.pkt` (54 B), `pkt_arp.pkt` (42 B), and
  `pkt_short.pkt` (10 B). The differential oracle covers verify/run
  agreement under a shared packet length.
- **v0.10 Part B — SSA optimizer** (new `ebpf-ssa` crate): Braun-et-al.
  register-SSA construction (`build_ssa`; total entry environment with
  pinned `FramePtr`/`EntryCtx` pseudos), four passes driven to a fixed
  point (`optimize`: constant folding through `AluOp::apply`, copy
  propagation including singleton phi collapsing, mark-sweep DCE, and
  unreachable-block elimination), and lowering back to bytecode (`lower`:
  linear-scan allocation, critical-edge trampolines, slot-space jump
  fixups). Limits are graceful `SsaError` refusals (register pressure,
  phi/call cycles, faulting loads into `r10`), never miscompiles.
- `ebpf-isa`: `AluOp::apply` becomes the single source of ALU semantics
  (shared by the interpreter and the optimizer's folder, so folding is
  correct by construction), and `encode_program`/`EncodeError` add the
  wire serializer with fixture and proptest round-trips.
- CLI: `optimize <program> -o <out.bin>` optimizes one program and writes
  flat bytecode, printing `optimized: <old> -> <new> instructions`.
  Analysis refusals print as `error:` and exit zero.
- Fixtures: `opt_redundant` (6 → 2 instructions), `opt_copy_chain`
  (5 → 2), `opt_dead_code` (3 → 2), and `opt_branch_preserved`
  (shape-preserving).
- Equivalence oracle (`ebpf-ssa/tests/equivalence.rs`): the optimized
  program must run identically (exit codes exact; faults equal modulo PC
  renumbering) across every fixture — including verifier-rejected ones —
  plus 128 random programs. libFuzzer-found divergences are pinned inline
  (`fuzz_crashers_agree`).
- Fuzz: new `ssa_pipeline` target (decode → CFG → build/optimize/lower →
  re-encode, then assert run-equivalence against the interpreter);
  `verify_pipeline` alternates packet context by input parity (an even
  first byte selects a 64-byte packet), so half the corpus exercises the
  XDP entry transfers and half the strict no-context rejection.
- Benches: `ssa/wide_250/build`, `ssa/xdp_ethertype/build`,
  `ssa/xdp_ethertype/opt`, `ssa/wide_250/lower`, plus
  `verify/xdp_ethertype` and `vm/xdp_ethertype` for the packet path.
  `bench-release` now measures 10 s per benchmark (a 3 s window could not
  complete 200 `wide_500/trace` samples).
- `MapError::FdTooLarge { fd, max }`: file descriptors above `MAX_MAP_FD`
  (1024) are rejected before any table allocation, with unit,
  verifier-integration, and CLI error-path pins.
- Profiling harness: `[profile.profiling]` (`debug` + `strip = false`, so
  samply sees symbols), `examples/profile_{vm,verify,ssa}.rs` drivers
  mirroring the bench shapes, and `just profile` / `profile-counters` /
  `cache-profile` recipes. Layout changes now need a profile attributing
  ≥ 20 % to the candidate (see the README bench note).

### Changed

- **BREAKING** `ProgType::from_section_name` stays the lossless `Option`
  lookup, and parsing moves to `FromStr` with a new `ProgTypeError::NotAProgram`
  for non-program sections; the lossy infallible `From<&str>` (which silently
  mapped non-programs to `Unknown`) is removed.
- `VerifyError` and `ElfError` implement `PartialEq` (`ElfError::Io` compares
  the path plus the I/O error kind, `Parse` compares the rendered message),
  so tests pin exact diagnostics with `assert_eq!` instead of `matches!`.
- `Range` implements `Sub` (sound interval subtraction, overflow to `Top`),
  and the packet-pointer transfer uses it directly instead of negating the
  shift amount first.
- `SsaValue::checked_index` centralizes the `u32` id → bounds-checked `usize`
  conversion every home/def lookup repeated; `AsRef<[u8]> for PacketBuffer`
  lets the buffer flow into slice APIs.
- Hot-path vectors pre-size (`rpo_nodes`, call sites, copy-prop rewrites,
  `format_stack`) instead of growing from empty.
- Workspace-wide documentation pass to stdlib quality (see `AGENTS.md`
  §4b): every crate's public items state their contract, `# Errors` /
  `# Panics` / `# Examples` where they apply, version tags and bug history
  removed from docs, and each pinned contract (`tests/golden.rs`,
  `trace_snapshot.rs`, `tests/cli.rs`, `fuzz_crashers_agree`) named where
  it lives.
- `SsaError::OutOfRegisters` display text now reads "spilling is not
  implemented" (was a version-tagged phrase in user-visible output).
- `ebpf-cfg`: `slot_maps` is computed once per `build_cfg` (a new private
  `jump_targets` table is shared by leader discovery and edge wiring, so
  each jump resolves exactly once).
- Verifier worklist is block-indexed: `states`, `states_gen`,
  `processed_gen`, and `block_iterations` are sized by block count instead
  of instruction count and keyed by `NodeIndex`; the queue carries nodes
  with an already-queued flag, removing duplicate push/pop churn.
- `MapStore::LruArray` shares key bytes by `Rc<[u8]>` across `data`,
  `stamps`, and `stamp_of`: one allocation per live key instead of three.
- `MemoryView::load_bytes`: bulk key/value read (classify once, whole-range
  bounds check, single copy) with a byte-wise fallback so diagnostics name
  the exact faulting byte; `read_guest_bytes` delegates to it.

### Performance

- `ebpf-ssa`: liveness facts are computed once per `lower` in a shared
  `Liveness` bundle (`uses`, `starts`, `ranges`, `calls`) instead of being
  rebuilt inside `allocate`, `live_ranges`, and `Lower::new`.
  `SsaProgram::reg_uses` and `start_uses` ran three times per `lower` and
  `live_ranges` twice, each over every live block; the pipeline now runs
  each exactly once. Measured on the `profile_ssa` driver: instructions
  −12.8 %, branches −11.5 %, L1-dcache loads −11.2 %. Lowered bytecode is
  byte-identical across every fixture, and the equivalence oracle and
  `fuzz_crashers_agree` are unchanged.
- `ebpf-ssa`: `alloc::allocate` fuses four whole-array walks over
  `prog.insns` (faulting-`Load` destinations, bad-width `End` results,
  call-argument preferences, pinned pseudos) into a single streaming pass,
  and the standalone `pinned_homes` helper is removed.
- `ebpf-ssa`: `opt::dead_code_eliminate` returns early when the mark phase
  leaves nothing to remove, instead of cloning every surviving instruction
  and rewriting every block range for a round that changes nothing. The
  terminating round was doing that full rebuild for no effect, so the pass
  now costs half its former work at the fixpoint. `uses_of`, which the mark
  worklist called once per rooted instruction per round, becomes
  `for_each_use` with a callback and no per-visit `Vec`. Measured on the
  `profile_ssa` driver: instructions −24.5 %, branches −21.6 %, L1-dcache
  loads −22.0 % (on top of the liveness change, −34.2 % instructions
  cumulatively from the prior release). Lowered bytecode stays
  byte-identical across every fixture.
- `ebpf-ssa`: `optimize` builds a dense `ConstTable` (value id → known
  constant) once and threads it through `constant_fold`, replacing the
  per-query `const_value` double-indirection (`def_of` plus match) with
  one indexed read. Only folding creates `Const` ops and ids are never
  reassigned, so entries only go from `None` to `Some` and no per-round
  rebuild is needed. Measured: instructions −2.4 %, branches −2.4 %
  (L1-dcache loads +2.0 % from the table itself — L1-resident touches,
  negligible in stall terms against 1.57 B saved instruction-cycles).
  Folding results are identical across every fixture.
- `ebpf-ssa`: `lower` caches per-block successors and terminator
  positions in a shared `BlockMeta` instead of re-scanning each block
  for its terminator and allocating a fresh successor `Vec` on every
  query (four queries per program before). Measured on the
  `profile_ssa` driver: instructions −1.3 %, branches −0.6 %,
  L1-dcache loads −3.3 %. Lowered bytecode is byte-identical across
  every fixture.

## [0.9.0] - 2026-09-25

### Added

- `Display` impls for ISA types (`Width`, `MemSize`, `AluOp`, `JumpOp`,
  `Endian`), CFG types (`Pc`, `Slot`), and verifier types (`Range`,
  `RegType`). `Insn::Display` simplified to use these traits directly.
- `verify_traced(insns, cfg, config)`, a dedicated trace entry point (see
  `Changed`): verdict-only paths allocate nothing per PC.

### Changed

- **BREAKING** `ebpf_verifier::verify` / `verify_with_config` no longer take
  a `disasm: &str`: the trace's disassembly is rendered and split once
  inside the verifier from the same instruction stream it checks
  (callers can no longer feed a mismatched string; verdict-only runs
  build none). Workspace callers, benches, fuzz, and doctests updated.
- **BREAKING** `VerifyConfig` slims to semantics only
  (`widening_threshold`, `maps`): the `collect_trace` flag is gone —
  trace collection is an entry-point choice. New `verify_traced(insns,
  cfg, config)` builds the per-PC trace; `verify_with_config` (and
  default-config `verify`) are verdict-only with an empty trace. CLI
  `--trace` behavior and the JSON schema are unchanged.
- VM helper dispatch: `HelperRegistry` keeps built-in ids `0..=3` in
  dense slots (direct index — no hashing on the dispatch path); ids
  `>= 4` still hash. `empty`/`with_map_helpers`/`insert` semantics are
  unchanged, including overriding a built-in id.
- `MapStore::LruArray` recency index: a `BTreeMap<u64, Vec<u8>>` stamp
  order plus a `HashMap` reverse index replace the `VecDeque`, turning
  the O(n)-per-hit `touch`/`touch_remove` scans into O(log n) and
  keeping eviction O(log n).
- Verifier worklist propagation extracted into `refine_edge` /
  `merge_successor`; the final successor edge **moves** the block-exit
  state instead of cloning it (a single-successor visit propagates with
  zero state clones — one fewer full-state copy per visit).

### Performance

- CFG build: `find_leaders` uses `Vec` + `sort_unstable` instead of
  `BTreeSet` (~6× faster leader discovery); `slot_maps` computed once
  per `build_cfg` instead of twice. **cfg/4096: −63%**.
- Verifier state: `stack_init` is a `[u64; 8]` bitset (was `[bool; 512]`);
  dead `stack: [StackSlot; 64]` field removed (never read back by the
  verifier). Per-edge clone drops from ~2.9 KB to ~0.5 KB.
  **verify/arith: −30%, verify/loop_1000: −81%, verify/map_guarded: −57%**.
- `MemoryView::load`/`store`: deduped redundant stack fast-path through
  `classify`; `check_alignment` uses bit-mask instead of `rem_euclid`.
  **memory/store_load: −5.5%**.
- `HelperRegistry`: high ids (`>= 4`) use a sorted `Vec` with binary
  search instead of `HashMap` (SipHash eliminated for the 3 custom
  helpers). Hot-path ids `0..=3` unchanged (dense array).
- `MapStore::LruArray::lookup`: single `data.get()` instead of
  `contains_key` + `get` (one hash computation instead of two).
- Bench methodology tightened: README baselines now use `--measurement-time
  3 --sample-size 200 --warm-up-time 1` (was 1s/10/0.1s); CI widths
  dropped from ±10–15% to ±0.5–2%.
- Verifier worklist: RPO initial seeding (precomputed in `Cfg`), FIFO
  propagation via `VecDeque`; `states_gen`/`processed_gen` narrowed to
  `u32`. **verify/arith/verdict: ~175 ns** (stable).
- `Range::Shr`: precise interval for constant shifts (was unconditionally
  `Top`). `Range::widen` made `const`; returns `Top` when both bounds
  hit extremes.
- `decode_one`: three equality compares replaced by single `match`.
- `read_guest_bytes`: aligned 8-byte `Dw` fast path for 8-byte keys.
- `DiGraph::with_capacity` pre-allocates in `build_cfg`.

## [0.8.0] - 2026-09-24

### Added

- Verifier nullable map pointers: `bpf_map_lookup_elem` returns
  `RegType::MaybeMapPtr { fd }`, and an immediate `== 0` / `!= 0` check
  refines it to a scalar zero or the new proven `RegType::MapPtr { fd }` on
  each edge. Dereferencing without a null check rejects with
  `VerifyError::NullMapPtrAccess`. Joins weaken correctly (proven plus
  nullable stays nullable); the trace distinguishes `maybe_map_ptr` from
  `map_ptr`.
- Verifier map-value bounds: loads and stores through a proven `MapPtr`
  are checked against the descriptor's `value_size` (checked conversion and
  addition — no `as` casts), bounds before alignment to mirror the VM, with
  the new `VerifyError::MapValueOutOfBounds`.
- Fixtures: `map_guarded_value_access.bin` (accepted, exit 4660),
  `map_lookup_null_load.bin`, `map_value_oob.bin`, and
  `map_value_misaligned.bin`, each with verifier/VM agreement pinned (a
  rejection faults with the matching `MemError`).
- Tests: nullable join/refinement/merge coverage, `refine_reg` truth-table
  unit tests (zero-comparison edges, untouched comparisons, proven-pointer
  preservation, scalar interval meet), a bounds-before-alignment ordering
  pin, `jne`-guard acceptance, nullable-merge rejection, negative-offset
  rejection, a guarded trace snapshot, and CLI accept/reject/run pins for
  the new fixtures.

### Changed

- **BREAKING** `MapDesc.initial` is now `BTreeMap<Vec<u8>, Vec<u8>>` — raw
  bytes in the domain type, with the hex↔bytes codec at the serde boundary
  only (`hex_map`, validating `from_hex` at parse time). The `--maps` JSON
  shape is unchanged (hex strings in listed byte order).
- **BREAKING** `ebpf_verifier::verify` / `verify_with_config` no longer take
  a `disasm: &str`: the trace's disassembly is rendered and split once
  inside the verifier from the same instruction stream it checks, so
  callers can no longer feed a mismatched string. Workspace callers, benches,
  fuzz, and doctests were updated.
- **BREAKING** `VerifyConfig` carries semantics only (`widening_threshold`,
  `maps`); the `collect_trace` flag is gone — trace collection is an
  entry-point choice. New `verify_traced` builds the per-PC trace, while
  `verify_with_config` and default-config `verify` are verdict-only with an
  empty trace. CLI `--trace` behaviour and the JSON schema are unchanged.
- VM helper dispatch: `HelperRegistry` keeps built-in ids `0..=3` in dense
  slots (direct index — no hashing on the dispatch path); ids `>= 4` still
  hash. `empty` / `with_map_helpers` / `insert` semantics are unchanged,
  including overriding a built-in id.

## [0.7.0] - 2026-09-23

### Added

- Map simulator (`ebpf-vm::maps`): `MapType` (Hash/Array/LruArray),
  `MapDesc` (fd, sizes, capacity, hex `initial` values), `MapStore`
  (CRUD with `BPF_ANY`/`NOEXIST`/`EXIST` flags, LRU eviction),
  `MapError`, and fd-indexed `build_stores`. The VM gains `maps` storage,
  `new_with_maps`, and `bpf_map_lookup_elem` / `bpf_map_update_elem` /
  `bpf_map_delete_elem` implementations following the kernel `r0`
  conventions (pointer-or-NULL, 0-or-`-1`). A lookup hit copies the value
  into a new `MapScratch` memory region (`MAP_SCRATCH_BASE`, always
  readable, alignment-checked).
- Verifier map support: `RegType::MapPtr { fd }` (join keeps same-fd, else
  `Top`), a `VerifierState::maps` table, `VerifyConfig.maps` with
  `with_maps`, the `MapLookup`/`MapUpdate`/`MapDelete` helper signatures,
  and `VerifyError::BadMapFd`. Loads through `MapPtr` yield `Top`, stores
  are accepted, and both enforce alignment.
- CLI: `verify` and `run` accept `--maps <file>` (JSON descriptors).
- Fixtures: `map_hash_lookup.bin`, `map_array_update.bin`,
  `map_bad_fd.bin`, `endian.bin`, `helper_printk.bin`, plus the
  `maps_example.json` demo.
- CLI integration suite (`cli.rs`, 17 tests across every subcommand);
  decode proptests (wire roundtrip, never-panics, slot stability); `Range`
  op unit tests; `refine` complement coverage; map-helper VM conventions
  (9 `maps` unit tests: hit/miss/bad-fd/delete codes); scratch/packet
  memory tests; ELF error paths; trace snapshots (`mov_exit`, `diamond`,
  `stack`); verifier fixture tests (no-maps rejection, uninit-key,
  fuzzy-fd, computed-ptr); map differential oracle. Coverage 82% → 90%
  lines.
- `ebpf-vm`: fixture lists refreshed to all 21 programs
  (`all_fixtures_trap_free`) with exit codes pinned for 9 fixtures.
- Golden snapshots: disassembly for `loop`/`stack`/`endian` (new mnemonic
  coverage), CFG DOT for `loop` (back-edge rendering), and trace snapshots
  for `loop` (widened intervals) and `map_hash_lookup` (`MapPtr`).
- Fuzzing: `verify_pipeline` installs test maps (fd 1/2) so random
  `call 1/2/3` bytes exercise transfer paths instead of always hitting
  `BadMapFd`; CLI `--maps` error paths (missing file, malformed JSON) are
  pinned by integration tests.
- CI: fuzz triggers on `ebpf-vm` changes too (map/memory feed the pipeline
  target); the fuzz workflow shares CI's cancel-in-progress concurrency;
  dependabot covers the independent `fuzz/Cargo.lock`.
- Benches: `decode/mixed_512_slots` (cross-class dispatch) and a verifier
  `wide_500` scaling case (linear: ~7.8 ns/insn verdict).

### Changed

- Verifier soundness: map helpers validate their key/value pointers
  (stack-pointer base plus a fully initialized range, mirroring `Load`);
  uninitialized or non-stack key memory rejects instead of faulting in the
  VM.
- Verifier precision: `mov`/`add`/`sub` preserve 64-bit stack-pointer
  arithmetic (`r2 = r10 - 8` stays `StackPtr`), so computed stack pointers
  verify instead of degrading to `Top`.
- Test hygiene: shared `tests/common/{fixtures,maps}` helpers replace three
  copy-pasted loaders and descriptor builders across the verifier
  integration targets; `endian.bin` joins the differential oracle.
- Rust idioms: `TryFrom<u64> for UpdateFlags`, `first_chunk::<4>` in
  `array_index`, an `Option`-returning `map_fd` (no `i64::MIN` sentinel), a
  `Reg`-typed `check_map_ptr`, and `Vm::new_with_stores` so a `--maps` file
  validates once per run instead of per program.
- Benches: a new `verify` bench (arith/loop/map × trace/verdict) joins
  `bench-quick` and CI, which now cover all four benches.

### Removed

- Dead `Range::{is_exact, is_bottom, is_top}`; `format_stack` now takes
  only the init bitmap (value rendering was dead — stores always write
  `Top`).
- Dead `ElfProgram::slot_count` (unused since v0.1); the redundant
  `ebpf-vm` dev-dependency on `ebpf-verifier` (already a regular
  dependency); the empty `ebpf-vm` `tests/` scaffold (coverage lives in
  unit tests).

### Fixed

- `Relocation.kind` docs corrected: it is the `object`-crate discriminant,
  not the raw ELF `r_type` code.

### Performance

- Verifier: the fd table is now `Rc`-shared instead of deep-cloned per
  worklist visit (maps overhead on `loop_1000_iters` 44 µs → ~1 µs,
  within noise of no-maps).
- `MapStore::LruArray::lookup`: a single `data.get()` replaces
  `contains_key` + `get` (one hash computation instead of two).
- Memory bench isolates setup via `iter_batched` (the old ~500 ps was a
  constant-folding artifact; the honest number is ~45 ns); the verify
  bench shares `test_maps` via a path include instead of a fourth copy.

## [0.6.0] - 2026-09-22

### Added

- `ebpf-verifier`: threshold widening for loops (`Range::widen`,
  `VerifierState::widen`, `VerifyConfig { widening_threshold }`,
  `verify_with_config`). Blocks re-joined past the threshold switch
  from `join` to `widen`, forcing convergence; `loop.bin` and the new
  `loop_1000_iters.bin` now verify.
- `ebpf-verifier`: typed helpers via `HelperSignature` trait +
  `HelperSignatureRegistry::built_in` (3 helpers: `bpf_get_prandom_u32`
  → `[0, i32::MAX]`, `bpf_ktime_get_ns` → `[0, i64::MAX]`,
  `bpf_trace_printk` → `Top`). Unknown helpers still reject with
  `UnknownHelper`. New fixtures `helper_prandom.bin`, `helper_ktime.bin`.
- CLI: `ebpf-lab verify --max-iterations N` (default 16).
- Fuzzing: new `verify_pipeline` target (decode → CFG → verify must never
  panic or hang; verdict-only, 256-insn cap); corpus re-staged to all 16
  fixtures for both targets; `fuzz/build.rs` syncs both corpus dirs;
  CI triggers on isa/cfg/disasm/verifier paths and runs both targets.

### Changed

- Rust idioms: `From<Reg> for usize` (non-`const` twin of `Reg::index`),
  `From<[u8; 8]>` / `From<RawInsn>` roundtrip (non-`const` twins of
  `from_bytes`/`to_bytes`), `From<&str> for ProgType` (via
  `from_section_name`, fallback `Unknown`), `From<Vec<u8>>` /
  `From<&[u8]> for PacketBuffer`; `StackSlot` is now a `RegType` alias
  (the `.ty` indirection is gone); `describe_action` uses `Display` for
  `Reg`/`Operand` instead of manual `r{}` formatting.
- `ebpf-verifier`: `RegSummary.ty` is `&'static str` instead of `String`
  (identical JSON; ~55 fewer allocations per traced PC), which also lets
  `format_reg` become `const fn`.
- `ebpf-verifier`: `check_and_transfer` no longer rewrites `r10` per
  instruction — writes to `r10` keep the frame pointer. No behaviour
  change (`no_trace_verdict_matches` pins verdict parity).
- `ebpf-isa`: the decoder drops the redundant length check before
  `first_chunk` (a single fallible slice access per slot).

### Removed

- `VerifyError::UnsupportedLoop`: loops are now accepted via widening.

### Performance

- `ebpf-verifier`: a private `collect_trace` flag skips per-PC string
  allocation when the CLI runs without `--trace`; generation counters
  replace `processed` state clones; a `visited` bitvec replaces
  `HashSet`; `disasm` is split once instead of `lines().nth(pc)` per PC;
  `jump_info` is computed once per block; in-place `join_assign` /
  `widen_assign` replace allocate-then-compare merges; a `Vec` LIFO stack
  replaces `VecDeque`; `HelperSignatureRegistry` is zero-sized (`match`
  over `&'static`, no `HashMap`/`Box`).
- `ebpf-vm`: stack fast path in `MemoryView::load`/`store` (single range
  test before `classify`); `dispatch_helper` marked `#[cold]` with the
  error value built lazily via `map_or_else`. Benches flat within noise
  (`straight_1000_adds` ~3.0 µs, `loop_1000_iters` ~6.9 µs).

## [0.5.0] - 2026-09-20

### Added

- `ebpf-verifier`: interval-lattice verifier (lattice over `std::ops`
  traits, DAG-only worklist with fixed-point reprocessing, branch
  refinement with complement normalization, JSON trace output). Accepts
  all valid fixtures; rejects uninit reads, bad jumps, illegal opcodes,
  misaligned access, and uninitialized `r0` at exit.
- Differential oracle (`accept_implies_vm_safe`): every accepted program,
  fixture or property-generated, runs in the VM without a memory fault.
- Lattice laws (`proptest`, 256 cases each): `join`/`meet` commutativity
  and idempotence, Top/Bottom absorption, meet-Bottom implies
  disjoint-or-Bottom, and `Add` soundness over interval corners.
- CLI: `ebpf-lab verify [--trace]` (verdict or per-PC JSON trace).

### Changed

- `object` dependency slimmed to `read` + `std` (no `compression`): drops
  `flate2`/`ruzstd` from the tree (−65 entries) and unbreaks the MSRV
  minimal-versions job (minimal `flate2` pulled the uncompilable `gcc
  0.3.3` fossil). Compressed sections were already skipped gracefully, so
  behaviour is unchanged.
- `lazy_static >= 1.4` floor on `ebpf-lab-cli` (with a rationale comment):
  `sharded-slab 0.1.4` uses `__lazy_static_internal` (needs >= 1.1) but
  allows 1.0.0, which minimal resolution picks and fails to compile.

### Performance

- Interpreter throughput: `#[inline]` on `step()` fuses the dispatch match
  into the `run()` loop (~−20% straight-line, ~−35% loop-heavy, criterion,
  vs v0.4 baselines); `#[inline]` on both `endian_swap` halves; the
  duplicate `STACK_BYTES` conversion in the verifier's `byte_range` is
  removed. No behaviour change.

## [0.4.0] - 2026-09-19

### Added

- `ebpf-vm`: memory model — a per-byte initialization bitmap on the stack
  (`UninitializedRead` on never-written bytes), a `MemRegion` classifier
  (stack / packet / unknown), a read-only `PacketBuffer` at `PACKET_BASE`
  (`NoPacket` when unset), natural-alignment enforcement with a
  `set_align_checks` toggle (`Misaligned`), and `StackOverflow` distinct
  from `OutOfBounds`. Init tracking is a `[u64; 8]` bitset. Bounds are
  checked before alignment, so a straddling access reports the range
  fault. All access still flows through the single `MemoryView::load` /
  `store` chokepoint; `Vm::step` call sites are unchanged.
- `ebpf-vm`: pre-resolved `exec::ExecInsn` execution form — Reg/Imm
  operands split into separate variants, jumps carry absolute targets
  resolved once at load, and `End` widths are validated at load. `step()`
  runs the exec stream (total ALU/jump helpers, no `Operand` dispatch, no
  `Result` branch, no jump math); statically-invalid instructions lower to
  `Trap`, firing the identical `VmError`. `Vm::new` signature, `run()`,
  traces, and CLI output are unchanged.
- `ebpf-elf`: `SectionKind::{Program, Maps, Btf, Ignored}` classifier;
  `ProgType::from_section_name` delegates to it, so skipped sections are
  named instead of erased to `None`.
- `ebpf-cfg`: `Pc` (decoded index) and `Slot` (8-byte slot) newtypes;
  `BasicBlock` ranges and `find_leaders` use `Pc`, index maps are private
  behind `block_at`/`slot_at`, so decoded-vs-slot confusion is a type
  error.
- `ebpf-vm`: `Regs` newtype indexed only by `Reg` (`Index`/`IndexMut`,
  `iter`, `IntoIterator`); `Reg::FRAME_PTR` and `is_frame_ptr()` replace
  the `u8` constant and its casts; `Vm::run` returns `RunOutcome =
  Result<i64, VmError>`, so the CLI's `unreachable!` is gone.
- `ebpf-isa`: `Insn::Alu`/`Insn::Jump` carry `Width::{B32,B64}` instead of
  an `is64: bool` flag; `AluOp::End` carries `Endian::{Le,Be}` instead of
  `to_be: bool`, so call sites read `Width::B64`/`Endian::Be` rather than
  bare bools.
- `ebpf-elf`/`ebpf-cfg`/`ebpf-isa`/`ebpf-vm`: error enums (`DecodeError`,
  `ElfError`, `CfgError`, `VmError`, `MemError`) are now
  `#[non_exhaustive]` for forward extension.
- Tooling: `justfile` (`verify`, `verify-all`, `bench-quick`, `fuzz-smoke`,
  `cov`, `size`) plus `.cargo/config.toml` aliases; `clippy.toml` pins the
  current thresholds explicitly.
- Fuzzing: a `fuzz/` harness for `decode_program` (nightly + cargo-fuzz,
  fixture seeds, weekly CI run); 60 s smoke: 22M execs, 0 crashes.
- Property tests: `proptest` memory invariants in `ebpf-vm` (roundtrip,
  init-bitmap soundness, region faults).
- Observability: `#[tracing::instrument]` on `decode_program`, `build_cfg`,
  `Vm::run`, and CLI `load_programs` (byte slices skipped).
- CLI: `DecodedProgram` composes `ElfProgram` metadata instead of
  duplicating its fields; `run` moves `insns` into the VM (no `Vec` clone);
  the four `path` args flatten from one shared `ProgramInput`.

### Changed

- `ebpf-vm` memory: the init bitmap is now a `[u64; 8]` bitset (576 B vs a
  1024 B struct).
- Release profile: thin LTO, `codegen-units = 1`, and `strip` — the binary
  drops 2.4M → 1.5M (−35%); a new `[profile.bench]` (release + line
  tables).
- Workspace hygiene: `insta` moved to workspace deps with a version-policy
  comment; `repository`/`homepage` inherited by all crates, with per-crate
  docs URLs on libs.
- Benches: `black_box`-hardened memory bench (it was folding to 232 ps) and
  `iter_batched` setup separation for the VM benches.
- CI: nextest plus explicit doctests, an llvm-cov baseline job, bench
  compile + smoke, an MSRV minimal-versions attempt, and a fuzz build.

### Performance

- `Insn` is now `Copy` (16 bytes, size-guarded by test) so `Vm::step` copies
  instead of cloning; `alu_apply`/`jump_taken` split into 64/32-bit halves
  behind thin dispatchers; `StackMemory::index` const-folds to a single
  range test and `load` copies per width with one bounds check. Measured:
  VM +36–49%, decode +~6%, CFG +5–15% (criterion, vs v0.3 baselines).
- `ebpf-vm` memory hot path: `#[inline]` audit (memory ops −45% time).
- `ebpf-vm`: the `ExecInsn` slice is neutral within machine noise — loop
  bench +19% (jump-heavy), straight-line flat (the harness clones two vecs
  per iteration, a measurement artifact rather than steady state).

## [0.3.0] - 2026-09-18

### Added

- `ebpf-vm`: concrete interpreter (`Vm`, `step`/`run`, `HelperRegistry`,
  `memory::MemoryView` stack stub). Kernel-faithful ALU (zero-extension,
  shift masking, div-by-zero yields zero), full jump semantics including
  32-bit `JMP32`, `BPF_END` byte swaps, and the `r10` frame pointer.
- CLI: `ebpf-lab run [--trace]` (exit code or per-step reg-diff trace).
- Fixtures `loop.bin` and `stack.bin`; 13 VM unit tests + 2 memory tests.
- Criterion benches `decode`, `cfg`, `vm` (baselines: decode ~1.1 GiB/s,
  CFG ~35–50 Melem/s, VM ~180 Melem/s; observation mode, no gates yet).

### Changed

- `Insn::Jump` carries `is64` to distinguish `JMP` from `JMP32` semantics.

### Fixed

- `JumpOp` nibbles `0xa`–`0xd` now decode to `Lt`/`Le`/`Slt`/`Sle` (they
  were shifted by a phantom `And` variant); `0xe`–`0xf` are correctly
  rejected.
- `BPF_END` (`0xdc`) no longer mis-decodes as register-source; the
  direction rides in `AluOp::End { to_be }`.

## [0.2.0] - 2026-09-18

### Added

- `ebpf-cfg`: `find_leaders`, `build_cfg` (`BasicBlock`, `EdgeKind`,
  `Cfg` over `petgraph` 0.8), `to_dot`, `has_back_edge`. Jump targets
  resolve in slot space so `ld_imm_dw` wide loads are accounted for;
  out-of-bounds and mid-wide jumps are `CfgError`, not panics.
- CLI: `ebpf-lab cfg [--dot]` (block listing or Graphviz DOT).
- `ebpf-disasm`: `disassemble_from` for program-global PCs in block listings.

### Changed

- `ebpf-disasm`: `format_insn` removed; `ebpf_isa::Insn` now implements
  `Display` with identical output (all golden snapshots byte-identical).
- `ebpf-isa`: `decode_program`/`decode_one` are panic-free (fallible
  slicing via `first_chunk`, no `expect` in library code).
- CLI: the load→decode prologue is deduplicated behind `load_decoded()`.

### Performance

- `ebpf-cfg`: block ranges are computed once (O(n) instead of O(blocks²)
  leader rescans); DOT rendering streams per line with no intermediate
  allocations.

## [0.1.0] - 2026-09-17

### Added

- Workspace scaffold (`ebpf-isa`, `ebpf-elf`, `ebpf-disasm`, `ebpf-lab-cli`)
  with shared `[workspace.lints]` (clippy pedantic/nursery, `unsafe_code
  = "forbid"`), `rust-toolchain.toml`, `rustfmt.toml`.
- `ebpf-isa`: `RawInsn`, `Reg`, `Insn` enum, `decode_program` (incl. 16-byte
  `ld_imm_dw`, `call`/`exit`, ALU/JMP/LDX/ST/STX).
- `ebpf-elf`: `ProgType::from_section_name`, `load_object` via `object`
  0.40, `load_raw_bytes` for flat `.bin` fixtures.
- `ebpf-disasm`: `format_insn` + `disassemble` with PC gutter.
- CLI: `ebpf-lab inspect|disasm` (clap derive, tracing, anyhow).
- Fixtures (`mov_exit`, `arith`, `branch`, `ldimm`) + insta golden tests.

[0.1.0]: https://github.com/kraytos17/ebpf-lab/releases/tag/v0.1.0
[0.2.0]: https://github.com/kraytos17/ebpf-lab/releases/tag/v0.2.0
[0.3.0]: https://github.com/kraytos17/ebpf-lab/releases/tag/v0.3.0
[0.4.0]: https://github.com/kraytos17/ebpf-lab/releases/tag/v0.4.0
[0.5.0]: https://github.com/kraytos17/ebpf-lab/releases/tag/v0.5.0
[0.6.0]: https://github.com/kraytos17/ebpf-lab/releases/tag/v0.6.0
[0.7.0]: https://github.com/kraytos17/ebpf-lab/releases/tag/v0.7.0
[0.8.0]: https://github.com/kraytos17/ebpf-lab/releases/tag/v0.8.0
[0.9.0]: https://github.com/kraytos17/ebpf-lab/releases/tag/v0.9.0
[0.10.0]: https://github.com/kraytos17/ebpf-lab/releases/tag/v0.10.0
[0.11.0]: https://github.com/kraytos17/ebpf-lab/releases/tag/v0.11.0
[0.12.0]: https://github.com/kraytos17/ebpf-lab/releases/tag/v0.12.0
[0.13.0]: https://github.com/kraytos17/ebpf-lab/releases/tag/v0.13.0
[1.0.0]: https://github.com/kraytos17/ebpf-lab/releases/tag/v1.0.0
