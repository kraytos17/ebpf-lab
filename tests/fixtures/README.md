# Test fixtures

Hand-assembled eBPF programs (flat `.bin`: raw little-endian 8-byte words,
no ELF wrapper), plus seventeen clang-built objects (`.o`, see below). Total ~9 KB
of programs.

They load at compile time via `include_bytes!`, so they must exist before
`cargo test` runs — another reason they live in git rather than behind a
generation step. The fuzz seed corpus (`fuzz/corpus/`, gitignored) is
staged *from* these files by `fuzz/build.rs`; fixtures are its upstream
(`*.bin` only — the `.o` files are excluded, they need the ELF loader rather than
the raw decoder).

## The sixty-five programs

| File | Slots | Program | Exit | Exercises |
|---|---|---|---|---|
| `mov_exit.bin` | 2 | `mov r0, 1; exit` | 1 | Minimal decode→run path |
| `arith.bin` | 6 | `mov r1, 10; mov r2, 20; mov r3, r1; add r3, r2; mov r0, r3; exit` | 30 | ALU64 reg ops, `mov` chains |
| `branch.bin` | 5 | `mov r1, 10; mov r0, 1; jeq r1, 10, +1; mov r0, 2; exit` | 1 (taken) | Conditional jump, taken edge; CFG splits into 3 blocks |
| `branch_untaken.bin` | 5 | `mov r1, 9; mov r0, 1; jeq r1, 10, +1; mov r0, 2; exit` | 2 (fallthrough) | Same shape, false edge |
| `diamond.bin` | 6 | `mov r1, 5; jeq r1, 10, +2; mov r0, 1; ja +1; mov r0, 2; exit` | 1 (merge) | If/else rejoin; both paths merge at the exit block (v0.6 join tests) |
| `ldimm.bin` | 3 slots (2 insns) | `r2 = 0x5566778811223344; exit` | 0 | Wide `ld_imm_dw` (occupies slots 0–1, hence PC 0 → 2) |
| `loop.bin` | 6 | `r0 = 0; r1 = 0; add r0, 1; add r1, 1; jlt r1, 10, -3; exit` | 10 | Bounded loop; verifier converges via widening (v0.6) |
| `loop_1000_iters.bin` | 6 | `r0 = 0; r1 = 0; add r0, 1; add r1, 1; jlt r1, 1000, -3; exit` | 1000 | Long loop; widening fires after threshold (v0.6) |
| `loop_unbounded.bin` | 1 | `ja -1` (self-loop, no exit) | ❌ `UnboundedLoop` (accepted ≤ v0.11; VM: `StepsExceeded`) | Exitless loops reject: widening converges but no trip count infers |
| `loop_over_budget.bin` | 6 | Same counter shape with bound 10M | 10M trips verify by default; ❌ `LoopBudgetExceeded` under the CLI budget | Proven trip (10_000_001) exceeds 1M steps: safe but not runnable there |
| `helper_prandom.bin` | 4 | `call 43; stxdw [r10-8], r0; ldxdw r0, [r10-8]; exit` | nondet | Typed helper `bpf_get_prandom_u32` + stack roundtrip (v0.6) |
| `helper_ktime.bin` | 2 | `call 5; exit` | nondet | Typed helper `bpf_ktime_get_ns` (v0.6) |
| `helper_printk.bin` | 3 | `call 6; mov r0, 0; exit` | 0 | `bpf_trace_printk` returns `Top`, exit pinned (v0.7) |
| `identity_pid_tgid.bin` | 7 | `call 14; r2 = r0; r0 = (u32)r2; r3 = r2; r3 >>= 32; r0 += r3; exit` | 4104 | Packed process identity halves: TGID `0x1001` (high 32) + PID `7` (low 32), exercising `bpf_get_current_pid_tgid` |
| `identity_uid_gid.bin` | 7 | `call 15; r2 = r0; r0 = (u32)r2; r3 = r2; r3 >>= 32; r0 += r3; exit` | 4106 | Packed process identity halves: GID `0x1002` (high 32) + UID `8` (low 32), exercising `bpf_get_current_uid_gid` |
| `atomic_add.bin` | 8 | `stw [r10-8], 10; xaddw [r10-8], r2(5); stdw [r10-16], 100; xadddw [r10-16], r3(23); ldxdw r0, [r10-16]; exit` | 123 | Atomic read-modify-write: W wraps, DW adds, verifier requires initialized old value + addend |
| `atomic_xchg_cmpxchg.bin` | 14 | `stw [r10-8], 10; mov r2, 5; xchgw [r10-8], r2; ldxw r3, [r10-8]; mov r0, r3; mov r5, 99; cmpxchgw [r10-8], r5; ldxw r4, [r10-8]; cmpxchgw [r10-8], r2; ldxw r6, [r10-8]; mov r0, r2; add r0, r4; add r0, r6; exit` | 208 | XCHG/CMPXCHG W: swap, compare-success swap, compare-fail no-store; verifier treats both as stack read+write |
| `map_hash_lookup.bin` | 8 slots (7 insns) | `ldimm r1, 1; r2 = r10-8; stw [r10-8], 1; call 1; stxdw [r10-16], r0; exit` | ptr (`0x30000`) | Hash lookup hit → `MapPtr`, scratch pointer saved (v0.7) |
| `map_array_update.bin` | 11 slots (10 insns) | `ldimm r1, 2; key@r10-8 = 0; val@r10-16 = 42; r4 = 0; call 2; exit` | 0 | Array update success path (v0.7) |
| `map_bad_fd.bin` | 7 slots (6 insns) | `ldimm r1, 99; call 1; exit` | ❌ `BadMapFd` (fd 99) | Unknown-fd rejection (v0.7) |
| `map_guarded_value_access.bin` | 11 slots (10 insns) | `ldimm r1, 1; key@r10-8 = 1; call 1; jeq r0, 0, +3; stw [r0+4], 0x1234; ldxw r3, [r0+4]; mov r0, r3; exit` | 4660 | Guarded lookup → `MapPtr`, descriptor-bounded store/load roundtrip (v0.8) |
| `map_lookup_null_load.bin` | 8 slots (7 insns) | `ldimm r1, 1; key@r10-8 = 2 (absent); call 1; ldxdw r3, [r0+0]; exit` | ❌ `NullMapPtrAccess` (VM: `OutOfBounds` @0x0) | Unguarded dereference of a lookup miss (v0.8) |
| `map_value_oob.bin` | 9 slots (8 insns) | `ldimm r1, 1; key@r10-8 = 1; call 1; jeq r0, 0, +1; ldxdw r3, [r0+8]; exit` | ❌ `MapValueOutOfBounds` (VM: `OutOfBounds` @0x30008) | `value_size` bounds checked before alignment (v0.8) |
| `map_value_misaligned.bin` | 9 slots (8 insns) | `ldimm r1, 1; key@r10-8 = 1; call 1; jeq r0, 0, +1; ldxw r3, [r0+1]; exit` | ❌ `Misaligned` (@0x30001, needs 4) | In-range but unaligned map-value access (v0.8) |
| `jmp32_clean_index.bin` | 23 | hash `key@r10-8 = 1` → byte 0; `jge`/`jlt` narrow `[0,15]`; `jne32 r2, 10` falls through; `sub r2, 8`; array `key@r10-16 = 0` → byte 2; exit | 0 (`XDP_ABORTED`) | JMP32 clean path: u32-contained ranges narrow through 32-bit compares; verifies identically pre/post width gate (no-over-widening pin) |
| `endian.bin` | 4 | `mov r1, 0x12345678; end64 le r1, 32; mov r0, r1; exit` | 0x12345678 | `BPF_END` acceptance path (v0.7) |
| `stack.bin` | 4 | `mov r1, 42; stxdw [r10-8], r1; ldxdw r0, [r10-8]; exit` | 42 | Stack store/load roundtrip, frame pointer |
| `uninit_read.bin` | 2 | `ldxdw r0, [r10-8]; exit` | ❌ `UninitializedRead` | Canonical unread-stack rejection (v0.5 verifier example) |
| `oob_jump.bin` | 2 | `ja +100; exit` | ❌ `JumpOutOfBounds` (target 101) | Canonical bad-target rejection; lowers to `Trap` at load |
| `illegal.bin` | 2 | `unknown 0x00; exit` | ❌ `IllegalInstruction` (pc 0) | Class-0 opcode → `Unknown` → `Trap`; disassembler roundtrip pinned |
| `misaligned.bin` | 3 | `mov r1, 1; stw [r10-7], 1; exit` | ❌ `Misaligned` (@0xfff9, needs 4) | In-bounds (505+4 ≤ 512) but unaligned; v0.4 alignment path |
| `join_uninit.bin` | 8 | `mov r1, 10; jeq r1, 10, +2; mov r0, 0; ja +2; stxdw [r10-8], r1; ja +0; ldxdw r0, [r10-8]; exit` | ❌ `UninitStackRead` (merge) | Taken path stores, fallthrough doesn't; merge must reject (worklist fixed-point regression test) |
| `xdp_pass.bin` | 2 | `mov r0, 2; exit` | `XDP_PASS` (2) | Trivial XDP accept, no packet touch (v0.10 Part A) |
| `xdp_drop.bin` | 2 | `mov r0, 1; exit` | `XDP_DROP` (1) | Trivial XDP drop (v0.10 Part A) |
| `xdp_ethertype_pass.bin` | 11 | `ldxw r2, [r1+0]; ldxw r3, [r1+4]; mov r4, r2; add r4, 14; jgt r4, r3, +2; ldxh r5, [r2+12]; jeq r5, 8, +2; mov r0, 1; exit; mov r0, 2; exit` | `XDP_PASS` (ipv4) / `XDP_DROP` (arp) | `xdp_md` loads, `PacketPtr` arithmetic, `data_end` guard, ethertype dispatch. Compares LE `8` (`htons(ETH_P_IP)` shape). Rejects on short packets (v0.10 Part A) |
| `xdp_unguarded_access.bin` | 3 | `ldxw r2, [r1+0]; ldxh r0, [r2+100]; exit` | ❌ `PacketOutOfBounds` (offset 100, len 54) | Unguarded packet load (v0.10 Part A) |
| `xdp_store_rejected.bin` | 3 | `ldxw r2, [r1+0]; stw [r2+0], 0; exit` | ❌ `PacketOutOfBounds` (read-only) | Packet store rejection (v0.10 Part A) |
| `adjust_meta.bin` | 6 | `mov r2, -8; call 54; r3 = *(w *)(r1 + 8); *(w *)(r3 + 0) = 42; r0 = *(w *)(r3 + 0); exit` | `XDP_UNKNOWN` (42) | `bpf_xdp_adjust_meta` grows the metadata window by 8, `data_meta` roundtrip stores/loads 42; completes the adjust trio |
| `opt_redundant.bin` | 6 | `mov r1, 10; mov r2, 20; mov r3, r1; add r3, r2; mov r0, r3; exit` | 30 (optimized: 2 insns, `mov r0, 30; exit`) | Fold + copy + DCE showcase (v0.10 Part B) |
| `opt_copy_chain.bin` | 5 | `mov r1, 7; mov r2, r1; mov r3, r2; mov r0, r3; exit` | 7 (optimized: 2 insns) | Copy-propagation chain (v0.10 Part B) |
| `opt_dead_code.bin` | 3 | `mov r0, 1; mov r1, 99 (dead); exit` | 1 (optimized: 2 insns) | Dead-def elimination (v0.10 Part B) |
| `opt_branch_preserved.bin` | 7 | `mov r1, 5; jeq r1, 5, +2; mov r0, 1; ja +1; mov r0, 2; add r0, 5; exit` | 25 (taken path; shape preserved) | Passes respect control flow; per-arm constants fold (v0.10 Part B) |
| `reloc_map_lookup.o` | 12 slots (11 insns) | clang-built XDP prog: stack key, `ld_imm_dw r1, my_map` + `R_BPF_64_64` reloc at slot 4, `call 1`, null-guard, `XDP_DROP`/`XDP_PASS` | 1 (empty-map miss → drop) | Map-fd relocation linking (v0.11): `inspect` lists the reloc, `verify`/`run` resolve it via `maps_named.json`, unresolved is a fatal link error. Generated with `clang -target bpf -O2 -c prog.c -o reloc_map_lookup.o` (probe source below); fuzz corpus excludes it (`*.bin` only) |
| `reloc_btf.o` | 12 slots (11 insns) | Same probe rebuilt with `-g`: identical program + reloc, plus `.BTF` (401 B) and `.BTF.ext` (112 B) | 1 (empty-map miss → drop) | BTF presence (v0.11): `inspect` prints the BTF block; `verify`/`run` ignore debug sections. Generated with `clang -target bpf -O2 -g -c prog.c -o reloc_btf.o` (clang 23.1.1, probe source below); fuzz corpus excludes it |
| `rodata_lookup.o` | 5 slots (4 insns) | Clang `-O0` const-table probe: `table[2]` via one `R_BPF_64_64` reloc for `.rodata` (section symbol) | 30 (`xdp` run; default `verify` rejects the uninitialized context spill) | Static-data linking (v0.12): `inspect` lists the reloc + data section, `verify` threads the staged length, `xdp` exits 30. Generated with `clang -target bpf -O0 -c fix.c -o rodata_lookup.o` (clang 23.1.1, probe source below); fuzz corpus excludes it (`*.bin` only) |
| `data_lookup.o` | 5 slots (4 insns) | Clang `-O0` mutable-table probe: `dtable[2]` via one `R_BPF_64_64` reloc for `.data` (variable symbol, `WA` flags) | 33 (`xdp` run; default `verify` rejects the uninitialized context spill) | Writable-ELF staging: `inspect` lists the `.data` section as writable, `verify --packet-len` accepts, `optimize` links with no `--maps`. Generated with `clang -target bpf -O0 -c data_lookup.c -o data_lookup.o` (clang 23.1.1, probe source below); fuzz corpus excludes it (`*.bin` only) |
| `subprog_call.o` | 9 slots (5insns) | Clang `-O2` XDP entry calls one `noinline` helper twice; two `R_BPF_64_32` relocs at byte offsets 8 and 24 target `.text` | 83 | Subprogram linking, private frames and return-to-caller; generated with clang 23.1.5 from `subprog_call.c` below |
| `subprog_recursive.o` | 19 slots (4insns) | Clang `-O0` recursive helper; entry reloc targets `.text`, recursive `.text` call is direct relative with no reloc | rejects with `RecursiveCall` under `--packet-len 64` | Direct-call linking plus verifier recursion detection; generated with clang 23.1.5 from `subprog_recursive.c` below |
| `subprog_loop_call.o` | 14 slots (10insns) | Clang `-O2` XDP prog: bounded `do`–`while` loop around a `noinline` helper call; one `R_BPF_64_32` reloc at byte offset 0x28 targets `.text` | accepts under `--packet-len 64`, `run` exits 0, `xdp` exits 100 | Loop-call cost composition (trips × (body + callee)); the unroll-disable pragma keeps the back-edge conditional shape the trip analysis attributes; generated with clang 23.1.5 from `subprog_loop_call.c` below |
| `core_local.o` | 2 slots (2insns) | CO-RE field offset immediate | 8 with `core_target.o` | Clang 23.1.5, `-target bpf -O2 -g`; resolves `task_struct.pid` against the target layout below |
| `writable_data.o` | 6 slots (5insns) | Clang `-O2` counter probe: `counter += 1` via one `R_BPF_64_64` reloc for `.data` (variable symbol) | 42 | Mutable-global roundtrip through writable staging; generated with clang 23.1.5 from `wdata.c` below |
| `bss_zero.o` | 4 slots (3insns) | Clang `-O2` zero-initialized read: `return seen` via one `R_BPF_64_64` reloc for `.bss` (variable symbol, `NOBITS` zero-filled) | 0 | Zero-filled `.bss` staging; generated with clang 23.1.5 from `bss.c` below |
| `btf_typed_map.o` | 2 × 9 slots (2 × 8insns) | Clang `-O2 -g` XDP prog with two entries sharing one `my_map` hash map (8 B value: two `__u32` struct members); one `R_BPF_64_64` reloc per entry at slot 2 | 0 (empty-map miss → early exit) | BTF member bounds: the in-member entry (`offsets 0, 4`) verifies, the cross-member twin (`offset 2`) rejects with `MapMemberOutOfBounds` before alignment; size mismatch with `maps_named.json` `value_size` is a fatal config error. Generated with clang 23.1.5 from `btf_typed_map.c` below; fuzz corpus excludes it (`*.bin` only) |
| `kfunc_rdonly_cast.o` | (8insns) | Clang `-O2 -g` XDP prog: `__ksym` declaration of `bpf_rdonly_cast` yields one `R_BPF_64_32` reloc naming the kfunc; the call casts a stack pointer | 7 | kfunc relocation: linker patches the call to synthetic id 1001 and patches `src_reg` to `BPF_PSEUDO_KFUNC_CALL`; verifier/VM model the cast as pointer identity. Generated with clang 23.1.7 from `kfunc_rdonly_cast.c` below |
| `map_value_direct.o` | (4insns) | Clang `-O0 -g` XDP prog: one `R_BPF_64_64` map-value reloc, then the `ld_imm64` source nibble hand-patched to `BPF_PSEUDO_MAP_VALUE` and the load offset folded to 4 | 20 | Direct map-value staging: linker patches fd/offset, CLI rewrites the load to the staged read-only snapshot address, verifier bounds it by `value_size`. Generated with clang 23.1.7 from `map_value_direct.c` below; both fixtures use `maps_kfunc.json` (fd 1, `my_map`, 8-byte value `10/20`) |
| `btf_id_global.o` | 2 entries (19insns/16insns) | Byte-patched copy of `btf_typed_data.o`: each `ld_imm64` source nibble is `3` (`BPF_PSEUDO_BTF_ID`) and the low immediate is BTF id `10` (`ro_cfg`) or `11` (`rw_cfg`) | 90, `XDP_UNKNOWN(3276840)` | Typed-global relocation: `verify --packet-len 54 --target-btf` accepts the in-member entry and rejects the cross-member load with `TypedGlobalMemberOutOfBounds`; `run --target-btf` loads staged snapshots. Patch recipe: dump each `xdp/*` section with `llvm-objcopy`, set `regs = (3 << 4) | dst` and the low `imm` word at each `R_BPF_64_64` reloc offset, then update the section. Uses the `btf_typed_data.c` probe below |
| `btf_typed_data.o` | 2 entries (19insns/16insns) | Clang `-O0 -g` XDP prog: two `R_BPF_64_64` relocs per entry naming `.rodata`/`.data`; `accept` reads `big` at offset 4, `reject` loads a word at offset 0 across the 2-byte `lo`/`hi` members | 90, `XDP_UNKNOWN(3276840)` | BTF member bounds for staged data: in-member `.rodata`/`.data` loads verify under `--packet-len 54`, the cross-member word load rejects with `DataMemberOutOfBounds`; no `--maps` needed. Generated with clang 23.1.7 from `btf_typed_data.c` below; fuzz corpus excludes it (`*.bin` only) |
| `fetch_add.o` | 2 × 7 slots (2 × 6insns) | Clang `-O2` XDP prog with two entries, each double-fetching a zeroed `.bss` counter (`wcounter`/`dcounter`) via `R_BPF_64_64` relocs; W entry exits 5, DW entry exits 7 | 5 and 7 | Fetch-returning atomics: the old value returns into the addend register (second fetch reuses updated memory plus the first result). Generated with clang 23.1.7 from `fetch_add.c` below; fuzz corpus excludes it (`*.bin` only) |
| `tail_call.o` | 3 entries (5/2/5 insns) | Clang `-O2` XDP prog: `try` tail-calls index 0 (`target`, exits 7), `miss` tail-calls past-the-table index 5 and falls through (exits 1); one `R_BPF_64_64` reloc per calling entry at slot 0 | 7, 7, 1 | Prog-array dispatch: `maps_tail.json` maps key 0 to the target position; a zeroed slot would read as entry 0, so the miss uses a past-the-table value. Generated with clang 23.1.7 from `tail_call.c` below; fuzz corpus excludes it (`*.bin` only) |
| `loop.o` | 2 entries (10/9 insns + 5 shared) | Clang `-O2` XDP prog: `loop` runs a `noinline` callback 4 times over a stack sum via one `R_BPF_64_64` function-address reloc naming `.text` (exits 6); `badflags` returns the flags-1 call inline (exits -22) | 6, -22 | `bpf_loop` linking + verifier transfer + VM loop-state machine. Generated with clang 23.1.7 from `loop.c` below; fuzz corpus excludes it (`*.bin` only) |
| `redirect_map.o` | 2 entries (5/5 insns) | Clang `-O2` XDP prog: `tx` redirects through a devmap via one `R_BPF_64_64` reloc naming `tx_map` (exits 4); `badmap` names a hash map and rejects with `InvalidRedirectMap` (exits 4 at runtime) | 4, 4 | `bpf_redirect_map` fd-shape gate + always-succeed runtime. Generated with clang 23.1.7 from `redirect_map.c` below; fuzz corpus excludes it (`*.bin` only) |
| `core_target.o` | 2 slots (2insns) | Target BTF with reordered fields | target BTF | Clang 23.1.5, `-target bpf -O2 -g`; moves `task_struct.pid` to byte offset 8 |

## Probe sources

CO-RE probes, compiled with `clang -target bpf -O2 -g -c`:

```c
/* core_local.o */
struct task_struct { int pid; long state; } __attribute__((preserve_access_index));
__attribute__((section("xdp"), used)) int xdp_prog(void *ctx) {
    (void)ctx;
    return __builtin_preserve_field_info(((struct task_struct *)0)->pid, 0);
}
```

```c
/* core_target.o */
struct task_struct { long state; int pid; } __attribute__((preserve_access_index));
__attribute__((section("xdp"), used)) int xdp_prog(struct task_struct *t) { return t->pid; }
```

The existing `.o` fixtures reproduce from these probes with clang 23.1.1;
the two subprogram-call fixtures were built with clang 23.1.5.
Rebuilding was verified identical against the committed objects:
program bytes, section headers and contents, relocation entries, and
symbol names/sizes all match. `reloc_btf.o` is `prog.c` rebuilt with
`-g` (identical program and reloc, plus debug sections).

`subprog_call.c` → `subprog_call.o` (`-O2`; a twice-called non-inlined helper; `-O2` leaves the nonconstant second result dynamic):

```c
typedef unsigned int __u32;

static __attribute__((noinline)) int helper(int x) {
    return x * 2 + 1;
}

__attribute__((section("xdp"), used))
int xdp_prog(void *ctx) {
    (void)ctx;
    int a = helper(20);
    int b = helper(a);
    return b;
}
```

`subprog_recursive.c` → `subprog_recursive.o` (`-O0`; clang emits the entry call relocation and an unrelocated direct relative recursive call):

```c
static __attribute__((noinline)) int down(int n) {
    if (n <= 0)
        return 0;
    return down(n - 1) + 1;
}

__attribute__((section("xdp"), used))
int xdp_prog(void *ctx) {
    (void)ctx;
    return down(5);
}
```

`subprog_loop_call.c` → `subprog_loop_call.o` (`-O2`; the unroll-disable pragma keeps a latch-conditional back-edge — the shape trip inference attributes — and the null-ctx guard keeps `run` deterministic):

```c
static __attribute__((noinline)) int helper(int x) {
    return x * 2 + 1;
}

__attribute__((section("xdp"), used))
int xdp_prog(void *ctx) {
    int n = ctx ? 10 : 0;
    if (n <= 0)
        return 0;
    int sum = 0;
    int i = 0;
#pragma clang loop unroll(disable)
    do {
        sum += helper(i);
        i++;
    } while (i < n);
    return sum;
}
```

`prog.c` → `reloc_map_lookup.o` (`-O2`; null-guarded lookup, exit 1
on an empty-map miss):

```c
typedef unsigned int __u32;
typedef unsigned long long __u64;

struct bpf_map_def {
    __u32 type;
    __u32 key_size;
    __u32 value_size;
    __u32 max_entries;
};

struct bpf_map_def __attribute__((section(".maps"), used)) my_map = {
    .type = 2 /* BPF_MAP_TYPE_ARRAY: descriptor bytes are inert (linking is name-based; the runtime uses --maps JSON) */,
    .key_size = 4,
    .value_size = 8,
    .max_entries = 4,
};

static __u64 *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;

__attribute__((section("xdp"), used))
int xdp_prog(void *ctx) {
    __u32 key = 0;
    __u64 *v = bpf_map_lookup_elem(&my_map, &key);
    (void)ctx;
    if (!v)
        return 1;
    return 2;
}
```

`fix.c` → `rodata_lookup.o` (`-O0`: constant-index reads fold away
at `-O1` and above, leaving no reloc to link):

```c
static const unsigned int table[4] = {10, 20, 30, 40};

__attribute__((section("xdp"), used))
int xdp_prog(void *ctx) {
    (void)ctx;
    return table[2];
}
```

`data_lookup.c` → `data_lookup.o` (`-O0`, same folding caveat —
mutable table, so the section is `.data` instead):

```c
static unsigned int dtable[4] = {11, 22, 33, 44};
__attribute__((section("xdp"), used))
int xdp_prog(void *ctx) { return dtable[2]; }
```

`wdata.c` → `writable_data.o` (`-O2`; the increment keeps the access
from folding away, and the variable symbol carries the section offset):

```c
int counter = 41;
__attribute__((section("xdp"), used))
int xdp_prog(void *ctx) {
    (void)ctx;
    counter += 1;
    return counter;
}
```

`bss.c` → `bss_zero.o` (`-O2`; `.bss` is `NOBITS`, staged zero-filled
from the header size):

```c
int seen;
__attribute__((section("xdp"), used))
int xdp_prog(void *ctx) {
    (void)ctx;
    return seen;
}
```

`fetch_add.c` → `fetch_add.o` (`-O2`; both counters live in `.bss`,
zeroed at load; each entry fetches twice so the old-value return and
the memory update are both load-bearing):

```c
int wcounter;
long dcounter;
__attribute__((section("xdp/w"), used)) int
xdp_w(void *ctx) {
    (void)ctx;
    int seen = __sync_fetch_and_add(&wcounter, 5);
    return __sync_fetch_and_add(&wcounter, 10) + seen;
}
__attribute__((section("xdp/dw"), used)) long
xdp_dw(void *ctx) {
    (void)ctx;
    long seen = __sync_fetch_and_add(&dcounter, 7);
    return __sync_fetch_and_add(&dcounter, 100) + seen;
}
```

`tail_call.c` → `tail_call.o` (`-O2`; the map type bytes are inert —
linking is name-based — so `.type = 3` documents intent only; the
runtime reads the kind from `maps_tail.json`):

```c
typedef unsigned int __u32;
typedef unsigned long long __u64;

struct bpf_map_def {
    __u32 type;
    __u32 key_size;
    __u32 value_size;
    __u32 max_entries;
};

struct bpf_map_def __attribute__((section(".maps"), used)) jmp_table = {
    .type = 3 /* BPF_MAP_TYPE_PROG_ARRAY */,
    .key_size = 4,
    .value_size = 4,
    .max_entries = 8,
};

static void (*bpf_tail_call)(void *ctx, void *map, __u32 index) = (void *)12;

__attribute__((section("xdp/try"), used))
int xdp_try(void *ctx) {
    bpf_tail_call(ctx, &jmp_table, 0);
    return 1;
}

__attribute__((section("xdp/target"), used))
int xdp_target(void *ctx) {
    (void)ctx;
    return 7;
}

__attribute__((section("xdp/miss"), used))
int xdp_miss(void *ctx) {
    bpf_tail_call(ctx, &jmp_table, 5);
    return 1;
}
```

`loop.c` → `loop.o` (`-O2`; the callback address arrives as an
`R_BPF_64_64` function-address reloc on the `ld_imm64` slot; the reject
entry returns the helper result so `run` pins the `-22` inline):

```c
typedef unsigned int __u32;
typedef unsigned long long __u64;

static __u64 (*bpf_loop)(__u32, void *, void *, __u64) = (void *)181;

static __attribute__((noinline)) __u64 cb(__u32 i, void *ctx) {
    *(__u32 *)ctx += i;
    return 0;
}

__attribute__((section("xdp/loop"), used))
int xdp_loop(void *ctx) {
    (void)ctx;
    __u32 sum = 0;
    (void)bpf_loop(4, cb, &sum, 0);
    return (int)sum;
}

__attribute__((section("xdp/badflags"), used))
int xdp_bad(void *ctx) {
    (void)ctx;
    __u32 sum = 0;
    return (int)bpf_loop(4, cb, &sum, 1);
}
```

`redirect_map.c` → `redirect_map.o` (`-O2`; `.type = 14` documents
intent only — linking is name-based, so the runtime reads the kind
from `maps_redirect.json`):

```c
typedef unsigned int __u32;
typedef unsigned long long __u64;

struct bpf_map_def {
    __u32 type;
    __u32 key_size;
    __u32 value_size;
    __u32 max_entries;
};

struct bpf_map_def __attribute__((section(".maps"), used)) tx_map = {
    .type = 14 /* BPF_MAP_TYPE_DEVMAP */,
    .key_size = 4,
    .value_size = 4,
    .max_entries = 2,
};

struct bpf_map_def __attribute__((section(".maps"), used)) other_map = {
    .type = 1 /* BPF_MAP_TYPE_HASH */,
    .key_size = 4,
    .value_size = 8,
    .max_entries = 16,
};

static __u64 (*bpf_redirect_map)(void *, __u64, __u64) = (void *)51;

__attribute__((section("xdp/tx"), used))
int xdp_tx(void *ctx) {
    (void)ctx;
    return (int)bpf_redirect_map(&tx_map, 0, 0);
}

__attribute__((section("xdp/badmap"), used))
int xdp_bad(void *ctx) {
    (void)ctx;
    return (int)bpf_redirect_map(&other_map, 0, 0);
}
```

`kfunc_rdonly_cast.c` → `kfunc_rdonly_cast.o` (`-O2 -g`, clang 23.1.7,
`-target bpf`; the `__ksym` declaration keeps the kfunc call reloc):

```c
#define __ksym __attribute__((section(".ksyms")))
extern void *bpf_rdonly_cast(const void *obj, unsigned int btf_id) __ksym;

__attribute__((section("xdp"), used))
int xdp_prog(void *ctx) {
    (void)ctx;
    unsigned int local = 7;
    const unsigned int *c = bpf_rdonly_cast(&local, 0);
    return (int)*c;
}
```

`map_value_direct.c` → `map_value_direct.o` (`-O0 -g`, clang 23.1.7,
`-target bpf`; after compiling, the `ld_imm64` source nibble is patched
from map-FD (1) to map-value (2) and the folded load offset from 0x14
to 0x04 with `llvm-objcopy --update-section`):

```c
struct my_map_def {
    unsigned int type;
    unsigned int key_size;
    unsigned int value_size;
    unsigned int max_entries;
    unsigned int value[2];
};
struct my_map_def my_map __attribute__((section(".maps"), used)) = {
    1, 4, 8, 16, {10, 20}
};

__attribute__((section("xdp"), used))
int xdp_prog(void *ctx) {
    (void)ctx;
    return (int)my_map.value[1];
}
```

`btf_typed_data.c` → `btf_typed_data.o` (`-O0 -g`, clang 23.1.7;
`-target bpf`. The `u16`/`u16`/`u32` layout puts a member boundary at
byte 2, so a word read at offset 0 crosses members while `big` at 4
stays inside; the explicit `.rodata` section keeps clang from folding
the const value to an immediate):

```c
struct pair {
    unsigned short lo;
    unsigned short hi;
    unsigned int big;
};

static struct pair ro_cfg __attribute__((section(".rodata"), used)) = { 10, 20, 30 };
static struct pair rw_cfg = { 40, 50, 60 };

__attribute__((section("xdp/accept"), used))
int xdp_accept(void *ctx) {
    unsigned int lossy = (unsigned int)(unsigned long)ctx;
    if ((lossy & 0xFFFFFFFFu) == 0xFFFFFFFFu) {
        return (int)ro_cfg.big;
    }
    return (int)(ro_cfg.big + rw_cfg.big);
}

__attribute__((section("xdp/reject"), used))
int xdp_reject(void *ctx) {
    unsigned int lossy = (unsigned int)(unsigned long)ctx;
    if ((lossy & 0xFFFFFFFFu) == 0xFFFFFFFFu) {
        return (int)*(unsigned int *)&ro_cfg;
    }
    return (int)*(unsigned int *)&rw_cfg;
}
```

`btf_typed_map.c` → `btf_typed_map.o` (`-O2 -g`; `-g` keeps `.BTF` so
the loader can stage the `my_val` struct layout; `lossy_*` casts keep
clang from folding the map-fd `ld_imm_dw` reloc slot away):

```c
struct my_val { unsigned int lo; unsigned int hi; };
struct bpf_map_def __attribute__((section(".maps"), used)) my_map = {
    .type = 1,
    .key_size = 4,
    .value_size = 8,
    .max_entries = 16,
};
__attribute__((section("xdp/accept"), used)) int
xdp_accept(void *ctx) {
    unsigned int lossy_key = (unsigned int)(unsigned long)ctx;
    __u32 key = (__u32)(lossy_key & 0xFFu);
    struct my_val *v = bpf_map_lookup_elem(&my_map, &key);
    if (!v)
        return 0;
    unsigned int lossy_off = (unsigned int)(unsigned long)ctx;
    if ((lossy_off & 0xFFFFFFFFu) == 0xFFFFFFFFu)
        return *(__u32 *)((char *)v + 2);
    return (int)(v->lo + v->hi);
}
__attribute__((section("xdp/reject"), used)) int
xdp_reject(void *ctx) {
    unsigned int lossy_key = (unsigned int)(unsigned long)ctx;
    __u32 key = (__u32)(lossy_key & 0xFFu);
    struct my_val *v = bpf_map_lookup_elem(&my_map, &key);
    if (!v)
        return 0;
    unsigned int lossy_off = (unsigned int)(unsigned long)ctx;
    if ((lossy_off & 0xFFFFFFFFu) != 0xFFFFFFFFu)
        return *(__u32 *)((char *)v + 2);
    return (int)(v->lo + v->hi);
}
```

## The three packets (raw bytes, `.pkt`)

| File | Length | Contents | Used by |
|---|---|---|---|
| `pkt_ipv4_tcp.pkt` | 54 | Eth (EtherType `0800`) + IPv4 (proto 6) + 20 B TCP stub | `xdp` pass path (`XDP_PASS`), `--packet` context, `--trace` annotation demo |
| `pkt_arp.pkt` | 42 | Eth (EtherType `0806`) + 28 B zeros | `xdp` drop path (`XDP_DROP`) |
| `pkt_short.pkt` | 10 | Truncated frame | `xdp` rejects the ethertype load with `PacketOutOfBounds` (offset-12 halfword past len 10) |

Expected disassembly (from `ebpf-lab disasm`):

```
mov_exit:  mov r0, 1 / exit
arith:     mov r1, 10 / mov r2, 20 / mov r3, r1 / add r3, r2 / mov r0, r3 / exit
branch:    mov r1, 10 / mov r0, 1 / jeq r1, 10, +1 / mov r0, 2 / exit
ldimm:     r2 = 0x5566778811223344 (PC 0) / exit (PC 2)
loop:      mov r0, 0 / mov r1, 0 / add r0, 1 / add r1, 1 / jlt r1, 10, +-3 / exit (PC 5)
stack:     mov r1, 42 / *(dw *)(r10 + -8) = r1 / r0 = *(dw *)(r10 + -8) / exit
```

## Consumed by

- `ebpf-disasm` golden snapshots (11): `mov_exit`, `arith`, `branch`, `branch_untaken`, `diamond`, `ldimm`, `loop` (jump rendering), `stack` (memory ops), `endian` (`BPF_END`), `helper_prandom` (`call`), `xdp_ethertype_pass` (packet loads)
- `ebpf-cfg` golden DOT snapshots (6): `branch`, `diamond` (merge shape), `arith`, `ldimm`, `loop` (back edge), `xdp_ethertype_pass` (multi-branch guard chain)
- `ebpf-verifier` trace snapshots (10): `mov_exit`, `diamond`, `stack`, `loop` (widened intervals), `map_hash_lookup` (`maybe_map_ptr`), `map_guarded_value_access` (`maybe_map_ptr` → `map_ptr` across the null guard), `xdp_ethertype_pass` (`xdp_md_ptr`, `packet_ptr` with refined offsets), `trace_schema_data` (`data_ptr` rendering), `helper_prandom` (effectful-helper `Top` range), `endian` (`BPF_END` transfer)
- `ebpf-vm` exec tests: listed fixtures trap-free at load (`all_fixtures_trap_free`), exit codes pinned (`fixture_exit_codes`), rejections pinned at load (`invalid_fixtures_trap_at_load`) and runtime (`rejection_fixtures_fail_at_runtime`); `branch`/`loop`/`diamond` target resolution + CFG differential pin
- `ebpf-verifier` fixture tests: valid fixtures verify (incl. loops via widening + typed helpers + guarded map access + XDP bounded access with `--packet-len`), rejections pin exact `VerifyError` variants (incl. `NullMapPtrAccess`, `MapValueOutOfBounds`, `PacketOutOfBounds`, strict no-context `UninitRegister`)
- `ebpf-verifier` differential tests: accepted map fixtures run `MemError`-free with pinned exit codes; rejected map-value fixtures fault in the VM with the matching `MemError` variant; XDP fixtures verify + run clean under a shared concrete length, rejections agree with VM faults; linked data loads verify + run clean under a shared staged length, past-the-bytes twins agree on the fault
- `ebpf-ssa` equivalence oracle: all `.bin` fixtures (incl. verifier-rejected ones — passes preserve faults) run identically before/after `optimize`; `opt_*` pins sizes (6→2, 5→2) and branch preservation (`.o` fixtures take the CLI `optimize` path instead — see the e2e pins)
- `ebpf-lab-cli` e2e: `optimize` subcommand (size lines, run-both-compare, idempotence, error paths)
- Fuzz seeds: all thirty-seven `.bin` programs, via `fuzz/build.rs`
- `maps_example.json`: `--maps` demo (fd 1 hash + fd 2 array with initial values)
- `maps_named.json`: `--maps` link demo (fd 1 hash named `my_map`, empty) for `reloc_map_lookup.o`
- `maps_tail.json`: `--maps` prog-array demo (fd 1, key 0 → target entry, key 5 → past-the-table) for `tail_call.o`
- `maps_redirect.json`: `--maps` devmap demo (fd 1 devmap named `tx_map` with key 0 → ifindex 1, fd 2 hash named `other_map`) for `redirect_map.o`

## Adding a fixture

1. Hand-assemble the bytes (see `RawInsn::to_bytes` / the `w()` test helper
   in `ebpf-vm` for the packing layout). For clang-built `.o` fixtures,
   keep the probe minimal (one feature per object), compile with
   `clang -target bpf` (record the exact flags, source shape, and
   version in the table row — constant-index data reads need `-O0`,
   otherwise the access folds away and no reloc is emitted), and confirm
   the relocation table (`llvm-readelf --relocations`) before staging.
   The probe sources below are worked examples.
2. Verify: `ebpf-lab disasm` output matches intent; `ebpf-lab run` exit
   code matches.
3. Add golden snapshots (`insta`) where the output is load-bearing.
   Regenerate with `EBPF_LAB_UPDATE_GOLD=1 just bless`, then eyeball the
   `*.snap` diff hunk-by-hunk before committing — blessing writes, it
   never reviews.
4. Document it in the table above. Fuzz seeds pick up `.bin` files
   automatically; `.o` files stay out of the corpus (they need the ELF
   loader) and take the CLI e2e pins instead.
5. Run `just fixtures-check` — table/file/slot/badge consistency.
