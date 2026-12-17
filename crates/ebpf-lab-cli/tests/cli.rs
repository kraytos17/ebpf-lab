//! End-to-end CLI tests: every subcommand against the fixture corpus.
//!
//! Uses `CARGO_BIN_EXE_ebpf-lab` (no extra dev-deps): each test spawns the
//! real binary on a real fixture file and asserts on stdout/stderr plus the
//! exit status. These pin the user-visible contract — help text drift,
//! renamed flags, or broken wiring fails here first.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "..", "..", "tests", "fixtures", name].iter().collect()
}

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ebpf-lab"))
}

/// Runs the binary with `args` and returns stdout, asserting a zero exit.
///
/// The zero-exit assertion is deliberate: verifier rejections and interpreter
/// errors are printed but exit 0, so a non-zero status here means a genuine
/// CLI failure (bad I/O, malformed input).
fn run_ok(args: &[&str]) -> String {
    let out =
        cli().args(args).output().unwrap_or_else(|e| panic!("spawn failed for {args:?}: {e}"));
    assert!(
        out.status.success(),
        "nonzero exit for {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("stdout is utf8")
}

/// Unique temp output path per test (parallel-safe).
fn temp_out(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("ebpf-lab-cli-opt-test");
    fs::create_dir_all(&dir).unwrap();
    dir.join(format!("{test}-{}.bin", std::process::id()))
}

/// Optimize a fixture, returning its output path.
fn optimize_fixture(name: &str, test: &str) -> PathBuf {
    let out = temp_out(test);
    let report =
        run_ok(&["optimize", &fixture(name).to_string_lossy(), "-o", &out.to_string_lossy()]);
    assert!(report.starts_with("optimized: "), "report: {report}");
    out
}

#[test]
fn inspect_shows_header_and_disassembly() {
    let out = run_ok(&["inspect", &fixture("mov_exit.bin").to_string_lossy()]);
    assert!(out.contains("Instructions: 2"), "header: {out}");
    assert!(out.contains("mov r0, 1"), "disasm: {out}");
    assert!(out.contains("exit"), "exit: {out}");
}

#[test]
fn disasm_prints_raw_text() {
    let out = run_ok(&["disasm", &fixture("arith.bin").to_string_lossy()]);
    assert!(out.contains("mov r1, 10"), "out: {out}");
    assert!(out.contains("add"), "out: {out}");
}

#[test]
fn cfg_lists_blocks() {
    let out = run_ok(&["cfg", &fixture("diamond.bin").to_string_lossy()]);
    assert!(out.contains("Blocks:"), "out: {out}");
    assert!(out.contains("Edges:"), "out: {out}");
}

#[test]
fn cfg_dot_emits_digraph() {
    let out = run_ok(&["cfg", "--dot", &fixture("diamond.bin").to_string_lossy()]);
    assert!(out.contains("digraph cfg"), "out: {out}");
    assert!(out.contains("block"), "out: {out}");
}

#[test]
fn disasm_shows_atomic_add() {
    let out = run_ok(&["disasm", &fixture("atomic_add.bin").to_string_lossy()]);
    assert!(out.contains("lock "), "out: {out}");
    assert!(out.contains("+= r2"), "out: {out}");
    assert!(out.contains("+= r3"), "out: {out}");
}

#[test]
fn verify_and_run_atomic_add() {
    let out = run_ok(&["verify", &fixture("atomic_add.bin").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&["run", &fixture("atomic_add.bin").to_string_lossy()]);
    assert!(out.contains("exit: 123"), "out: {out}");
}

#[test]
fn disasm_shows_xchg_cmpxchg() {
    let out = run_ok(&["disasm", &fixture("atomic_xchg_cmpxchg.bin").to_string_lossy()]);
    assert!(out.contains("lock xchg"), "out: {out}");
    assert!(out.contains("lock cmpxchg"), "out: {out}");
}

#[test]
fn verify_and_run_xchg_cmpxchg() {
    let out = run_ok(&["verify", &fixture("atomic_xchg_cmpxchg.bin").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&["run", &fixture("atomic_xchg_cmpxchg.bin").to_string_lossy()]);
    assert!(out.contains("exit: 208"), "out: {out}");
}

#[test]
fn disasm_shows_fetch_add() {
    let out = run_ok(&["disasm", &fixture("fetch_add.o").to_string_lossy()]);
    assert!(out.contains("lock "), "out: {out}");
    assert!(out.contains("+= r1"), "out: {out}");
    assert!(out.contains("+= r0"), "out: {out}");
}

#[test]
fn verify_and_run_fetch_add() {
    // Both entries verify (counters start zeroed in `.bss`); `w` exits
    // 5, `dw` exits 7, pinning the old-value return end to end.
    let out = run_ok(&["verify", &fixture("fetch_add.o").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&["run", &fixture("fetch_add.o").to_string_lossy()]);
    assert!(out.contains("exit: 5"), "out: {out}");
    assert!(out.contains("exit: 7"), "out: {out}");
}

#[test]
fn disasm_shows_tail_call() {
    let out = run_ok(&["disasm", &fixture("tail_call.o").to_string_lossy()]);
    assert!(out.contains("call 12"), "out: {out}");
}

#[test]
fn verify_and_run_tail_call() {
    // `try` tail-calls index 0 (`target`, exits 7); `miss` jumps to a
    // past-the-table index and falls through (exits 1). Zeroed slots
    // would read as entry 0, so the miss uses a past-the-table value.
    let out = run_ok(&[
        "verify",
        "--packet-len",
        "64",
        "--maps",
        &fixture("maps_tail.json").to_string_lossy(),
        &fixture("tail_call.o").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&[
        "run",
        "--maps",
        &fixture("maps_tail.json").to_string_lossy(),
        &fixture("tail_call.o").to_string_lossy(),
    ]);
    assert!(out.contains("exit: 7"), "out: {out}");
    assert!(out.contains("exit: 1"), "out: {out}");
}

#[test]
fn disasm_verify_run_bpf_loop() {
    // `loop` runs the callback 4 times over a stack sum (exits 6);
    // `badflags` returns the flags rejection inline (exits -22).
    let out = run_ok(&["disasm", &fixture("loop.o").to_string_lossy()]);
    assert!(out.contains("call 181"), "out: {out}");
    let out = run_ok(&["verify", &fixture("loop.o").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    assert!(out.contains("invalid bpf_loop call"), "out: {out}");
    let out = run_ok(&["run", &fixture("loop.o").to_string_lossy()]);
    assert!(out.contains("exit: 6"), "out: {out}");
    assert!(out.contains("exit: -22"), "out: {out}");
}

#[test]
fn disasm_verify_run_xdp_redirect_neigh() {
    // `tx` redirects with null params (exits 4); `badflags` sets the
    // reserved flags to 1 and rejects with the redirect_neigh variant.
    let out = run_ok(&["disasm", &fixture("redirect_neigh.o").to_string_lossy()]);
    assert!(out.contains("call 152"), "out: {out}");
    let out = run_ok(&["verify", &fixture("redirect_neigh.o").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    assert!(out.contains("invalid redirect_neigh"), "out: {out}");
    let out = run_ok(&["run", &fixture("redirect_neigh.o").to_string_lossy()]);
    assert_eq!(out.matches("exit: 4").count(), 2, "out: {out}");
    let out = run_ok(&[
        "xdp",
        &fixture("redirect_neigh.o").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
    ]);
    assert!(out.contains("XDP_REDIRECT (4)"), "out: {out}");
    assert!(out.contains("invalid redirect_neigh"), "out: {out}");
}

#[test]
fn disasm_verify_run_xdp_redirect() {
    // No packet, no maps: the helper touches neither. `xdp` renders the
    // redirect disposition the exit code already encodes.
    let out = run_ok(&["disasm", &fixture("redirect.o").to_string_lossy()]);
    assert!(out.contains("call 23"), "out: {out}");
    let out = run_ok(&["verify", &fixture("redirect.o").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&["run", &fixture("redirect.o").to_string_lossy()]);
    assert!(out.contains("exit: 4"), "out: {out}");
    let out = run_ok(&[
        "xdp",
        &fixture("redirect.o").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
    ]);
    assert!(out.contains("xdp: XDP_REDIRECT (4)"), "out: {out}");
}

#[test]
fn disasm_verify_run_xdp_redirect_map() {
    // `tx` redirects through the devmap (exit 4); `badmap` names a
    // hash map and rejects with the redirect_map variant.
    let out = run_ok(&["disasm", &fixture("redirect_map.o").to_string_lossy()]);
    assert!(out.contains("call 51"), "out: {out}");
    let out = run_ok(&[
        "verify",
        "--maps",
        &fixture("maps_redirect.json").to_string_lossy(),
        &fixture("redirect_map.o").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
    assert!(out.contains("invalid redirect_map"), "out: {out}");
    let out = run_ok(&[
        "run",
        "--maps",
        &fixture("maps_redirect.json").to_string_lossy(),
        &fixture("redirect_map.o").to_string_lossy(),
    ]);
    assert_eq!(out.matches("exit: 4").count(), 2, "out: {out}");
    let out = run_ok(&[
        "xdp",
        &fixture("redirect_map.o").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
        "--maps",
        &fixture("maps_redirect.json").to_string_lossy(),
    ]);
    assert!(out.contains("XDP_REDIRECT (4)"), "out: {out}");
    assert!(out.contains("invalid redirect_map"), "out: {out}");
}

#[test]
fn disasm_verify_xdp_adjust_head() {
    // Grow by 4, re-derive the base from the context, load the
    // zero-filled head: exit 0 renders as `XDP_ABORTED (0)`.
    let out = run_ok(&["disasm", &fixture("adjust_head.bin").to_string_lossy()]);
    assert!(out.contains("call 44"), "out: {out}");
    let out =
        run_ok(&["verify", "--packet-len", "54", &fixture("adjust_head.bin").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&[
        "xdp",
        &fixture("adjust_head.bin").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
    ]);
    assert!(out.contains("xdp: XDP_ABORTED (0)"), "out: {out}");
}

#[test]
fn disasm_verify_xdp_adjust_meta() {
    // Grow metadata by 8, store 42 through `data_meta`, load it back:
    // exit 42 renders as `XDP_UNKNOWN (42)`.
    let out = run_ok(&["disasm", &fixture("adjust_meta.bin").to_string_lossy()]);
    assert!(out.contains("call 54"), "out: {out}");
    let out =
        run_ok(&["verify", "--packet-len", "54", &fixture("adjust_meta.bin").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&[
        "xdp",
        &fixture("adjust_meta.bin").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
    ]);
    assert!(out.contains("xdp: XDP_UNKNOWN(42)"), "out: {out}");
}

#[test]
fn disasm_verify_xdp_adjust_tail() {
    // Grow the tail by 4, re-derive the base from the context, load
    // the zero-filled tail: exit 0 renders as `XDP_ABORTED (0)`.
    let out = run_ok(&["disasm", &fixture("adjust_tail.bin").to_string_lossy()]);
    assert!(out.contains("call 65"), "out: {out}");
    let out =
        run_ok(&["verify", "--packet-len", "54", &fixture("adjust_tail.bin").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&[
        "xdp",
        &fixture("adjust_tail.bin").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
    ]);
    assert!(out.contains("xdp: XDP_ABORTED (0)"), "out: {out}");
}

#[test]
fn disasm_verify_run_var_offset() {
    // Variable packet index: two-sided narrowing builds `[0,7]`, the
    // register add keeps the pointer, and the byte load exits 0.
    let out = run_ok(&["disasm", &fixture("pkt_var_offset.bin").to_string_lossy()]);
    assert!(out.contains("add r3, r2"), "out: {out}");
    let out =
        run_ok(&["verify", "--packet-len", "54", &fixture("pkt_var_offset.bin").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&[
        "xdp",
        &fixture("pkt_var_offset.bin").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
    ]);
    assert!(out.contains("xdp: XDP_ABORTED (0)"), "out: {out}");
}

#[test]
fn disasm_verify_xdp_csum_replace() {
    // `l3` fixes the IPv4 checksum at 24, `l4` the TCP checksum at 50;
    // exit 0 renders as `XDP_ABORTED (0)` (packet fixed in place).
    let out = run_ok(&["disasm", &fixture("csum_replace.bin").to_string_lossy()]);
    assert!(out.contains("call 10"), "out: {out}");
    assert!(out.contains("call 11"), "out: {out}");
    let out =
        run_ok(&["verify", "--packet-len", "54", &fixture("csum_replace.bin").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&[
        "xdp",
        &fixture("csum_replace.bin").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
    ]);
    assert!(out.contains("xdp: XDP_ABORTED (0)"), "out: {out}");
}

#[test]
fn verify_and_run_csum_diff() {
    // Same 2-byte stack buffer on both sides with seed 5: the sums
    // cancel, exit pins the seed.
    let out = run_ok(&["disasm", &fixture("csum_diff.bin").to_string_lossy()]);
    assert!(out.contains("call 28"), "out: {out}");
    let out = run_ok(&["verify", &fixture("csum_diff.bin").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&["run", &fixture("csum_diff.bin").to_string_lossy()]);
    assert!(out.contains("exit: 5"), "out: {out}");
}

#[test]
fn run_reports_exit_code() {
    let out = run_ok(&["run", &fixture("arith.bin").to_string_lossy()]);
    assert!(out.contains("exit: 30"), "out: {out}");
}

#[test]
fn run_loop_reports_exit_code() {
    let out = run_ok(&["run", &fixture("loop.bin").to_string_lossy()]);
    assert!(out.contains("exit: 10"), "out: {out}");
}

#[test]
fn run_executes_builtin_helpers() {
    // Previously these faulted with `UnknownHelper` on stdout; the
    // builtins registry executes them (printk is silent, first tick 0).
    let out = run_ok(&["run", &fixture("helper_printk.bin").to_string_lossy()]);
    assert!(out.contains("exit: 0"), "out: {out}");
    assert!(!out.contains("unknown helper"), "out: {out}");
    let out = run_ok(&["run", &fixture("helper_ktime.bin").to_string_lossy()]);
    assert!(out.contains("exit: 0"), "out: {out}");
    assert!(!out.contains("unknown helper"), "out: {out}");
    let out = run_ok(&["run", &fixture("helper_smp.bin").to_string_lossy()]);
    assert!(out.contains("exit: 0"), "out: {out}");
}

#[test]
fn run_trace_shows_steps() {
    let out = run_ok(&["run", "--trace", &fixture("mov_exit.bin").to_string_lossy()]);
    assert!(out.contains("PC 0"), "out: {out}");
    assert!(out.contains("exit: 1"), "out: {out}");
}

#[test]
fn verify_accepts_valid() {
    let out = run_ok(&["verify", &fixture("arith.bin").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    assert!(out.contains("6 PCs visited") || out.contains("PCs visited"), "out: {out}");
}

#[test]
fn verify_accepts_loop() {
    let out = run_ok(&["verify", &fixture("loop_1000_iters.bin").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
}

#[test]
fn verify_rejects_uninit() {
    let out = run_ok(&["verify", &fixture("uninit_read.bin").to_string_lossy()]);
    assert!(out.contains("rejected:"), "out: {out}");
}

#[test]
fn verify_rejects_illegal() {
    let out = run_ok(&["verify", &fixture("illegal.bin").to_string_lossy()]);
    assert!(out.contains("rejected:"), "out: {out}");
}

#[test]
fn verify_trace_emits_json() {
    let out = run_ok(&["verify", "--trace", &fixture("mov_exit.bin").to_string_lossy()]);
    let v: serde_json::Value = serde_json::from_str(&out).expect("trace is json");
    let arr = v.as_array().expect("trace is an array");
    assert_eq!(arr.len(), 2, "two PCs");
    assert_eq!(arr[0]["pc"], 0);
    assert_eq!(arr[1]["pc"], 1);
    assert_eq!(arr[0]["regs"][0]["type"], "scalar");
    assert_eq!(arr[0]["regs"][1]["type"], "not_init");
    assert_eq!(arr[0]["regs"][10]["type"], "stack_ptr");
}

#[test]
fn verify_max_iterations_flag_accepted() {
    let out = run_ok(&[
        "verify",
        "--max-iterations",
        "4",
        &fixture("loop_1000_iters.bin").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
}

#[test]
fn verify_rejects_unbounded_loop() {
    let out = run_ok(&["verify", &fixture("loop_unbounded.bin").to_string_lossy()]);
    assert!(out.contains("rejected:"), "out: {out}");
    assert!(out.contains("unbounded loop"), "names the verdict: {out}");
}

#[test]
fn verify_rejects_over_budget_loop() {
    let out = run_ok(&["verify", &fixture("loop_over_budget.bin").to_string_lossy()]);
    assert!(out.contains("rejected:"), "out: {out}");
    assert!(out.contains("exceeding budget"), "names the verdict: {out}");
}

#[test]
fn verify_loop_budget_flag_raises_ceiling() {
    // The 10M-bound loop fits a 100M-step budget: the flag only moves
    // the ceiling, provability still does the work.
    let out = run_ok(&[
        "verify",
        "--max-loop-steps",
        "100000000",
        &fixture("loop_over_budget.bin").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
}

#[test]
fn verify_maps_lookup() {
    let out = run_ok(&[
        "verify",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_hash_lookup.bin").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
}

#[test]
fn verify_maps_bad_fd_rejected() {
    let out = run_ok(&[
        "verify",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_bad_fd.bin").to_string_lossy(),
    ]);
    assert!(out.contains("rejected:"), "out: {out}");
    assert!(out.contains("bad map fd 99"), "out: {out}");
}

#[test]
fn verify_run_map_ranged_value_access() {
    // Ranged index into a map value: the hash byte narrows `[0,3]`,
    // the ranged add keeps a `MapPtr`, and the byte load exits 42.
    let out = run_ok(&["disasm", &fixture("map_ranged_value_access.bin").to_string_lossy()]);
    assert!(out.contains("add r0, r3"), "out: {out}");
    let out = run_ok(&[
        "verify",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_ranged_value_access.bin").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&[
        "run",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_ranged_value_access.bin").to_string_lossy(),
    ]);
    assert!(out.contains("exit: 42"), "out: {out}");
}

#[test]
fn verify_run_map_stride_value_access() {
    // Strided index into a map value: the `[0,1]` index times the
    // imm stride `*2` stays `[0,2]`, and the byte load exits 42.
    let out = run_ok(&["disasm", &fixture("map_stride_value_access.bin").to_string_lossy()]);
    assert!(out.contains("mul r3, 2"), "out: {out}");
    let out = run_ok(&[
        "verify",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_stride_value_access.bin").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&[
        "run",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_stride_value_access.bin").to_string_lossy(),
    ]);
    assert!(out.contains("exit: 42"), "out: {out}");
}

#[test]
fn verify_run_map_cmp_reg_index() {
    // Reg-reg comparison narrows the index: `r4 < r5` takes the
    // `[0,7]` index down to `[0,3]`, and the byte load exits 42.
    let out = run_ok(&["disasm", &fixture("map_cmp_reg_index.bin").to_string_lossy()]);
    assert!(out.contains("jge r4, r5"), "out: {out}");
    let out = run_ok(&[
        "verify",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_cmp_reg_index.bin").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&[
        "run",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_cmp_reg_index.bin").to_string_lossy(),
    ]);
    assert!(out.contains("exit: 42"), "out: {out}");
}

#[test]
fn verify_jmp32_clean_index() {
    // JMP32 clean path: hash byte 0 (`0x0A`) narrows `[0,15]`
    // (u32-contained), so `jne32 r2, 10` falls through, `- 8`
    // yields 2, and the fd-2 array byte exits 0.
    let out = run_ok(&["disasm", &fixture("jmp32_clean_index.bin").to_string_lossy()]);
    assert!(out.contains("jne r2, 10"), "out: {out}");
    let out = run_ok(&[
        "verify",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("jmp32_clean_index.bin").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&[
        "xdp",
        &fixture("jmp32_clean_index.bin").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
    ]);
    assert!(out.contains("xdp: XDP_ABORTED (0)"), "out: {out}");
}

#[test]
fn disasm_verify_xdp_map_pkt_key_access() {
    // Packet-keyed lookup: the narrowed `[0,3]` index builds a
    // packet key in place, and the array byte exits 42.
    let out = run_ok(&["disasm", &fixture("map_pkt_key_access.bin").to_string_lossy()]);
    assert!(out.contains("add r2, r3"), "out: {out}");
    let out = run_ok(&[
        "verify",
        "--packet-len",
        "54",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_pkt_key_access.bin").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&[
        "xdp",
        &fixture("map_pkt_key_access.bin").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
    ]);
    assert!(out.contains("XDP_UNKNOWN(42)"), "out: {out}");
}

#[test]
fn verify_maps_guarded_value_access() {
    let out = run_ok(&[
        "verify",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_guarded_value_access.bin").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
}

#[test]
fn verify_maps_null_deref_rejected() {
    let out = run_ok(&[
        "verify",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_lookup_null_load.bin").to_string_lossy(),
    ]);
    assert!(out.contains("rejected:"), "out: {out}");
    assert!(out.contains("null map pointer access"), "out: {out}");
}

#[test]
fn verify_maps_value_oob_rejected() {
    let out = run_ok(&[
        "verify",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_value_oob.bin").to_string_lossy(),
    ]);
    assert!(out.contains("rejected:"), "out: {out}");
    assert!(out.contains("map value out of bounds"), "out: {out}");
}

#[test]
fn verify_maps_misaligned_rejected() {
    let out = run_ok(&[
        "verify",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_value_misaligned.bin").to_string_lossy(),
    ]);
    assert!(out.contains("rejected:"), "out: {out}");
    assert!(out.contains("misaligned 4-byte access"), "out: {out}");
}

#[test]
fn run_maps_guarded_value_access() {
    let out = run_ok(&[
        "run",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_guarded_value_access.bin").to_string_lossy(),
    ]);
    assert!(out.contains("exit: 4660"), "out: {out}");
}

#[test]
fn run_maps_update_exits_zero() {
    let out = run_ok(&[
        "run",
        "--maps",
        &fixture("maps_example.json").to_string_lossy(),
        &fixture("map_array_update.bin").to_string_lossy(),
    ]);
    assert!(out.contains("exit: 0"), "out: {out}");
}

#[test]
fn maps_missing_file_errors() {
    let out = cli().args(["verify", "--maps", "/nonexistent/maps.json", "x"]).output().unwrap();
    assert!(!out.status.success(), "missing maps file should fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("maps"), "stderr names the maps file: {err}");
}

#[test]
fn maps_malformed_json_errors() {
    let dir = std::env::temp_dir().join("ebpf-lab-cli-test");
    fs::create_dir_all(&dir).unwrap();
    let bad = dir.join("bad-maps.json");
    fs::write(&bad, b"{not json").unwrap();
    let out = cli().args(["verify", "--maps", &bad.to_string_lossy(), "x"]).output().unwrap();
    assert!(!out.status.success(), "malformed maps file should fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("maps"), "stderr names the maps file: {err}");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn maps_oversized_fd_errors() {
    let dir = std::env::temp_dir().join("ebpf-lab-cli-test-bigfd");
    fs::create_dir_all(&dir).unwrap();
    let big = dir.join("big-fd-maps.json");
    fs::write(
        &big,
        br#"[{"fd":9999999999,"type":"hash","key_size":4,"value_size":8,"max_entries":2}]"#,
    )
    .unwrap();
    let out = cli()
        .args(["run", "--maps", &big.to_string_lossy(), &fixture("mov_exit.bin").to_string_lossy()])
        .output()
        .unwrap();
    assert!(!out.status.success(), "oversized fd should fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("exceeds maximum"), "stderr names the ceiling: {err}");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn missing_file_errors() {
    let out = cli().args(["inspect", "/nonexistent/program.bin"]).output().unwrap();
    assert!(!out.status.success(), "missing file should fail");
}

#[test]
fn inspect_lists_relocations() {
    let out = run_ok(&["inspect", &fixture("reloc_map_lookup.o").to_string_lossy()]);
    assert!(out.contains("Relocations: 1"), "count: {out}");
    assert!(out.contains("my_map"), "symbol: {out}");
    assert!(out.contains("r_type 1"), "raw code: {out}");
}

#[test]
fn inspect_lists_data_sections() {
    let out = run_ok(&["inspect", &fixture("rodata_lookup.o").to_string_lossy()]);
    assert!(out.contains("Relocations: 1"), "count: {out}");
    assert!(out.contains(".rodata"), "symbol: {out}");
    assert!(out.contains("Data sections: 1"), "sections: {out}");
    assert!(out.contains("data .rodata (16 bytes)"), "listing: {out}");
}

#[test]
fn verify_rodata_accepts_with_packet_context() {
    // The probe spills the (XDP-initialized) context pointer; default
    // entry rejects the uninitialized read instead.
    let out =
        run_ok(&["verify", "--packet-len", "64", &fixture("rodata_lookup.o").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
}

#[test]
fn verify_rodata_rejects_without_context() {
    let out = run_ok(&["verify", &fixture("rodata_lookup.o").to_string_lossy()]);
    assert!(out.contains("rejected:"), "out: {out}");
    assert!(out.contains("r1"), "names the register: {out}");
}

#[test]
fn xdp_rodata_exit_value() {
    // Constant index: `table[2]` is 30 regardless of the packet.
    let out = run_ok(&[
        "xdp",
        &fixture("rodata_lookup.o").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
    ]);
    assert!(out.contains("(30)"), "out: {out}");
}

#[test]
fn inspect_lists_mutable_data_sections() {
    // Writable in ELF (`WA`), staged writable by the lab: the listing
    // marks the section's staged permissions.
    let out = run_ok(&["inspect", &fixture("data_lookup.o").to_string_lossy()]);
    assert!(out.contains("Relocations: 1"), "count: {out}");
    assert!(out.contains(".data"), "symbol: {out}");
    assert!(out.contains("Data sections: 1"), "sections: {out}");
    assert!(out.contains("data .data (16 bytes, writable)"), "listing: {out}");
}

#[test]
fn verify_and_run_writable_data() {
    // `counter = 41; counter += 1` round-trips through staged `.data`.
    let out = run_ok(&["verify", &fixture("writable_data.o").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&["run", &fixture("writable_data.o").to_string_lossy()]);
    assert!(out.contains("exit: 42"), "out: {out}");
}

#[test]
fn verify_and_run_btf_id_global() {
    let target = fixture("btf_id_global.o").to_string_lossy().into_owned();
    let out = run_ok(&["inspect", &target]);
    assert!(out.contains("r_type 1"), "out: {out}");
    let out = run_ok(&["verify", "--packet-len", "54", "--target-btf", &target, &target]);
    assert!(out.contains("verified:"), "out: {out}");
    assert!(out.contains("crosses a member boundary"), "out: {out}");
    let out = run_ok(&["run", "--target-btf", &target, &target]);
    assert!(out.contains("exit: 90"), "out: {out}");
}

#[test]
fn btf_id_requires_target_btf() {
    let target = fixture("btf_id_global.o").to_string_lossy().into_owned();
    let out = cli().args(["verify", &target]).output().unwrap();
    assert!(!out.status.success(), "BTF-ID without target BTF should fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--target-btf"), "stderr names the requirement: {err}");
}

#[test]
fn verify_and_run_btf_typed_map() {
    // In-member loads verify against the staged BTF layout; the
    // cross-member twin rejects with the member variant (bounds phase,
    // before alignment), never a VM fault.
    // Rejections print per entry without failing the command; both
    // verdicts must appear on stdout.
    let out = run_ok(&[
        "verify",
        "--maps",
        &fixture("maps_named.json").to_string_lossy(),
        &fixture("btf_typed_map.o").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
    assert!(out.contains("crosses a member boundary"), "out: {out}");
}

#[test]
fn run_identity_helpers() {
    let pid = fixture("identity_pid_tgid.bin").to_string_lossy().into_owned();
    let ids = fixture("identity_uid_gid.bin").to_string_lossy().into_owned();
    let out = run_ok(&["disasm", &pid]);
    assert!(out.contains("call 14"), "out: {out}");
    let out = run_ok(&["disasm", &ids]);
    assert!(out.contains("call 15"), "out: {out}");
    for path in [&pid, &ids] {
        let out = run_ok(&["verify", path]);
        assert!(out.contains("verified:"), "out: {out}");
    }
    let out = run_ok(&["run", &pid]);
    assert!(out.contains("exit: 4104"), "out: {out}");
    let out = run_ok(&["run", &ids]);
    assert!(out.contains("exit: 4106"), "out: {out}");
}

#[test]
fn verify_and_run_kfunc_and_map_value() {
    let maps = fixture("maps_kfunc.json").to_string_lossy().into_owned();
    let kfunc = fixture("kfunc_rdonly_cast.o").to_string_lossy().into_owned();
    let value = fixture("map_value_direct.o").to_string_lossy().into_owned();

    let out = run_ok(&["inspect", &kfunc]);
    assert!(out.contains("bpf_rdonly_cast"), "out: {out}");
    for path in [&kfunc, &value] {
        let out = run_ok(&["verify", "--maps", &maps, "--packet-len", "54", path]);
        assert!(out.contains("verified:"), "out: {out}");
    }
    let out = run_ok(&["run", "--maps", &maps, &kfunc]);
    assert!(out.contains("exit: 7"), "out: {out}");
    let out = run_ok(&["run", "--maps", &maps, &value]);
    assert!(out.contains("exit: 20"), "out: {out}");
}

#[test]
fn verify_and_run_btf_typed_data() {
    // `.BTF`-typed globals in `.rodata` and `.data`: the in-member
    // entry verifies, the cross-member word load rejects with the
    // data-specific variant, and the runtime value roundtrips.
    let out = run_ok(&["inspect", &fixture("btf_typed_data.o").to_string_lossy()]);
    assert!(out.contains("reloc"), "out: {out}");
    assert!(out.contains(".rodata"), "out: {out}");
    assert!(out.contains(".data"), "out: {out}");
    let out =
        run_ok(&["verify", "--packet-len", "54", &fixture("btf_typed_data.o").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    assert!(out.contains("crosses a member boundary"), "out: {out}");
    let out = run_ok(&["run", &fixture("btf_typed_data.o").to_string_lossy()]);
    assert!(out.contains("exit: 90"), "out: {out}");
}

#[test]
fn run_btf_typed_map_null_lookup() {
    // Empty map: lookup misses, both entries exit 0 without faulting.
    let out = run_ok(&[
        "run",
        "--maps",
        &fixture("maps_named.json").to_string_lossy(),
        &fixture("btf_typed_map.o").to_string_lossy(),
    ]);
    assert!(out.contains("exit: 0"), "out: {out}");
}

#[test]
fn btf_value_size_mismatch_errors() {
    // A BTF-resolved size that disagrees with the JSON value_size is a
    // provably wrong config: fail loudly, naming the map and fd.
    let dir = std::env::temp_dir().join("ebpf-lab-cli-test-btf-size");
    fs::create_dir_all(&dir).unwrap();
    let bad = dir.join("mismatch-maps.json");
    fs::write(
        &bad,
        br#"[{"fd":1,"type":"hash","key_size":4,"value_size":16,"max_entries":16,"initial":{},"name":"my_map"}]"#,
    )
    .unwrap();
    let out = cli()
        .args([
            "verify",
            "--maps",
            &bad.to_string_lossy(),
            &fixture("btf_typed_map.o").to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "size mismatch should fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("my_map"), "stderr names the map: {err}");
    assert!(err.contains("value_size"), "stderr names the field: {err}");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn verify_and_run_bss_zero() {
    // Uninitialized statics read zero from zero-filled `.bss`.
    let out = run_ok(&["verify", &fixture("bss_zero.o").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&["run", &fixture("bss_zero.o").to_string_lossy()]);
    assert!(out.contains("exit: 0"), "out: {out}");
}

#[test]
fn optimize_writable_data_keeps_stores() {
    // Stores are opaque to the optimizer: the roundtrip survives, only
    // the `optimized:` line is pinned (running the flat output
    // standalone has no staged image to link).
    let out_path = temp_out("writable_links");
    let out = run_ok(&[
        "optimize",
        &fixture("writable_data.o").to_string_lossy(),
        "-o",
        &out_path.to_string_lossy(),
    ]);
    assert!(out.contains("optimized:"), "out: {out}");
    let dis = run_ok(&["disasm", &out_path.to_string_lossy()]);
    assert!(dis.contains("*(w *)"), "store survives: {dis}");
}

#[test]
fn verify_data_accepts_with_packet_context() {
    // Same spill shape as the `.rodata` probe: the context pointer is
    // only initialized under a packet length.
    let out =
        run_ok(&["verify", "--packet-len", "64", &fixture("data_lookup.o").to_string_lossy()]);
    assert!(out.contains("verified:"), "out: {out}");
}

#[test]
fn verify_data_rejects_without_context() {
    let out = run_ok(&["verify", &fixture("data_lookup.o").to_string_lossy()]);
    assert!(out.contains("rejected:"), "out: {out}");
    assert!(out.contains("r1"), "names the register: {out}");
}

#[test]
fn xdp_data_exit_value() {
    // Constant index: `dtable[2]` is 33 regardless of the packet.
    let out = run_ok(&[
        "xdp",
        &fixture("data_lookup.o").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
    ]);
    assert!(out.contains("(33)"), "out: {out}");
}

#[test]
fn verify_and_run_subprog_loop_call() {
    // Bounded loop around a linked subprogram call: trips compose
    // with the callee cost and verify; `run` without a packet takes
    // the null-ctx exit, `xdp` runs all ten iterations.
    let out = run_ok(&[
        "verify",
        &fixture("subprog_loop_call.o").to_string_lossy(),
        "--packet-len",
        "64",
    ]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&["run", &fixture("subprog_loop_call.o").to_string_lossy()]);
    assert!(out.contains("exit: 0"), "out: {out}");
    let out = run_ok(&[
        "xdp",
        &fixture("subprog_loop_call.o").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
    ]);
    assert!(out.contains("(100)"), "out: {out}");
}

#[test]
fn optimize_data_links_without_maps() {
    // Data addresses are self-contained (staged from the file itself),
    // so unlike map-fd relocs they need no `--maps` table to optimize.
    let out_path = temp_out("data_links");
    let out = run_ok(&[
        "optimize",
        &fixture("data_lookup.o").to_string_lossy(),
        "-o",
        &out_path.to_string_lossy(),
    ]);
    assert!(out.contains("optimized:"), "out: {out}");
}

#[test]
fn inspect_lists_btf_sections() {
    let out = run_ok(&["inspect", &fixture("reloc_btf.o").to_string_lossy()]);
    assert!(out.contains("BTF: .BTF ("), "btf: {out}");
    assert!(out.contains("BTF: .BTF.ext ("), "btf ext: {out}");
    // The debug object keeps the program's map reloc.
    assert!(out.contains("my_map"), "reloc survives -g: {out}");
}

#[test]
fn inspect_lists_btf_func_and_line_info() {
    let out = run_ok(&["inspect", &fixture("reloc_btf.o").to_string_lossy()]);
    assert!(out.contains("BTF.ext func xdp: 1"), "out: {out}");
    assert!(out.contains("  0: type_id 7"), "out: {out}");
    assert!(out.contains("BTF.ext line xdp: 3"), "out: {out}");
    assert!(out.contains("  0: prog.c:20:9"), "out: {out}");
    assert!(out.contains("  32: prog.c:21:17"), "out: {out}");
    assert!(out.contains("  88: prog.c:25:1"), "out: {out}");
}

#[test]
fn inspect_reports_no_btf() {
    let out = run_ok(&["inspect", &fixture("mov_exit.bin").to_string_lossy()]);
    assert!(out.contains("BTF: none"), "out: {out}");
    assert!(!out.contains("BTF.ext func"), "out: {out}");
    assert!(!out.contains("BTF.ext line"), "out: {out}");
    let out = run_ok(&["inspect", &fixture("reloc_map_lookup.o").to_string_lossy()]);
    assert!(out.contains("BTF: none"), "out: {out}");
}

#[test]
fn verify_and_run_debug_object() {
    let out = run_ok(&[
        "verify",
        &fixture("reloc_btf.o").to_string_lossy(),
        "--maps",
        &fixture("maps_named.json").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
    let out = run_ok(&[
        "run",
        &fixture("reloc_btf.o").to_string_lossy(),
        "--maps",
        &fixture("maps_named.json").to_string_lossy(),
    ]);
    assert!(out.contains("exit: 1"), "out: {out}");
}

#[test]
fn core_relocations_are_required_and_applied_before_execution() {
    let program = fixture("core_local.o");
    let target = fixture("core_target.o");
    let packet = fixture("pkt_ipv4_tcp.pkt");
    let output = temp_out("core-optimize");

    for args in [
        vec!["run", program.to_str().unwrap()],
        vec!["verify", program.to_str().unwrap()],
        vec!["xdp", program.to_str().unwrap(), packet.to_str().unwrap()],
        vec!["optimize", program.to_str().unwrap(), "-o", output.to_str().unwrap()],
    ] {
        let result = cli().args(&args).output().unwrap();
        assert!(!result.status.success(), "unresolved CO-RE must fail: {args:?}");
        let err = String::from_utf8_lossy(&result.stderr);
        assert!(err.contains("CO-RE") && err.contains("--target-btf"), "stderr: {err}");
    }
    assert!(!output.exists(), "unresolved CO-RE must not write bytecode");

    // The target moves pid from byte offset 0 to byte offset 8.
    let run = run_ok(&["run", program.to_str().unwrap(), "--target-btf", target.to_str().unwrap()]);
    assert!(run.contains("exit: 8"), "relocated run: {run}");
    let verify = run_ok(&[
        "verify",
        "--trace",
        program.to_str().unwrap(),
        "--target-btf",
        target.to_str().unwrap(),
    ]);
    let trace: serde_json::Value = serde_json::from_str(&verify).unwrap();
    assert_eq!(trace[0]["regs"][0]["range"], serde_json::json!([8, 8]));
    let xdp = run_ok(&[
        "xdp",
        program.to_str().unwrap(),
        packet.to_str().unwrap(),
        "--target-btf",
        target.to_str().unwrap(),
    ]);
    assert!(xdp.contains("(8)"), "relocated xdp: {xdp}");

    // Raw BTF has no ELF wrapper, as with /sys/kernel/btf/vmlinux.
    let target_bytes = fs::read(&target).unwrap();
    let start = target_bytes.windows(4).position(|bytes| bytes == [0x9f, 0xeb, 1, 0]).unwrap();
    let header = &target_bytes[start..];
    let word = |offset| {
        usize::try_from(u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap())).unwrap()
    };
    let end = start + word(4) + word(16) + word(20);
    let raw_target = temp_out("core-raw-btf");
    fs::write(&raw_target, &target_bytes[start..end]).unwrap();
    let raw_run =
        run_ok(&["run", program.to_str().unwrap(), "--target-btf", raw_target.to_str().unwrap()]);
    assert!(raw_run.contains("exit: 8"), "raw BTF run: {raw_run}");
    fs::remove_file(raw_target).unwrap();
}

#[test]
fn core_relocation_reports_invalid_target() {
    let program = fixture("core_local.o");
    for command in ["run", "verify", "xdp"] {
        let mut cmd = cli();
        cmd.arg(command).arg(&program);
        if command == "xdp" {
            cmd.arg(fixture("pkt_ipv4_tcp.pkt"));
        }
        let result = cmd.arg("--target-btf").arg(fixture("reloc_map_lookup.o")).output().unwrap();
        assert!(!result.status.success(), "missing target BTF must fail for {command}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("target BTF"));

        let mut cmd = cli();
        cmd.arg(command).arg(&program);
        if command == "xdp" {
            cmd.arg(fixture("pkt_ipv4_tcp.pkt"));
        }
        let result = cmd.arg("--target-btf").arg(fixture("reloc_btf.o")).output().unwrap();
        assert!(!result.status.success(), "incompatible target must fail for {command}");
        let err = String::from_utf8_lossy(&result.stderr);
        assert!(err.contains("CO-RE target not found"), "stderr: {err}");
    }
}

#[test]
fn verify_links_relocs_with_named_maps() {
    let out = run_ok(&[
        "verify",
        &fixture("reloc_map_lookup.o").to_string_lossy(),
        "--maps",
        &fixture("maps_named.json").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
}

#[test]
fn subprogram_call_verifies_and_runs() {
    let fixture_path = fixture("subprog_call.o");
    let verify = run_ok(&["verify", &fixture_path.to_string_lossy()]);
    assert!(verify.contains("verified:"), "verify: {verify}");
    let run = run_ok(&["run", &fixture_path.to_string_lossy()]);
    assert!(run.contains("exit: 83"), "run: {run}");
}

#[test]
fn recursive_subprogram_rejects_verification() {
    let fixture_path = fixture("subprog_recursive.o");
    let verify = run_ok(&["verify", "--packet-len", "64", &fixture_path.to_string_lossy()]);
    assert!(verify.contains("recursive subprogram call"), "verify: {verify}");
}

#[test]
fn optimize_subprogram_calls_roundtrip() {
    // `subprog_call.o` optimizes with a renumbered sidecar: the printed
    // call sites restage the flat output for both execution and
    // verification.
    let output = temp_out("subprogram-links");
    let result = run_ok(&[
        "optimize",
        &fixture("subprog_call.o").to_string_lossy(),
        "-o",
        &output.to_string_lossy(),
    ]);
    assert!(result.contains("optimized: "), "output: {result}");
    let sites = result
        .lines()
        .find_map(|line| line.strip_prefix("subprogram calls at: "))
        .unwrap_or_else(|| panic!("missing sidecar line: {result}"));
    let out = run_ok(&["run", &output.to_string_lossy(), "--call-sites", sites]);
    assert!(out.contains("exit: 83"), "out: {out}");
    let out = run_ok(&["verify", &output.to_string_lossy(), "--call-sites", sites]);
    assert!(out.contains("verified: "), "out: {out}");
    // Bad flag values reject loudly: non-numeric and out-of-range.
    let out = run_ok(&["run", &output.to_string_lossy(), "--call-sites", "bogus"]);
    assert!(out.contains("error: "), "out: {out}");
    let out = run_ok(&["run", &output.to_string_lossy(), "--call-sites", "999"]);
    assert!(out.contains("error: "), "out: {out}");
}

#[test]
fn run_executes_linked_relocs() {
    // Key 0 is absent from the empty map: lookup misses, exit is XDP_DROP.
    let out = run_ok(&[
        "run",
        &fixture("reloc_map_lookup.o").to_string_lossy(),
        "--maps",
        &fixture("maps_named.json").to_string_lossy(),
    ]);
    assert!(out.contains("exit: 1"), "out: {out}");
}

#[test]
fn verify_unresolved_reloc_fails() {
    let out =
        cli().args(["verify", &fixture("reloc_map_lookup.o").to_string_lossy()]).output().unwrap();
    assert!(!out.status.success(), "unresolved reloc should fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unresolved map symbol"), "stderr names the symbol: {err}");
    assert!(err.contains("my_map"), "stderr names the map: {err}");
}

#[test]
fn optimize_reloc_without_maps_fails() {
    let out = cli()
        .args([
            "optimize",
            &fixture("reloc_map_lookup.o").to_string_lossy(),
            "-o",
            &temp_out("reloc-fail").to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "unlinked reloc should fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("my_map"), "stderr names the map: {err}");
}

#[test]
fn xdp_pass_and_drop_actions() {
    let pass = run_ok(&[
        "xdp",
        &fixture("xdp_ethertype_pass.bin").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
    ]);
    assert!(pass.contains("xdp: XDP_PASS (2)"), "out: {pass}");
    let drop = run_ok(&[
        "xdp",
        &fixture("xdp_ethertype_pass.bin").to_string_lossy(),
        &fixture("pkt_arp.pkt").to_string_lossy(),
    ]);
    assert!(drop.contains("xdp: XDP_DROP (1)"), "out: {drop}");
}

#[test]
fn xdp_rejects_unguarded_packet_access() {
    let out = run_ok(&[
        "xdp",
        &fixture("xdp_unguarded_access.bin").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
    ]);
    assert!(out.contains("rejected:"), "out: {out}");
    assert!(out.contains("packet out of bounds"), "out: {out}");
}

#[test]
fn xdp_rejects_truncated_packet() {
    // 10-byte frame: the offset-12 ethertype load is past the end.
    let out = run_ok(&[
        "xdp",
        &fixture("xdp_ethertype_pass.bin").to_string_lossy(),
        &fixture("pkt_short.pkt").to_string_lossy(),
    ]);
    assert!(out.contains("rejected:"), "out: {out}");
    assert!(out.contains("packet out of bounds"), "out: {out}");
}

#[test]
fn xdp_trace_shows_packet_loads() {
    let out = run_ok(&[
        "xdp",
        "--trace",
        &fixture("xdp_ethertype_pass.bin").to_string_lossy(),
        &fixture("pkt_ipv4_tcp.pkt").to_string_lossy(),
    ]);
    assert!(out.contains("PC 0"), "out: {out}");
    assert!(out.contains("ethertype=IPv4"), "out: {out}");
    assert!(out.contains("xdp: XDP_PASS (2)"), "out: {out}");
}

#[test]
fn verify_packet_len_flag_accepts_bounded_access() {
    let out = run_ok(&[
        "verify",
        "--packet-len",
        "54",
        &fixture("xdp_ethertype_pass.bin").to_string_lossy(),
    ]);
    assert!(out.contains("verified:"), "out: {out}");
}

#[test]
fn verify_without_packet_context_rejects() {
    let out = run_ok(&["verify", &fixture("xdp_ethertype_pass.bin").to_string_lossy()]);
    assert!(out.contains("rejected:"), "out: {out}");
    assert!(out.contains("uninitialized register r1"), "out: {out}");
}

#[test]
fn xdp_missing_packet_file_errors() {
    let out = cli()
        .args(["xdp", &fixture("xdp_pass.bin").to_string_lossy(), "/nonexistent/pkt.bin"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "missing packet file should fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("packet"), "stderr names the packet file: {err}");
}

#[test]
fn optimize_shrinks_redundant() {
    let out = temp_out("shrinks_redundant");
    let report = run_ok(&[
        "optimize",
        &fixture("opt_redundant.bin").to_string_lossy(),
        "-o",
        &out.to_string_lossy(),
    ]);
    assert!(report.contains("optimized: 6 -> 2 instructions"), "report: {report}");
    let run = run_ok(&["run", &out.to_string_lossy()]);
    assert!(run.contains("exit: 30"), "run: {run}");
}

#[test]
fn optimize_shrinks_copies_and_dead_code() {
    let out = temp_out("shrinks_copies");
    let report = run_ok(&[
        "optimize",
        &fixture("opt_copy_chain.bin").to_string_lossy(),
        "-o",
        &out.to_string_lossy(),
    ]);
    assert!(report.contains("optimized: 5 -> 2 instructions"), "report: {report}");
    let out = temp_out("shrinks_dead");
    let report = run_ok(&[
        "optimize",
        &fixture("opt_dead_code.bin").to_string_lossy(),
        "-o",
        &out.to_string_lossy(),
    ]);
    assert!(report.contains("optimized: 3 -> 2 instructions"), "report: {report}");
}

#[test]
fn optimize_preserves_branches() {
    // The diamond keeps its shape (exit 25 on the taken path) while the
    // per-arm constants fold: run both, compare exit lines.
    let out = temp_out("preserves_branches");
    let report = run_ok(&[
        "optimize",
        &fixture("opt_branch_preserved.bin").to_string_lossy(),
        "-o",
        &out.to_string_lossy(),
    ]);
    assert!(report.contains("optimized:"), "report: {report}");
    let before = run_ok(&["run", &fixture("opt_branch_preserved.bin").to_string_lossy()]);
    let after = run_ok(&["run", &out.to_string_lossy()]);
    assert!(before.contains("exit: 25"), "before: {before}");
    assert!(after.contains("exit: 25"), "after: {after}");
}

#[test]
fn optimize_is_idempotent() {
    let once = optimize_fixture("opt_redundant.bin", "idempotent_once");
    let twice_path = temp_out("idempotent_twice");
    run_ok(&["optimize", &once.to_string_lossy(), "-o", &twice_path.to_string_lossy()]);
    let (once, twice) = (fs::read(&once).unwrap(), fs::read(&twice_path).unwrap());
    assert_eq!(twice, once, "second pass must be a fixpoint");
}

#[test]
fn optimize_missing_input_errors() {
    let out = cli()
        .args(["optimize", "/nonexistent/program.bin", "-o", "/tmp/ebpf-lab-nope.bin"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "missing input should fail");
}

#[test]
fn optimize_bad_output_errors() {
    let out = cli()
        .args([
            "optimize",
            &fixture("mov_exit.bin").to_string_lossy(),
            "-o",
            "/nonexistent-dir-ebpf-lab/out.bin",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "unwritable output should fail");
}

#[test]
fn optimize_illegal_errors() {
    // `Unknown` opcodes refuse at construction with a printed error line.
    let out = temp_out("illegal");
    let run = cli()
        .args(["optimize", &fixture("illegal.bin").to_string_lossy(), "-o", &out.to_string_lossy()])
        .output()
        .unwrap();
    assert!(run.status.success(), "refusal prints, exit stays zero");
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(stdout.contains("error:"), "stdout: {stdout}");
}
