//! End-to-end verifier tests over the shared fixture corpus.
//!
//! Acceptance: every valid fixture verifies. Rejection: each invalid
//! fixture fails with its exact `VerifyError` variant.

#![allow(clippy::unwrap_used)]

mod common;

use std::assert_matches;
use std::collections::BTreeMap;

use common::fixtures::decode_fixture as fixture;
use common::maps::test_maps;
use ebpf_verifier::{VerifyError, verify};

fn verify_fixture(
    name: &str,
) -> Result<ebpf_verifier::VerifiedProgram, ebpf_verifier::VerifyError> {
    let insns = fixture(name);
    let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
    verify(&insns, &cfg)
}

/// Verify hand-assembled bytes with the shared test maps installed.
///
/// The inline map tests differ only in their byte payload; the
/// decode → cfg → `with_maps` harness lives here once.
fn verify_map_bytes(bytes: &[u8]) -> Result<ebpf_verifier::VerifiedProgram, VerifyError> {
    let insns = ebpf_isa::decode_program(bytes).unwrap();
    let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
    let config = ebpf_verifier::VerifyConfig::with_maps(test_maps());
    ebpf_verifier::verify_with_config(&insns, &cfg, &config)
}

#[test]
fn recursive_subprogram_call_rejects() {
    let words = [
        [0xb7, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00],
        [0x85, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        [0x85, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        [0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    ];
    let bytes: Vec<u8> = words.into_iter().flatten().collect();
    let insns = ebpf_isa::decode_program(&bytes).unwrap();
    let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
    let config = ebpf_verifier::VerifyConfig::with_packet_len(64).with_call_sites(vec![1, 2]);
    assert_matches!(
        ebpf_verifier::verify_with_config(&insns, &cfg, &config),
        Err(VerifyError::RecursiveCall { .. })
    );
}

#[test]
fn verify_error_compares_by_value() {
    // `PartialEq` lets tests pin exact diagnostics with `assert_eq!`.
    assert_eq!(
        VerifyError::UninitRegister { pc: 0, reg: 1 },
        VerifyError::UninitRegister { pc: 0, reg: 1 }
    );
    assert_ne!(
        VerifyError::UninitRegister { pc: 0, reg: 1 },
        VerifyError::UninitRegister { pc: 0, reg: 2 }
    );
}

#[test]
fn accepts_valid_fixtures() {
    for name in [
        "mov_exit.bin",
        "arith.bin",
        "branch.bin",
        "branch_untaken.bin",
        "diamond.bin",
        "stack.bin",
        "loop.bin",
        "loop_1000_iters.bin",
        "helper_prandom.bin",
        "helper_ktime.bin",
        "helper_printk.bin",
        "identity_pid_tgid.bin",
        "identity_uid_gid.bin",
        "endian.bin",
    ] {
        verify_fixture(name).unwrap_or_else(|e| panic!("{name} should verify: {e}"));
    }
}

#[test]
fn accepts_loop_bounded() {
    // loop.bin counts r0/r1 to 10 via a back edge; widening converges
    // and the exit r0 range covers the loop result.
    let result = verify_fixture("loop.bin").expect("loop.bin should verify");
    assert!(result.total_pc >= 6);
}

#[test]
fn accepts_loop_1000_iters() {
    let result = verify_fixture("loop_1000_iters.bin").expect("loop_1000_iters.bin should verify");
    assert!(result.total_pc >= 6);
}

#[test]
fn accepts_helper_prandom() {
    verify_fixture("helper_prandom.bin").expect("helper_prandom.bin should verify");
}

#[test]
fn accepts_helper_ktime() {
    verify_fixture("helper_ktime.bin").expect("helper_ktime.bin should verify");
}

#[test]
fn accepts_helper_printk() {
    verify_fixture("helper_printk.bin").expect("helper_printk.bin should verify");
}

#[test]
fn accepts_helper_smp() {
    verify_fixture("helper_smp.bin").expect("helper_smp.bin should verify");
}

#[test]
fn rejects_map_call_with_uninit_fd() {
    // r1 never written: the fd cannot resolve.
    let bytes = [
        0x85u8, 0, 0, 0, 1, 0, 0, 0, // call 1
        0x95, 0, 0, 0, 0, 0, 0, 0, // exit
    ];
    let err = verify_map_bytes(&bytes).unwrap_err();
    assert_matches!(err, VerifyError::UninitRegister { reg: 1, .. }, "unexpected: {err}");
}

#[test]
fn rejects_map_call_with_pointer_fd() {
    // r1 is a stack pointer, not a scalar fd.
    let bytes = [
        0xbfu8, 0xa1, 0, 0, 0, 0, 0, 0, // mov r1, r10
        0x85, 0, 0, 0, 1, 0, 0, 0, // call 1
        0x95, 0, 0, 0, 0, 0, 0, 0, // exit
    ];
    let err = verify_map_bytes(&bytes).unwrap_err();
    assert_matches!(err, VerifyError::TypeMismatch { .. }, "unexpected: {err}");
}

#[test]
fn fuzzy_fd_degrades_to_top() {
    // Diamond merges r1 = 1 and r1 = 2, so the fd is [1, 2]: lookup
    // cannot tie to one descriptor and returns Top, which still verifies.
    // r0 = Top at exit is initialized (Top is a value, not NotInit).
    let bytes = [
        0xb7u8, 0x02, 0, 0, 10, 0, 0, 0, // mov r2, 10
        0x15, 0x02, 1, 0, 10, 0, 0, 0, // jeq r2, 10, +1 (taken)
        0xb7, 0x01, 0, 0, 2, 0, 0, 0, // mov r1, 2 (fallthrough arm)
        0xb7, 0x01, 0, 0, 1, 0, 0, 0, // mov r1, 1 (taken arm lands here)
        0xbf, 0xa2, 0, 0, 0, 0, 0, 0, // mov r2, r10
        0x07, 0x02, 0, 0, 0xf8, 0xff, 0xff, 0xff, // add r2, -8
        0x62, 0x0a, 0xf8, 0xff, 1, 0, 0, 0, // stw [r10-8], 1 (key)
        0x85, 0, 0, 0, 1, 0, 0, 0, // call 1
        0x95, 0, 0, 0, 0, 0, 0, 0, // exit
    ];
    verify_map_bytes(&bytes).expect("fuzzy fd should degrade gracefully");
}

#[test]
fn no_trace_verdict_matches() {
    // The trace entry point must not change accept/reject: same PCs,
    // populated vs empty trace.
    for name in ["mov_exit.bin", "loop.bin", "loop_1000_iters.bin", "helper_prandom.bin"] {
        let insns = fixture(name);
        let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
        let traced =
            ebpf_verifier::verify_traced(&insns, &cfg, &ebpf_verifier::VerifyConfig::default())
                .expect("should verify");
        let untraced = verify(&insns, &cfg).expect("should verify without trace");
        assert_eq!(traced.total_pc, untraced.total_pc, "{name} pc count diverged");
        assert!(!traced.trace.is_empty(), "{name} trace should be populated");
        assert!(untraced.trace.is_empty(), "{name} trace should be empty");
    }
}

fn verify_fixture_with_maps(
    name: &str,
    maps: Vec<ebpf_verifier::MapDesc>,
) -> Result<ebpf_verifier::VerifiedProgram, ebpf_verifier::VerifyError> {
    let insns = fixture(name);
    let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
    let config = ebpf_verifier::VerifyConfig::with_maps(maps);
    ebpf_verifier::verify_with_config(&insns, &cfg, &config)
}

/// Verify a fixture with a concrete packet length installed.
fn verify_fixture_with_packet(
    name: &str,
    packet_len: usize,
) -> Result<ebpf_verifier::VerifiedProgram, ebpf_verifier::VerifyError> {
    let insns = fixture(name);
    let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
    let config = ebpf_verifier::VerifyConfig::with_packet_len(packet_len);
    ebpf_verifier::verify_with_config(&insns, &cfg, &config)
}

#[test]
fn accepts_map_hash_lookup() {
    verify_fixture_with_maps("map_hash_lookup.bin", test_maps())
        .expect("map_hash_lookup.bin should verify");
}

#[test]
fn accepts_map_guarded_value_access() {
    verify_fixture_with_maps("map_guarded_value_access.bin", test_maps())
        .expect("map_guarded_value_access.bin should verify");
}

#[test]
fn rejects_map_null_load() {
    assert_matches!(
        verify_fixture_with_maps("map_lookup_null_load.bin", test_maps()),
        Err(VerifyError::NullMapPtrAccess { register: 0, fd: 1, .. })
    );
}

#[test]
fn rejects_map_value_oob() {
    assert_matches!(
        verify_fixture_with_maps("map_value_oob.bin", test_maps()),
        Err(VerifyError::MapValueOutOfBounds { fd: 1, offset: 8, size: 8, value_size: 8, .. })
    );
}

#[test]
fn rejects_map_value_misaligned() {
    assert_matches!(
        verify_fixture_with_maps("map_value_misaligned.bin", test_maps()),
        Err(VerifyError::MisalignedAccess { .. })
    );
}

#[test]
fn accepts_map_array_update() {
    verify_fixture_with_maps("map_array_update.bin", test_maps())
        .expect("map_array_update.bin should verify");
}

#[test]
fn rejects_map_bad_fd() {
    assert_matches!(
        verify_fixture_with_maps("map_bad_fd.bin", test_maps()),
        Err(VerifyError::BadMapFd { fd: 99, .. })
    );
}

#[test]
fn oversized_map_fd_capped_not_allocated() {
    // A hostile `--maps` file with an enormous fd must not force a
    // multi-gigabyte table: the entry is dropped from the capped table
    // and verification completes normally.
    let mut maps = test_maps();
    maps.push(ebpf_verifier::MapDesc {
        fd: i64::MAX,
        map_type: ebpf_verifier::MapType::Hash,
        key_size: 4,
        value_size: 8,
        max_entries: 1,
        initial: BTreeMap::new(),
        name: None,
        btf_value: None,
    });
    verify_fixture_with_maps("mov_exit.bin", maps).expect("capped table should verify");
}

#[test]
fn rejects_map_call_without_maps() {
    // No descriptors installed: even fd 1 is unknown.
    assert_matches!(verify_fixture("map_hash_lookup.bin"), Err(VerifyError::BadMapFd { .. }));
}

#[test]
fn rejects_map_lookup_with_uninit_key() {
    // Key pointer never written: the VM would fault reading the key.
    // Hand-built: ldimm r1, 1 / mov r2, r10 (no offset store) / call 1 / exit.
    // r2 points at [r10+0], which is out of the stack window anyway;
    // either StackOverflow or UninitStackRead is a sound rejection.
    let bytes = [
        0x18u8, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ldimm r1, 1
        0xbf, 0xa2, 0, 0, 0, 0, 0, 0, // mov r2, r10
        0x85, 0, 0, 0, 1, 0, 0, 0, // call 1
        0x95, 0, 0, 0, 0, 0, 0, 0, // exit
    ];
    let err = verify_map_bytes(&bytes).unwrap_err();
    assert!(
        matches!(err, VerifyError::StackOverflow { .. } | VerifyError::UninitStackRead { .. }),
        "unexpected: {err}"
    );
}

#[test]
fn rejects_map_value_oob_before_misaligned() {
    // The access at offset 9/size 4 fails BOTH checks (end 13 > 8 and
    // 9 % 4 != 0): the error must be `MapValueOutOfBounds`, pinning the
    // bounds-before-alignment diagnostic order the VM uses.
    let bytes = [
        0x18u8, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ldimm r1, 1
        0xbf, 0xa2, 0, 0, 0, 0, 0, 0, // mov r2, r10
        0x07, 0x02, 0, 0, 0xf8, 0xff, 0xff, 0xff, // add r2, -8
        0x62, 0x0a, 0xf8, 0xff, 1, 0, 0, 0, // stw [r10-8], 1 (key)
        0x85, 0, 0, 0, 1, 0, 0, 0, // call 1
        0x15, 0x00, 0x01, 0x00, 0, 0, 0, 0, // jeq r0, 0, +1 (null guard)
        0x61, 0x03, 0x09, 0x00, 0, 0, 0, 0, // ldxw r3, [r0+9] (OOB and misaligned)
        0x95, 0, 0, 0, 0, 0, 0, 0, // exit
    ];
    let err = verify_map_bytes(&bytes).unwrap_err();
    assert!(
        matches!(err, VerifyError::MapValueOutOfBounds { offset: 9, size: 4, value_size: 8, .. }),
        "unexpected: {err}"
    );
}

#[test]
fn accepts_guarded_map_value_load_jne() {
    // `jne r0, 0` proves non-null on the taken edge: the fallthrough is
    // the null exit, the jump target dereferences a proven `MapPtr`.
    let bytes = [
        0x18u8, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ldimm r1, 1
        0xbf, 0xa2, 0, 0, 0, 0, 0, 0, // mov r2, r10
        0x07, 0x02, 0, 0, 0xf8, 0xff, 0xff, 0xff, // add r2, -8
        0x62, 0x0a, 0xf8, 0xff, 1, 0, 0, 0, // stw [r10-8], 1 (key)
        0x85, 0, 0, 0, 1, 0, 0, 0, // call 1
        0x55, 0x00, 0x01, 0x00, 0, 0, 0, 0, // jne r0, 0, +1 (non-null target)
        0x95, 0, 0, 0, 0, 0, 0, 0, // exit (null path, r0 = 0)
        0x79, 0x03, 0x00, 0x00, 0, 0, 0, 0, // ldxdw r3, [r0+0] (guarded)
        0xb7, 0x00, 0, 0, 0, 0, 0, 0, // mov r0, 0
        0x95, 0, 0, 0, 0, 0, 0, 0, // exit
    ];
    verify_map_bytes(&bytes).expect("jne-guarded map load should verify");
}

#[test]
fn rejects_map_access_after_nullable_merge() {
    // One path guards the lookup, the other reaches the load unguarded:
    // the merge is still nullable, so the shared load must reject.
    let bytes = [
        0x18u8, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ldimm r1, 1
        0xbf, 0xa2, 0, 0, 0, 0, 0, 0, // mov r2, r10
        0x07, 0x02, 0, 0, 0xf8, 0xff, 0xff, 0xff, // add r2, -8
        0x62, 0x0a, 0xf8, 0xff, 1, 0, 0, 0, // stw [r10-8], 1 (key)
        0x85, 0, 0, 0, 1, 0, 0, 0, // call 1
        0x15, 0x02, 0x02, 0x00, 10, 0, 0, 0, // jeq r2, 10, +2 (taken: skip guard)
        0x15, 0x00, 0x02, 0x00, 0, 0, 0, 0, // jeq r0, 0, +2 (null -> exit)
        0x05, 0x00, 0x00, 0x00, 0, 0, 0, 0, // ja +0 (guarded path to load)
        0x79, 0x03, 0x00, 0x00, 0, 0, 0, 0, // ldxdw r3, [r0+0] (merged)
        0x95, 0, 0, 0, 0, 0, 0, 0, // exit
    ];
    let err = verify_map_bytes(&bytes).unwrap_err();
    assert_matches!(err, VerifyError::NullMapPtrAccess { .. }, "unexpected: {err}");
}

#[test]
fn rejects_map_value_negative_offset() {
    // Guarded lookup, but the store starts before the value: negative
    // offsets reject as out-of-bounds, not as misalignment.
    let bytes = [
        0x18u8, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ldimm r1, 1
        0xbf, 0xa2, 0, 0, 0, 0, 0, 0, // mov r2, r10
        0x07, 0x02, 0, 0, 0xf8, 0xff, 0xff, 0xff, // add r2, -8
        0x62, 0x0a, 0xf8, 0xff, 1, 0, 0, 0, // stw [r10-8], 1 (key)
        0x85, 0, 0, 0, 1, 0, 0, 0, // call 1
        0x15, 0x00, 0x01, 0x00, 0, 0, 0, 0, // jeq r0, 0, +1 (null guard)
        0x62, 0x00, 0xfc, 0xff, 0, 0, 0, 0, // stw [r0-4], 0 (before value)
        0x95, 0, 0, 0, 0, 0, 0, 0, // exit
    ];
    let err = verify_map_bytes(&bytes).unwrap_err();
    assert_matches!(err, VerifyError::MapValueOutOfBounds { .. }, "unexpected: {err}");
}

#[test]
fn accepts_computed_stack_pointer() {
    // Pointer arithmetic preserves stack-pointer-ness: r2 = r10 - 8 is a
    // valid base for the store/load below. Before ptr tracking, r2
    // degraded to Scalar(Top) and the store misreported TypeMismatch.
    let bytes = [
        0xb7u8, 0x00, 0, 0, 0, 0, 0, 0, // mov r0, 0 (exit code seed)
        0xbf, 0xa2, 0, 0, 0, 0, 0, 0, // mov r2, r10
        0x07, 0x02, 0, 0, 0xf8, 0xff, 0xff, 0xff, // add r2, -8
        0x62, 0x02, 0, 0, 42, 0, 0, 0, // stw [r2+0], 42
        0x61, 0x20, 0, 0, 0, 0, 0, 0, // ldxw r0, [r2+0]
        0x95, 0, 0, 0, 0, 0, 0, 0, // exit
    ];
    let insns = ebpf_isa::decode_program(&bytes).unwrap();
    let cfg = ebpf_cfg::build_cfg(&insns).unwrap();
    let result = verify(&insns, &cfg).expect("computed pointer should verify");
    assert_eq!(result.total_pc, 6);
}

#[test]
fn exit_requires_initialized_r0() {
    // ldimm.bin never writes r0; the kernel likewise requires a readable
    // return register at exit, so this is a rejection, not an acceptance.
    assert_matches!(verify_fixture("ldimm.bin"), Err(VerifyError::UninitRegister { reg: 0, .. }));
}

#[test]
fn rejects_uninit_read() {
    assert_matches!(verify_fixture("uninit_read.bin"), Err(VerifyError::UninitStackRead { .. }));
}

#[test]
fn rejects_illegal() {
    assert_matches!(verify_fixture("illegal.bin"), Err(VerifyError::IllegalInstruction { .. }));
}

#[test]
fn rejects_misaligned() {
    assert_matches!(verify_fixture("misaligned.bin"), Err(VerifyError::MisalignedAccess { .. }));
}

#[test]
fn join_rejects_partially_initialized_merge() {
    // join_uninit.bin: the taken path stores to [r10-8], the fallthrough
    // path does not; both merge at the load. The joined state is
    // uninitialized, so verification must fail.
    //
    // Regression test for the worklist fixed point: the merge block is
    // first reached via the storing (taken) path with a clean state.
    // Without reprocessing on joined-input change, the stale clean state
    // would propagate and the load would wrongly verify.
    assert_matches!(verify_fixture("join_uninit.bin"), Err(VerifyError::UninitStackRead { .. }));
}

#[test]
fn accepts_xdp_pass_drop() {
    // Trivial XDP programs touch no packet memory: any length verifies.
    verify_fixture_with_packet("xdp_pass.bin", 64).expect("xdp_pass should verify");
    verify_fixture_with_packet("xdp_drop.bin", 64).expect("xdp_drop should verify");
}

#[test]
fn accepts_xdp_bounded_access() {
    // The ethertype program: context loads, pointer arithmetic, a
    // data_end bound check, and a guarded half-word load. The trace
    // snapshot pins the `packet_ptr`/`xdp_md_ptr` rendering.
    let result =
        verify_fixture_with_packet("xdp_ethertype_pass.bin", 54).expect("bounded access verifies");
    assert!(result.total_pc >= 11);
}

#[test]
fn rejects_xdp_unguarded_access() {
    // Half-word load at offset 100 with a 54-byte packet: bounds before
    // alignment (100 is 2-aligned, so only the bound fails).
    assert_matches!(
        verify_fixture_with_packet("xdp_unguarded_access.bin", 54),
        Err(VerifyError::PacketOutOfBounds { offset: 100, size: 2, packet_len: 54, .. })
    );
}

#[test]
fn rejects_xdp_store() {
    // Packet memory is read-only: even an in-bounds store rejects.
    assert_matches!(
        verify_fixture_with_packet("xdp_store_rejected.bin", 54),
        Err(VerifyError::PacketOutOfBounds { packet_len: 54, .. })
    );
}

#[test]
fn rejects_xdp_without_packet_context() {
    // Strict by design (D4): no `--packet`/`--packet-len` means the legacy
    // entry with `r1` uninitialized, so the first context load rejects
    // instead of guessing a length.
    assert_matches!(
        verify_fixture("xdp_ethertype_pass.bin"),
        Err(VerifyError::UninitRegister { reg: 1, .. })
    );
}
