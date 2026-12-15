//! Branch refinement: narrow register ranges on taken/not-taken edges.

use crate::state::Range;
use ebpf_isa::insn::{JumpOp, Width};

/// Refine a register's range based on whether a comparison holds.
///
/// Each comparison carves the incoming range into taken/not-taken halves.
/// Cases that an interval cannot express (`Eq` false, `Ne` true, `Set`)
/// keep the range unchanged — sound, just imprecise.
///
/// A 32-bit comparison observes only the low word: the constant is
/// masked to `k & 0xFFFF_FFFF` (the kernel's low32 view, no cast
/// needed) and narrowing applies only to u32-clean ranges
/// (`0 <= lo` and `hi <= 0xFFFF_FFFF`). Anything wider degrades to
/// `Top`, mirroring the existing [`Range::trunc32`] discipline —
/// only the low word is proven, so only the low word may narrow.
/// Signed 32-bit orderings keep the range unchanged (i32-wrap has no
/// interval expression here — sound imprecision).
#[must_use]
pub fn refine(range: Range, op: JumpOp, k: i64, width: Width, taken: bool) -> Range {
    if matches!(range, Range::Bottom) {
        return Range::Bottom;
    }
    // A 32-bit compare sees the low word, so the constant is its
    // low32 image; 64-bit compares use `k` unchanged.
    let k = match width {
        Width::B64 => k,
        Width::B32 => k & 0xFFFF_FFFF,
    };
    // Signed 32-bit ordering wraps at 2**31, which no interval meet
    // here expresses: keep the range (sound imprecision, like `Set`).
    // This mirrors the fail-closed signed latch rule in `bound.rs`.
    if matches!(width, Width::B32)
        && matches!(op, JumpOp::Slt | JumpOp::Sle | JumpOp::Sge | JumpOp::Sgt)
    {
        return range;
    }
    // Narrowing a range that is not u32-contained would prove low-word
    // facts about high-word-unknown values (e.g. `0x1_0000_0005`
    // satisfying an `exact(5)` refinement, then escaping a `[5, 5]`
    // span check). Fail open to `Top` instead of narrowing.
    if matches!(width, Width::B32)
        && !matches!(range, Range::Interval { lo, hi } if 0 <= lo && hi <= 0xFFFF_FFFF)
    {
        return Range::Top;
    }
    // Normalize complementary (op, taken) pairs to a canonical form.
    // `Ne`/`Ge`/`Gt`/`Sge`/`Sgt` on one path mean the same as their
    // complements on the other path (e.g. `Ge` taken ⟺ `Lt` untaken).
    let (op, taken) = match (op, taken) {
        (JumpOp::Ne, taken) => (JumpOp::Eq, !taken),
        (JumpOp::Ge, taken) => (JumpOp::Lt, !taken),
        (JumpOp::Gt, taken) => (JumpOp::Le, !taken),
        (JumpOp::Sge, taken) => (JumpOp::Slt, !taken),
        (JumpOp::Sgt, taken) => (JumpOp::Sle, !taken),
        other => other,
    };
    match (op, taken) {
        // Equal to k.
        (JumpOp::Eq, true) => range.meet(Range::exact(k)),
        // Below k.
        (JumpOp::Lt | JumpOp::Slt, true) => {
            range.meet(Range::Interval { lo: i64::MIN, hi: k.saturating_sub(1) })
        }
        // At or above k.
        (JumpOp::Lt | JumpOp::Slt, false) => range.meet(Range::Interval { lo: k, hi: i64::MAX }),
        // At or below k.
        (JumpOp::Le | JumpOp::Sle, true) => range.meet(Range::Interval { lo: i64::MIN, hi: k }),
        // Above k.
        (JumpOp::Le | JumpOp::Sle, false) => {
            range.meet(Range::Interval { lo: k.saturating_add(1), hi: i64::MAX })
        }
        // Inexpressible in an interval (`Eq` false, `Set`, `Always`,
        // helper/exit markers): keep the range — sound, just imprecise.
        _ => range,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eq_true_narrows() {
        let r = Range::Top;
        assert_eq!(refine(r, JumpOp::Eq, 10, Width::B64, true), Range::exact(10));
    }

    #[test]
    fn lt_true_narrows() {
        let r = Range::Top;
        assert_eq!(
            refine(r, JumpOp::Lt, 100, Width::B64, true),
            Range::Interval { lo: i64::MIN, hi: 99 }
        );
    }

    #[test]
    fn lt_false_narrows() {
        let r = Range::Top;
        assert_eq!(
            refine(r, JumpOp::Lt, 100, Width::B64, false),
            Range::Interval { lo: 100, hi: i64::MAX }
        );
    }

    #[test]
    fn refine_existing_range() {
        let r = Range::Interval { lo: 0, hi: 200 };
        let refined = refine(r, JumpOp::Lt, 100, Width::B64, true);
        assert_eq!(refined, Range::Interval { lo: 0, hi: 99 });
    }

    #[test]
    fn disjoint_meet_gives_bottom() {
        let r = Range::Interval { lo: 50, hi: 100 };
        let refined = refine(r, JumpOp::Lt, 10, Width::B64, true);
        assert_eq!(refined, Range::Bottom);
    }

    #[test]
    fn complements_normalize() {
        let r = Range::Top;
        // Ne taken ⟺ Eq untaken (inexpressible → unchanged).
        assert_eq!(refine(r, JumpOp::Ne, 10, Width::B64, true), r);
        assert_eq!(refine(r, JumpOp::Ne, 10, Width::B64, false), Range::exact(10));
        // Ge taken ⟺ Lt untaken.
        assert_eq!(
            refine(r, JumpOp::Ge, 10, Width::B64, true),
            Range::Interval { lo: 10, hi: i64::MAX }
        );
        assert_eq!(
            refine(r, JumpOp::Ge, 10, Width::B64, false),
            Range::Interval { lo: i64::MIN, hi: 9 }
        );
        // Gt taken ⟺ Le untaken.
        assert_eq!(
            refine(r, JumpOp::Gt, 10, Width::B64, true),
            Range::Interval { lo: 11, hi: i64::MAX }
        );
        assert_eq!(
            refine(r, JumpOp::Gt, 10, Width::B64, false),
            Range::Interval { lo: i64::MIN, hi: 10 }
        );
        // Signed twins normalize the same way.
        assert_eq!(
            refine(r, JumpOp::Sge, 10, Width::B64, true),
            Range::Interval { lo: 10, hi: i64::MAX }
        );
        assert_eq!(
            refine(r, JumpOp::Sgt, 10, Width::B64, false),
            Range::Interval { lo: i64::MIN, hi: 10 }
        );
    }

    #[test]
    fn inexpressible_keeps_range() {
        let r = Range::Interval { lo: 0, hi: 200 };
        assert_eq!(refine(r, JumpOp::Eq, 10, Width::B64, false), r);
        assert_eq!(refine(r, JumpOp::Set, 10, Width::B64, true), r);
        assert_eq!(refine(r, JumpOp::Set, 10, Width::B64, false), r);
        assert_eq!(refine(r, JumpOp::Always, 0, Width::B64, true), r);
    }

    #[test]
    fn refine_b32_requires_clean() {
        // A dirty range proves nothing about the high word, so a 32-bit
        // compare degrades to `Top` instead of narrowing: `exact(5)`
        // here would admit `0x1_0000_0005`, which escapes a `[5, 5]`
        // span check at runtime.
        assert_eq!(refine(Range::Top, JumpOp::Eq, 5, Width::B32, true), Range::Top);
        assert_eq!(
            refine(Range::Interval { lo: -1, hi: 5 }, JumpOp::Lt, 10, Width::B32, true),
            Range::Top
        );
        // Clean ranges narrow against the low32 constant unchanged.
        assert_eq!(
            refine(Range::Interval { lo: 0, hi: 7 }, JumpOp::Lt, 10, Width::B32, true),
            Range::Interval { lo: 0, hi: 7 }
        );
        // `0xFFFF_FFFF` is already u32-contained: the masked constant
        // meets it exactly, no widening.
        assert_eq!(
            refine(Range::exact(0xFFFF_FFFF), JumpOp::Eq, -1, Width::B32, true),
            Range::exact(0xFFFF_FFFF)
        );
    }

    #[test]
    fn le_sle_arms() {
        let r = Range::Top;
        assert_eq!(
            refine(r, JumpOp::Le, 10, Width::B64, true),
            Range::Interval { lo: i64::MIN, hi: 10 }
        );
        assert_eq!(
            refine(r, JumpOp::Le, 10, Width::B64, false),
            Range::Interval { lo: 11, hi: i64::MAX }
        );
        assert_eq!(
            refine(r, JumpOp::Slt, 10, Width::B64, true),
            Range::Interval { lo: i64::MIN, hi: 9 }
        );
        assert_eq!(
            refine(r, JumpOp::Sle, 10, Width::B64, false),
            Range::Interval { lo: 11, hi: i64::MAX }
        );
    }
}
