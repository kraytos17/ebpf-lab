//! BTF value layouts: per-map member geometry for member-precise bounds.
//!
//! [`BtfValueLayout`] is the link-time summary the CLI builds from an
//! object's `.BTF` and stages into map descriptors: the value size
//! plus the byte offset and size of each struct or union member. The
//! verifier enforces member containment for accesses into struct or
//! union values (a cross-member access fails even when it fits the
//! whole value); every other shape falls back to whole-value bounds.
//! Layouts are metadata only — the VM never consults them.

/// Byte offset and size of one struct or union member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtfMemberLayout {
    /// Byte offset of the member from the value start.
    pub offset: usize,
    /// Byte size of the member.
    pub size: usize,
}

/// Member geometry of one map value type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtfValueLayout {
    /// Total value size in bytes (always set when the type resolves;
    /// the CLI rejects a `--maps` entry whose `value_size` disagrees).
    pub size: usize,
    /// One entry per byte-granular struct or union member, in
    /// declaration order. Empty for non-struct values (scalars,
    /// arrays) and when any member is a bitfield or otherwise
    /// unplaceable — both cases keep whole-value bounds.
    pub members: Vec<BtfMemberLayout>,
}

#[cfg(test)]
mod tests {
    use super::{BtfMemberLayout, BtfValueLayout};

    /// Layouts compare by value: the verifier keys member checks on
    /// these fields, so structural equality is the contract.
    #[test]
    fn layout_equality_is_structural() {
        let member = || BtfMemberLayout { offset: 0, size: 4 };
        assert_eq!(
            BtfValueLayout {
                size: 8,
                members: vec![member(), BtfMemberLayout { offset: 4, size: 4 }]
            },
            BtfValueLayout {
                size: 8,
                members: vec![member(), BtfMemberLayout { offset: 4, size: 4 }]
            }
        );
        assert_ne!(
            BtfValueLayout { size: 8, members: vec![member()] },
            BtfValueLayout { size: 8, members: Vec::new() }
        );
    }
}
