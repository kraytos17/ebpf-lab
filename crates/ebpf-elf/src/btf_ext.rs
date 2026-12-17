use crate::btf::{ByteOrder, read_u32, section_range};
use crate::{Btf, BtfError, BtfKind, CoreRelocKind, CoreRelocation};
use thiserror::Error;

/// Validated section ranges from a `.BTF.ext` header.
#[derive(Debug, Clone, Copy)]
struct ExtHeader {
    order: ByteOrder,
    header_len: usize,
    func_off: u32,
    func_len: u32,
    line_off: u32,
    line_len: u32,
    core_off: u32,
    core_len: u32,
}

/// Validate a `.BTF.ext` header and all three declared section ranges.
fn ext_header(data: &[u8], local_btf: &Btf) -> Result<ExtHeader, BtfError> {
    if data.len() < 8 || data.get(2) != Some(&1) || data.get(3) != Some(&0) {
        return Err(BtfError::InvalidHeader);
    }
    let order = ByteOrder::from_magic(data.get(0..2).ok_or(BtfError::InvalidHeader)?)
        .ok_or(BtfError::InvalidHeader)?;
    if order.u16(data.get(0..2).ok_or(BtfError::InvalidHeader)?) != Some(0xeb9f) {
        return Err(BtfError::InvalidHeader);
    }

    let header_len =
        usize::try_from(read_u32(order, data, 4)?).map_err(|_| BtfError::InvalidHeader)?;
    if header_len < 24
        || header_len > data.len()
        || (25..32).contains(&header_len)
        || order != local_btf.byte_order()
    {
        return Err(BtfError::InvalidHeader);
    }

    let func_off = read_u32(order, data, 8)?;
    let func_len = read_u32(order, data, 12)?;
    let line_off = read_u32(order, data, 16)?;
    let line_len = read_u32(order, data, 20)?;
    for (offset, length, name) in
        [(func_off, func_len, "function info"), (line_off, line_len, "line info")]
    {
        let _ = section_range(data, header_len, offset, length, name)?;
    }
    let (core_off, core_len) = if header_len == 24 {
        (0, 0)
    } else {
        let off = read_u32(order, data, 24)?;
        let len = read_u32(order, data, 28)?;
        let _ = section_range(data, header_len, off, len, "core relocation")?;
        (off, len)
    };
    Ok(ExtHeader { order, header_len, func_off, func_len, line_off, line_len, core_off, core_len })
}

/// One function's decoded BTF.ext metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuncInfo {
    /// ELF section holding the function.
    pub section_name: String,
    /// Byte offset of the first instruction in that section.
    pub insn_offset: u32,
    /// Local BTF type id of the function.
    pub type_id: u32,
}

/// One source-line mapping decoded from BTF.ext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineInfo {
    /// ELF section holding the instruction.
    pub section_name: String,
    /// Byte offset of the instruction in that section.
    pub insn_offset: u32,
    /// Source file name string from the local BTF string table.
    pub file_name: String,
    /// Source line text (trimmed).
    pub source_line: String,
    /// One-based source line number.
    pub line: u32,
    /// Source column, masked from the wire `line_col` field.
    pub column: u16,
}

/// Split one BTF.ext info range into one record slice per group entry.
fn ext_info_groups(
    bytes: &[u8],
    order: ByteOrder,
    expected_rec_size: usize,
    local_btf: &Btf,
    section: &'static str,
) -> Result<Vec<(String, Vec<u8>)>, BtfError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    let rec_size = usize::try_from(read_u32(order, bytes, 0)?)
        .map_err(|_| BtfError::InvalidOffset { section })?;
    if rec_size != expected_rec_size {
        return Err(BtfError::InvalidOffset { section });
    }

    let invalid = || BtfError::InvalidOffset { section };
    let mut cursor = 4;
    let mut out = Vec::new();
    while cursor < bytes.len() {
        let name_off = read_u32(order, bytes, cursor)?;
        let count = usize::try_from(
            read_u32(order, bytes, cursor.checked_add(4).ok_or_else(invalid)?)
                .map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;

        cursor = cursor.checked_add(8).ok_or_else(invalid)?;
        if count == 0 {
            return Err(invalid());
        }

        let name = local_btf.string_at(name_off)?.to_owned();
        if name.is_empty() {
            return Err(invalid());
        }
        for _ in 0..count {
            let end = cursor.checked_add(rec_size).ok_or_else(invalid)?;
            let record = bytes.get(cursor..end).ok_or_else(invalid)?;
            out.push((name.clone(), record.to_vec()));
            cursor = end;
        }
    }
    Ok(out)
}

/// Decode `.BTF.ext` function and line-info records against local BTF.
///
/// # Errors
///
/// Returns [`BtfError`] for a malformed extension header, record sizes,
/// section names, string offsets, or function type ids.
pub fn parse_btf_ext_info(
    data: &[u8],
    local_btf: &Btf,
) -> Result<(Vec<FuncInfo>, Vec<LineInfo>), BtfError> {
    let header = ext_header(data, local_btf)?;
    let func_bytes =
        section_range(data, header.header_len, header.func_off, header.func_len, "function info")?;
    let line_bytes =
        section_range(data, header.header_len, header.line_off, header.line_len, "line info")?;

    let mut functions = Vec::new();
    for (section_name, record) in
        ext_info_groups(func_bytes, header.order, 8, local_btf, "function info")?
    {
        let insn_offset = read_u32(header.order, &record, 0)?;
        let type_id = read_u32(header.order, &record, 4)?;
        if local_btf.type_by_id(type_id).is_none() {
            return Err(BtfError::InvalidTypeId { type_id: 0, referenced: type_id });
        }
        functions.push(FuncInfo { section_name, insn_offset, type_id });
    }

    let mut lines = Vec::new();
    for (section_name, record) in
        ext_info_groups(line_bytes, header.order, 16, local_btf, "line info")?
    {
        let insn_offset = read_u32(header.order, &record, 0)?;
        let file_name = local_btf.string_at(read_u32(header.order, &record, 4)?)?.to_owned();
        let source_line =
            local_btf.string_at(read_u32(header.order, &record, 8)?)?.trim().to_owned();
        if file_name.is_empty() {
            return Err(BtfError::InvalidOffset { section: "line info" });
        }

        let line_col = read_u32(header.order, &record, 12)?;
        lines.push(LineInfo {
            section_name,
            insn_offset,
            file_name,
            source_line,
            line: line_col >> 10,
            column: u16::try_from(line_col & 0x3ff).unwrap_or(0),
        });
    }
    Ok((functions, lines))
}

/// Parses a `.BTF.ext` section and returns its core relocation records.
///
/// # Errors
///
/// Returns [`BtfError`] for malformed extension headers, ranges, record
/// lengths, section names, access strings, or local type IDs.
pub fn parse_core_relocations(
    data: &[u8],
    local_btf: &Btf,
) -> Result<Vec<CoreRelocation>, BtfError> {
    let header = ext_header(data, local_btf)?;
    let order = header.order;
    let core = section_range(
        data,
        header.header_len,
        header.core_off,
        header.core_len,
        "core relocation",
    )?;
    if core.is_empty() {
        return Ok(Vec::new());
    }

    let mut cursor = 0_usize;
    let rec_size =
        usize::try_from(read_u32(order, core, cursor)?).map_err(|_| BtfError::InvalidHeader)?;
    cursor += 4;
    if rec_size < 16 || rec_size % 4 != 0 {
        return Err(BtfError::InvalidHeader);
    }

    let mut out = Vec::new();
    while cursor < core.len() {
        let section_name_off = read_u32(order, core, cursor)?;
        let count = usize::try_from(read_u32(
            order,
            core,
            cursor.checked_add(4).ok_or(BtfError::InvalidHeader)?,
        )?)
        .map_err(|_| BtfError::InvalidHeader)?;
        cursor = cursor.checked_add(8).ok_or(BtfError::InvalidHeader)?;
        if count == 0 {
            return Err(BtfError::InvalidHeader);
        }

        let end = cursor
            .checked_add(count.checked_mul(rec_size).ok_or(BtfError::InvalidHeader)?)
            .ok_or(BtfError::InvalidHeader)?;
        if end > core.len() {
            return Err(BtfError::InvalidHeader);
        }

        let section_name = local_btf.string_at(section_name_off)?.to_owned();
        if section_name.is_empty() {
            return Err(BtfError::InvalidHeader);
        }
        for _ in 0..count {
            let end = cursor.checked_add(rec_size).ok_or(BtfError::InvalidHeader)?;
            let rec = core.get(cursor..end).ok_or(BtfError::InvalidHeader)?;
            let instruction_offset = read_u32(order, rec, 0)?;
            let local_type_id = read_u32(order, rec, 4)?;
            let access = local_btf.string_at(read_u32(order, rec, 8)?)?.to_owned();
            let raw_kind = read_u32(order, rec, 12)?;
            let kind = CoreRelocKind::from_wire(raw_kind).ok_or(BtfError::InvalidRecord {
                type_id: local_type_id,
                reason: "unknown CO-RE relocation kind",
            })?;
            if local_btf.type_by_id(local_type_id).is_none() {
                return Err(BtfError::InvalidTypeId {
                    type_id: local_type_id,
                    referenced: local_type_id,
                });
            }

            out.push(CoreRelocation {
                section_name: section_name.clone(),
                instruction_offset,
                local_type_id,
                access,
                kind,
            });
            cursor = end;
        }
    }
    Ok(out)
}

/// A malformed, incompatible, or unsupported CO-RE relocation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CoreRelocError {
    /// The target BTF does not contain a compatible type or field.
    #[error("CO-RE target not found for `{access}` rooted at `{type_name}`")]
    TargetNotFound {
        /// Local root type name.
        type_name: String,
        /// Local field or type access string.
        access: String,
    },
    /// The relocation access string is malformed for its relocation kind.
    #[error("invalid CO-RE access `{access}` for {kind:?}")]
    InvalidAccess {
        /// Invalid local access string.
        access: String,
        /// Operation requiring the access format.
        kind: CoreRelocKind,
    },
    /// The relocation cannot be represented in the instruction field.
    #[error("CO-RE value {value} does not fit relocation at byte {offset}")]
    ValueOutOfRange {
        /// Instruction byte offset.
        offset: u32,
        /// Resolved value that cannot be encoded.
        value: i128,
    },
    /// The relocation points outside a section or at an incompatible instruction.
    #[error("invalid CO-RE instruction at byte {offset} in `{section}`")]
    InvalidInstruction {
        /// ELF section name.
        section: String,
        /// Instruction byte offset.
        offset: u32,
    },
    /// Multiple compatible target types disagree on the relocation value.
    #[error("ambiguous CO-RE relocation for `{access}` rooted at `{type_name}`")]
    AmbiguousTarget {
        /// Local root type name.
        type_name: String,
        /// Access that produced conflicting results.
        access: String,
    },
    /// Local and target field sizes cannot safely use the same memory instruction.
    #[error("incompatible CO-RE memory access at byte {offset} in `{section}`")]
    IncompatibleMemoryAccess {
        /// ELF section name.
        section: String,
        /// Instruction byte offset.
        offset: u32,
    },
    /// Local BTF parsing or access failed.
    #[error(transparent)]
    Btf(#[from] BtfError),
}

/// Parses `.BTF.ext` CO-RE records and resolves them against target kernel BTF.
///
/// # Errors
///
/// Returns [`BtfError`] for malformed records and [`CoreRelocError`] when a
/// relocation has no compatible target or cannot be patched safely.
pub fn resolve_core_relocations(
    ext: &[u8],
    local: &Btf,
    target: &Btf,
    programs: &mut [(String, Vec<u8>)],
) -> Result<usize, CoreRelocError> {
    apply_core_relocations(&parse_core_relocations(ext, local)?, local, target, programs)
}

/// Resolves every relocation before making any changes to program bytes.
pub fn apply_core_relocations(
    relocs: &[CoreRelocation],
    local: &Btf,
    target: &Btf,
    programs: &mut [(String, Vec<u8>)],
) -> Result<usize, CoreRelocError> {
    if !relocs.is_empty() && local.byte_order() != target.byte_order() {
        return Err(BtfError::InvalidHeader.into());
    }

    let mut patches: Vec<(usize, usize, Vec<u8>)> = Vec::with_capacity(relocs.len());
    for reloc in relocs {
        let invalid = || CoreRelocError::InvalidInstruction {
            section: reloc.section_name.clone(),
            offset: reloc.instruction_offset,
        };
        let section = programs
            .iter()
            .position(|(name, _)| name == &reloc.section_name)
            .ok_or_else(invalid)?;
        let offset = usize::try_from(reloc.instruction_offset).map_err(|_| invalid())?;
        if offset % 8 != 0 {
            return Err(invalid());
        }

        let values = resolve_values(local, target, reloc)?;
        let patch = instruction_patch(&programs[section].1, reloc, local.byte_order(), &values)?;
        let end = offset.checked_add(patch.len()).ok_or_else(invalid)?;
        if patches
            .iter()
            .any(|(s, start, bytes)| *s == section && offset < *start + bytes.len() && *start < end)
        {
            return Err(invalid());
        }
        patches.push((section, offset, patch));
    }
    for (section, start, bytes) in patches {
        programs[section].1[start..start + bytes.len()].copy_from_slice(&bytes);
    }
    Ok(relocs.len())
}

#[derive(Clone, Copy)]
struct Field {
    id: u32,
    bit_offset: u64,
    bit_size: u32,
    named: bool,
}

#[derive(Clone, Copy)]
struct Values {
    local: i128,
    target: i128,
    validate: bool,
    // Field byte offset relocations also carry access sizes for memory instructions.
    sizes: Option<(u32, u32, bool)>,
}

fn invalid_access(reloc: &CoreRelocation) -> CoreRelocError {
    CoreRelocError::InvalidAccess { access: reloc.access.clone(), kind: reloc.kind }
}

fn missing(root: &crate::BtfType, reloc: &CoreRelocation) -> CoreRelocError {
    CoreRelocError::TargetNotFound { type_name: root.name.clone(), access: reloc.access.clone() }
}

fn ambiguous(root: &crate::BtfType, reloc: &CoreRelocation) -> CoreRelocError {
    CoreRelocError::AmbiguousTarget { type_name: root.name.clone(), access: reloc.access.clone() }
}

fn essential(name: &str) -> &str {
    name.split_once("___").map_or(name, |(base, _)| base)
}

fn same_kind(a: BtfKind, b: BtfKind) -> bool {
    a == b || matches!((a, b), (BtfKind::Enum, BtfKind::Enum64) | (BtfKind::Enum64, BtfKind::Enum))
}

fn candidates<'a>(
    target: &'a Btf,
    root: &crate::BtfType,
) -> impl Iterator<Item = &'a crate::BtfType> + 'a {
    let name = essential(&root.name).to_owned();
    let kind = root.kind;
    target.types.iter().filter(move |ty| {
        !name.is_empty() && essential(&ty.name) == name && same_kind(kind, ty.kind)
    })
}

fn read_payload_u32(btf: &Btf, ty: &crate::BtfType, offset: usize) -> Result<u32, BtfError> {
    read_u32(btf.byte_order(), &ty.payload, offset)
}

fn type_size(btf: &Btf, id: u32, depth: usize) -> Option<u32> {
    if depth > 32 {
        return None;
    }

    let ty = btf.resolve_type(id).ok()?;
    match ty.kind {
        BtfKind::Ptr => Some(8),
        BtfKind::Array => type_size(btf, read_payload_u32(btf, ty, 0).ok()?, depth + 1)?
            .checked_mul(read_payload_u32(btf, ty, 8).ok()?),
        BtfKind::Int
        | BtfKind::Struct
        | BtfKind::Union
        | BtfKind::Enum
        | BtfKind::Enum64
        | BtfKind::Float => Some(ty.size_or_type),
        _ => None,
    }
}

// Unlike `Btf::resolve_type`, comparison must also represent void (ID zero).
fn comparison_type(btf: &Btf, mut id: u32) -> Result<Option<&crate::BtfType>, BtfError> {
    for _ in 0..=btf.types.len() {
        if id == 0 {
            return Ok(None);
        }
        let ty =
            btf.type_by_id(id).ok_or(BtfError::InvalidTypeId { type_id: 0, referenced: id })?;
        if !matches!(
            ty.kind,
            BtfKind::Typedef
                | BtfKind::Volatile
                | BtfKind::Const
                | BtfKind::Restrict
                | BtfKind::TypeTag
        ) {
            return Ok(Some(ty));
        }
        id = ty.size_or_type;
    }
    Err(BtfError::InvalidRecord { type_id: id, reason: "cyclic type modifiers" })
}

fn compatible(local: &Btf, lhs: u32, target: &Btf, rhs: u32, strict: bool, depth: usize) -> bool {
    if depth > 32 {
        return false;
    }
    let (Ok(a), Ok(b)) = (comparison_type(local, lhs), comparison_type(target, rhs)) else {
        return false;
    };
    let (a, b) = match (a, b) {
        (None, None) => return true,
        (Some(a), Some(b)) => (a, b),
        _ => return false,
    };
    if strict && essential(&a.name) != essential(&b.name) {
        return false;
    }
    if !same_kind(a.kind, b.kind) {
        return !strict
            && matches!(a.kind, BtfKind::Struct | BtfKind::Union)
            && matches!(b.kind, BtfKind::Struct | BtfKind::Union);
    }
    match a.kind {
        BtfKind::Int => {
            let (Ok(x), Ok(y)) = (read_payload_u32(local, a, 0), read_payload_u32(target, b, 0))
            else {
                return false;
            };
            if strict {
                a.size_or_type == b.size_or_type && (x & 0x0100_0000) == (y & 0x0100_0000)
            } else {
                x & 0x00ff_0000 == 0 && y & 0x00ff_0000 == 0
            }
        }
        BtfKind::Ptr => {
            !strict || pointed_types_match(local, a.size_or_type, target, b.size_or_type, depth + 1)
        }
        BtfKind::Array => {
            let (Ok(x), Ok(y), Ok(nx), Ok(ny)) = (
                read_payload_u32(local, a, 0),
                read_payload_u32(target, b, 0),
                read_payload_u32(local, a, 8),
                read_payload_u32(target, b, 8),
            ) else {
                return false;
            };
            (!strict || nx == ny) && compatible(local, x, target, y, strict, depth + 1)
        }
        BtfKind::Struct | BtfKind::Union if strict => (0..usize::from(a.vlen)).all(|i| {
            let Ok(m) = local.member(a, i) else { return false };
            (0..usize::from(b.vlen)).any(|j| {
                target.member(b, j).is_ok_and(|n| {
                    essential(&m.name) == essential(&n.name)
                        && compatible(local, m.type_id, target, n.type_id, true, depth + 1)
                })
            })
        }),
        BtfKind::Enum | BtfKind::Enum64 if strict => {
            a.size_or_type == b.size_or_type
                && (0..usize::from(a.vlen)).all(|i| {
                    local.enum_value(a, i).is_ok_and(|v| {
                        (0..usize::from(b.vlen)).any(|j| {
                            target
                                .enum_value(b, j)
                                .is_ok_and(|w| essential(&w.name) == essential(&v.name))
                        })
                    })
                })
        }
        BtfKind::Enum | BtfKind::Enum64 | BtfKind::Forward => {
            a.name.is_empty() || b.name.is_empty() || essential(&a.name) == essential(&b.name)
        }
        BtfKind::FuncProto => {
            a.vlen == b.vlen
                && compatible(local, a.size_or_type, target, b.size_or_type, strict, depth + 1)
                && (0..usize::from(a.vlen)).all(|i| {
                    let (Ok(x), Ok(y)) = (
                        read_payload_u32(local, a, i * 8 + 4),
                        read_payload_u32(target, b, i * 8 + 4),
                    ) else {
                        return false;
                    };
                    compatible(local, x, target, y, strict, depth + 1)
                })
        }
        BtfKind::Float => !strict || a.size_or_type == b.size_or_type,
        BtfKind::Struct | BtfKind::Union => true,
        _ => false,
    }
}

fn pointed_types_match(local: &Btf, lhs: u32, target: &Btf, rhs: u32, depth: usize) -> bool {
    let (Ok(a), Ok(b)) = (comparison_type(local, lhs), comparison_type(target, rhs)) else {
        return false;
    };
    let (a, b) = match (a, b) {
        (None, None) => return true,
        (Some(a), Some(b)) => (a, b),
        _ => return false,
    };
    if matches!(a.kind, BtfKind::Struct | BtfKind::Union | BtfKind::Forward)
        && matches!(b.kind, BtfKind::Struct | BtfKind::Union | BtfKind::Forward)
    {
        let is_union = |ty: &crate::BtfType| {
            ty.kind == BtfKind::Union || (ty.kind == BtfKind::Forward && ty.kind_flag)
        };
        return essential(&a.name) == essential(&b.name) && is_union(a) == is_union(b);
    }
    compatible(local, lhs, target, rhs, true, depth)
}

// Search through anonymous aggregates as C field access does.
fn find_member(btf: &Btf, id: u32, name: &str, depth: usize) -> Option<(crate::BtfMember, u64)> {
    if depth > 32 {
        return None;
    }

    let ty = btf.resolve_type(id).ok()?;
    if !matches!(ty.kind, BtfKind::Struct | BtfKind::Union) {
        return None;
    }
    for i in 0..usize::from(ty.vlen) {
        let member = btf.member(ty, i).ok()?;
        let bits = if ty.kind_flag { member.offset_bits & 0x00ff_ffff } else { member.offset_bits };
        if member.name == name {
            return Some((member, u64::from(bits)));
        }
        if member.name.is_empty()
            && let Some((found, offset)) = find_member(btf, member.type_id, name, depth + 1)
        {
            return Some((found, offset.checked_add(u64::from(bits))?));
        }
    }
    None
}

// The local path uses indices, while corresponding target members are selected by name.
fn field_paths(
    local: &Btf,
    target: Option<(&Btf, u32)>,
    root: u32,
    path: &[u32],
) -> Option<(Field, Option<Field>)> {
    let first = *path.first()?;
    let local_size = type_size(local, root, 0)?;
    let mut l = Field {
        id: root,
        bit_offset: u64::from(first).checked_mul(u64::from(local_size))?.checked_mul(8)?,
        bit_size: 0,
        named: false,
    };
    let mut t = if let Some((btf, id)) = target {
        Some(Field {
            id,
            bit_offset: u64::from(first)
                .checked_mul(u64::from(type_size(btf, id, 0)?))?
                .checked_mul(8)?,
            bit_size: 0,
            named: false,
        })
    } else {
        None
    };
    for &index in &path[1..] {
        let ty = local.resolve_type(l.id).ok()?;
        match ty.kind {
            BtfKind::Struct | BtfKind::Union => {
                let m = local.member(ty, usize::try_from(index).ok()?).ok()?;
                let lo = if ty.kind_flag { m.offset_bits & 0x00ff_ffff } else { m.offset_bits };
                l.bit_offset = l.bit_offset.checked_add(u64::from(lo))?;
                l.bit_size = if ty.kind_flag { m.offset_bits >> 24 } else { 0 };
                l.id = m.type_id;
                l.named = !m.name.is_empty();
                if let (Some((btf, _)), Some(tf)) = (target, t.as_mut())
                    && !m.name.is_empty()
                {
                    let (tm, off) = find_member(btf, tf.id, &m.name, 0)?;
                    if !compatible(local, m.type_id, btf, tm.type_id, false, 0) {
                        return None;
                    }

                    // Find the bitfield width in the containing aggregate, including anonymous ones.
                    let width = member_bit_size(btf, tf.id, &m.name, 0)?;
                    tf.id = tm.type_id;
                    tf.bit_offset = tf.bit_offset.checked_add(off)?;
                    tf.bit_size = width;
                    tf.named = true;
                }
            }
            BtfKind::Array => {
                let element = read_payload_u32(local, ty, 0).ok()?;
                let count = read_payload_u32(local, ty, 8).ok()?;
                if count != 0 && index >= count {
                    return None;
                }
                l.bit_offset = l.bit_offset.checked_add(
                    u64::from(index)
                        .checked_mul(u64::from(type_size(local, element, 0)?))?
                        .checked_mul(8)?,
                )?;

                l.id = element;
                l.bit_size = 0;
                l.named = false;
                if let (Some((btf, _)), Some(tf)) = (target, t.as_mut()) {
                    let tt = btf.resolve_type(tf.id).ok()?;
                    if tt.kind != BtfKind::Array {
                        return None;
                    }

                    let elem = read_payload_u32(btf, tt, 0).ok()?;
                    let count = read_payload_u32(btf, tt, 8).ok()?;
                    if count != 0 && index >= count {
                        return None;
                    }
                    if !compatible(local, element, btf, elem, false, 0) {
                        return None;
                    }
                    tf.bit_offset = tf.bit_offset.checked_add(
                        u64::from(index)
                            .checked_mul(u64::from(type_size(btf, elem, 0)?))?
                            .checked_mul(8)?,
                    )?;

                    tf.id = elem;
                    tf.bit_size = 0;
                    tf.named = false;
                }
            }
            _ => return None,
        }
    }
    Some((l, t))
}

fn member_bit_size(btf: &Btf, id: u32, name: &str, depth: usize) -> Option<u32> {
    if depth > 32 {
        return None;
    }

    let ty = btf.resolve_type(id).ok()?;
    if !matches!(ty.kind, BtfKind::Struct | BtfKind::Union) {
        return None;
    }
    for i in 0..usize::from(ty.vlen) {
        let m = btf.member(ty, i).ok()?;
        if m.name == name {
            return Some(if ty.kind_flag { m.offset_bits >> 24 } else { 0 });
        }
        if m.name.is_empty()
            && let Some(size) = member_bit_size(btf, m.type_id, name, depth + 1)
        {
            return Some(size);
        }
    }
    None
}

fn element_type(btf: &Btf, mut id: u32) -> Option<&crate::BtfType> {
    for _ in 0..=btf.types.len() {
        let ty = btf.resolve_type(id).ok()?;
        if ty.kind != BtfKind::Array {
            return Some(ty);
        }
        id = read_payload_u32(btf, ty, 0).ok()?;
    }
    None
}

fn field_value(btf: &Btf, field: Field, kind: CoreRelocKind) -> Option<(i128, bool)> {
    use CoreRelocKind::{
        FieldByteOffset, FieldByteSize, FieldExists, FieldLshiftU64, FieldRshiftU64, FieldSigned,
    };
    if kind == FieldExists {
        return Some((1, true));
    }
    if !field.named && !matches!(kind, FieldByteOffset | FieldByteSize) {
        return None;
    }

    let ty = btf.resolve_type(field.id).ok()?;
    let mut size = type_size(btf, field.id, 0)?;
    let bitfield = field.bit_size != 0;
    let bits = if bitfield { field.bit_size } else { size.checked_mul(8)? };
    let mut offset = field.bit_offset / 8;
    if bitfield {
        if !matches!(size, 1 | 2 | 4 | 8) || bits > 64 {
            return None;
        }

        offset = offset / u64::from(size) * u64::from(size);
        while field.bit_offset.checked_add(u64::from(bits))?.checked_sub(offset.checked_mul(8)?)?
            > u64::from(size) * 8
        {
            if size >= 8 {
                return None;
            }

            size *= 2;
            offset = field.bit_offset / 8 / u64::from(size) * u64::from(size);
        }
    }
    let value = match kind {
        FieldByteOffset => i128::from(offset),
        FieldByteSize => i128::from(size),
        FieldSigned => i128::from(match ty.kind {
            BtfKind::Int => read_payload_u32(btf, ty, 0).ok()? & 0x0100_0000 != 0,
            BtfKind::Enum | BtfKind::Enum64 => ty.kind_flag,
            _ => false,
        }),
        FieldLshiftU64 => {
            if bits > 64 || size > 8 {
                return None;
            }

            let within = field.bit_offset.checked_sub(offset.checked_mul(8)?)?;
            let shift = match btf.byte_order() {
                ByteOrder::Little => 64_u64.checked_sub(within.checked_add(u64::from(bits))?)?,
                ByteOrder::Big => {
                    u64::from(8_u32.checked_sub(size)?).checked_mul(8)?.checked_add(within)?
                }
            };
            if shift > 63 {
                return None;
            }
            i128::from(shift)
        }
        FieldRshiftU64 => i128::from(64_u32.checked_sub(bits)?),
        _ => return None,
    };
    Some((value, !bitfield || matches!(kind, FieldSigned | FieldRshiftU64)))
}

#[allow(clippy::too_many_lines)]
fn resolve_values(
    local: &Btf,
    target: &Btf,
    reloc: &CoreRelocation,
) -> Result<Values, CoreRelocError> {
    use CoreRelocKind::{
        EnumValueExists, EnumValueValue, FieldByteOffset, FieldExists, TypeExists, TypeIdLocal,
        TypeIdTarget, TypeMatches, TypeSize,
    };
    let root = local.type_by_id(reloc.local_type_id).ok_or(BtfError::InvalidTypeId {
        type_id: reloc.local_type_id,
        referenced: reloc.local_type_id,
    })?;

    let invalid = || invalid_access(reloc);
    let mut values = Values { local: 0, target: 0, validate: true, sizes: None };
    match reloc.kind {
        TypeIdLocal | TypeIdTarget | TypeExists | TypeMatches | TypeSize => {
            if reloc.access != "0" {
                return Err(invalid());
            }
            values.local = match reloc.kind {
                TypeIdLocal | TypeIdTarget => i128::from(root.id),
                TypeSize => i128::from(type_size(local, root.id, 0).ok_or_else(invalid)?),
                _ => 1,
            };

            values.validate = !matches!(reloc.kind, TypeIdLocal | TypeIdTarget);
            if reloc.kind == TypeIdLocal {
                values.target = values.local;
                return Ok(values);
            }

            let mut found = None;
            for ty in candidates(target, root) {
                if !compatible(local, root.id, target, ty.id, reloc.kind == TypeMatches, 0) {
                    continue;
                }
                let value = match reloc.kind {
                    TypeIdTarget => i128::from(ty.id),
                    TypeSize => {
                        i128::from(type_size(target, ty.id, 0).ok_or_else(|| missing(root, reloc))?)
                    }
                    _ => 1,
                };
                if found.is_some_and(|old| old != value) {
                    return Err(ambiguous(root, reloc));
                }
                found = Some(value);
            }
            values.target = match found {
                Some(value) => value,
                None if matches!(reloc.kind, TypeExists | TypeMatches) => 0,
                None => return Err(missing(root, reloc)),
            };
        }
        EnumValueExists | EnumValueValue => {
            if reloc.access.is_empty() || !reloc.access.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid());
            }

            let index = reloc.access.parse::<usize>().map_err(|_| invalid())?;
            let local_ty = local.resolve_type(root.id)?;
            let local_enum = local.enum_value(local_ty, index).map_err(|_| invalid())?;
            values.local = if reloc.kind == EnumValueExists { 1 } else { local_enum.value };
            let mut found = None;
            for ty in candidates(target, root) {
                let ty = target.resolve_type(ty.id)?;
                for i in 0..usize::from(ty.vlen) {
                    let entry = target.enum_value(ty, i)?;
                    if essential(&entry.name) == essential(&local_enum.name) {
                        let value = if reloc.kind == EnumValueExists { 1 } else { entry.value };
                        if found.is_some_and(|old| old != value) {
                            return Err(ambiguous(root, reloc));
                        }
                        found = Some(value);
                    }
                }
            }
            values.target = match found {
                Some(value) => value,
                None if reloc.kind == EnumValueExists => 0,
                None => return Err(missing(root, reloc)),
            };
        }
        _ => {
            let path = reloc
                .access
                .split(':')
                .map(|part| {
                    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                        return Err(());
                    }
                    part.parse::<u32>().map_err(|_| ())
                })
                .collect::<Result<Vec<_>, _>>()
                .map_err(|()| invalid())?;

            let (lf, _) = field_paths(local, None, root.id, &path).ok_or_else(invalid)?;
            let (lv, validate) = field_value(local, lf, reloc.kind).ok_or_else(invalid)?;
            values.local = lv;
            values.validate = validate;
            let mut found: Option<(i128, u64, Field)> = None;
            for ty in candidates(target, root) {
                if let Some((_, Some(tf))) =
                    field_paths(local, Some((target, ty.id)), root.id, &path)
                {
                    let (value, _) =
                        field_value(target, tf, reloc.kind).ok_or_else(|| missing(root, reloc))?;
                    if found.is_some_and(|(old, off, _)| old != value || off != tf.bit_offset) {
                        return Err(ambiguous(root, reloc));
                    }
                    found = Some((value, tf.bit_offset, tf));
                }
            }
            match found {
                Some((value, _, tf)) => {
                    values.target = value;
                    if reloc.kind == FieldByteOffset && lf.bit_size == 0 && tf.bit_size == 0 {
                        let lt = element_type(local, lf.id).ok_or_else(invalid)?;
                        let tt = element_type(target, tf.id).ok_or_else(|| missing(root, reloc))?;
                        let ls = type_size(local, lt.id, 0).ok_or_else(invalid)?;
                        let ts = type_size(target, tt.id, 0).ok_or_else(|| missing(root, reloc))?;
                        let safe = (lt.kind == BtfKind::Ptr && tt.kind == BtfKind::Ptr)
                            || (lt.kind == BtfKind::Int
                                && tt.kind == BtfKind::Int
                                && read_payload_u32(local, lt, 0)? & 0x0100_0000 == 0
                                && read_payload_u32(target, tt, 0)? & 0x0100_0000 == 0);
                        values.sizes = Some((ls, ts, safe));
                    }
                }
                None if reloc.kind == FieldExists => values.target = 0,
                None => return Err(missing(root, reloc)),
            }
        }
    }
    Ok(values)
}

#[allow(clippy::too_many_lines)]
fn instruction_patch(
    bytes: &[u8],
    reloc: &CoreRelocation,
    order: ByteOrder,
    values: &Values,
) -> Result<Vec<u8>, CoreRelocError> {
    let invalid = || CoreRelocError::InvalidInstruction {
        section: reloc.section_name.clone(),
        offset: reloc.instruction_offset,
    };
    let range = || CoreRelocError::ValueOutOfRange {
        offset: reloc.instruction_offset,
        value: values.target,
    };

    let start = usize::try_from(reloc.instruction_offset).map_err(|_| invalid())?;
    let end = start.checked_add(8).ok_or_else(invalid)?;
    let mut result = bytes.get(start..end).ok_or_else(invalid)?.to_vec();
    let opcode = result[0];
    let read16 = |s: &[u8]| -> i16 {
        match order {
            ByteOrder::Little => i16::from_le_bytes([s[0], s[1]]),
            ByteOrder::Big => i16::from_be_bytes([s[0], s[1]]),
        }
    };
    let read32 = |s: &[u8]| -> u32 {
        match order {
            ByteOrder::Little => u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
            ByteOrder::Big => u32::from_be_bytes([s[0], s[1], s[2], s[3]]),
        }
    };
    let put32 = |n: u32| match order {
        ByteOrder::Little => n.to_le_bytes(),
        ByteOrder::Big => n.to_be_bytes(),
    };
    match opcode & 7 {
        4 | 7 if opcode & 8 == 0 => {
            let original = i128::from(read32(&result[4..8]).cast_signed());
            let local = i32::try_from(values.local)
                .or_else(|_| u32::try_from(values.local).map(u32::cast_signed))
                .map_err(|_| invalid())?;
            if values.validate && original != i128::from(local) {
                return Err(invalid());
            }
            let value = i32::try_from(values.target)
                .map(i32::cast_unsigned)
                .or_else(|_| u32::try_from(values.target))
                .map_err(|_| range())?;
            result[4..8].copy_from_slice(&put32(value));
        }
        1..=3 if opcode & 0xe0 == 0x60 => {
            if values.validate && i128::from(read16(&result[2..4])) != values.local {
                return Err(invalid());
            }

            let value = i16::try_from(values.target).map_err(|_| range())?;
            result[2..4].copy_from_slice(&match order {
                ByteOrder::Little => value.to_le_bytes(),
                ByteOrder::Big => value.to_be_bytes(),
            });
            if let Some((local_size, target_size, safe)) = values.sizes
                && local_size != target_size
            {
                let memsize = |size| match size {
                    1 => Some(0x10),
                    2 => Some(0x08),
                    4 => Some(0x00),
                    8 => Some(0x18),
                    _ => None,
                };
                if !safe
                    || memsize(local_size) != Some(opcode & 0x18)
                    || memsize(target_size).is_none()
                {
                    return Err(CoreRelocError::IncompatibleMemoryAccess {
                        section: reloc.section_name.clone(),
                        offset: reloc.instruction_offset,
                    });
                }
                result[0] = (opcode & !0x18) | memsize(target_size).ok_or_else(invalid)?;
            }
        }
        0 if opcode == 0x18 => {
            let full_end = start.checked_add(16).ok_or_else(invalid)?;
            let original = bytes.get(start..full_end).ok_or_else(invalid)?;
            let source = match order {
                ByteOrder::Little => original[1] >> 4,
                ByteOrder::Big => original[1] & 0x0f,
            };
            if source != 0 || original[2] != 0 || original[3] != 0 || original[8..12] != [0; 4] {
                return Err(invalid());
            }
            let old =
                u64::from(read32(&original[4..8])) | (u64::from(read32(&original[12..16])) << 32);
            let local = u64::try_from(values.local)
                .or_else(|_| i64::try_from(values.local).map(i64::cast_unsigned))
                .map_err(|_| invalid())?;
            if values.validate && old != local {
                return Err(invalid());
            }
            let value = u64::try_from(values.target)
                .or_else(|_| i64::try_from(values.target).map(i64::cast_unsigned))
                .map_err(|_| range())?;

            result.extend_from_slice(&original[8..16]);
            let low = u32::try_from(value & u64::from(u32::MAX)).map_err(|_| range())?;
            let high = u32::try_from(value >> 32).map_err(|_| range())?;
            result[4..8].copy_from_slice(&put32(low));
            result[12..16].copy_from_slice(&put32(high));
        }
        _ => return Err(invalid()),
    }
    Ok(result)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::parse_btf_section;
    use std::assert_matches;

    fn word(out: &mut Vec<u8>, n: u32, big: bool) {
        out.extend_from_slice(&if big { n.to_be_bytes() } else { n.to_le_bytes() });
    }

    fn fixture(big: bool, target: bool) -> Btf {
        let strings = b"\0int\0S\0a\0b\0E\0X\0Y\0.text\x000:0\0";
        let mut types = Vec::new();
        let mut record =
            |name: u32, kind: u32, vlen: u32, flag: bool, size: u32, payload: &[u32]| {
                word(&mut types, name, big);
                word(&mut types, (kind << 24) | vlen | if flag { 1 << 31 } else { 0 }, big);
                word(&mut types, size, big);
                for value in payload {
                    word(&mut types, *value, big);
                }
            };
        record(1, 1, 0, false, 4, &[0x0100_0020]);
        if target {
            record(5, 4, 2, false, 8, &[9, 1, 0, 7, 1, 32]);
            record(11, 6, 2, true, 4, &[15, 33, 13, 0xffff_fffe]);
        } else {
            record(5, 4, 2, false, 8, &[7, 1, 0, 9, 1, 32]);
            record(11, 6, 2, true, 4, &[13, 7, 15, 9]);
        }
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&if big {
            0xeb9f_u16.to_be_bytes()
        } else {
            0xeb9f_u16.to_le_bytes()
        });
        bytes.extend_from_slice(&[1, 0]);
        word(&mut bytes, 24, big);
        word(&mut bytes, 0, big);
        word(&mut bytes, u32::try_from(types.len()).unwrap(), big);
        word(&mut bytes, u32::try_from(types.len()).unwrap(), big);
        word(&mut bytes, u32::try_from(strings.len()).unwrap(), big);
        bytes.extend_from_slice(&types);
        bytes.extend_from_slice(strings);
        parse_btf_section(&bytes).unwrap()
    }

    fn reloc(kind: CoreRelocKind, access: &str, id: u32, offset: u32) -> CoreRelocation {
        CoreRelocation {
            section_name: ".text".into(),
            instruction_offset: offset,
            local_type_id: id,
            access: access.into(),
            kind,
        }
    }

    fn mov(value: u32, big: bool) -> Vec<u8> {
        let mut insn = vec![0xb7, 0, 0, 0];
        word(&mut insn, value, big);
        insn
    }

    fn patched_imm(bytes: &[u8], big: bool) -> u32 {
        let word: [u8; 4] = bytes[4..8].try_into().unwrap();
        if big { u32::from_be_bytes(word) } else { u32::from_le_bytes(word) }
    }

    #[test]
    fn fields_follow_names_not_indices_and_validate_original_immediates() {
        for big in [false, true] {
            let local = fixture(big, false);
            let target = fixture(big, true);
            let r = reloc(CoreRelocKind::FieldByteOffset, "0:0", 2, 0);
            let mut programs = vec![(".text".into(), mov(0, big))];
            assert_eq!(
                apply_core_relocations(std::slice::from_ref(&r), &local, &target, &mut programs)
                    .unwrap(),
                1
            );
            assert_eq!(patched_imm(&programs[0].1, big), 4);
            let before = programs.clone();
            assert_matches!(
                apply_core_relocations(&[r], &local, &target, &mut programs),
                Err(CoreRelocError::InvalidInstruction { .. })
            );
            assert_eq!(programs, before);
        }
    }

    #[test]
    fn enum_values_match_by_name_and_keep_signed_values() {
        for big in [false, true] {
            let local = fixture(big, false);
            let target = fixture(big, true);
            let r = reloc(CoreRelocKind::EnumValueValue, "0", 3, 0);
            let mut programs = vec![(".text".into(), mov(7, big))];
            apply_core_relocations(&[r], &local, &target, &mut programs).unwrap();
            assert_eq!(patched_imm(&programs[0].1, big), 0xffff_fffe);
        }
    }

    #[test]
    fn a_later_failure_leaves_every_instruction_unchanged() {
        let local = fixture(false, false);
        let target = fixture(false, true);
        let mut code = mov(0, false);
        code.extend_from_slice(&mov(99, false));
        let mut programs = vec![(".text".into(), code)];
        let before = programs.clone();
        let relocs = [
            reloc(CoreRelocKind::FieldByteOffset, "0:0", 2, 0),
            reloc(CoreRelocKind::FieldByteOffset, "0:0", 2, 8),
        ];
        assert!(apply_core_relocations(&relocs, &local, &target, &mut programs).is_err());
        assert_eq!(programs, before);
    }

    #[test]
    fn type_and_field_existence_and_invalid_access() {
        let local = fixture(false, false);
        let mut target = fixture(false, true);
        target.types[1].name = "other".into();
        for (kind, access, id) in [
            (CoreRelocKind::TypeExists, "0", 2),
            (CoreRelocKind::TypeMatches, "0", 2),
            (CoreRelocKind::FieldExists, "0:0", 2),
        ] {
            let mut programs = vec![(".text".into(), mov(1, false))];
            apply_core_relocations(&[reloc(kind, access, id, 0)], &local, &target, &mut programs)
                .unwrap();
            assert_eq!(patched_imm(&programs[0].1, false), 0);
        }
        let mut programs = vec![(".text".into(), mov(0, false))];
        assert_matches!(
            apply_core_relocations(
                &[reloc(CoreRelocKind::FieldExists, "0:8", 2, 0)],
                &local,
                &target,
                &mut programs
            ),
            Err(CoreRelocError::InvalidAccess { .. })
        );
        assert_matches!(
            apply_core_relocations(
                &[reloc(CoreRelocKind::TypeIdLocal, "1", 2, 0)],
                &local,
                &target,
                &mut programs
            ),
            Err(CoreRelocError::InvalidAccess { .. })
        );
    }

    #[test]
    fn missing_required_targets_fail_without_patching() {
        let local = fixture(false, false);
        let mut target = fixture(false, true);
        target.types[1].name = "other".into();
        target.types[2].name = "other_enum".into();
        for (kind, access, id, original) in [
            (CoreRelocKind::TypeSize, "0", 2, 8),
            (CoreRelocKind::TypeIdTarget, "0", 2, 2),
            (CoreRelocKind::FieldByteOffset, "0:0", 2, 0),
            (CoreRelocKind::FieldByteSize, "0:0", 2, 4),
            (CoreRelocKind::FieldSigned, "0:0", 2, 1),
            (CoreRelocKind::FieldLshiftU64, "0:0", 2, 32),
            (CoreRelocKind::FieldRshiftU64, "0:0", 2, 32),
            (CoreRelocKind::EnumValueValue, "0", 3, 7),
        ] {
            let mut code = mov(0, false);
            code.extend_from_slice(&mov(original, false));
            let mut programs = vec![(".text".into(), code)];
            let before = programs.clone();
            let relocs = [reloc(CoreRelocKind::TypeIdLocal, "0", 2, 0), reloc(kind, access, id, 8)];
            assert!(
                matches!(
                    apply_core_relocations(&relocs, &local, &target, &mut programs),
                    Err(CoreRelocError::TargetNotFound { .. })
                ),
                "{kind:?}"
            );
            assert_eq!(programs, before, "{kind:?}");
        }
    }

    #[test]
    fn absent_member_and_enumerator_fail_value_relocations() {
        let local = fixture(false, false);
        let mut target = fixture(false, true);
        target.types[1].vlen = 1; // Only member b remains.
        target.types[2].vlen = 1; // Only enumerator Y remains.
        for (kind, access, id, original) in [
            (CoreRelocKind::FieldByteOffset, "0:0", 2, 0),
            (CoreRelocKind::EnumValueValue, "0", 3, 7),
        ] {
            let mut programs = vec![(".text".into(), mov(original, false))];
            let before = programs.clone();
            assert_matches!(
                apply_core_relocations(
                    &[reloc(kind, access, id, 0)],
                    &local,
                    &target,
                    &mut programs
                ),
                Err(CoreRelocError::TargetNotFound { .. })
            );
            assert_eq!(programs, before);
        }
        for (kind, access, id) in
            [(CoreRelocKind::FieldExists, "0:0", 2), (CoreRelocKind::EnumValueExists, "0", 3)]
        {
            let mut programs = vec![(".text".into(), mov(1, false))];
            apply_core_relocations(&[reloc(kind, access, id, 0)], &local, &target, &mut programs)
                .unwrap();
            assert_eq!(patched_imm(&programs[0].1, false), 0);
        }
    }

    #[test]
    fn rejects_ambiguous_candidates_and_unaligned_or_overlapping_patches() {
        let local = fixture(false, false);
        let mut target = fixture(false, true);
        let mut duplicate = target.types[1].clone();
        duplicate.id = 4;
        duplicate.name = "S___other".into();
        duplicate.payload[20..24].copy_from_slice(&0_u32.to_le_bytes());
        target.types.push(duplicate);
        let r = reloc(CoreRelocKind::FieldByteOffset, "0:0", 2, 0);
        let mut programs = vec![(".text".into(), mov(0, false))];
        assert_matches!(
            apply_core_relocations(std::slice::from_ref(&r), &local, &target, &mut programs),
            Err(CoreRelocError::AmbiguousTarget { .. })
        );
        target.types.pop();
        assert_matches!(
            apply_core_relocations(
                &[reloc(CoreRelocKind::FieldByteOffset, "0:0", 2, 1)],
                &local,
                &target,
                &mut programs
            ),
            Err(CoreRelocError::InvalidInstruction { .. })
        );
        assert_matches!(
            apply_core_relocations(&[r.clone(), r], &local, &target, &mut programs),
            Err(CoreRelocError::InvalidInstruction { .. })
        );
    }

    #[test]
    fn nested_anonymous_members_arrays_and_root_indices_relocate() {
        use crate::BtfType;
        for big in [false, true] {
            let mut local = fixture(big, false);
            let mut target = fixture(big, true);
            let words = |values: &[u32]| {
                let mut bytes = Vec::new();
                for &v in values {
                    word(&mut bytes, v, big);
                }
                bytes
            };
            for btf in [&mut local, &mut target] {
                btf.types.push(BtfType {
                    id: 4,
                    name: String::new(),
                    kind: BtfKind::Array,
                    kind_flag: false,
                    vlen: 0,
                    size_or_type: 0,
                    payload: words(&[1, 1, 3]),
                });
                btf.types.push(BtfType {
                    id: 5,
                    name: String::new(),
                    kind: BtfKind::Struct,
                    kind_flag: false,
                    vlen: 1,
                    size_or_type: 12,
                    payload: words(&[7, 4, 0]),
                });
            }
            local.types[1].payload = words(&[0, 5, 0, 9, 1, 32]);
            local.types[1].size_or_type = 16;
            target.types[1].payload = words(&[9, 1, 0, 0, 5, 32]);
            target.types[1].size_or_type = 20;
            let mut programs = vec![(".text".into(), mov(24, big))];
            apply_core_relocations(
                &[reloc(CoreRelocKind::FieldByteOffset, "1:0:0:2", 2, 0)],
                &local,
                &target,
                &mut programs,
            )
            .unwrap();
            assert_eq!(patched_imm(&programs[0].1, big), 32);
            let mut programs = vec![(".text".into(), mov(0, big))];
            assert_matches!(
                apply_core_relocations(
                    &[reloc(CoreRelocKind::FieldByteOffset, "0:0:0:3", 2, 0)],
                    &local,
                    &target,
                    &mut programs
                ),
                Err(CoreRelocError::InvalidAccess { .. })
            );
        }
    }

    #[test]
    fn type_matches_handles_recursive_pointers() {
        use crate::BtfType;
        let mut local = fixture(false, false);
        let mut target = fixture(false, true);
        for btf in [&mut local, &mut target] {
            btf.types.push(BtfType {
                id: 4,
                name: String::new(),
                kind: BtfKind::Ptr,
                kind_flag: false,
                vlen: 0,
                size_or_type: 2,
                payload: vec![],
            });
            btf.types[1].vlen = 1;
            btf.types[1].payload =
                [7_u32.to_le_bytes(), 4_u32.to_le_bytes(), 0_u32.to_le_bytes()].concat();
        }
        let mut programs = vec![(".text".into(), mov(1, false))];
        apply_core_relocations(
            &[reloc(CoreRelocKind::TypeMatches, "0", 2, 0)],
            &local,
            &target,
            &mut programs,
        )
        .unwrap();
        assert_eq!(patched_imm(&programs[0].1, false), 1);
    }

    #[test]
    fn type_matches_qualified_void_pointers() {
        use crate::BtfType;
        for big in [false, true] {
            let mut local = fixture(big, false);
            let mut target = fixture(big, true);
            for btf in [&mut local, &mut target] {
                btf.types.push(BtfType {
                    id: 4,
                    name: String::new(),
                    kind: BtfKind::Ptr,
                    kind_flag: false,
                    vlen: 0,
                    size_or_type: 0,
                    payload: vec![],
                });
                btf.types.push(BtfType {
                    id: 5,
                    name: String::new(),
                    kind: BtfKind::Const,
                    kind_flag: false,
                    vlen: 0,
                    size_or_type: 0,
                    payload: vec![],
                });
                btf.types[1].vlen = 1;
                let mut payload = Vec::new();
                for n in [7, 4, 0] {
                    word(&mut payload, n, big);
                }
                btf.types[1].payload = payload;
            }
            local.types[4].size_or_type = 5;
            assert!(!compatible(&local, 5, &target, 0, true, 0));
            local.types[4].size_or_type = 0;
            assert!(compatible(&local, 5, &target, 0, true, 0));
            assert!(compatible(&local, 0, &target, 5, true, 0));
            for (lhs, rhs, expected) in [(5, 0, 1), (0, 5, 1), (5, 5, 1), (5, 1, 0), (1, 5, 0)] {
                local.types[3].size_or_type = lhs;
                target.types[3].size_or_type = rhs;
                let mut programs = vec![(".text".into(), mov(1, big))];
                apply_core_relocations(
                    &[reloc(CoreRelocKind::TypeMatches, "0", 2, 0)],
                    &local,
                    &target,
                    &mut programs,
                )
                .unwrap();
                assert_eq!(patched_imm(&programs[0].1, big), expected, "{lhs} vs {rhs}");
            }
        }
    }

    #[test]
    fn extension_parser_checks_lengths_and_encoding() {
        for big in [false, true] {
            let local = fixture(big, false);
            let mut ext = Vec::new();
            ext.extend_from_slice(&if big {
                0xeb9f_u16.to_be_bytes()
            } else {
                0xeb9f_u16.to_le_bytes()
            });
            ext.extend_from_slice(&[1, 0]);
            for value in [32, 0, 0, 0, 0, 0, 28, 16, 17, 1, 0, 2, 23, 0] {
                word(&mut ext, value, big);
            }
            let parsed = parse_core_relocations(&ext, &local).unwrap();
            assert_eq!(parsed, vec![reloc(CoreRelocKind::FieldByteOffset, "0:0", 2, 0)]);
            let mut truncated = ext.clone();
            truncated.pop();
            assert!(parse_core_relocations(&truncated, &local).is_err());
            let mut other_endian = ext;
            other_endian[..2].reverse();
            assert!(parse_core_relocations(&other_endian, &local).is_err());
        }
    }

    #[test]
    fn type_relocations_and_enum_existence_use_original_values() {
        let local = fixture(false, false);
        let mut target = fixture(false, true);
        target.types[1].size_or_type = 12;
        for (kind, id, access, old, expected) in [
            (CoreRelocKind::TypeIdLocal, 2, "0", 99, 2),
            (CoreRelocKind::TypeIdTarget, 2, "0", 99, 2),
            (CoreRelocKind::TypeSize, 2, "0", 8, 12),
            (CoreRelocKind::TypeExists, 2, "0", 1, 1),
            (CoreRelocKind::TypeMatches, 2, "0", 1, 1),
            (CoreRelocKind::EnumValueExists, 3, "0", 1, 1),
        ] {
            let mut programs = vec![(".text".into(), mov(old, false))];
            apply_core_relocations(&[reloc(kind, access, id, 0)], &local, &target, &mut programs)
                .unwrap();
            assert_eq!(patched_imm(&programs[0].1, false), expected, "{kind:?}");
        }
    }

    #[test]
    fn patches_ldimm64_and_memory_offsets_with_bounds_checks() {
        for big in [false, true] {
            let local = fixture(big, false);
            let target = fixture(big, true);
            let r = reloc(CoreRelocKind::FieldByteOffset, "0:0", 2, 0);
            let mut ld = vec![0x18, 0, 0, 0];
            word(&mut ld, 0, big);
            ld.extend_from_slice(&[0; 8]);
            let mut programs = vec![(".text".into(), ld)];
            apply_core_relocations(std::slice::from_ref(&r), &local, &target, &mut programs)
                .unwrap();
            assert_eq!(patched_imm(&programs[0].1, big), 4);
            let mut programs = vec![(".text".into(), vec![0x61, 0, 0, 0, 0, 0, 0, 0])];
            apply_core_relocations(std::slice::from_ref(&r), &local, &target, &mut programs)
                .unwrap();
            assert_eq!(&programs[0].1[2..4], if big { &[0, 4] } else { &[4, 0] });
            let mut programs = vec![(".text".into(), vec![0x18, 0, 0, 0, 0, 0, 0, 0])];
            assert_matches!(
                apply_core_relocations(&[r], &local, &target, &mut programs),
                Err(CoreRelocError::InvalidInstruction { .. })
            );
        }
    }

    #[test]
    fn differing_signed_memory_sizes_are_rejected_transactionally() {
        let local = fixture(false, false);
        let mut target = fixture(false, true);
        target.types[0].size_or_type = 8;
        let mut programs = vec![(".text".into(), vec![0x61, 0, 0, 0, 0, 0, 0, 0])];
        let before = programs.clone();
        assert_matches!(
            apply_core_relocations(
                &[reloc(CoreRelocKind::FieldByteOffset, "0:0", 2, 0)],
                &local,
                &target,
                &mut programs
            ),
            Err(CoreRelocError::IncompatibleMemoryAccess { .. })
        );
        assert_eq!(programs, before);
    }

    #[test]
    fn bitfields_use_width_signedness_and_byte_order() {
        for big in [false, true] {
            let mut local = fixture(big, false);
            let mut target = fixture(big, true);
            local.types[1].kind_flag = true;
            target.types[1].kind_flag = true;
            let encode = |v: u32| if big { v.to_be_bytes() } else { v.to_le_bytes() };
            local.types[1].payload[8..12].copy_from_slice(&encode((3 << 24) | 2));
            target.types[1].payload[20..24].copy_from_slice(&encode((5 << 24) | 0x23));
            let cases = [
                (CoreRelocKind::FieldByteOffset, 0, 4),
                (CoreRelocKind::FieldByteSize, 4, 4),
                (CoreRelocKind::FieldSigned, 1, 1),
                (
                    CoreRelocKind::FieldLshiftU64,
                    if big { 34 } else { 59 },
                    if big { 35 } else { 56 },
                ),
                (CoreRelocKind::FieldRshiftU64, 61, 59),
            ];
            for (kind, old, new) in cases {
                let mut programs = vec![(".text".into(), mov(old, big))];
                apply_core_relocations(&[reloc(kind, "0:0", 2, 0)], &local, &target, &mut programs)
                    .unwrap();
                assert_eq!(patched_imm(&programs[0].1, big), new, "{kind:?}");
            }
        }
    }

    /// The committed `-g` fixture carries one function record and three
    /// source-line records in its `.BTF.ext` section.
    #[test]
    fn parses_function_and_line_info_from_reloc_btf() {
        use object::{Object, ObjectSection};

        let bytes = include_bytes!("../../../tests/fixtures/reloc_btf.o");
        let obj = object::File::parse(&bytes[..]).unwrap();
        let local =
            parse_btf_section(obj.section_by_name(".BTF").unwrap().data().unwrap()).unwrap();
        let ext = obj.section_by_name(".BTF.ext").unwrap().data().unwrap();
        let (functions, lines) = parse_btf_ext_info(ext, &local).unwrap();

        assert_eq!(
            functions,
            vec![FuncInfo { section_name: "xdp".into(), insn_offset: 0, type_id: 7 }]
        );
        let file = "/tmp/opencode/reloc_spike/prog.c";
        assert_eq!(
            lines,
            vec![
                LineInfo {
                    section_name: "xdp".into(),
                    insn_offset: 0,
                    file_name: file.into(),
                    source_line: "int key = 0;".into(),
                    line: 20,
                    column: 9,
                },
                LineInfo {
                    section_name: "xdp".into(),
                    insn_offset: 32,
                    file_name: file.into(),
                    source_line: "void *val = bpf_map_lookup_elem(&my_map, &key);".into(),
                    line: 21,
                    column: 17,
                },
                LineInfo {
                    section_name: "xdp".into(),
                    insn_offset: 88,
                    file_name: file.into(),
                    source_line: "}".into(),
                    line: 25,
                    column: 1,
                },
            ]
        );
    }
}
