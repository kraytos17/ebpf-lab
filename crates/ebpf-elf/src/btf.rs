//! Safe parser for core BPF Type Format (BTF) metadata.
//!
//! The parser owns the type names and payload bytes it returns. `.BTF.ext`
//! is ELF metadata and is intentionally outside this module.

use thiserror::Error;

const HEADER_LEN: usize = 24;
const MAGIC: u16 = 0xeb9f;

/// A parsed core BTF section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Btf {
    /// Types in their BTF ID order; the first entry has ID 1.
    pub types: Vec<BtfType>,
    strings: Vec<u8>,
    byte_order: ByteOrder,
}

/// A decoded structure or union member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtfMember {
    /// Member name, empty for anonymous members.
    pub name: String,
    /// Member's one-based type ID.
    pub type_id: u32,
    /// Bit offset, with bitfield size in the top byte when `kind_flag` is set.
    pub offset_bits: u32,
}

/// A decoded enumeration value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtfEnumValue {
    /// Enumerator name.
    pub name: String,
    /// Signed or unsigned value represented in a signed 128-bit container.
    pub value: i128,
}

impl Btf {
    /// Returns the byte order encoded by this BTF header.
    pub(crate) const fn byte_order(&self) -> ByteOrder {
        self.byte_order
    }

    /// Returns the original NUL-delimited BTF string table.
    #[must_use]
    pub fn strings(&self) -> &[u8] {
        &self.strings
    }

    /// Returns a record by its one-based type ID.
    #[must_use]
    pub fn type_by_id(&self, type_id: u32) -> Option<&BtfType> {
        type_id
            .checked_sub(1)
            .and_then(|id| usize::try_from(id).ok())
            .and_then(|id| self.types.get(id))
    }

    /// Resolves a string-table offset in this BTF section.
    ///
    /// # Errors
    ///
    /// Returns [`BtfError::InvalidString`] when the offset is outside the
    /// table or does not terminate at a valid UTF-8 string.
    pub fn string_at(&self, offset: u32) -> Result<&str, BtfError> {
        let start = usize::try_from(offset).map_err(|_| BtfError::InvalidString { offset })?;
        let tail = self.strings.get(start..).ok_or(BtfError::InvalidString { offset })?;
        let end =
            tail.iter().position(|byte| *byte == 0).ok_or(BtfError::InvalidString { offset })?;
        std::str::from_utf8(&tail[..end]).map_err(|_| BtfError::InvalidString { offset })
    }

    /// Returns the zero-based member record for a structure or union.
    ///
    /// # Errors
    ///
    /// Returns [`BtfError::InvalidRecord`] when `ty` is not a structure or
    /// union, or `index` is outside its member list.
    pub fn member(&self, ty: &BtfType, index: usize) -> Result<BtfMember, BtfError> {
        if !matches!(ty.kind, BtfKind::Struct | BtfKind::Union) || index >= usize::from(ty.vlen) {
            return Err(BtfError::InvalidRecord {
                type_id: ty.id,
                reason: "member index out of range",
            });
        }
        let start = index
            .checked_mul(12)
            .ok_or(BtfError::InvalidRecord { type_id: ty.id, reason: "member offset overflow" })?;
        Ok(BtfMember {
            name: self.string_at(read_u32(self.byte_order, &ty.payload, start)?)?.to_owned(),
            type_id: read_u32(self.byte_order, &ty.payload, start + 4)?,
            offset_bits: read_u32(self.byte_order, &ty.payload, start + 8)?,
        })
    }

    /// Returns an enum value by its zero-based enumerator index.
    ///
    /// # Errors
    ///
    /// Returns [`BtfError::InvalidRecord`] when `ty` is not an enum or
    /// `index` is outside its enumerator list.
    pub fn enum_value(&self, ty: &BtfType, index: usize) -> Result<BtfEnumValue, BtfError> {
        if !matches!(ty.kind, BtfKind::Enum | BtfKind::Enum64) || index >= usize::from(ty.vlen) {
            return Err(BtfError::InvalidRecord {
                type_id: ty.id,
                reason: "enumerator index out of range",
            });
        }

        let stride = if ty.kind == BtfKind::Enum64 { 12 } else { 8 };
        let start = index.checked_mul(stride).ok_or(BtfError::InvalidRecord {
            type_id: ty.id,
            reason: "enumerator offset overflow",
        })?;

        let low = read_u32(self.byte_order, &ty.payload, start + 4)?;
        let raw = if ty.kind == BtfKind::Enum64 {
            (u64::from(read_u32(self.byte_order, &ty.payload, start + 8)?) << 32) | u64::from(low)
        } else {
            u64::from(low)
        };

        let value = if ty.kind_flag && ty.kind == BtfKind::Enum64 {
            i128::from(raw.cast_signed())
        } else if ty.kind_flag {
            i128::from(low.cast_signed())
        } else {
            i128::from(raw)
        };
        Ok(BtfEnumValue {
            name: self.string_at(read_u32(self.byte_order, &ty.payload, start)?)?.to_owned(),
            value,
        })
    }

    /// Resolves typedef and qualifier chains to their underlying type.
    ///
    /// # Errors
    ///
    /// Returns [`BtfError::InvalidTypeId`] when the ID is absent.
    pub fn resolve_type(&self, mut type_id: u32) -> Result<&BtfType, BtfError> {
        for _ in 0..=self.types.len() {
            let ty = self
                .type_by_id(type_id)
                .ok_or(BtfError::InvalidTypeId { type_id: 0, referenced: type_id })?;
            if !matches!(
                ty.kind,
                BtfKind::Typedef
                    | BtfKind::Volatile
                    | BtfKind::Const
                    | BtfKind::Restrict
                    | BtfKind::TypeTag
            ) {
                return Ok(ty);
            }
            type_id = ty.size_or_type;
        }
        Err(BtfError::InvalidRecord { type_id, reason: "cyclic type modifiers" })
    }

    /// Value layout of a named map for member-precise verifier bounds.
    ///
    /// Resolves the map's `.maps` data-section entry to its `VAR`, the
    /// VAR to its map-definition struct, the member named `value`,
    /// exactly one `PTR` layer to the value struct or union (a direct
    /// struct member resolves as itself, per libbpf-adjacent emitters),
    /// and emits its byte-granular members. Returns `None`
    /// (whole-value bounds) when any step fails — unknown shape,
    /// old-style scalar map definitions, bitfields, or non-byte-aligned
    /// members. The size is returned whenever the value type itself
    /// resolves, so callers can still validate descriptors.
    #[must_use]
    pub fn map_value_layout(&self, map_name: &str) -> Option<ebpf_isa::BtfValueLayout> {
        let var = self.datasec_var(map_name)?;
        let def = self.resolve_type(var.size_or_type).ok()?;
        if !matches!(def.kind, BtfKind::Struct | BtfKind::Union) {
            return None;
        }

        let mut value = None;
        for index in 0..usize::from(def.vlen) {
            let member = self.member(def, index).ok()?;
            if member.name == "value" {
                value = Some(member.type_id);
                break;
            }
        }

        let pointed = self.resolve_type(value?).ok()?;
        let target = match pointed.kind {
            BtfKind::Ptr => self.resolve_type(pointed.size_or_type).ok()?,
            _ => pointed,
        };
        self.value_layout(target.id)
    }

    /// Byte geometry of one value type and its members.
    ///
    /// Scalars and arrays get their size with no members (whole-value
    /// bounds); struct and union members must be byte-granular. Returns
    /// `None` for unresolved, bitfield, or non-byte-aligned shapes.
    fn value_layout(&self, type_id: u32) -> Option<ebpf_isa::BtfValueLayout> {
        let target = self.resolve_type(type_id).ok()?;
        let size = usize::try_from(self.type_size(target)?).ok()?;
        if !matches!(target.kind, BtfKind::Struct | BtfKind::Union) {
            return Some(ebpf_isa::BtfValueLayout { size, members: Vec::new() });
        }

        let mut members = Vec::with_capacity(usize::from(target.vlen));
        for index in 0..usize::from(target.vlen) {
            let member = self.member(target, index).ok()?;
            // Bitfields (and any other non-byte-aligned member) keep
            // whole-value bounds: byte loads there are legitimate but
            // unplaceable at member granularity.
            if target.kind_flag && member.offset_bits >> 24 != 0 {
                return None;
            }

            let offset = member.offset_bits & 0x00FF_FFFF;
            if offset % 8 != 0 {
                return None;
            }

            let ty = self.resolve_type(member.type_id).ok()?;
            let member_size = usize::try_from(self.type_size(ty)?).ok()?;
            if member_size == 0 {
                return None;
            }

            let offset = usize::try_from(offset / 8).ok()?;
            members.push(ebpf_isa::BtfMemberLayout { offset, size: member_size });
        }
        Some(ebpf_isa::BtfValueLayout { size, members })
    }

    /// Layout of a typed global staged at the start of a data section.
    ///
    /// Searches the matching `DataSec` (exact ELF name, then its base
    /// name) for a named `VAR` at offset zero whose declared size fits
    /// the section. Returns `None` when no such variable resolves —
    /// length-only bounds remain in force for that section.
    #[must_use]
    pub fn data_section_layout(
        &self,
        section_name: &str,
        section_size: usize,
    ) -> Option<ebpf_isa::BtfValueLayout> {
        let datasec = self.datasec_by_name(section_name)?;
        let mut start = 0;
        for _ in 0..usize::from(datasec.vlen) {
            let type_id = read_u32(self.byte_order, &datasec.payload, start).ok()?;
            let offset = read_u32(self.byte_order, &datasec.payload, start + 4).ok()?;
            let size = read_u32(self.byte_order, &datasec.payload, start + 8).ok()?;
            start += 12;
            if offset != 0 {
                continue;
            }

            let size = usize::try_from(size).ok()?;
            if size > section_size {
                continue;
            }

            let var = self.type_by_id(type_id)?;
            if var.kind != BtfKind::Var || var.name.is_empty() {
                continue;
            }

            let layout = self.value_layout(var.size_or_type)?;
            return (layout.size == size && layout.size <= section_size).then_some(layout);
        }
        None
    }

    /// Find a data section by exact ELF name or its base name.
    fn datasec_by_name(&self, section_name: &str) -> Option<&BtfType> {
        let base = section_name[1..].find('.').map_or(section_name, |i| &section_name[..=i]);
        self.types
            .iter()
            .find(|ty| ty.kind == BtfKind::DataSec && (ty.name == section_name || ty.name == base))
    }

    /// Find a `VAR` record by name in the local BTF type table.
    #[must_use]
    pub fn var_by_name(&self, name: &str) -> Option<&BtfType> {
        self.types.iter().find(|ty| ty.kind == BtfKind::Var && ty.name == name)
    }

    /// Byte size of a `VAR`'s resolved value type.
    #[must_use]
    pub fn var_type_size(&self, var: &BtfType) -> Option<u32> {
        if var.kind != BtfKind::Var {
            return None;
        }
        self.type_size(self.resolve_type(var.size_or_type).ok()?)
    }

    /// Name of the first `VAR` declared in a data section.
    #[must_use]
    pub fn var_name_in_section(&self, section_name: &str) -> Option<String> {
        let datasec = self.datasec_by_name(section_name)?;
        let mut start = 0;
        for _ in 0..usize::from(datasec.vlen) {
            let type_id = read_u32(self.byte_order, &datasec.payload, start).ok()?;
            start += 12;
            let var = self.type_by_id(type_id)?;
            if var.kind == BtfKind::Var && !var.name.is_empty() {
                return Some(var.name.clone());
            }
        }
        None
    }

    /// Offset of a named `VAR` inside a data section.
    ///
    /// Returns `None` when the section has no such variable or its
    /// declared bytes do not fit `section_size`.
    #[must_use]
    pub fn var_offset(
        &self,
        section_name: &str,
        var_name: &str,
        section_size: usize,
    ) -> Option<usize> {
        let datasec = self.datasec_by_name(section_name)?;
        let mut start = 0;
        for _ in 0..usize::from(datasec.vlen) {
            let type_id = read_u32(self.byte_order, &datasec.payload, start).ok()?;
            let offset = read_u32(self.byte_order, &datasec.payload, start + 4).ok()?;
            let size = read_u32(self.byte_order, &datasec.payload, start + 8).ok()?;
            start += 12;
            let var = self.type_by_id(type_id)?;
            if var.kind != BtfKind::Var || var.name != var_name {
                continue;
            }

            let offset = usize::try_from(offset).ok()?;
            let size = usize::try_from(size).ok()?;
            return offset.checked_add(size).filter(|&end| end <= section_size).map(|_| offset);
        }
        None
    }

    /// The `VAR` record a `.maps` data section declares under `name`.
    fn datasec_var(&self, map_name: &str) -> Option<&BtfType> {
        let datasec =
            self.types.iter().find(|ty| ty.kind == BtfKind::DataSec && ty.name == ".maps")?;
        let mut start = 0;
        for _ in 0..datasec.vlen {
            let type_id = read_u32(self.byte_order, &datasec.payload, start).ok()?;
            start += 12;
            let var = self.type_by_id(type_id)?;
            if var.kind == BtfKind::Var && var.name == map_name {
                return Some(var);
            }
        }
        None
    }

    /// Byte size of a resolved type, or `None` when it has none
    /// (functions, forward declarations, unknown kinds).
    fn type_size(&self, ty: &BtfType) -> Option<u32> {
        match ty.kind {
            BtfKind::Int
            | BtfKind::Enum
            | BtfKind::Enum64
            | BtfKind::Float
            | BtfKind::Struct
            | BtfKind::Union => Some(ty.size_or_type),
            BtfKind::Ptr => Some(8),
            BtfKind::Array => {
                let elem = read_u32(self.byte_order, &ty.payload, 0).ok()?;
                let count = read_u32(self.byte_order, &ty.payload, 8).ok()?;
                let elem = self.resolve_type(elem).ok()?;
                self.type_size(elem)?.checked_mul(count)
            }
            _ => None,
        }
    }
}

/// A common BTF type record and its kind-specific payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtfType {
    /// One-based BTF type ID.
    pub id: u32,
    /// Resolved name, or an empty string for name offset zero.
    pub name: String,
    /// The record's BTF kind.
    pub kind: BtfKind,
    /// Whether the kind-specific flag bit is set.
    pub kind_flag: bool,
    /// Kind-specific record count or flags.
    pub vlen: u16,
    /// Common size or referenced type ID.
    pub size_or_type: u32,
    /// Kind-specific payload bytes in the input's original byte order.
    pub payload: Vec<u8>,
}

/// A core BTF type kind with a known record layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtfKind {
    /// Integer encoding.
    Int,
    /// Pointer type.
    Ptr,
    /// Array type.
    Array,
    /// Structure type.
    Struct,
    /// Union type.
    Union,
    /// Enumeration type.
    Enum,
    /// Forward declaration.
    Forward,
    /// Typedef type.
    Typedef,
    /// Volatile qualifier.
    Volatile,
    /// Const qualifier.
    Const,
    /// Restrict qualifier.
    Restrict,
    /// Function declaration.
    Func,
    /// Function prototype.
    FuncProto,
    /// Variable declaration.
    Var,
    /// Data section declaration.
    DataSec,
    /// Floating-point type.
    Float,
    /// Declaration tag.
    DeclTag,
    /// Type tag.
    TypeTag,
    /// 64-bit enumeration type.
    Enum64,
    /// Unknown kind ID, retained for callers constructing records manually.
    Unknown(u8),
}

impl BtfKind {
    /// Returns the kind corresponding to its BTF wire value.
    const fn from_wire(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Int),
            2 => Some(Self::Ptr),
            3 => Some(Self::Array),
            4 => Some(Self::Struct),
            5 => Some(Self::Union),
            6 => Some(Self::Enum),
            7 => Some(Self::Forward),
            8 => Some(Self::Typedef),
            9 => Some(Self::Volatile),
            10 => Some(Self::Const),
            11 => Some(Self::Restrict),
            12 => Some(Self::Func),
            13 => Some(Self::FuncProto),
            14 => Some(Self::Var),
            15 => Some(Self::DataSec),
            16 => Some(Self::Float),
            17 => Some(Self::DeclTag),
            18 => Some(Self::TypeTag),
            19 => Some(Self::Enum64),
            _ => None,
        }
    }

    /// Returns the BTF wire value for this kind.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Int => 1,
            Self::Ptr => 2,
            Self::Array => 3,
            Self::Struct => 4,
            Self::Union => 5,
            Self::Enum => 6,
            Self::Forward => 7,
            Self::Typedef => 8,
            Self::Volatile => 9,
            Self::Const => 10,
            Self::Restrict => 11,
            Self::Func => 12,
            Self::FuncProto => 13,
            Self::Var => 14,
            Self::DataSec => 15,
            Self::Float => 16,
            Self::DeclTag => 17,
            Self::TypeTag => 18,
            Self::Enum64 => 19,
            Self::Unknown(value) => value,
        }
    }
}

/// A CO-RE relocation operation defined by the kernel ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CoreRelocKind {
    /// Field byte offset.
    FieldByteOffset = 0,
    /// Field byte size.
    FieldByteSize = 1,
    /// Field existence.
    FieldExists = 2,
    /// Field signedness.
    FieldSigned = 3,
    /// Bitfield left shift.
    FieldLshiftU64 = 4,
    /// Bitfield right shift.
    FieldRshiftU64 = 5,
    /// Local type ID.
    TypeIdLocal = 6,
    /// Target type ID.
    TypeIdTarget = 7,
    /// Target type existence.
    TypeExists = 8,
    /// Target type size.
    TypeSize = 9,
    /// Enum value existence.
    EnumValueExists = 10,
    /// Enum value.
    EnumValueValue = 11,
    /// Whether local and target types match.
    TypeMatches = 12,
}

impl CoreRelocKind {
    /// Decodes a kernel CO-RE relocation kind discriminant.
    pub(crate) const fn from_wire(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::FieldByteOffset,
            1 => Self::FieldByteSize,
            2 => Self::FieldExists,
            3 => Self::FieldSigned,
            4 => Self::FieldLshiftU64,
            5 => Self::FieldRshiftU64,
            6 => Self::TypeIdLocal,
            7 => Self::TypeIdTarget,
            8 => Self::TypeExists,
            9 => Self::TypeSize,
            10 => Self::EnumValueExists,
            11 => Self::EnumValueValue,
            12 => Self::TypeMatches,
            _ => return None,
        })
    }
}

/// One CO-RE relocation parsed from a section-specific `.BTF.ext` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreRelocation {
    /// ELF section containing the instruction to patch.
    pub section_name: String,
    /// Byte offset of the instruction within its ELF section.
    pub instruction_offset: u32,
    /// Root type ID in the local BTF section.
    pub local_type_id: u32,
    /// Local access string (field path, enum index, or type placeholder).
    pub access: String,
    /// Relocation operation.
    pub kind: CoreRelocKind,
}

/// A malformed or unsupported core BTF record.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum BtfError {
    /// The BTF header is malformed or the magic does not match.
    #[error("invalid BTF header")]
    InvalidHeader,
    /// The BTF version is not supported.
    #[error("unsupported BTF version {0}")]
    UnsupportedVersion(u8),
    /// A header section range is outside the input or overflows.
    #[error("invalid BTF {section} section offset or length")]
    InvalidOffset {
        /// Header field naming the bad section.
        section: &'static str,
    },
    /// A string offset is invalid or the string is not NUL-terminated.
    #[error("invalid BTF string at offset {offset}")]
    InvalidString {
        /// Offset in the BTF string section.
        offset: u32,
    },
    /// A BTF kind has no known core record layout.
    #[error("unknown BTF kind {0}")]
    InvalidKind(u8),
    /// A known record's payload is truncated.
    #[error("truncated BTF record {type_id} (kind {kind})")]
    TruncatedRecord {
        /// One-based type ID being parsed.
        type_id: u32,
        /// BTF kind wire value.
        kind: u8,
    },
    /// A known record violates a kind-specific invariant.
    #[error("invalid BTF record {type_id}: {reason}")]
    InvalidRecord {
        /// One-based type ID being parsed.
        type_id: u32,
        /// Reason the record is invalid.
        reason: &'static str,
    },
    /// A record refers to a missing type ID.
    #[error("BTF record {type_id} references invalid type ID {referenced}")]
    InvalidTypeId {
        /// One-based ID of the referencing record.
        type_id: u32,
        /// Referenced BTF type ID.
        referenced: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    /// Detects byte order from the BTF magic bytes.
    pub(super) const fn from_magic(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [0x9f, 0xeb, ..] => Some(Self::Little),
            [0xeb, 0x9f, ..] => Some(Self::Big),
            _ => None,
        }
    }

    /// Reads one endian-dependent u16 from a checked slice.
    pub(super) fn u16(self, bytes: &[u8]) -> Option<u16> {
        let pair = bytes.first_chunk::<2>()?;
        Some(match self {
            Self::Little => u16::from_le_bytes(*pair),
            Self::Big => u16::from_be_bytes(*pair),
        })
    }

    /// Reads one endian-dependent u32 from a checked slice.
    pub(super) fn u32(self, bytes: &[u8]) -> Option<u32> {
        let word = bytes.first_chunk::<4>()?;
        Some(match self {
            Self::Little => u32::from_le_bytes(*word),
            Self::Big => u32::from_be_bytes(*word),
        })
    }
}

/// Parses a complete core BTF section without interpreting `.BTF.ext` data.
///
/// The header, type/string ranges, names, payload lengths, and referenced
/// type IDs are checked before the parsed records are returned.
///
/// # Errors
///
/// Returns [`BtfError`] for an unsupported version, unknown kind, malformed
/// offset, truncated record, invalid string, or invalid type reference.
///
/// # Examples
///
/// ```
/// use ebpf_elf::{BtfError, parse_btf_section};
///
/// assert_eq!(parse_btf_section(&[]), Err(BtfError::InvalidHeader));
/// ```
pub fn parse_btf_section(data: &[u8]) -> Result<Btf, BtfError> {
    let magic_bytes = data.first_chunk::<2>().ok_or(BtfError::InvalidHeader)?;
    let order = if u16::from_le_bytes(*magic_bytes) == MAGIC {
        ByteOrder::Little
    } else if u16::from_be_bytes(*magic_bytes) == MAGIC {
        ByteOrder::Big
    } else {
        return Err(BtfError::InvalidHeader);
    };

    let version = *data.get(2).ok_or(BtfError::InvalidHeader)?;
    if version != 1 {
        return Err(BtfError::UnsupportedVersion(version));
    }

    let flags = *data.get(3).ok_or(BtfError::InvalidHeader)?;
    if flags != 0 || data.get(4..8).is_none() {
        return Err(BtfError::InvalidHeader);
    }

    let header_len =
        usize::try_from(read_u32(order, data, 4)?).map_err(|_| BtfError::InvalidHeader)?;
    if header_len < HEADER_LEN || header_len > data.len() {
        return Err(BtfError::InvalidHeader);
    }

    let type_off = read_u32(order, data, 8)?;
    let type_len = read_u32(order, data, 12)?;
    let str_off = read_u32(order, data, 16)?;
    let str_len = read_u32(order, data, 20)?;
    let type_bytes = section_range(data, header_len, type_off, type_len, "type")?;
    let strings = section_range(data, header_len, str_off, str_len, "string")?;
    if strings.first() != Some(&0) {
        return Err(BtfError::InvalidString { offset: 0 });
    }

    let mut types = Vec::new();
    let mut cursor = 0usize;
    while cursor < type_bytes.len() {
        let id = u32::try_from(types.len())
            .ok()
            .and_then(|count| count.checked_add(1))
            .ok_or(BtfError::InvalidHeader)?;
        let common_end = cursor.checked_add(12).ok_or(BtfError::InvalidHeader)?;
        let common = type_bytes
            .get(cursor..common_end)
            .ok_or(BtfError::TruncatedRecord { type_id: id, kind: 0 })?;
        let name_off = order.u32(common).ok_or(BtfError::InvalidHeader)?;
        let info = order
            .u32(common.get(4..).ok_or(BtfError::InvalidHeader)?)
            .ok_or(BtfError::InvalidHeader)?;
        let size_or_type = order
            .u32(common.get(8..).ok_or(BtfError::InvalidHeader)?)
            .ok_or(BtfError::InvalidHeader)?;
        let kind_value = u8::try_from((info >> 24) & 0x1f).map_err(|_| BtfError::InvalidHeader)?;

        let kind = BtfKind::from_wire(kind_value).ok_or(BtfError::InvalidKind(kind_value))?;
        let vlen = u16::try_from(info & 0xffff).map_err(|_| BtfError::InvalidHeader)?;
        let kind_flag = info >> 31 != 0;
        let name = btf_string(strings, name_off)?;
        let payload_len = payload_len(kind, vlen).ok_or(BtfError::InvalidHeader)?;
        let end = common_end.checked_add(payload_len).ok_or(BtfError::InvalidHeader)?;
        let payload = type_bytes
            .get(common_end..end)
            .ok_or(BtfError::TruncatedRecord { type_id: id, kind: kind_value })?;

        validate_payload_names(order, strings, kind, vlen, payload, id)?;
        validate_header_invariants(kind, name_off, vlen, size_or_type, id)?;
        types.push(BtfType {
            id,
            name,
            kind,
            kind_flag,
            vlen,
            size_or_type,
            payload: payload.to_vec(),
        });
        cursor = end;
    }
    if cursor != type_bytes.len() {
        return Err(BtfError::InvalidHeader);
    }

    validate_type_references(order, &types)?;
    Ok(Btf { types, strings: strings.to_vec(), byte_order: order })
}

/// Reads a header word using the detected byte order.
pub fn read_u32(order: ByteOrder, data: &[u8], offset: usize) -> Result<u32, BtfError> {
    let end = offset.checked_add(4).ok_or(BtfError::InvalidHeader)?;
    order.u32(data.get(offset..end).ok_or(BtfError::InvalidHeader)?).ok_or(BtfError::InvalidHeader)
}

/// Returns a header-relative section slice after checking every arithmetic step.
pub fn section_range<'a>(
    data: &'a [u8],
    header_len: usize,
    offset: u32,
    len: u32,
    section: &'static str,
) -> Result<&'a [u8], BtfError> {
    let start = header_len
        .checked_add(usize::try_from(offset).map_err(|_| BtfError::InvalidOffset { section })?)
        .ok_or(BtfError::InvalidOffset { section })?;
    let end = start
        .checked_add(usize::try_from(len).map_err(|_| BtfError::InvalidOffset { section })?)
        .ok_or(BtfError::InvalidOffset { section })?;
    data.get(start..end).ok_or(BtfError::InvalidOffset { section })
}

/// Resolves one NUL-terminated string in the BTF string section.
fn btf_string(strings: &[u8], offset: u32) -> Result<String, BtfError> {
    let start = usize::try_from(offset).map_err(|_| BtfError::InvalidString { offset })?;
    let tail = strings.get(start..).ok_or(BtfError::InvalidString { offset })?;
    let end = tail.iter().position(|byte| *byte == 0).ok_or(BtfError::InvalidString { offset })?;
    String::from_utf8(tail[..end].to_vec()).map_err(|_| BtfError::InvalidString { offset })
}

/// Returns the kind-specific payload size, or `None` on multiplication overflow.
fn payload_len(kind: BtfKind, vlen: u16) -> Option<usize> {
    let count = usize::from(vlen);
    match kind {
        BtfKind::Int | BtfKind::Var | BtfKind::DeclTag => Some(4),
        BtfKind::Ptr
        | BtfKind::Forward
        | BtfKind::Typedef
        | BtfKind::Volatile
        | BtfKind::Const
        | BtfKind::Restrict
        | BtfKind::Func
        | BtfKind::Float
        | BtfKind::TypeTag => Some(0),
        BtfKind::Array => Some(12),
        BtfKind::Struct | BtfKind::Union | BtfKind::DataSec | BtfKind::Enum64 => {
            count.checked_mul(12)
        }
        BtfKind::Enum | BtfKind::FuncProto => count.checked_mul(8),
        BtfKind::Unknown(_) => None,
    }
}

/// Validates names embedded in member, enumerator, and function-parameter data.
fn validate_payload_names(
    order: ByteOrder,
    strings: &[u8],
    kind: BtfKind,
    vlen: u16,
    payload: &[u8],
    id: u32,
) -> Result<(), BtfError> {
    let stride = match kind {
        BtfKind::Struct | BtfKind::Union | BtfKind::Enum64 => 12,
        BtfKind::Enum | BtfKind::FuncProto => 8,
        _ => return Ok(()),
    };
    for index in 0..usize::from(vlen) {
        let start = index
            .checked_mul(stride)
            .ok_or(BtfError::InvalidRecord { type_id: id, reason: "payload index overflow" })?;
        let name_off = order
            .u32(
                payload
                    .get(start..)
                    .ok_or(BtfError::TruncatedRecord { type_id: id, kind: kind.as_u8() })?,
            )
            .ok_or(BtfError::TruncatedRecord { type_id: id, kind: kind.as_u8() })?;
        let _ = btf_string(strings, name_off)?;
    }
    Ok(())
}

/// Validates structural constraints encoded in the common record header.
fn validate_header_invariants(
    kind: BtfKind,
    name_off: u32,
    vlen: u16,
    size_or_type: u32,
    id: u32,
) -> Result<(), BtfError> {
    let valid = match kind {
        BtfKind::Int | BtfKind::Float => vlen == 0,
        BtfKind::Ptr | BtfKind::FuncProto => name_off == 0,
        BtfKind::Array => name_off == 0 && vlen == 0 && size_or_type == 0,
        BtfKind::Struct | BtfKind::Union => i32::try_from(size_or_type).is_ok(),
        BtfKind::Enum => matches!(size_or_type, 1 | 2 | 4 | 8),
        BtfKind::Enum64 => size_or_type == 8,
        BtfKind::Forward => vlen == 0 && size_or_type == 0,
        BtfKind::Typedef | BtfKind::TypeTag | BtfKind::Var | BtfKind::DeclTag => {
            vlen == 0 && name_off != 0
        }
        BtfKind::Volatile | BtfKind::Const | BtfKind::Restrict => vlen == 0 && name_off == 0,
        BtfKind::Func => vlen <= 2,
        BtfKind::DataSec => name_off != 0,
        BtfKind::Unknown(_) => false,
    };
    if valid {
        Ok(())
    } else {
        Err(BtfError::InvalidRecord { type_id: id, reason: "invalid common fields" })
    }
}

/// Validates each type reference in a record after all IDs are known.
fn validate_type_references(order: ByteOrder, types: &[BtfType]) -> Result<(), BtfError> {
    let count = u32::try_from(types.len()).map_err(|_| BtfError::InvalidHeader)?;
    for ty in types {
        let check = |referenced: u32, allow_void: bool| {
            if (referenced == 0 && !allow_void) || referenced > count {
                Err(BtfError::InvalidTypeId { type_id: ty.id, referenced })
            } else {
                Ok(())
            }
        };
        match ty.kind {
            BtfKind::Ptr
            | BtfKind::Volatile
            | BtfKind::Const
            | BtfKind::Restrict
            | BtfKind::TypeTag => check(ty.size_or_type, true)?,
            BtfKind::Typedef | BtfKind::Func | BtfKind::Var => check(ty.size_or_type, false)?,
            BtfKind::DeclTag => {
                check(ty.size_or_type, false)?;
                let component = read_payload_u32(order, &ty.payload, 0, ty.id, ty.kind)?;
                if i32::try_from(component).is_err() && component != u32::MAX {
                    return Err(BtfError::InvalidRecord {
                        type_id: ty.id,
                        reason: "invalid declaration component index",
                    });
                }
            }
            BtfKind::Array => {
                let element = read_payload_u32(order, &ty.payload, 0, ty.id, ty.kind)?;
                let index = read_payload_u32(order, &ty.payload, 4, ty.id, ty.kind)?;
                check(element, false)?;
                check(index, false)?;
            }
            BtfKind::Struct | BtfKind::Union => {
                for index in 0..usize::from(ty.vlen) {
                    check(
                        read_payload_u32(order, &ty.payload, index * 12 + 4, ty.id, ty.kind)?,
                        false,
                    )?;
                }
            }
            BtfKind::FuncProto => {
                check(ty.size_or_type, true)?;
                for index in 0..usize::from(ty.vlen) {
                    let name_off = read_payload_u32(order, &ty.payload, index * 8, ty.id, ty.kind)?;
                    let param_type =
                        read_payload_u32(order, &ty.payload, index * 8 + 4, ty.id, ty.kind)?;
                    let variadic =
                        index + 1 == usize::from(ty.vlen) && name_off == 0 && param_type == 0;
                    check(param_type, variadic)?;
                }
            }
            BtfKind::DataSec => {
                for index in 0..usize::from(ty.vlen) {
                    check(
                        read_payload_u32(order, &ty.payload, index * 12, ty.id, ty.kind)?,
                        false,
                    )?;
                }
            }
            BtfKind::Int
            | BtfKind::Forward
            | BtfKind::Float
            | BtfKind::Enum64
            | BtfKind::Enum
            | BtfKind::Unknown(_) => {}
        }
    }
    Ok(())
}

/// Reads a checked payload word and preserves record-specific failure context.
fn read_payload_u32(
    order: ByteOrder,
    payload: &[u8],
    offset: usize,
    type_id: u32,
    kind: BtfKind,
) -> Result<u32, BtfError> {
    let end = offset
        .checked_add(4)
        .ok_or(BtfError::InvalidRecord { type_id, reason: "payload offset overflow" })?;
    order
        .u32(
            payload
                .get(offset..end)
                .ok_or(BtfError::TruncatedRecord { type_id, kind: kind.as_u8() })?,
        )
        .ok_or(BtfError::TruncatedRecord { type_id, kind: kind.as_u8() })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::assert_matches;

    fn put_u16(out: &mut Vec<u8>, value: u16, big: bool) {
        out.extend_from_slice(&if big { value.to_be_bytes() } else { value.to_le_bytes() });
    }

    fn put_u32(out: &mut Vec<u8>, value: u32, big: bool) {
        out.extend_from_slice(&if big { value.to_be_bytes() } else { value.to_le_bytes() });
    }

    fn record(
        kind: u8,
        name_off: u32,
        vlen: u16,
        size_or_type: u32,
        payload: &[u8],
        big: bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        put_u32(&mut out, name_off, big);
        put_u32(&mut out, (u32::from(kind) << 24) | u32::from(vlen), big);
        put_u32(&mut out, size_or_type, big);
        out.extend_from_slice(payload);
        out
    }

    fn section(types: &[u8], strings: &[u8], big: bool, extra_header: usize) -> Vec<u8> {
        let header_len = HEADER_LEN + extra_header;
        let type_off = header_len;
        let str_off = type_off + types.len();
        let mut out = Vec::new();
        put_u16(&mut out, MAGIC, big);
        out.extend_from_slice(&[1, 0]);
        put_u32(&mut out, u32::try_from(header_len).unwrap(), big);
        put_u32(&mut out, 0, big);
        put_u32(&mut out, u32::try_from(types.len()).unwrap(), big);
        put_u32(&mut out, u32::try_from(str_off - header_len).unwrap(), big);
        put_u32(&mut out, u32::try_from(strings.len()).unwrap(), big);
        out.resize(header_len, 0);
        out.extend_from_slice(types);
        out.extend_from_slice(strings);
        out
    }

    fn valid_void_pointer(big: bool) -> Vec<u8> {
        let record = record(BtfKind::Ptr.as_u8(), 0, 0, 0, &[], big);
        section(&record, b"\0", big, 0)
    }

    #[test]
    fn parses_empty_and_extended_headers_in_both_endiannesses() {
        for big in [false, true] {
            let empty = section(&[], b"\0", big, 0);
            assert_eq!(parse_btf_section(&empty).unwrap().types, Vec::new());
            let extended = section(&[], b"\0", big, 8);
            assert_eq!(parse_btf_section(&extended).unwrap().types, Vec::new());
            assert_eq!(
                parse_btf_section(&valid_void_pointer(big)).unwrap().types[0].kind,
                BtfKind::Ptr
            );
        }
    }

    #[test]
    fn qualifiers_accept_void_and_reject_out_of_range_ids() {
        for big in [false, true] {
            for kind in [BtfKind::Const, BtfKind::Volatile, BtfKind::Restrict, BtfKind::TypeTag] {
                let name = u32::from(kind == BtfKind::TypeTag);
                let valid = record(kind.as_u8(), name, 0, 0, &[], big);
                let parsed = parse_btf_section(&section(&valid, b"\0tag\0", big, 0)).unwrap();
                assert_eq!(parsed.types[0].size_or_type, 0);
                let invalid = record(kind.as_u8(), name, 0, 2, &[], big);
                assert_eq!(
                    parse_btf_section(&section(&invalid, b"\0tag\0", big, 0)),
                    Err(BtfError::InvalidTypeId { type_id: 1, referenced: 2 })
                );
            }
        }
    }

    /// Builds a `.BTF` section whose `my_map` VAR points at a
    /// two-`int` struct through the libbpf `value`-member convention.
    ///
    /// BTF kind numbers follow the kernel ABI (`Int = 1`, `Ptr = 2`,
    /// `Struct = 4`, `Var = 14`, `DataSec = 15`); the string table is
    /// `"\0my_map\0value\0my_val\0a\0b\0int\0.maps\0"` (37 bytes).
    fn typed_map_section(big: bool) -> Vec<u8> {
        let strings = b"\0my_map\0value\0my_val\0a\0b\0int\0.maps\0";
        let mut int_payload = Vec::new();
        put_u32(&mut int_payload, 0, big);
        let mut struct_payload = Vec::new();
        for (name_off, offset) in [(21u32, 0u32), (23u32, 32u32)] {
            put_u32(&mut struct_payload, name_off, big);
            put_u32(&mut struct_payload, 1, big);
            put_u32(&mut struct_payload, offset, big);
        }
        let mut def_payload = Vec::new();
        put_u32(&mut def_payload, 8, big);
        put_u32(&mut def_payload, 3, big);
        put_u32(&mut def_payload, 0, big);
        let mut var_payload = Vec::new();
        put_u32(&mut var_payload, 1, big);
        let mut datasec_payload = Vec::new();
        put_u32(&mut datasec_payload, 5, big);
        put_u32(&mut datasec_payload, 0, big);
        put_u32(&mut datasec_payload, 32, big);
        let types = [
            record(1, 25, 0, 4, &int_payload, big),      // 1: int
            record(4, 14, 2, 8, &struct_payload, big),   // 2: struct my_val
            record(2, 0, 0, 2, &[], big),                // 3: ptr to 2
            record(4, 0, 1, 32, &def_payload, big),      // 4: map-def struct
            record(14, 1, 0, 4, &var_payload, big),      // 5: var my_map
            record(15, 29, 1, 0, &datasec_payload, big), // 6: datasec .maps
        ]
        .concat();
        section(&types, strings, big, 0)
    }

    /// A map value layout resolves through the `value` member with
    /// byte-granular members, in both byte orders.
    #[test]
    fn map_value_layout_resolves_struct_members() {
        use ebpf_isa::{BtfMemberLayout, BtfValueLayout};
        for big in [false, true] {
            let parsed = parse_btf_section(&typed_map_section(big)).unwrap();
            assert_eq!(
                parsed.map_value_layout("my_map"),
                Some(BtfValueLayout {
                    size: 8,
                    members: vec![
                        BtfMemberLayout { offset: 0, size: 4 },
                        BtfMemberLayout { offset: 4, size: 4 },
                    ],
                })
            );
            assert_eq!(parsed.map_value_layout("nope"), None);
        }
    }

    /// Old-style scalar map definitions carry no value type: the layout
    /// is absent and callers fall back to whole-value bounds.
    #[test]
    fn map_value_layout_rejects_scalar_map_def() {
        // `VAR my_map` points straight at an `int` (no struct, no
        // `value` member to resolve through).
        let strings = b"\0my_map\0int\0.maps\0";
        let mut int_payload = Vec::new();
        put_u32(&mut int_payload, 0, false);
        let mut var_payload = Vec::new();
        put_u32(&mut var_payload, 1, false);
        let mut datasec_payload = Vec::new();
        put_u32(&mut datasec_payload, 2, false);
        put_u32(&mut datasec_payload, 0, false);
        put_u32(&mut datasec_payload, 4, false);
        let types = [
            record(1, 8, 0, 4, &int_payload, false),
            record(14, 1, 0, 1, &var_payload, false),
            record(15, 12, 1, 0, &datasec_payload, false),
        ]
        .concat();
        let parsed = parse_btf_section(&section(&types, strings, false, 0)).unwrap();
        assert_eq!(parsed.map_value_layout("my_map"), None);
    }

    /// A bitfield anywhere in the value drops the whole layout: byte
    /// loads into bitfield storage are legitimate but unplaceable.
    #[test]
    fn map_value_layout_rejects_bitfields() {
        // Same shape as `typed_map_section`, but the struct carries the
        // kind flag and member `a` is a 2-bit field at offset 0.
        let strings = b"\0my_map\0value\0my_val\0a\0b\0int\0.maps\0";
        let mut int_payload = Vec::new();
        put_u32(&mut int_payload, 0, false);
        let mut struct_payload = Vec::new();
        put_u32(&mut struct_payload, 21, false);
        put_u32(&mut struct_payload, 1, false);
        put_u32(&mut struct_payload, 2 << 24, false);
        put_u32(&mut struct_payload, 23, false);
        put_u32(&mut struct_payload, 1, false);
        put_u32(&mut struct_payload, 32, false);
        let mut struct_record = Vec::new();
        put_u32(&mut struct_record, 14, false);
        put_u32(&mut struct_record, (1 << 31) | (4 << 24) | 2, false);
        put_u32(&mut struct_record, 8, false);
        struct_record.extend_from_slice(&struct_payload);
        let mut def_payload = Vec::new();
        put_u32(&mut def_payload, 8, false);
        put_u32(&mut def_payload, 3, false);
        put_u32(&mut def_payload, 0, false);
        let mut var_payload = Vec::new();
        put_u32(&mut var_payload, 1, false);
        let mut datasec_payload = Vec::new();
        put_u32(&mut datasec_payload, 5, false);
        put_u32(&mut datasec_payload, 0, false);
        put_u32(&mut datasec_payload, 32, false);
        let types = [
            record(1, 25, 0, 4, &int_payload, false),
            struct_record,
            record(2, 0, 0, 2, &[], false),
            record(4, 0, 1, 32, &def_payload, false),
            record(14, 1, 0, 4, &var_payload, false),
            record(15, 29, 1, 0, &datasec_payload, false),
        ]
        .concat();
        let parsed = parse_btf_section(&section(&types, strings, false, 0)).unwrap();
        assert_eq!(parsed.map_value_layout("my_map"), None);
    }

    /// The committed typed-map fixture resolves to two 4-byte members.
    #[test]
    fn map_value_layout_matches_committed_fixture() {
        use ebpf_isa::{BtfMemberLayout, BtfValueLayout};
        use object::{Object as _, ObjectSection as _};
        let bytes = include_bytes!("../../../tests/fixtures/btf_typed_map.o");
        let obj = object::File::parse(&bytes[..]).unwrap();
        let section = obj.section_by_name(".BTF").unwrap();
        let parsed = parse_btf_section(section.data().unwrap()).unwrap();
        assert_eq!(
            parsed.map_value_layout("my_map"),
            Some(BtfValueLayout {
                size: 8,
                members: vec![
                    BtfMemberLayout { offset: 0, size: 4 },
                    BtfMemberLayout { offset: 4, size: 4 },
                ],
            })
        );
        assert_eq!(parsed.map_value_layout("nope"), None);
    }

    /// Old-style scalar map definitions (like the committed CO-RE
    /// fixture) carry no value type: the layout stays absent.
    #[test]
    fn old_style_map_def_has_no_value_layout() {
        use object::{Object as _, ObjectSection as _};
        let bytes = include_bytes!("../../../tests/fixtures/reloc_btf.o");
        let obj = object::File::parse(&bytes[..]).unwrap();
        let section = obj.section_by_name(".BTF").unwrap();
        let parsed = parse_btf_section(section.data().unwrap()).unwrap();
        assert_eq!(parsed.map_value_layout("my_map"), None);
    }

    #[test]
    fn parses_committed_clang_btf_inventory() {
        let bytes = include_bytes!("../../../tests/fixtures/reloc_btf.o");
        let parsed = crate::parse_btf(bytes).unwrap();
        assert_eq!(parsed.types.len(), 8);
        assert_matches!(parsed.types[0].kind, BtfKind::Int);
        assert_eq!(parsed.types[0].name, "unsigned int");
        assert_eq!(parsed.types[1].kind, BtfKind::Struct);
        assert_eq!(parsed.types[1].name, "bpf_map_def");
        assert_eq!(parsed.types[2].kind, BtfKind::Var);
        assert_eq!(parsed.types[2].name, "my_map");
        assert_eq!(parsed.types[6].kind, BtfKind::Func);
        assert_eq!(parsed.types[6].name, "xdp_prog");
        assert_eq!(parsed.types[7].kind, BtfKind::DataSec);
        assert_eq!(parsed.types[7].name, ".maps");
    }

    #[test]
    fn rejects_header_magic_version_and_ranges() {
        assert_eq!(parse_btf_section(&[]), Err(BtfError::InvalidHeader));
        let mut bad_magic = section(&[], b"\0", false, 0);
        bad_magic[0] = 0;
        assert_eq!(parse_btf_section(&bad_magic), Err(BtfError::InvalidHeader));
        let mut bad_version = section(&[], b"\0", false, 0);
        bad_version[2] = 2;
        assert_eq!(parse_btf_section(&bad_version), Err(BtfError::UnsupportedVersion(2)));
        let mut bad_type_range = section(&[], b"\0", false, 0);
        bad_type_range[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            parse_btf_section(&bad_type_range),
            Err(BtfError::InvalidOffset { section: "type" })
        );
        let mut bad_string_range = section(&[], b"\0", false, 0);
        bad_string_range[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            parse_btf_section(&bad_string_range),
            Err(BtfError::InvalidOffset { section: "string" })
        );
        let bad_strings = section(&[], b"x", false, 0);
        assert_eq!(parse_btf_section(&bad_strings), Err(BtfError::InvalidString { offset: 0 }));
    }

    #[test]
    fn rejects_unknown_truncated_and_invalid_referenced_records() {
        let unknown = record(20, 0, 0, 0, &[], false);
        assert_eq!(
            parse_btf_section(&section(&unknown, b"\0", false, 0)),
            Err(BtfError::InvalidKind(20))
        );

        let truncated = record(BtfKind::Int.as_u8(), 0, 0, 4, &[0, 0], false);
        assert_eq!(
            parse_btf_section(&section(&truncated, b"\0", false, 0)),
            Err(BtfError::TruncatedRecord { type_id: 1, kind: BtfKind::Int.as_u8() })
        );

        let bad_ptr = record(BtfKind::Ptr.as_u8(), 0, 0, 2, &[], false);
        assert_eq!(
            parse_btf_section(&section(&bad_ptr, b"\0", false, 0)),
            Err(BtfError::InvalidTypeId { type_id: 1, referenced: 2 })
        );
        assert_eq!(parse_btf_section(&valid_void_pointer(false)).unwrap().types[0].size_or_type, 0);
    }

    #[test]
    fn rejects_unterminated_type_names() {
        let int = record(BtfKind::Int.as_u8(), 1, 0, 4, &[0; 4], false);
        assert_eq!(
            parse_btf_section(&section(&int, b"\0name", false, 0)),
            Err(BtfError::InvalidString { offset: 1 })
        );
    }

    #[test]
    fn reports_truncated_payload_for_each_record_family() {
        let records = [
            (BtfKind::Int, 0, 4, 1),
            (BtfKind::Array, 0, 0, 11),
            (BtfKind::Struct, 1, 4, 11),
            (BtfKind::Union, 1, 4, 11),
            (BtfKind::Enum, 1, 4, 7),
            (BtfKind::FuncProto, 1, 0, 7),
            (BtfKind::Var, 0, 1, 3),
            (BtfKind::DataSec, 1, 0, 11),
            (BtfKind::DeclTag, 0, 1, 3),
            (BtfKind::Enum64, 1, 8, 11),
        ];
        for (kind, vlen, size_or_type, payload_len) in records {
            let payload = vec![0; payload_len];
            let bytes = record(kind.as_u8(), 0, vlen, size_or_type, &payload, false);
            assert_eq!(
                parse_btf_section(&section(&bytes, b"\0x\0", false, 0)),
                Err(BtfError::TruncatedRecord { type_id: 1, kind: kind.as_u8() }),
                "kind {kind:?}"
            );
        }
    }

    #[test]
    fn rejects_out_of_range_and_unterminated_member_names() {
        let mut member_payload = Vec::new();
        put_u32(&mut member_payload, 3, false);
        put_u32(&mut member_payload, 0, false);
        put_u32(&mut member_payload, 0, false);
        let structure = record(BtfKind::Struct.as_u8(), 1, 1, 0, &member_payload, false);
        assert_eq!(
            parse_btf_section(&section(&structure, b"\0S\0", false, 0)),
            Err(BtfError::InvalidString { offset: 3 })
        );
    }

    #[test]
    fn rejects_mismatched_empty_string_table_range() {
        let bytes = section(&[], &[], false, 0);
        assert_eq!(parse_btf_section(&bytes), Err(BtfError::InvalidString { offset: 0 }));
    }

    /// The committed typed-data fixture resolves both staged sections.
    #[test]
    fn data_section_layout_matches_committed_fixture() {
        use ebpf_isa::{BtfMemberLayout, BtfValueLayout};
        use object::{Object as _, ObjectSection as _};
        let bytes = include_bytes!("../../../tests/fixtures/btf_typed_data.o");
        let obj = object::File::parse(&bytes[..]).unwrap();
        let section = obj.section_by_name(".BTF").unwrap();
        let parsed = parse_btf_section(section.data().unwrap()).unwrap();
        let expected = Some(BtfValueLayout {
            size: 8,
            members: vec![
                BtfMemberLayout { offset: 0, size: 2 },
                BtfMemberLayout { offset: 2, size: 2 },
                BtfMemberLayout { offset: 4, size: 4 },
            ],
        });
        assert_eq!(parsed.data_section_layout(".rodata", 8), expected);
        assert_eq!(parsed.data_section_layout(".data", 8), expected);
        assert_eq!(parsed.data_section_layout(".data", 4), None);
    }
}
