//! ELF object loading for eBPF `.o` files.
//!
//! # What is loaded
//!
//! eBPF programs are located by the libbpf `SEC()` naming convention: each
//! section name is classified by [`SectionKind::classify`], and sections that
//! hold a program become one [`ElfProgram`] carrying the raw instruction
//! bytes and that section's relocations. Programs are returned in the object
//! file's section order. Sections that are not programs (`.maps`, `.BTF`,
//! `.symtab`, debug info, anything with a leading `.`) are skipped.
//!
//! Instruction bytes are returned verbatim; no verification or disassembly is
//! performed here. Relocations are collected with their symbol names and raw
//! `r_type` codes; [`ElfProgram::resolve_map_relocs`] patches map-fd
//! `ld_imm_dw` immediates before decode. BTF is not parsed.
//!
//! # Choosing a loader
//!
//! - [`load_object`] — read and parse an object file from a path.
//! - [`load_bytes`] — parse object bytes already in memory (used by tests).
//! - [`load_raw_bytes`] — read flat instruction bytes with no ELF wrapper,
//!   the escape hatch for hand-assembled fixtures.
//!
//! Only [`load_raw_bytes`] checks that the length is a multiple of 8, because
//! an object section carries no such guarantee until it is linked.

mod btf;
mod btf_ext;
pub use btf::{
    Btf, BtfEnumValue, BtfError, BtfKind, BtfMember, BtfType, CoreRelocKind, CoreRelocation,
    parse_btf_section,
};
pub use btf_ext::{
    CoreRelocError, FuncInfo, LineInfo, parse_btf_ext_info, parse_core_relocations,
    resolve_core_relocations,
};

use object::{Object, ObjectSection, ObjectSymbol};
use std::fmt;
use std::path::Path;
use std::str::FromStr;
use thiserror::Error;

/// eBPF program type inferred from the ELF section name.
///
/// The two catch-all variants differ: [`Other`](Self::Other) preserves a
/// *recognised* program section name that has no dedicated variant, while
/// [`Unknown`](Self::Unknown) is the fallback for names that are not program
/// sections at all. See [`ProgType::from_section_name`] for the lossless
/// `Option` lookup and [`std::str::FromStr`] for the fallible parse.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ProgType {
    /// `xdp` / `xdp/...`.
    Xdp,
    /// `kprobe/...`, `kretprobe/...`.
    Kprobe,
    /// `tc`, `classifier`, `tc/...`.
    Tc,
    /// `socket`, `socket/...`.
    Socket,
    /// `tracepoint/...`.
    Tracepoint,
    /// A recognised program section whose name has no dedicated variant,
    /// preserved verbatim.
    Other(String),
    /// Fallback for names that are not program sections.
    Unknown,
}

impl ProgType {
    /// Infers the program type from a libbpf section name.
    ///
    /// Returns `None` for sections that are not eBPF programs
    /// (`.maps`, `.BTF`, `.symtab`, …). Prefer [`SectionKind::classify`],
    /// which names the skipped sections instead of erasing them.
    ///
    /// # Examples
    ///
    /// ```
    /// use ebpf_elf::ProgType;
    ///
    /// assert_eq!(ProgType::from_section_name("xdp"), Some(ProgType::Xdp));
    /// assert_eq!(ProgType::from_section_name("kprobe/sys_exec"), Some(ProgType::Kprobe));
    /// assert_eq!(ProgType::from_section_name("my_prog"), Some(ProgType::Other("my_prog".into())));
    /// assert_eq!(ProgType::from_section_name(".maps"), None);
    /// ```
    #[must_use]
    pub fn from_section_name(name: &str) -> Option<Self> {
        match SectionKind::classify(name) {
            SectionKind::Program(prog_type) => Some(prog_type),
            _ => None,
        }
    }
}

/// Classification of an ELF section by libbpf `SEC()` name convention.
///
/// Unlike [`ProgType::from_section_name`]'s `Option`, every section gets a
/// nameable variant, so stages that later consume `.maps`/BTF metadata can
/// match exhaustively here instead of re-parsing names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SectionKind {
    /// An eBPF program section; carries its inferred type.
    Program(ProgType),
    /// Map definitions (`.maps` / `maps`).
    Maps,
    /// BPF Type Format (`.BTF`, `.BTF.ext`).
    Btf,
    /// Everything else (symtab, debug info, empty names, …).
    Ignored,
}

/// One BTF debug section: name and byte size (presence-only).
///
/// This deliberately carries no parsed content: v1.0 designs the real BTF
/// API fresh instead of extending a half-type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtfSection {
    /// Section name (`.BTF` or `.BTF.ext`).
    pub name: String,
    /// Section byte length.
    pub size: usize,
}

impl SectionKind {
    /// Classifies a section name.
    ///
    /// Only the part before the first `/` selects the kind, so `xdp/eth`
    /// classifies as [`Program`](Self::Program). A name with a leading `.` or
    /// an empty name is [`Ignored`](Self::Ignored); any other unrecognised
    /// name is a program of type [`ProgType::Other`].
    ///
    /// # Examples
    ///
    /// ```
    /// use ebpf_elf::{ProgType, SectionKind};
    ///
    /// assert_eq!(SectionKind::classify("xdp/eth"), SectionKind::Program(ProgType::Xdp));
    /// assert_eq!(SectionKind::classify(".maps"), SectionKind::Maps);
    /// assert_eq!(SectionKind::classify(".BTF.ext"), SectionKind::Btf);
    /// assert_eq!(SectionKind::classify(".symtab"), SectionKind::Ignored);
    /// ```
    #[must_use]
    pub fn classify(name: &str) -> Self {
        let base = name.split('/').next().unwrap_or(name);
        match base {
            "xdp" => Self::Program(ProgType::Xdp),
            "kprobe" | "kretprobe" => Self::Program(ProgType::Kprobe),
            "tc" | "classifier" => Self::Program(ProgType::Tc),
            "socket" => Self::Program(ProgType::Socket),
            "tracepoint" => Self::Program(ProgType::Tracepoint),
            "maps" | ".maps" => Self::Maps,
            ".BTF" | ".BTF.ext" => Self::Btf,
            _ if name.starts_with('.') || name.is_empty() => Self::Ignored,
            _ => Self::Program(ProgType::Other(name.to_string())),
        }
    }

    /// The program type, if this section holds a program.
    #[must_use]
    pub fn program_type(self) -> Option<ProgType> {
        match self {
            Self::Program(prog_type) => Some(prog_type),
            _ => None,
        }
    }
}

/// Failure parsing a [`ProgType`] from a section name.
///
/// `#[non_exhaustive]` so future parse failures can add variants without
/// breaking matches.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ProgTypeError {
    /// The name is a valid section but not an eBPF program section
    /// (`.maps`, `.BTF`, `.symtab`, …).
    #[error("section `{0}` is not an eBPF program section")]
    NotAProgram(String),
}

impl FromStr for ProgType {
    type Err = ProgTypeError;

    /// Parses the program type from a section name.
    ///
    /// # Errors
    ///
    /// Returns [`ProgTypeError::NotAProgram`] for a section that is not an
    /// eBPF program (maps, BTF, debug info). For a lossless, infallible
    /// mapping use [`ProgType::from_section_name`] with its `Option`, or
    /// [`SectionKind::classify`] which names every section.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_section_name(s).ok_or_else(|| ProgTypeError::NotAProgram(s.to_string()))
    }
}

impl fmt::Display for ProgType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xdp => write!(f, "xdp"),
            Self::Kprobe => write!(f, "kprobe"),
            Self::Tc => write!(f, "tc"),
            Self::Socket => write!(f, "socket"),
            Self::Tracepoint => write!(f, "tracepoint"),
            Self::Other(s) => write!(f, "{s}"),
            Self::Unknown => write!(f, "unknown"),
        }
    }
}

/// A relocation entry inside a program section.
///
/// Spike note (clang 23 `-target bpf`, 2026-10-09): a map reference emits
/// one `R_BPF_64_64` (raw `r_type` 1) entry whose byte `offset` is the
/// `ld_imm_dw` slot times 8 (`0x20` for slot 4) and whose symbol is the
/// `.maps` object name (`my_map`); the placeholder immediate is zero.
/// `R_BPF_64_32` (10) and call relocs are not map-fd shaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relocation {
    /// Byte offset of the instruction slot to fix up.
    pub offset: u64,
    /// Symbol name the relocation refers to, when known.
    ///
    /// Resolved from the symbol table via the relocation target; `None`
    /// when the target is not a symbol or the name is not valid UTF-8.
    pub symbol: Option<String>,
    /// The `object` crate's `RelocationKind` discriminant.
    ///
    /// This is the variant order of `object`'s enum, **not** the ELF `r_type`
    /// code; see [`Relocation::r_type`] for the raw code. The value fits in
    /// `u8` because the enum has few variants, but the mapping is an
    /// implementation detail of the `object` crate and may shift between its
    /// releases.
    pub kind: u8,
    /// Raw ELF `r_type` code when the file format exposes one.
    ///
    /// `Some(1)` is `R_BPF_64_64` (map-fd `ld_imm_dw`); `Some(10)` is
    /// `R_BPF_64_32`. `None` means the backend did not report a raw code,
    /// not that the relocation is absent — discriminate by target shape
    /// in that case.
    pub r_type: Option<u32>,
    /// Relocation addend (usually zero for BPF map relocs).
    pub addend: i64,
}

/// One captured data section: name and bytes (presence-only).
///
/// The loader stages these verbatim for the VM's read-only data region;
/// no parsing or merging happens here. `.bss` is deliberately absent —
/// it occupies no file bytes, so a relocation against it cannot resolve
/// and reports [`ElfError::UnresolvedDataSymbol`] naming the section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSection {
    /// Section name (`.rodata`, `.rodata.cst16`, `.data`, …).
    pub name: String,
    /// Raw section bytes, staged verbatim.
    pub bytes: Vec<u8>,
}

/// One eBPF program extracted from an object file.
#[derive(Debug, Clone)]
pub struct ElfProgram {
    /// Section name (e.g. `"xdp"`).
    pub name: String,
    /// Inferred program type.
    pub prog_type: ProgType,
    /// Raw instruction bytes, taken verbatim from the section.
    ///
    /// [`load_raw_bytes`] guarantees the length is a multiple of 8; an object
    /// section carries no such guarantee until the program is linked.
    pub bytes: Vec<u8>,
    /// Relocations that must be resolved before execution.
    pub relocations: Vec<Relocation>,
    /// Captured read-only data sections (`.rodata*`) for data relocs.
    ///
    /// Empty for flat `.bin` loads and objects without static data. The
    /// CLI stages these into the VM and resolves data relocations
    /// against them before decode.
    pub data_sections: Vec<DataSection>,
    /// Captured writable data sections (`.data*`, `.bss*`) for data relocs.
    ///
    /// `.bss` occupies no file bytes and is zero-filled from the section
    /// header size at load. Staged into the VM's writable data region;
    /// empty when the object carries no mutable statics.
    pub writable_data_sections: Vec<DataSection>,
    /// Captured subprogram sections (`.text*`) for call relocs.
    ///
    /// Empty for flat `.bin` loads and objects without subprograms.
    /// [`ElfProgram::resolve_call_relocs`] appends the referenced ones
    /// to [`ElfProgram::bytes`] before decode, so the linked image is
    /// flat and call targets are plain decoded indices.
    pub text_sections: Vec<DataSection>,
    /// Core relocations associated with this program's ELF section.
    pub core_relocations: Vec<CoreRelocation>,
}

/// Raw ELF `r_type` for a map-fd `ld_imm_dw` relocation (`R_BPF_64_64`).
pub const R_BPF_64_64: u32 = 1;
/// Raw ELF `r_type` for 32-bit BPF relocations (`R_BPF_64_32`, not map-fd shaped).
pub const R_BPF_64_32: u32 = 10;
/// `src_reg` on `BPF_CALL` for a kfunc call (`BPF_PSEUDO_KFUNC_CALL`).
pub const KFUNC_SRC_REG: u8 = 2;
/// `src_reg` on `ld_imm_dw` for direct map-value access.
pub const MAP_VALUE_SRC_REG: u8 = 2;
/// `src_reg` on `ld_imm_dw` for a `BPF_PSEUDO_BTF_ID` kernel variable.
pub const BPF_PSEUDO_BTF_ID_SRC_REG: u8 = 3;
/// Largest staging slot id for a typed global; kept like `MAX_MAP_FD`.
pub const MAX_TYPED_GLOBAL_ID: u32 = 1024;
/// Lab-local synthetic helper id for the only modeled kfunc.
pub const KFUNC_RDONLY_CAST_ID: u32 = 1001;

impl ElfProgram {
    /// Resolves this program's CO-RE relocations against target BTF.
    ///
    /// Patches the program and its captured subprogram sections atomically,
    /// before resolving call relocations or decoding instructions.
    ///
    /// # Errors
    ///
    /// Returns [`CoreRelocError`] if a relocation cannot be resolved or patched.
    pub fn resolve_core_relocs(
        &mut self,
        local: &Btf,
        target: &Btf,
    ) -> Result<usize, CoreRelocError> {
        if self.core_relocations.is_empty() {
            return Ok(0);
        }
        let mut sections = Vec::new();
        for reloc in &self.core_relocations {
            if sections.iter().any(|(name, _): &(String, Vec<u8>)| *name == reloc.section_name) {
                continue;
            }
            let bytes = if reloc.section_name == self.name {
                &self.bytes
            } else {
                &self
                    .text_sections
                    .iter()
                    .find(|section| section.name == reloc.section_name)
                    .ok_or_else(|| CoreRelocError::InvalidInstruction {
                        section: reloc.section_name.clone(),
                        offset: reloc.instruction_offset,
                    })?
                    .bytes
            };
            sections.push((reloc.section_name.clone(), bytes.clone()));
        }
        let count =
            btf_ext::apply_core_relocations(&self.core_relocations, local, target, &mut sections)?;
        for (name, bytes) in sections {
            if name == self.name {
                self.bytes = bytes;
            } else if let Some(section) =
                self.text_sections.iter_mut().find(|section| section.name == name)
            {
                section.bytes = bytes;
            }
        }
        self.core_relocations.clear();
        Ok(count)
    }

    /// Patch a kfunc `BPF_CALL` to the lab's synthetic helper id.
    ///
    /// The local BTF record validates the function shape when present;
    /// the name itself selects the only modeled kfunc. The call keeps
    /// its pseudo source nibble — no decoded instruction changes.
    ///
    /// # Errors
    ///
    /// Returns [`ElfError::UnsupportedKfunc`] for an unknown name or
    /// shape, [`ElfError::UnsupportedReloc`] for a non-call slot, and
    /// [`ElfError::RelocOutOfBounds`] for a bad offset.
    pub fn resolve_kfunc_relocs(
        &mut self,
        btf: Option<&Btf>,
        kfunc_calls: &mut Vec<(usize, u32, String)>,
    ) -> Result<(), ElfError> {
        for reloc in &self.relocations {
            let Some(symbol) = reloc.symbol.as_deref() else {
                return Err(ElfError::UnsupportedReloc {
                    offset: reloc.offset,
                    r_type: reloc.r_type,
                    symbol: None,
                });
            };
            if symbol != "bpf_rdonly_cast" {
                return Err(ElfError::UnsupportedKfunc {
                    symbol: symbol.to_string(),
                    offset: reloc.offset,
                });
            }
            if let Some(btf) = btf {
                let function = btf
                    .types
                    .iter()
                    .find(|ty| ty.kind == BtfKind::Func && ty.name == symbol)
                    .ok_or_else(|| ElfError::UnsupportedKfunc {
                        symbol: symbol.to_string(),
                        offset: reloc.offset,
                    })?;
                if !matches!(btf.resolve_type(function.size_or_type), Ok(ty) if ty.kind == BtfKind::FuncProto)
                {
                    return Err(ElfError::UnsupportedKfunc {
                        symbol: symbol.to_string(),
                        offset: reloc.offset,
                    });
                }
            }

            let first = reloc_slot_offset(reloc.offset, self.bytes.len())?;
            if self.bytes.get(first) != Some(&ebpf_isa::opcode::JMP_CALL) {
                return Err(ElfError::UnsupportedReloc {
                    offset: reloc.offset,
                    r_type: reloc.r_type,
                    symbol: Some(symbol.to_string()),
                });
            }

            let [a, b, c, d] =
                i32::try_from(KFUNC_RDONLY_CAST_ID).unwrap_or(i32::MAX).to_le_bytes();
            // Clang emits a plain helper-call source nibble for `__ksym`;
            // make the raw bytes carry the kernel's pseudo-kfunc form.
            let dst = self.bytes[first + 1] & 0x0F;
            self.bytes[first + 1] = (KFUNC_SRC_REG << 4) | dst;
            self.bytes[first + 4..first + 8].copy_from_slice(&[a, b, c, d]);
            kfunc_calls.push((
                decoded_pc(&self.bytes, first),
                KFUNC_RDONLY_CAST_ID,
                symbol.to_string(),
            ));
        }
        Ok(())
    }

    /// Patch a `BPF_PSEUDO_MAP_VALUE` `ld_imm_dw` with fd and value offset.
    ///
    /// Both halves are written: the low word holds the map fd (the same
    /// table map-FD relocations use), the high word the in-place offset
    /// into the value. The pseudo source nibble is intentionally kept.
    ///
    /// # Errors
    ///
    /// Returns [`ElfError::UnresolvedMapValueSymbol`] for an unknown
    /// map, [`ElfError::UnsupportedReloc`] for a non-pseudo slot, and
    /// [`ElfError::RelocOutOfBounds`] for a bad offset.
    pub fn resolve_map_value_relocs(
        &mut self,
        map_fds: &std::collections::HashMap<String, i32>,
        map_value_relocs: &mut Vec<(usize, i32, i32)>,
    ) -> Result<(), ElfError> {
        for reloc in &self.relocations {
            let Some(symbol) = reloc.symbol.as_deref() else {
                return Err(ElfError::UnsupportedReloc {
                    offset: reloc.offset,
                    r_type: reloc.r_type,
                    symbol: None,
                });
            };

            let first = reloc_slot_offset(reloc.offset, self.bytes.len())?;
            if first + 2 * ebpf_isa::RawInsn::SIZE > self.bytes.len()
                || self.bytes.get(first) != Some(&ebpf_isa::opcode::LD_IMM_DW)
                || self.bytes.get(first + 1).is_none_or(|b| *b >> 4 != MAP_VALUE_SRC_REG)
            {
                return Err(ElfError::UnsupportedReloc {
                    offset: reloc.offset,
                    r_type: reloc.r_type,
                    symbol: Some(symbol.to_string()),
                });
            }
            let fd = map_fds.get(symbol).ok_or_else(|| ElfError::UnresolvedMapValueSymbol {
                symbol: symbol.to_string(),
                offset: reloc.offset,
            })?;
            let offset =
                i32::from_le_bytes(self.bytes[first + 4..first + 8].try_into().unwrap_or([0; 4]));

            self.bytes[first + 4..first + 8].copy_from_slice(&fd.to_le_bytes());
            self.bytes[first + 12..first + 16].copy_from_slice(&offset.to_le_bytes());
            map_value_relocs.push((decoded_pc(&self.bytes, first), *fd, offset));
        }
        Ok(())
    }

    /// Resolve a `BPF_PSEUDO_BTF_ID` `ld_imm_dw` against target BTF.
    ///
    /// The target `VAR` id is written into the low immediate word; the
    /// staged address is a CLI/VM concern applied after decode. The local
    /// BTF is used only to turn a section symbol into a variable name.
    ///
    /// # Errors
    ///
    /// Returns [`ElfError::MissingBtfIdTarget`] without a target BTF,
    /// [`ElfError::UnresolvedBtfIdSymbol`] / [`ElfError::UnresolvedBtfIdType`]
    /// for unknown variables or sizes, [`ElfError::BtfIdOutOfRange`] for a
    /// too-large id, and [`ElfError::RelocOutOfBounds`] for a bad slot.
    pub fn resolve_btf_id_relocs(
        &mut self,
        local_btf: Option<&Btf>,
        target_btf: Option<&Btf>,
        btf_id_relocs: &mut Vec<(usize, u32, u32, String)>,
    ) -> Result<(), ElfError> {
        for reloc in &self.relocations {
            let Some(symbol) = reloc.symbol.as_deref() else {
                return Err(ElfError::UnsupportedReloc {
                    offset: reloc.offset,
                    r_type: reloc.r_type,
                    symbol: None,
                });
            };

            let first = reloc_slot_offset(reloc.offset, self.bytes.len())?;
            if first + 2 * ebpf_isa::RawInsn::SIZE > self.bytes.len()
                || self.bytes.get(first) != Some(&ebpf_isa::opcode::LD_IMM_DW)
                || self.bytes.get(first + 1).is_none_or(|b| *b >> 4 != BPF_PSEUDO_BTF_ID_SRC_REG)
            {
                return Err(ElfError::UnsupportedReloc {
                    offset: reloc.offset,
                    r_type: reloc.r_type,
                    symbol: Some(symbol.to_string()),
                });
            }
            let target = target_btf.ok_or_else(|| ElfError::MissingBtfIdTarget {
                symbol: symbol.to_string(),
                offset: reloc.offset,
            })?;
            let var = target.var_by_name(symbol).or_else(|| {
                let name = local_btf?.var_name_in_section(symbol)?;
                target.var_by_name(&name)
            });
            let Some(var) = var else {
                return Err(ElfError::UnresolvedBtfIdSymbol {
                    symbol: symbol.to_string(),
                    offset: reloc.offset,
                });
            };
            let size = target.var_type_size(var).ok_or_else(|| ElfError::UnresolvedBtfIdType {
                symbol: var.name.clone(),
                type_id: var.id,
                offset: reloc.offset,
            })?;
            if var.id > MAX_TYPED_GLOBAL_ID {
                return Err(ElfError::BtfIdOutOfRange { btf_id: var.id, offset: reloc.offset });
            }

            self.bytes[first + 4..first + 8].copy_from_slice(&var.id.to_le_bytes());
            self.bytes[first + 12..first + 16].fill(0);
            btf_id_relocs.push((decoded_pc(&self.bytes, first), var.id, size, var.name.clone()));
        }
        Ok(())
    }

    /// Patches map-fd `ld_imm_dw` immediates in `self.bytes` in place.
    ///
    /// `map_fds` maps a `.maps` symbol name to the fd immediate to write.
    /// Each relocation must name a symbol present in the table, carry either
    /// no raw code or `R_BPF_64_64`, and point at the first slot of an
    /// `ld_imm_dw` instruction; the fd is written little-endian into the
    /// low 4 bytes of that slot's immediate field.
    ///
    /// # Errors
    ///
    /// - [`ElfError::RelocOutOfBounds`] when `offset` is misaligned, points
    ///   at the trailing slot of a wide load, or lies outside the section.
    /// - [`ElfError::UnsupportedReloc`] when the target is not an
    ///   `ld_imm_dw`, the symbol is unknown, or the raw code is not
    ///   `R_BPF_64_64`.
    /// - [`ElfError::UnresolvedMapSymbol`] when the symbol matches no entry
    ///   in `map_fds`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::HashMap;
    /// use ebpf_elf::ElfProgram;
    ///
    /// // One `ld_imm_dw r1, 0` placeholder (two 8-byte slots).
    /// let mut prog = ElfProgram {
    ///     name: "xdp".into(),
    ///     prog_type: ebpf_elf::ProgType::Xdp,
    ///     bytes: vec![
    ///         0x18, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ///         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ///     ],
    ///     relocations: vec![ebpf_elf::Relocation {
    ///         offset: 0,
    ///         symbol: Some("my_map".into()),
    ///         kind: 0,
    ///         r_type: Some(ebpf_elf::R_BPF_64_64),
    ///         addend: 0,
    ///     }],
    ///     data_sections: Vec::new(),
    ///     core_relocations: Vec::new(),
    ///     text_sections: Vec::new(),
    ///     writable_data_sections: Vec::new(),
    /// };
    /// let fds = HashMap::from([("my_map".to_string(), 1)]);
    /// prog.resolve_map_relocs(&fds).unwrap();
    /// assert_eq!(&prog.bytes[4..8], &[1, 0, 0, 0]);
    /// ```
    pub fn resolve_map_relocs(
        &mut self,
        map_fds: &std::collections::HashMap<String, i32>,
    ) -> Result<(), ElfError> {
        #[allow(clippy::cast_possible_truncation)]
        const SLOT_SIZE: u64 = ebpf_isa::RawInsn::SIZE as u64;
        for reloc in &self.relocations {
            if reloc.offset % SLOT_SIZE != 0 {
                return Err(ElfError::RelocOutOfBounds {
                    offset: reloc.offset,
                    len: self.bytes.len(),
                });
            }
            let Some(slot) = reloc.offset.checked_div(SLOT_SIZE) else {
                return Err(ElfError::RelocOutOfBounds {
                    offset: reloc.offset,
                    len: self.bytes.len(),
                });
            };
            let Ok(slot) = usize::try_from(slot) else {
                return Err(ElfError::RelocOutOfBounds {
                    offset: reloc.offset,
                    len: self.bytes.len(),
                });
            };
            // The wide load occupies two slots; the reloc must address the first.
            let Some(first) = slot.checked_mul(ebpf_isa::RawInsn::SIZE) else {
                return Err(ElfError::RelocOutOfBounds {
                    offset: reloc.offset,
                    len: self.bytes.len(),
                });
            };
            let Some(slot_bytes) = self.bytes.get(first..first + ebpf_isa::RawInsn::SIZE) else {
                return Err(ElfError::RelocOutOfBounds {
                    offset: reloc.offset,
                    len: self.bytes.len(),
                });
            };

            let is_ldimm = slot_bytes.first().is_some_and(|op| *op == ebpf_isa::opcode::LD_IMM_DW);
            let is_map_shape = matches!(reloc.r_type, None | Some(R_BPF_64_64));
            let Some(symbol) = reloc.symbol.as_ref() else {
                return Err(ElfError::UnsupportedReloc {
                    offset: reloc.offset,
                    r_type: reloc.r_type,
                    symbol: None,
                });
            };
            if !is_ldimm || !is_map_shape {
                return Err(ElfError::UnsupportedReloc {
                    offset: reloc.offset,
                    r_type: reloc.r_type,
                    symbol: Some(symbol.clone()),
                });
            }
            // A trailing slot has no second half after it.
            if first + 2 * ebpf_isa::RawInsn::SIZE > self.bytes.len() {
                return Err(ElfError::RelocOutOfBounds {
                    offset: reloc.offset,
                    len: self.bytes.len(),
                });
            }
            let Some(fd) = map_fds.get(symbol) else {
                return Err(ElfError::UnresolvedMapSymbol {
                    symbol: symbol.clone(),
                    offset: reloc.offset,
                });
            };

            let [a, b, c, d] = fd.to_le_bytes();
            self.bytes[first + 4] = a;
            self.bytes[first + 5] = b;
            self.bytes[first + 6] = c;
            self.bytes[first + 7] = d;
        }
        Ok(())
    }

    /// Patches data-section `ld_imm_dw` addresses in `self.bytes` in place.
    ///
    /// `data` maps a section name to its staged `(base, len)`. Each
    /// relocation must name a captured section and point at the first
    /// slot of an `ld_imm_dw` instruction; the patched immediate is
    /// `base + addend`, where the addend is the placeholder immediate
    /// already in the slot (clang folds section offsets into it, e.g.
    /// `r1 = 0x10 ll` for `.rodata+16`). BPF uses `REL` relocations:
    /// the addend lives in the place, so `Relocation.addend` is ignored
    /// here and the bytes are authoritative.
    ///
    /// # Errors
    ///
    /// - [`ElfError::RelocOutOfBounds`] when `offset` is misaligned,
    ///   points at the trailing slot of a wide load, lies outside the
    ///   section, or the `base + addend` address overflows.
    /// - [`ElfError::UnsupportedReloc`] when the target is not an
    ///   `ld_imm_dw` or the symbol is unknown.
    /// - [`ElfError::UnresolvedDataSymbol`] when the symbol matches no
    ///   entry in `data` (including `.bss`, which occupies no file bytes
    ///   and is never captured).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::HashMap;
    /// use ebpf_elf::ElfProgram;
    ///
    /// // One `ld_imm_dw r1, 16` placeholder (two 8-byte slots).
    /// let mut prog = ElfProgram {
    ///     name: "xdp".into(),
    ///     prog_type: ebpf_elf::ProgType::Xdp,
    ///     bytes: vec![
    ///         0x18, 0x01, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
    ///         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ///     ],
    ///     relocations: vec![ebpf_elf::Relocation {
    ///         offset: 0,
    ///         symbol: Some(".rodata".into()),
    ///         kind: 0,
    ///         r_type: Some(ebpf_elf::R_BPF_64_64),
    ///         addend: 0,
    ///     }],
    ///     data_sections: Vec::new(),
    ///     core_relocations: Vec::new(),
    ///     text_sections: Vec::new(),
    ///     writable_data_sections: Vec::new(),
    /// };
    /// let data = HashMap::from([(".rodata".to_string(), (0x5_0000i64, 20usize))]);
    /// prog.resolve_data_relocs(&data).unwrap();
    /// assert_eq!(&prog.bytes[4..8], &[0x10, 0x00, 0x05, 0x00]);
    /// ```
    pub fn resolve_data_relocs(
        &mut self,
        data: &std::collections::HashMap<String, (i64, usize)>,
    ) -> Result<(), ElfError> {
        #[allow(clippy::cast_possible_truncation)]
        const SLOT_SIZE: u64 = ebpf_isa::RawInsn::SIZE as u64;
        for reloc in &self.relocations {
            if reloc.offset % SLOT_SIZE != 0 {
                return Err(ElfError::RelocOutOfBounds {
                    offset: reloc.offset,
                    len: self.bytes.len(),
                });
            }
            let Some(slot) = reloc.offset.checked_div(SLOT_SIZE) else {
                return Err(ElfError::RelocOutOfBounds {
                    offset: reloc.offset,
                    len: self.bytes.len(),
                });
            };
            let Ok(slot) = usize::try_from(slot) else {
                return Err(ElfError::RelocOutOfBounds {
                    offset: reloc.offset,
                    len: self.bytes.len(),
                });
            };
            // The wide load occupies two slots; the reloc must address the first.
            let Some(first) = slot.checked_mul(ebpf_isa::RawInsn::SIZE) else {
                return Err(ElfError::RelocOutOfBounds {
                    offset: reloc.offset,
                    len: self.bytes.len(),
                });
            };
            let Some(slot_bytes) = self.bytes.get(first..first + ebpf_isa::RawInsn::SIZE) else {
                return Err(ElfError::RelocOutOfBounds {
                    offset: reloc.offset,
                    len: self.bytes.len(),
                });
            };

            let is_ldimm = slot_bytes.first().is_some_and(|op| *op == ebpf_isa::opcode::LD_IMM_DW);
            // Data references arrive as either raw code in practice (the
            // spike saw only `R_BPF_64_64`); an unrecorded code falls back
            // to target-shape discrimination like the map resolver.
            let is_data_shape = matches!(reloc.r_type, None | Some(R_BPF_64_64 | R_BPF_64_32));
            let Some(symbol) = reloc.symbol.as_ref() else {
                return Err(ElfError::UnsupportedReloc {
                    offset: reloc.offset,
                    r_type: reloc.r_type,
                    symbol: None,
                });
            };
            if !is_ldimm || !is_data_shape {
                return Err(ElfError::UnsupportedReloc {
                    offset: reloc.offset,
                    r_type: reloc.r_type,
                    symbol: Some(symbol.clone()),
                });
            }
            // A trailing slot has no second half after it.
            if first + 2 * ebpf_isa::RawInsn::SIZE > self.bytes.len() {
                return Err(ElfError::RelocOutOfBounds {
                    offset: reloc.offset,
                    len: self.bytes.len(),
                });
            }
            let Some((base, _len)) = data.get(symbol) else {
                return Err(ElfError::UnresolvedDataSymbol {
                    symbol: symbol.clone(),
                    offset: reloc.offset,
                });
            };
            // The addend is implicit in the place: the low half of the
            // wide immediate already holds the section offset.
            let mut imm = [0u8; 8];
            imm[..4].copy_from_slice(&self.bytes[first + 4..first + 8]);
            let addend = i64::from_le_bytes(imm);
            let Some(addr) = base.checked_add(addend) else {
                return Err(ElfError::RelocOutOfBounds {
                    offset: reloc.offset,
                    len: self.bytes.len(),
                });
            };

            let le = addr.to_le_bytes();
            self.bytes[first + 4..first + 8].copy_from_slice(&le[..4]);
            let high = first + ebpf_isa::RawInsn::SIZE;
            self.bytes[high + 4..high + 8].copy_from_slice(&le[4..]);
        }
        Ok(())
    }

    /// Links subprogram calls (`BPF_PSEUDO_CALL`) into a flat image.
    ///
    /// Appends every captured `.text` section named by a call relocation
    /// to `self.bytes` (capture order), then resolves each relocation in
    /// `self.relocations`: target byte offset is
    /// `section_base + (imm + 1) * 8 + addend`, then patched as the absolute
    /// decoded target index. ELF `R_BPF_64_32`
    /// uses REL addends in the instruction immediate. This absolute form
    /// deliberately differs from the kernel-relative convention
    /// (`target - caller - 1`):
    /// the VM lowers to absolute targets, so relative math need not be
    /// re-derived.
    /// The caller records each linked call's decoded index in
    /// `calls` in relocation order, which is
    /// how the VM and verifier tell subprogram calls apart from helper
    /// calls — the decoder drops the `src` pseudo bit, so the immediate
    /// alone cannot discriminate.
    ///
    /// Relocation-free `src == 1` call slots are linked too: clang emits
    /// direct relative calls inside `.text` (e.g. self-recursion) with no
    /// relocation entry, using `target = caller + 1 + imm`. Their immediates
    /// convert to absolute the same way.
    ///
    /// Symbols must name this program's own section or a captured `.text`
    /// section (both are section-header names, whose values are zero by
    /// construction, so the in-place immediate places the target).
    /// Anything else is not a placeable call.
    ///
    /// # Errors
    ///
    /// - [`ElfError::RelocOutOfBounds`] when `offset` is misaligned or
    ///   outside the section, a direct call lands outside the image, or a
    ///   relocated target (or the patched immediate) does not fit.
    /// - [`ElfError::UnsupportedReloc`] when the target is not a
    ///   `JMP_CALL` slot, the raw code is not `R_BPF_64_32`, or the symbol
    ///   names no linkable section.
    ///
    /// # Examples
    ///
    /// ```
    /// use ebpf_elf::ElfProgram;
    ///
    /// // Slot 0: `call -1` placeholder (pseudo-call source bit set);
    /// // slot 1: `exit`. The `.text` section holds one `exit`.
    /// let mut prog = ElfProgram {
    ///     name: "xdp".into(),
    ///     prog_type: ebpf_elf::ProgType::Xdp,
    ///     bytes: vec![
    ///         0x85, 0x10, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    ///         0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ///     ],
    ///     relocations: vec![ebpf_elf::Relocation {
    ///         offset: 0,
    ///         symbol: Some(".text".into()),
    ///         kind: 0,
    ///         r_type: Some(ebpf_elf::R_BPF_64_32),
    ///         addend: 0,
    ///     }],
    ///     data_sections: Vec::new(),
    ///     core_relocations: Vec::new(),
    ///     text_sections: vec![ebpf_elf::DataSection {
    ///         name: ".text".into(),
    ///         bytes: vec![0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    ///     }],
    ///     writable_data_sections: Vec::new(),
    /// };
    /// let mut calls = Vec::new();
    /// let mut func_entries = Vec::new();
    /// prog.resolve_call_relocs(&mut calls, &mut func_entries).unwrap();
    /// assert_eq!(calls, vec![0]);
    /// // The callee lands at decoded index 2, patched absolute.
    /// assert_eq!(&prog.bytes[4..8], &[2, 0, 0, 0]);
    /// assert_eq!(prog.bytes.len(), 24);
    /// ```
    #[allow(clippy::too_many_lines)]
    pub fn resolve_call_relocs(
        &mut self,
        calls: &mut Vec<usize>,
        func_entries: &mut Vec<usize>,
    ) -> Result<(), ElfError> {
        // Linking is a cold path. Stage bytes so any malformed relocation
        // leaves the caller's object and out-param unchanged.
        let original_bytes = self.bytes.clone();
        let calls_len = calls.len();
        let funcs_len = func_entries.len();
        let caller_len = self.bytes.len();
        let result = (|| {
            #[allow(clippy::cast_possible_truncation)]
            const SLOT_SIZE: u64 = ebpf_isa::RawInsn::SIZE as u64;
            // Relocation offsets address the original program section,
            // before captured `.text` is appended.
            for reloc in &self.relocations {
                if reloc.offset % SLOT_SIZE != 0
                    || usize::try_from(reloc.offset).ok().is_none_or(|offset| offset >= caller_len)
                {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: caller_len,
                    });
                }
            }
            // If any subprogram call exists, append every `.text*` section
            // in object order. Unrelocated calls inside `.text` use section-
            // local relative slot offsets, so omitting an unreferenced
            // section would shift later caller/target positions. A
            // function-address reloc (bpf_loop-style callback) needs the
            // same append even with no direct call in sight.
            let has_calls = contains_subprogram_call(&self.bytes)
                || self
                    .text_sections
                    .iter()
                    .any(|section| contains_subprogram_call(&section.bytes))
                || self.relocations.iter().any(|reloc| {
                    usize::try_from(reloc.offset)
                        .ok()
                        .and_then(|offset| self.bytes.get(offset))
                        .is_some_and(|opcode| *opcode == ebpf_isa::opcode::JMP_CALL)
                })
                || self.relocations.iter().any(|reloc| {
                    reloc.symbol.as_ref().is_some_and(|symbol| is_text_section(symbol))
                });

            let mut base_of: Vec<(String, usize)> = Vec::new();
            if has_calls {
                for section in &self.text_sections {
                    base_of.push((section.name.clone(), self.bytes.len()));
                    self.bytes.extend_from_slice(&section.bytes);
                }
            }

            // Slot-aligned walk over the final image, producing owned tables
            // (the chunk borrow ends here so later passes can patch):
            // `slot_head` marks instruction starts (a wide `LD_IMM_DW`
            // occupies two slots), `slot_pc` is the decoded index of each
            // head, and `call_slots` carries each call as
            // `(byte offset, slot index, decoded index, source nibble, immediate)`.
            let (slot_head, slot_pc, call_slots) = {
                let (chunks, _remainder) = self.bytes.as_chunks::<8>();
                let mut slot_head = vec![false; chunks.len()];
                let mut slot_pc = vec![0usize; chunks.len()];
                let mut call_slots = Vec::new();
                let mut wide_tail = false;
                let mut decoded = 0usize;
                for (slot, chunk) in chunks.iter().enumerate() {
                    if wide_tail {
                        wide_tail = false;
                        continue;
                    }

                    slot_head[slot] = true;
                    slot_pc[slot] = decoded;
                    if chunk[0] == ebpf_isa::opcode::JMP_CALL {
                        call_slots.push((
                            slot * ebpf_isa::RawInsn::SIZE,
                            slot,
                            decoded,
                            chunk[1] >> 4,
                            i32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
                        ));
                    }

                    decoded += 1;
                    wide_tail = chunk[0] == ebpf_isa::opcode::LD_IMM_DW;
                }
                (slot_head, slot_pc, call_slots)
            };
            for reloc in &self.relocations {
                if reloc.offset % SLOT_SIZE != 0 {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                }
                let Some(slot) = reloc.offset.checked_div(SLOT_SIZE) else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                };
                let Ok(slot) = usize::try_from(slot) else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                };
                let Some(first) = slot.checked_mul(ebpf_isa::RawInsn::SIZE) else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                };
                // A call occupies one slot; the target must be a head slot,
                // never a wide-load trailing half.
                if !slot_head.get(slot).is_some_and(|head| *head) {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: caller_len,
                    });
                }

                let is_call =
                    call_slots.iter().any(|slot_info| slot_info.0 == first && slot_info.3 == 1);
                // Calls arrive as `R_BPF_64_32` in practice (the spike saw no
                // other code on call slots); an unrecorded code falls back to
                // target-shape discrimination like the other resolvers.
                let is_call_shape = matches!(reloc.r_type, None | Some(R_BPF_64_32));
                let Some(symbol) = reloc.symbol.as_ref() else {
                    return Err(ElfError::UnsupportedReloc {
                        offset: reloc.offset,
                        r_type: reloc.r_type,
                        symbol: None,
                    });
                };
                // Function-address reloc (bpf_loop-style callbacks): the
                // ld_imm64 slot names a text section (never a call slot,
                // so `is_call` is false here); resolve to the linked
                // decoded index like a call target, and record the entry.
                let is_ldimm =
                    self.bytes.get(first).is_some_and(|op| *op == ebpf_isa::opcode::LD_IMM_DW);
                let names_text = is_text_section(symbol);
                if !is_call && is_ldimm && names_text {
                    // Wide slot: the second half must exist for the high
                    // immediate.
                    if first + 2 * ebpf_isa::RawInsn::SIZE > self.bytes.len() {
                        return Err(ElfError::RelocOutOfBounds {
                            offset: reloc.offset,
                            len: self.bytes.len(),
                        });
                    }
                    let Some(base) =
                        base_of.iter().find(|(name, _)| name == symbol).map(|(_, base)| *base)
                    else {
                        return Err(ElfError::UnsupportedReloc {
                            offset: reloc.offset,
                            r_type: reloc.r_type,
                            symbol: Some(symbol.clone()),
                        });
                    };

                    // The in-place low half holds the section offset
                    // (`st_value` folded by `link_symbol`).
                    let mut imm = [0u8; 8];
                    imm[..4].copy_from_slice(&self.bytes[first + 4..first + 8]);
                    let addend = i64::from_le_bytes(imm);
                    let Ok(addend) = usize::try_from(addend) else {
                        return Err(ElfError::RelocOutOfBounds {
                            offset: reloc.offset,
                            len: self.bytes.len(),
                        });
                    };
                    let Some(target_byte) = base.checked_add(addend) else {
                        return Err(ElfError::RelocOutOfBounds {
                            offset: reloc.offset,
                            len: self.bytes.len(),
                        });
                    };
                    if !target_byte.is_multiple_of(ebpf_isa::RawInsn::SIZE) {
                        return Err(ElfError::RelocOutOfBounds {
                            offset: reloc.offset,
                            len: self.bytes.len(),
                        });
                    }
                    let Some(target_slot) = target_byte.checked_div(ebpf_isa::RawInsn::SIZE) else {
                        return Err(ElfError::RelocOutOfBounds {
                            offset: reloc.offset,
                            len: self.bytes.len(),
                        });
                    };
                    let Some(&target) = slot_head
                        .get(target_slot)
                        .filter(|head| **head)
                        .and_then(|_| slot_pc.get(target_slot))
                    else {
                        return Err(ElfError::RelocOutOfBounds {
                            offset: reloc.offset,
                            len: self.bytes.len(),
                        });
                    };
                    let Ok(target) = u64::try_from(target) else {
                        return Err(ElfError::RelocOutOfBounds {
                            offset: reloc.offset,
                            len: self.bytes.len(),
                        });
                    };

                    let le = target.to_le_bytes();
                    self.bytes[first + 4..first + 8].copy_from_slice(&le[..4]);
                    let high = first + ebpf_isa::RawInsn::SIZE;
                    self.bytes[high + 4..high + 8].copy_from_slice(&le[4..]);
                    let Ok(entry) = usize::try_from(target) else {
                        return Err(ElfError::RelocOutOfBounds {
                            offset: reloc.offset,
                            len: self.bytes.len(),
                        });
                    };
                    if !func_entries.contains(&entry) {
                        func_entries.push(entry);
                    }
                    continue;
                }
                if !is_call || !is_call_shape {
                    return Err(ElfError::UnsupportedReloc {
                        offset: reloc.offset,
                        r_type: reloc.r_type,
                        symbol: Some(symbol.clone()),
                    });
                }
                let base = if symbol == &self.name {
                    0
                } else if let Some((_, base)) = base_of.iter().find(|(name, _)| name == symbol) {
                    *base
                } else {
                    return Err(ElfError::UnsupportedReloc {
                        offset: reloc.offset,
                        r_type: reloc.r_type,
                        symbol: Some(symbol.clone()),
                    });
                };
                let Ok(base) = i64::try_from(base) else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                };
                // BPF call relocs use REL, so the in-place imm carries
                // target-section-slot minus one (clang probe: .text symbol
                // plus imm -1 targets section slot 0; imm 3 targets slot 4).
                let raw_call_imm = call_slots
                    .iter()
                    .find(|slot_info| slot_info.0 == first)
                    .map(|slot_info| slot_info.4);
                let Some(raw_call_imm) = raw_call_imm else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                };
                let Ok(slot_size) = i64::try_from(ebpf_isa::RawInsn::SIZE) else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                };
                let Some(target_offset) = i64::from(raw_call_imm)
                    .checked_add(1)
                    .and_then(|slot| slot.checked_mul(slot_size))
                else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                };
                let Some(target_byte) =
                    base.checked_add(target_offset).and_then(|byte| byte.checked_add(reloc.addend))
                else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                };
                let Ok(target_byte) = usize::try_from(target_byte) else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                };
                if !target_byte.is_multiple_of(ebpf_isa::RawInsn::SIZE) {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                }
                let Some(target_slot) = target_byte.checked_div(ebpf_isa::RawInsn::SIZE) else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                };
                let Some(target_pc) = slot_head
                    .get(target_slot)
                    .filter(|head| **head)
                    .and_then(|_| slot_pc.get(target_slot).copied())
                else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                };
                let Ok(target) = i32::try_from(target_pc) else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                };
                let Some(patch) = self.bytes.get_mut(first + 4..first + 8) else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: self.bytes.len(),
                    });
                };

                patch.copy_from_slice(&target.to_le_bytes());
                let Some(caller) = slot_pc.get(slot).copied() else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: reloc.offset,
                        len: caller_len,
                    });
                };
                calls.push(caller);
            }

            // Relocation-free `src == 1` calls (direct relative calls inside
            // `.text`): `target = caller + 1 + imm`. Helper calls carry
            // `src == 0` and are never touched here.
            let covered: Vec<u64> = self.relocations.iter().map(|reloc| reloc.offset).collect();
            for (byte_off, caller_slot, caller, src, raw) in call_slots {
                if src != 1 {
                    continue;
                }
                let Ok(byte_off_u64) = u64::try_from(byte_off) else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: u64::MAX,
                        len: self.bytes.len(),
                    });
                };
                if covered.contains(&byte_off_u64) {
                    continue;
                }
                let Ok(caller_slot_i64) = i64::try_from(caller_slot) else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: byte_off_u64,
                        len: self.bytes.len(),
                    });
                };
                let Some(target_slot) = caller_slot_i64
                    .checked_add(1)
                    .and_then(|next| next.checked_add(i64::from(raw)))
                    .and_then(|slot| usize::try_from(slot).ok())
                else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: byte_off_u64,
                        len: self.bytes.len(),
                    });
                };
                let Some(target) = slot_head
                    .get(target_slot)
                    .filter(|head| **head)
                    .and_then(|_| slot_pc.get(target_slot).copied())
                else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: byte_off_u64,
                        len: self.bytes.len(),
                    });
                };
                let Ok(absolute) = i32::try_from(target) else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: byte_off_u64,
                        len: self.bytes.len(),
                    });
                };
                let Some(patch) = self.bytes.get_mut(byte_off + 4..byte_off + 8) else {
                    return Err(ElfError::RelocOutOfBounds {
                        offset: byte_off_u64,
                        len: self.bytes.len(),
                    });
                };

                patch.copy_from_slice(&absolute.to_le_bytes());
                calls.push(caller);
            }
            Ok(())
        })();
        if result.is_err() {
            self.bytes = original_bytes;
            calls.truncate(calls_len);
            func_entries.truncate(funcs_len);
        }
        result
    }

    /// Resolves every relocation, dispatching map-fd, data, and call shapes.
    ///
    /// A relocation whose symbol names a captured data section takes the
    /// data path ([`ElfProgram::resolve_data_relocs`]); a relocation
    /// targeting a `JMP_CALL` slot and naming neither table takes the
    /// call path ([`ElfProgram::resolve_call_relocs`], whose linked
    /// caller indices land in `calls`); every other relocation takes
    /// the map-fd path ([`ElfProgram::resolve_map_relocs`]). Table
    /// membership decides before shape, so a call-shaped reloc against
    /// a map or data symbol still reaches its table resolver and fails
    /// its shape check there (loud, never a mislink). A symbol present
    /// in *both* tables (e.g. a map named `.rodata`) rejects as
    /// [`ElfError::UnsupportedReloc`]: silently picking a table would
    /// mislink the program, and the CLI already rejects duplicate map
    /// names one layer up. The relocation list is restored before any
    /// error returns, so listings (e.g. `inspect`) still show the file
    /// as parsed; `calls` is cleared on error, so no partial link
    /// escapes.
    ///
    /// # Errors
    ///
    /// Any resolver's errors, plus [`ElfError::UnsupportedReloc`] for
    /// ambiguous dual-table symbols.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::HashMap;
    /// use ebpf_elf::ElfProgram;
    ///
    /// // Relocation-free programs link trivially.
    /// let mut prog = ElfProgram {
    ///     name: "xdp".into(),
    ///     prog_type: ebpf_elf::ProgType::Xdp,
    ///     bytes: vec![0x95, 0, 0, 0, 0, 0, 0, 0],
    ///     relocations: Vec::new(),
    ///     data_sections: Vec::new(),
    ///     core_relocations: Vec::new(),
    ///     text_sections: Vec::new(),
    ///     writable_data_sections: Vec::new(),
    /// };
    /// prog.resolve_all_relocs(&HashMap::new(), &HashMap::new(), &mut Vec::new(), &mut Vec::new(), &mut Vec::new(), &mut Vec::new(), None, None, &mut Vec::new()).unwrap();
    /// ```
    // Nine sidecar/table parameters are the link-time contract; keep them explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_all_relocs(
        &mut self,
        map_fds: &std::collections::HashMap<String, i32>,
        data: &std::collections::HashMap<String, (i64, usize)>,
        calls: &mut Vec<usize>,
        func_entries: &mut Vec<usize>,
        kfunc_calls: &mut Vec<(usize, u32, String)>,
        map_value_relocs: &mut Vec<(usize, i32, i32)>,
        btf: Option<&Btf>,
        target_btf: Option<&Btf>,
        btf_id_relocs: &mut Vec<(usize, u32, u32, String)>,
    ) -> Result<(), ElfError> {
        for reloc in &self.relocations {
            if let Some(symbol) = reloc.symbol.as_ref()
                && (map_fds.contains_key(symbol) && data.contains_key(symbol)
                    || (is_text_section(symbol)
                        && (map_fds.contains_key(symbol) || data.contains_key(symbol))))
            {
                return Err(ElfError::UnsupportedReloc {
                    offset: reloc.offset,
                    r_type: reloc.r_type,
                    symbol: Some(symbol.clone()),
                });
            }
        }

        let calls_len = calls.len();
        let funcs_len = func_entries.len();
        let kfuncs_len = kfunc_calls.len();
        let map_values_len = map_value_relocs.len();
        let btf_ids_len = btf_id_relocs.len();
        let all = std::mem::take(&mut self.relocations);
        let saved = all.clone();
        let (kfunc_rs, rest): (Vec<Relocation>, Vec<Relocation>) =
            all.into_iter().partition(|reloc| is_kfunc_reloc(&self.bytes, reloc));
        let (map_value_rs, rest): (Vec<Relocation>, Vec<Relocation>) =
            rest.into_iter().partition(|reloc| is_map_value_reloc(&self.bytes, reloc));
        let (btf_id_rs, rest): (Vec<Relocation>, Vec<Relocation>) =
            rest.into_iter().partition(|reloc| is_btf_id_reloc(&self.bytes, reloc));
        let (call_rs, rest): (Vec<Relocation>, Vec<Relocation>) =
            rest.into_iter().partition(|reloc| is_call_reloc(&self.bytes, reloc, map_fds, data));
        let (func_rs, rest): (Vec<Relocation>, Vec<Relocation>) =
            rest.into_iter().partition(|reloc| is_func_reloc(&self.bytes, reloc, map_fds, data));
        let (map_rs, data_rs): (Vec<Relocation>, Vec<Relocation>) = rest
            .into_iter()
            .partition(|reloc| !reloc.symbol.as_ref().is_some_and(|s| data.contains_key(s)));

        self.relocations = kfunc_rs;
        let outcome = self
            .resolve_kfunc_relocs(btf, kfunc_calls)
            .and_then(|()| {
                self.relocations = map_value_rs;
                self.resolve_map_value_relocs(map_fds, map_value_relocs)
            })
            .and_then(|()| {
                self.relocations = btf_id_rs;
                self.resolve_btf_id_relocs(btf, target_btf, btf_id_relocs)
            })
            .and_then(|()| {
                self.relocations = map_rs;
                self.resolve_map_relocs(map_fds)
            })
            .and_then(|()| {
                self.relocations = data_rs;
                self.resolve_data_relocs(data)
            })
            .and_then(|()| {
                self.relocations = [call_rs, func_rs].concat();
                self.resolve_call_relocs(calls, func_entries)
            });
        // Restore the parsed list whatever happened: callers that print
        // relocations (and any retry) see the file, not the partition.
        // A clone of a handful of entries on a cold path.
        self.relocations = saved;
        if outcome.is_err() {
            calls.truncate(calls_len);
            func_entries.truncate(funcs_len);
            kfunc_calls.truncate(kfuncs_len);
            map_value_relocs.truncate(map_values_len);
            btf_id_relocs.truncate(btf_ids_len);
        }
        outcome
    }
}

/// Convert a byte relocation offset to a validated first-slot offset.
fn reloc_slot_offset(offset: u64, len: usize) -> Result<usize, ElfError> {
    const SLOT_SIZE: u64 = ebpf_isa::RawInsn::SIZE as u64;
    let invalid = || ElfError::RelocOutOfBounds { offset, len };
    let slot = u64::try_from(len)
        .ok()
        .and_then(|len| (offset < len).then_some(offset))
        .ok_or_else(invalid)?;
    if !slot.is_multiple_of(SLOT_SIZE) {
        return Err(invalid());
    }
    usize::try_from(slot).map_err(|_| invalid())
}

/// Map a raw slot offset to the decoded instruction index: a `ld_imm_dw`
/// occupies two slots but one `Insn`. Cold path (link-time only).
const fn decoded_pc(bytes: &[u8], first: usize) -> usize {
    let mut offset = 0;
    let mut pc = 0;
    while offset < bytes.len() {
        let wide = bytes[offset] == ebpf_isa::opcode::LD_IMM_DW;
        let width = if wide { 2 } else { 1 } * ebpf_isa::RawInsn::SIZE;
        if offset <= first && first < offset.saturating_add(width) {
            return pc;
        }

        offset = offset.saturating_add(width);
        pc += 1;
    }
    first / ebpf_isa::RawInsn::SIZE
}

/// A kfunc call targets a `BPF_CALL` slot with an `R_BPF_64_32`
/// relocation. Clang emits `src_reg = 1` for an `__ksym`
/// declaration; the resolver patches it to `BPF_PSEUDO_KFUNC_CALL`.
fn is_kfunc_reloc(bytes: &[u8], reloc: &Relocation) -> bool {
    reloc.symbol.as_deref() == Some("bpf_rdonly_cast")
        && reloc.r_type == Some(R_BPF_64_32)
        && usize::try_from(reloc.offset)
            .ok()
            .and_then(|off| bytes.get(off..off + 2))
            .is_some_and(|slot| slot[0] == ebpf_isa::opcode::JMP_CALL)
}

/// A BTF-ID load keeps `src_reg = 3` on a `ld_imm_dw` slot with an
/// `R_BPF_64_64` relocation and a named (possibly section) symbol.
fn is_btf_id_reloc(bytes: &[u8], reloc: &Relocation) -> bool {
    reloc.symbol.is_some()
        && reloc.r_type == Some(R_BPF_64_64)
        && usize::try_from(reloc.offset).ok().and_then(|off| bytes.get(off..off + 2)).is_some_and(
            |slot| {
                slot[0] == ebpf_isa::opcode::LD_IMM_DW && slot[1] >> 4 == BPF_PSEUDO_BTF_ID_SRC_REG
            },
        )
}

/// A direct map-value load keeps `src_reg = 2` on a `ld_imm_dw` slot.
fn is_map_value_reloc(bytes: &[u8], reloc: &Relocation) -> bool {
    reloc.symbol.is_some()
        && reloc.r_type == Some(R_BPF_64_64)
        && usize::try_from(reloc.offset).ok().and_then(|off| bytes.get(off..off + 2)).is_some_and(
            |slot| slot[0] == ebpf_isa::opcode::LD_IMM_DW && slot[1] >> 4 == MAP_VALUE_SRC_REG,
        )
}

/// Detects raw `BPF_PSEUDO_CALL` slots before decode discards the source nibble.
fn contains_subprogram_call(bytes: &[u8]) -> bool {
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .any(|slot| slot[0] == ebpf_isa::opcode::JMP_CALL && slot[1] >> 4 == 1)
}

/// A relocation takes the call path when it targets a `JMP_CALL` slot
/// and names neither map nor data table; table membership decides first.
fn is_call_reloc(
    bytes: &[u8],
    reloc: &Relocation,
    map_fds: &std::collections::HashMap<String, i32>,
    data: &std::collections::HashMap<String, (i64, usize)>,
) -> bool {
    #[allow(clippy::cast_possible_truncation)]
    const SLOT_SIZE: u64 = ebpf_isa::RawInsn::SIZE as u64;
    if !reloc.offset.is_multiple_of(SLOT_SIZE) {
        return false;
    }

    let named_in_tables = reloc
        .symbol
        .as_ref()
        .is_some_and(|symbol| map_fds.contains_key(symbol) || data.contains_key(symbol));
    !named_in_tables
        && usize::try_from(reloc.offset)
            .ok()
            .and_then(|off| bytes.get(off..off + 2))
            .is_some_and(|slot| slot[0] == ebpf_isa::opcode::JMP_CALL && slot[1] >> 4 == 1)
}

/// A relocation takes the function-address path when it targets a wide
/// `ld_imm64` slot and names a text section (post-fold section name;
/// function symbols fold to their section the same way data symbols
/// do), and names neither map nor data table — mirrors `is_call_reloc`,
/// except the value resolves to a linked decoded index, not an fd.
fn is_func_reloc(
    bytes: &[u8],
    reloc: &Relocation,
    map_fds: &std::collections::HashMap<String, i32>,
    data: &std::collections::HashMap<String, (i64, usize)>,
) -> bool {
    #[allow(clippy::cast_possible_truncation)]
    const SLOT_SIZE: u64 = ebpf_isa::RawInsn::SIZE as u64;
    if !reloc.offset.is_multiple_of(SLOT_SIZE) {
        return false;
    }

    let named_in_tables = reloc
        .symbol
        .as_ref()
        .is_some_and(|symbol| map_fds.contains_key(symbol) || data.contains_key(symbol));
    !named_in_tables
        && reloc.symbol.as_ref().is_some_and(|symbol| is_text_section(symbol))
        && usize::try_from(reloc.offset)
            .ok()
            .and_then(|off| bytes.get(off..off + 2))
            .is_some_and(|slot| slot[0] == ebpf_isa::opcode::LD_IMM_DW)
}

/// ELF loading errors.
///
/// `#[non_exhaustive]` so later stages can add variants without breaking
/// downstream matches.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ElfError {
    /// File I/O failure.
    #[error("cannot read {path}: {source}")]
    Io {
        /// File path.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Object parsing failure.
    #[error("cannot parse object file: {0}")]
    Parse(#[from] object::Error),
    /// BTF parsing failure.
    #[error(transparent)]
    Btf(#[from] BtfError),
    /// The ELF object has no core `.BTF` section.
    #[error("object file has no .BTF section")]
    MissingBtf,
    /// The ELF object has no `.BTF.ext` debug section.
    #[error("object file has no .BTF.ext section")]
    MissingBtfExt,
    /// No eBPF program sections found.
    #[error("no eBPF program sections found in {0}")]
    NoPrograms(String),
    /// Flat `.bin` length is not a multiple of 8.
    #[error("raw program length {0} is not a multiple of 8")]
    BadRawLength(usize),
    /// Relocation is not a map-fd `ld_imm_dw` (calls, data, unknown shapes).
    #[error("unsupported relocation at offset {offset}: r_type {r_type:?}, symbol {symbol:?}")]
    UnsupportedReloc {
        /// Byte offset of the relocation in the section.
        offset: u64,
        /// Raw ELF `r_type`, when known.
        r_type: Option<u32>,
        /// Symbol name, when known.
        symbol: Option<String>,
    },
    /// Map-fd relocation whose symbol matches no descriptor.
    #[error("unresolved map symbol `{symbol}` at offset {offset}")]
    UnresolvedMapSymbol {
        /// Map symbol name from the relocation target.
        symbol: String,
        /// Byte offset of the relocation in the section.
        offset: u64,
    },
    /// BTF-ID relocation with no `--target-btf` to resolve against.
    #[error("BTF-ID relocation needs --target-btf at offset {offset} ({symbol})")]
    MissingBtfIdTarget {
        /// Relocation symbol name.
        symbol: String,
        /// Byte offset of the relocation in the section.
        offset: u64,
    },
    /// BTF-ID symbol that is not a `VAR` in target BTF.
    #[error("unresolved BTF-ID symbol `{symbol}` at offset {offset}")]
    UnresolvedBtfIdSymbol {
        /// Relocation symbol or data-section name.
        symbol: String,
        /// Byte offset of the relocation in the section.
        offset: u64,
    },
    /// BTF-ID variable whose value type has no known byte size.
    #[error("BTF-ID variable `{symbol}` has no size at offset {offset} (type {type_id})")]
    UnresolvedBtfIdType {
        /// Variable name.
        symbol: String,
        /// Local BTF type id of the variable.
        type_id: u32,
        /// Byte offset of the relocation in the section.
        offset: u64,
    },
    /// BTF id above the staged typed-global ceiling.
    #[error("BTF id {btf_id} exceeds typed-global ceiling at offset {offset}")]
    BtfIdOutOfRange {
        /// Target BTF type id.
        btf_id: u32,
        /// Byte offset of the relocation in the section.
        offset: u64,
    },

    /// Kfunc relocation whose name is not a supported BTF function.
    #[error("unsupported kfunc `{symbol}` at offset {offset}")]
    UnsupportedKfunc {
        /// Kfunc name from the relocation target.
        symbol: String,
        /// Byte offset of the relocation in the section.
        offset: u64,
    },
    /// Direct map-value relocation whose symbol matches no descriptor.
    #[error("unresolved map value symbol `{symbol}` at offset {offset}")]
    UnresolvedMapValueSymbol {
        /// Map symbol name from the relocation target.
        symbol: String,
        /// Byte offset of the relocation in the section.
        offset: u64,
    },

    /// Data relocation whose symbol matches no captured section.
    #[error("unresolved data section `{symbol}` at offset {offset}")]
    UnresolvedDataSymbol {
        /// Section name from the relocation target.
        symbol: String,
        /// Byte offset of the relocation in the section.
        offset: u64,
    },
    /// Relocation offset is misaligned or outside the section.
    #[error("relocation offset {offset} out of bounds (section length {len})")]
    RelocOutOfBounds {
        /// Byte offset of the relocation in the section.
        offset: u64,
        /// Section byte length.
        len: usize,
    },
}

impl PartialEq for ElfError {
    /// Compares by variant and comparable payload.
    ///
    /// `std::io::Error` and `object::Error` have no `PartialEq`, so `Io`
    /// compares the path plus the I/O error kind, and `Parse` compares the
    /// rendered message. Enough for tests to `assert_eq!` failures without
    /// falling back to `matches!`.
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Io { path: a_path, source: a_src },
                Self::Io { path: b_path, source: b_src },
            ) => a_path == b_path && a_src.kind() == b_src.kind(),
            (Self::Parse(a), Self::Parse(b)) => a.to_string() == b.to_string(),
            (Self::Btf(a), Self::Btf(b)) => a == b,
            (Self::MissingBtf, Self::MissingBtf) | (Self::MissingBtfExt, Self::MissingBtfExt) => {
                true
            }
            (Self::NoPrograms(a), Self::NoPrograms(b)) => a == b,
            (Self::BadRawLength(a), Self::BadRawLength(b)) => a == b,
            (
                Self::UnsupportedReloc { offset: a_off, r_type: a_ty, symbol: a_sym },
                Self::UnsupportedReloc { offset: b_off, r_type: b_ty, symbol: b_sym },
            ) => a_off == b_off && a_ty == b_ty && a_sym == b_sym,
            (
                Self::UnresolvedMapSymbol { symbol: a_sym, offset: a_off },
                Self::UnresolvedMapSymbol { symbol: b_sym, offset: b_off },
            )
            | (
                Self::UnresolvedDataSymbol { symbol: a_sym, offset: a_off },
                Self::UnresolvedDataSymbol { symbol: b_sym, offset: b_off },
            )
            | (
                Self::MissingBtfIdTarget { symbol: a_sym, offset: a_off },
                Self::MissingBtfIdTarget { symbol: b_sym, offset: b_off },
            )
            | (
                Self::UnresolvedBtfIdSymbol { symbol: a_sym, offset: a_off },
                Self::UnresolvedBtfIdSymbol { symbol: b_sym, offset: b_off },
            ) => a_sym == b_sym && a_off == b_off,
            (
                Self::UnresolvedBtfIdType { symbol: a_sym, type_id: a_ty, offset: a_off },
                Self::UnresolvedBtfIdType { symbol: b_sym, type_id: b_ty, offset: b_off },
            ) => a_sym == b_sym && a_ty == b_ty && a_off == b_off,
            (
                Self::BtfIdOutOfRange { btf_id: a_id, offset: a_off },
                Self::BtfIdOutOfRange { btf_id: b_id, offset: b_off },
            ) => a_id == b_id && a_off == b_off,
            (
                Self::RelocOutOfBounds { offset: a_off, len: a_len },
                Self::RelocOutOfBounds { offset: b_off, len: b_len },
            ) => a_off == b_off && a_len == b_len,
            _ => false,
        }
    }
}

/// Loads all eBPF programs from an object file at `path`.
///
/// Programs are returned in section order; non-program sections are skipped.
///
/// # Errors
///
/// - [`ElfError::Io`] if the file cannot be read.
/// - [`ElfError::Parse`] if the bytes are not a valid object file.
/// - [`ElfError::NoPrograms`] if no section classifies as a program.
pub fn load_object(path: &Path) -> Result<Vec<ElfProgram>, ElfError> {
    let data = std::fs::read(path)
        .map_err(|source| ElfError::Io { path: path.display().to_string(), source })?;
    load_bytes(&data, &path.display().to_string())
}

/// Loads programs from in-memory object bytes.
///
/// `label` names the source in [`ElfError::NoPrograms`]; callers pass a file
/// path or a test name. Use [`load_object`] to read from a path.
///
/// # Errors
///
/// - [`ElfError::Parse`] when `data` is not a valid object file.
/// - [`ElfError::NoPrograms`] when no section classifies as a program.
pub fn load_bytes(data: &[u8], label: &str) -> Result<Vec<ElfProgram>, ElfError> {
    let obj = object::File::parse(data)?;
    // Read-only data first, then writable data, then subprograms:
    // programs resolve relocations against them, and section order puts
    // data and code after the entry section.
    let data_sections = capture_sections(&obj, is_data_section);
    let writable_data_sections = capture_sections(&obj, is_writable_data_section);
    // Subprogram sections ride along the same way: call relocations
    // resolve against them, and section order keeps `.text` after code.
    // Relocation sections (`.rel.text`) never match — the leading-dot
    // rule would otherwise admit debug info the same way.
    let text_sections = capture_sections(&obj, is_text_section);
    let core_relocations = if let Some(ext) = obj.section_by_name(".BTF.ext") {
        let local = obj.section_by_name(".BTF").ok_or(ElfError::MissingBtf)?;
        let btf = parse_btf_section(local.data().map_err(ElfError::Parse)?)?;
        parse_core_relocations(ext.data().map_err(ElfError::Parse)?, &btf)?
    } else {
        Vec::new()
    };

    let mut programs = Vec::new();
    for section in obj.sections() {
        let Ok(name) = section.name() else { continue };
        let Some(prog_type) = SectionKind::classify(name).program_type() else {
            continue;
        };

        let Ok(bytes) = section.data() else { continue };
        let mut prog_bytes = bytes.to_vec();
        let relocations = section
            .relocations()
            .map(|(offset, reloc)| {
                let r_type = match reloc.flags() {
                    object::RelocationFlags::Elf { r_type } => Some(r_type.0),
                    _ => None,
                };
                Relocation {
                    offset,
                    symbol: link_symbol(&obj, reloc.target(), &mut prog_bytes, offset),
                    kind: reloc.kind() as u8,
                    r_type,
                    addend: reloc.addend(),
                }
            })
            .collect();
        programs.push(ElfProgram {
            name: name.to_string(),
            prog_type,
            bytes: prog_bytes,
            relocations,
            data_sections: data_sections.clone(),
            writable_data_sections: writable_data_sections.clone(),
            text_sections: text_sections.clone(),
            core_relocations: core_relocations
                .iter()
                .filter(|reloc| {
                    reloc.section_name == name
                        || text_sections.iter().any(|text| text.name == reloc.section_name)
                })
                .cloned()
                .collect(),
        });
    }
    if programs.is_empty() {
        return Err(ElfError::NoPrograms(label.to_string()));
    }
    Ok(programs)
}

/// Capture sections in object order.
///
/// `.bss` is `SHT_NOBITS`: no file bytes, so it zero-fills from the
/// header size and never trusts content length. Everything else copies
/// section bytes verbatim.
fn capture_sections(obj: &object::File<'_>, keep: impl Fn(&str) -> bool) -> Vec<DataSection> {
    let mut out = Vec::new();
    for section in obj.sections() {
        let Ok(name) = section.name() else { continue };
        if !keep(name) {
            continue;
        }
        if is_bss_section(name) {
            let Ok(size) = usize::try_from(section.size()) else { continue };
            out.push(DataSection { name: name.to_string(), bytes: vec![0; size] });
            continue;
        }

        let Ok(bytes) = section.data() else { continue };
        out.push(DataSection { name: name.to_string(), bytes: bytes.to_vec() });
    }
    out
}

/// Resolve a relocation's display symbol, normalizing defined symbols in
/// linkable sections to their section header.
///
/// Data relocations name variables (`counter` in `.data`) while resolvers
/// key on section names: when the target is a defined symbol in a data
/// or text section, the fold adds `st_value` into the wide-load
/// placeholder and the symbol becomes the section name. Maps, undefined
/// symbols, and non-wide slots keep their names; resolvers reject the
/// unplaceable ones loudly downstream.
fn link_symbol(
    obj: &object::File<'_>,
    target: object::RelocationTarget,
    prog_bytes: &mut [u8],
    offset: u64,
) -> Option<String> {
    let object::RelocationTarget::Symbol(idx) = target else {
        return None;
    };
    let Ok(symbol) = obj.symbol_by_index(idx) else {
        return None;
    };
    // Section symbols carry no name (`st_name = 0`); fall back to the
    // section header name (what `readelf` prints for the same entry).
    let section_name = || match symbol.section() {
        object::SymbolSection::Section(sidx) => {
            obj.section_by_index(sidx).ok().and_then(|sec| sec.name().ok().map(str::to_string))
        }
        _ => None,
    };
    let name = symbol
        .name()
        .ok()
        .filter(|n| !n.is_empty())
        .map_or_else(section_name, |name| Some(name.to_string()));
    let link = match symbol.section() {
        object::SymbolSection::Section(sidx) => obj
            .section_by_index(sidx)
            .ok()
            .and_then(|sec| sec.name().ok())
            .filter(|sec| {
                is_data_section(sec) || is_writable_data_section(sec) || is_text_section(sec)
            })
            .map(|sec| (sec.to_string(), symbol.address())),
        _ => None,
    };
    match (name, link) {
        (Some(name), Some((sec, value))) => {
            fold_symbol_value(prog_bytes, offset, value).then_some(sec).or(Some(name))
        }
        (symbol, _) => symbol,
    }
}

/// Folds a defined symbol's section value into a wide-load placeholder.
///
/// Data relocations name variables (`counter` in `.data`), but resolvers
/// key on section names: after this fold the in-place immediate holds
/// `placeholder + st_value`, so renaming the symbol to its section is
/// exact. Only `ld_imm_dw` slots fold (call slots keep their own
/// convention); any shape, bound, or arithmetic failure keeps the
/// original symbol, and the resolvers reject it loudly downstream.
fn fold_symbol_value(prog_bytes: &mut [u8], offset: u64, value: u64) -> bool {
    let Ok(first) = usize::try_from(offset) else {
        return false;
    };
    let Some(op) = prog_bytes.get(first) else {
        return false;
    };
    if *op != ebpf_isa::opcode::LD_IMM_DW {
        return false;
    }
    // A BTF-ID slot names a VAR, not a section: keep the symbol so the
    // resolver can look the variable up in target BTF.
    if prog_bytes.get(first + 1).is_some_and(|b| *b >> 4 == BPF_PSEUDO_BTF_ID_SRC_REG) {
        return false;
    }
    let (Some(lo), Some(hi)) =
        (prog_bytes.get(first + 4..first + 8), prog_bytes.get(first + 12..first + 16))
    else {
        return false;
    };
    let (Ok(lo), Ok(hi)) = (<[u8; 4]>::try_from(lo), <[u8; 4]>::try_from(hi)) else {
        return false;
    };
    let Some(sum) = u64::from_le_bytes([lo[0], lo[1], lo[2], lo[3], hi[0], hi[1], hi[2], hi[3]])
        .checked_add(value)
    else {
        return false;
    };

    let le = sum.to_le_bytes();
    prog_bytes[first + 4..first + 8].copy_from_slice(&le[..4]);
    prog_bytes[first + 12..first + 16].copy_from_slice(&le[4..]);
    true
}

/// Names a captured read-only data section: `.rodata` plus dotted
/// suffixes (`.rodata.cst16`, …). Relocation sections (`.rel*`), BTF,
/// and debug info never match — the leading-dot rule would otherwise
/// admit them.
fn is_data_section(name: &str) -> bool {
    matches!(name, ".rodata") || name.starts_with(".rodata.")
}

/// Names a captured writable data section: `.data` / `.bss` plus dotted
/// suffixes. `.data.rel.ro` stays writable here (name-based split; the
/// kernel would freeze it after linking — a documented simplification).
fn is_writable_data_section(name: &str) -> bool {
    matches!(name, ".data" | ".bss") || name.starts_with(".data.") || name.starts_with(".bss.")
}

/// Names a zero-filled section: `.bss` plus dotted suffixes.
fn is_bss_section(name: &str) -> bool {
    matches!(name, ".bss") || name.starts_with(".bss.")
}

/// Names a captured subprogram section: `.text` plus dotted suffixes
/// (`.text.hot`, …). Relocation sections (`.rel.text`) never match —
/// only code sections link.
fn is_text_section(name: &str) -> bool {
    matches!(name, ".text") || name.starts_with(".text.")
}

/// Parses the core `.BTF` section from an ELF object.
///
/// This explicit operation validates BTF type records; ordinary ELF loading
/// and [`btf_sections`] remain presence-only and do not reject malformed BTF.
///
/// # Errors
///
/// - [`ElfError::Parse`] if `data` is not a valid object file.
/// - [`ElfError::MissingBtf`] if the object has no `.BTF` section.
/// - [`ElfError::Btf`] if the `.BTF` section is malformed or duplicated.
///
/// # Examples
///
/// ```
/// use ebpf_elf::{ElfError, parse_btf};
///
/// assert!(matches!(parse_btf(&[]), Err(ElfError::Parse(_))));
/// ```
pub fn parse_btf(data: &[u8]) -> Result<Btf, ElfError> {
    let obj = object::File::parse(data)?;
    let mut btf_data = None;
    for section in obj.sections() {
        let Ok(name) = section.name() else { continue };
        if !matches!(SectionKind::classify(name), SectionKind::Btf) || name != ".BTF" {
            continue;
        }
        if btf_data.is_some() {
            return Err(BtfError::InvalidHeader.into());
        }

        let bytes = section.data().map_err(ElfError::Parse)?;
        btf_data = Some(bytes);
    }

    let bytes = btf_data.ok_or(ElfError::MissingBtf)?;
    Ok(parse_btf_section(bytes)?)
}

/// Decode `.BTF.ext` function and line info from an ELF object.
///
/// Parses core `.BTF` first because all strings and type ids in the
/// extension table are local to it. Relocations and data sections are
/// untouched; this is metadata for tooling such as `inspect`.
///
/// # Errors
///
/// Returns [`ElfError::Parse`] for an invalid object or section data,
/// [`ElfError::MissingBtf`] / [`ElfError::MissingBtfExt`] for absent
/// sections, and [`ElfError::Btf`] for malformed debug records.
pub fn parse_btf_ext(data: &[u8]) -> Result<(Vec<FuncInfo>, Vec<LineInfo>), ElfError> {
    let obj = object::File::parse(data)?;
    let btf_bytes =
        obj.section_by_name(".BTF").ok_or(ElfError::MissingBtf)?.data().map_err(ElfError::Parse)?;
    let ext_bytes = obj
        .section_by_name(".BTF.ext")
        .ok_or(ElfError::MissingBtfExt)?
        .data()
        .map_err(ElfError::Parse)?;

    let local = parse_btf_section(btf_bytes)?;
    Ok(btf_ext::parse_btf_ext_info(ext_bytes, &local)?)
}

/// Lists BTF debug sections in an object file's bytes.
///
/// Returns an empty vec when the object holds no BTF (never an error —
/// absence is the common case). Order follows the object section order.
/// Only [`SectionKind::Btf`] (`.BTF`, `.BTF.ext`) is reported; relocations
/// against BTF (`.rel.BTF`) and debug info stay ignored.
///
/// # Errors
///
/// - [`ElfError::Parse`] when `data` is not a valid object file.
///
/// # Examples
///
/// ```
/// // Garbage bytes are not an object file.
/// assert!(ebpf_elf::btf_sections(&[]).is_err());
/// ```
pub fn btf_sections(data: &[u8]) -> Result<Vec<BtfSection>, ElfError> {
    let obj = object::File::parse(data)?;
    let mut sections = Vec::new();
    for section in obj.sections() {
        let Ok(name) = section.name() else { continue };
        if !matches!(SectionKind::classify(name), SectionKind::Btf) {
            continue;
        }

        let Ok(bytes) = section.data() else { continue };
        sections.push(BtfSection { name: name.to_string(), size: bytes.len() });
    }
    Ok(sections)
}

/// Loads raw instruction bytes from a flat `.bin` file with no ELF wrapper.
///
/// This is the escape hatch for hand-assembled fixtures and tests. Unlike
/// [`load_object`], it enforces that the file length is a multiple of 8
/// ([`ebpf_isa::RawInsn::SIZE`]); the returned program has
/// [`ProgType::Unknown`], no relocations, and the path as its name.
///
/// # Errors
///
/// - [`ElfError::Io`] if the file cannot be read.
/// - [`ElfError::BadRawLength`] if the length is not a multiple of 8.
pub fn load_raw_bytes(path: &Path) -> Result<ElfProgram, ElfError> {
    let bytes = std::fs::read(path)
        .map_err(|source| ElfError::Io { path: path.display().to_string(), source })?;
    if bytes.len() % ebpf_isa::RawInsn::SIZE != 0 {
        return Err(ElfError::BadRawLength(bytes.len()));
    }
    Ok(ElfProgram {
        name: path.display().to_string(),
        prog_type: ProgType::Unknown,
        bytes,
        relocations: Vec::new(),
        data_sections: Vec::new(),
        writable_data_sections: Vec::new(),
        text_sections: Vec::new(),
        core_relocations: Vec::new(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::{collections::HashMap, path::Path};

    use super::*;
    use std::assert_matches;

    #[test]
    fn section_name_mapping() {
        assert_eq!(ProgType::from_section_name("xdp"), Some(ProgType::Xdp));
        assert_eq!(ProgType::from_section_name("kprobe/sys_exec"), Some(ProgType::Kprobe));
        assert_eq!(ProgType::from_section_name(".maps"), None);
        assert_eq!(ProgType::from_section_name(".symtab"), None);
        assert_eq!(ProgType::from_section_name("my_prog"), Some(ProgType::Other("my_prog".into())));
    }

    /// Non-program sections get a named `SectionKind` rather than `None`.
    #[test]
    fn section_kind_names_skips() {
        assert_eq!(SectionKind::classify(".maps"), SectionKind::Maps);
        assert_eq!(SectionKind::classify("maps"), SectionKind::Maps);
        assert_eq!(SectionKind::classify(".BTF"), SectionKind::Btf);
        assert_eq!(SectionKind::classify(".BTF.ext"), SectionKind::Btf);
        assert_eq!(SectionKind::classify(".symtab"), SectionKind::Ignored);
        assert!(SectionKind::classify("xdp").program_type().is_some());
        assert!(SectionKind::classify(".maps").program_type().is_none());
    }

    #[test]
    fn prog_type_from_str() {
        assert_eq!("xdp".parse::<ProgType>(), Ok(ProgType::Xdp));
        assert_eq!("kprobe/sys_exec".parse::<ProgType>(), Ok(ProgType::Kprobe));
        assert_eq!("my_prog".parse::<ProgType>(), Ok(ProgType::Other("my_prog".into())));
        assert_eq!(".maps".parse::<ProgType>(), Err(ProgTypeError::NotAProgram(".maps".into())));
        assert_matches!(".symtab".parse::<ProgType>(), Err(ProgTypeError::NotAProgram(_)));
    }

    #[test]
    fn prog_type_display() {
        assert_eq!(ProgType::Xdp.to_string(), "xdp");
        assert_eq!(ProgType::Kprobe.to_string(), "kprobe");
        assert_eq!(ProgType::Tc.to_string(), "tc");
        assert_eq!(ProgType::Socket.to_string(), "socket");
        assert_eq!(ProgType::Tracepoint.to_string(), "tracepoint");
        assert_eq!(ProgType::Other("my_prog".into()).to_string(), "my_prog");
        assert_eq!(ProgType::Unknown.to_string(), "unknown");
    }

    #[test]
    fn rejects_empty_object() {
        let err = load_bytes(&[], "empty").unwrap_err();
        assert_matches!(err, ElfError::Parse(_));
    }

    /// `load_raw_bytes` enforces the 8-byte length rule and defaults to a
    /// reloc-free `Unknown` program.
    #[test]
    fn raw_bytes_roundtrip_and_length_check() {
        let dir = std::env::temp_dir().join("ebpf-lab-elf-test");
        std::fs::create_dir_all(&dir).unwrap();
        let valid = dir.join("valid.bin");
        std::fs::write(&valid, [0x95u8, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        let prog = load_raw_bytes(&valid).unwrap();
        assert_eq!(prog.bytes.len(), 8);
        assert_eq!(prog.prog_type, ProgType::Unknown);
        assert_eq!(prog.relocations.len(), 0);

        let bad = dir.join("bad.bin");
        std::fs::write(&bad, [0x95u8, 0, 0]).unwrap();
        let err = load_raw_bytes(&bad).unwrap_err();
        assert_eq!(err, ElfError::BadRawLength(3));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_file_is_io_error() {
        let err = load_raw_bytes(Path::new("/nonexistent/ebpf-lab-test.bin")).unwrap_err();
        assert_matches!(err, ElfError::Io { .. });
        let err = load_object(Path::new("/nonexistent/ebpf-lab-test.o")).unwrap_err();
        assert_matches!(err, ElfError::Io { .. });
    }

    /// BTF-less objects report no sections; the clang `-g` object reports
    /// `.BTF` and `.BTF.ext` with nonzero sizes (names pinned, sizes only
    /// asserted nonzero — clang-version-sensitive).
    #[test]
    fn btf_sections_presence() {
        let plain = include_bytes!("../../../tests/fixtures/reloc_map_lookup.o");
        assert_eq!(btf_sections(plain).unwrap(), Vec::new());

        let debug = include_bytes!("../../../tests/fixtures/reloc_btf.o");
        let sections = btf_sections(debug).unwrap();
        assert_eq!(sections.len(), 2);
        assert_eq!(sections[0].name, ".BTF");
        assert_eq!(sections[1].name, ".BTF.ext");
        assert!(sections[0].size > 0 && sections[1].size > 0);
    }

    #[test]
    fn btf_sections_rejects_garbage() {
        assert_matches!(btf_sections(&[]), Err(ElfError::Parse(_)));
    }

    #[test]
    fn parse_btf_finds_valid_core_section() {
        let bytes = include_bytes!("../../../tests/fixtures/reloc_btf.o");
        let parsed = parse_btf(bytes).unwrap();
        assert_eq!(parsed.types.len(), 8);
        assert_eq!(parsed.types[1].name, "bpf_map_def");
    }

    #[test]
    fn parse_btf_reports_missing_section() {
        let bytes = include_bytes!("../../../tests/fixtures/reloc_map_lookup.o");
        assert_eq!(parse_btf(bytes).unwrap_err(), ElfError::MissingBtf);
    }

    /// Section symbols carry no name in the symbol table (`st_name = 0`):
    /// the loader falls back to the section header name, so the data
    /// reloc in the committed probe resolves to `.rodata` (not `""`).
    #[test]
    fn section_symbol_falls_back_to_section_name() {
        let bytes = include_bytes!("../../../tests/fixtures/rodata_lookup.o");
        let programs = load_bytes(bytes, "rodata_lookup.o").unwrap();
        assert_eq!(programs.len(), 1);
        assert_eq!(programs[0].relocations.len(), 1);
        assert_eq!(programs[0].relocations[0].symbol.as_deref(), Some(".rodata"));
        assert_eq!(programs[0].data_sections.len(), 1);
        assert_eq!(programs[0].data_sections[0].name, ".rodata");
    }

    /// One `ld_imm_dw r1, 0` placeholder plus a map-fd reloc.
    fn reloc_prog(offset: u64, symbol: Option<&str>, r_type: Option<u32>) -> ElfProgram {
        ElfProgram {
            name: "xdp".into(),
            prog_type: ProgType::Xdp,
            bytes: vec![
                0x18, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            relocations: vec![Relocation {
                offset,
                symbol: symbol.map(str::to_string),
                kind: 0,
                r_type,
                addend: 0,
            }],
            data_sections: Vec::new(),
            core_relocations: Vec::new(),
            text_sections: Vec::new(),
            writable_data_sections: Vec::new(),
        }
    }

    fn fds() -> HashMap<String, i32> {
        HashMap::from([("my_map".to_string(), 1)])
    }

    #[test]
    fn resolve_empty_is_ok() {
        let mut prog = ElfProgram {
            name: "xdp".into(),
            prog_type: ProgType::Xdp,
            bytes: vec![0x95; 8],
            relocations: Vec::new(),
            data_sections: Vec::new(),
            core_relocations: Vec::new(),
            text_sections: Vec::new(),
            writable_data_sections: Vec::new(),
        };

        prog.resolve_map_relocs(&fds()).unwrap();
        assert_eq!(prog.bytes, vec![0x95; 8]);
    }

    /// Happy path with and without a recorded raw code.
    #[test]
    fn resolve_happy_path_patches_fd() {
        for r_type in [Some(R_BPF_64_64), None] {
            let mut prog = reloc_prog(0, Some("my_map"), r_type);
            prog.resolve_map_relocs(&fds()).unwrap();
            assert_eq!(&prog.bytes[4..8], &[1, 0, 0, 0]);
        }
    }

    #[test]
    fn resolve_error_matrix() {
        // Unknown symbol.
        let mut prog = reloc_prog(0, Some("nope"), Some(R_BPF_64_64));
        assert_eq!(
            prog.resolve_map_relocs(&fds()).unwrap_err(),
            ElfError::UnresolvedMapSymbol { symbol: "nope".into(), offset: 0 }
        );
        // Missing symbol.
        let mut prog = reloc_prog(0, None, Some(R_BPF_64_64));
        assert_eq!(
            prog.resolve_map_relocs(&fds()).unwrap_err(),
            ElfError::UnsupportedReloc { offset: 0, r_type: Some(R_BPF_64_64), symbol: None }
        );
        // Wrong raw code (`R_BPF_64_32` is not map-fd shaped).
        let mut prog = reloc_prog(0, Some("my_map"), Some(R_BPF_64_32));
        assert_eq!(
            prog.resolve_map_relocs(&fds()).unwrap_err(),
            ElfError::UnsupportedReloc {
                offset: 0,
                r_type: Some(R_BPF_64_32),
                symbol: Some("my_map".into()),
            }
        );
        // Non-`ld_imm_dw` target (the trailing `exit`).
        let mut prog = reloc_prog(16, Some("my_map"), Some(R_BPF_64_64));
        assert_eq!(
            prog.resolve_map_relocs(&fds()).unwrap_err(),
            ElfError::UnsupportedReloc {
                offset: 16,
                r_type: Some(R_BPF_64_64),
                symbol: Some("my_map".into()),
            }
        );
        // Misaligned offset.
        let mut prog = reloc_prog(3, Some("my_map"), Some(R_BPF_64_64));
        assert_eq!(
            prog.resolve_map_relocs(&fds()).unwrap_err(),
            ElfError::RelocOutOfBounds { offset: 3, len: 24 }
        );
        // Offset past the section.
        let mut prog = reloc_prog(64, Some("my_map"), Some(R_BPF_64_64));
        assert_eq!(
            prog.resolve_map_relocs(&fds()).unwrap_err(),
            ElfError::RelocOutOfBounds { offset: 64, len: 24 }
        );
        // Trailing slot: `ld_imm_dw`-shaped but no second half after it.
        let mut prog = ElfProgram {
            name: "xdp".into(),
            prog_type: ProgType::Xdp,
            bytes: vec![
                0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x01, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ],
            relocations: vec![Relocation {
                offset: 8,
                symbol: Some("my_map".into()),
                kind: 0,
                r_type: None,
                addend: 0,
            }],
            data_sections: Vec::new(),
            core_relocations: Vec::new(),
            text_sections: Vec::new(),
            writable_data_sections: Vec::new(),
        };
        assert_eq!(
            prog.resolve_map_relocs(&fds()).unwrap_err(),
            ElfError::RelocOutOfBounds { offset: 8, len: 16 }
        );
    }

    /// One `ld_imm_dw r1, 16` placeholder plus a data reloc.
    fn data_prog(offset: u64, symbol: Option<&str>, r_type: Option<u32>) -> ElfProgram {
        ElfProgram {
            name: "xdp".into(),
            prog_type: ProgType::Xdp,
            bytes: vec![
                0x18, 0x01, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            relocations: vec![Relocation {
                offset,
                symbol: symbol.map(str::to_string),
                kind: 0,
                r_type,
                addend: 0,
            }],
            data_sections: Vec::new(),
            core_relocations: Vec::new(),
            text_sections: Vec::new(),
            writable_data_sections: Vec::new(),
        }
    }

    fn data_table() -> std::collections::HashMap<String, (i64, usize)> {
        std::collections::HashMap::from([(".rodata".to_string(), (0x5_0000, 20))])
    }

    /// Happy path: `base + addend` across both halves of the wide
    /// immediate. `R_BPF_64_64` is the observed code (the spike found
    /// no data shape emitting `R_BPF_64_32` — only subprogram calls do,
    /// and those never name a data section); the `R_BPF_64_32`/`None`
    /// arms are defensive tolerance, pinned so a future loosening is
    /// deliberate.
    #[test]
    fn resolve_data_happy_path() {
        for r_type in [Some(R_BPF_64_64), Some(R_BPF_64_32), None] {
            let mut prog = data_prog(0, Some(".rodata"), r_type);
            prog.resolve_data_relocs(&data_table()).unwrap();
            // 0x50000 + 0x10 = 0x50010, little-endian across both halves.
            assert_eq!(&prog.bytes[4..8], &[0x10, 0x00, 0x05, 0x00]);
            assert_eq!(&prog.bytes[12..16], &[0x00, 0x00, 0x00, 0x00]);
        }
    }

    #[test]
    fn resolve_data_error_matrix() {
        // Unknown section (including `.bss`, which is never captured).
        let mut prog = data_prog(0, Some(".bss"), Some(R_BPF_64_64));
        assert_eq!(
            prog.resolve_data_relocs(&data_table()).unwrap_err(),
            ElfError::UnresolvedDataSymbol { symbol: ".bss".into(), offset: 0 }
        );
        // Missing symbol.
        let mut prog = data_prog(0, None, Some(R_BPF_64_64));
        assert_eq!(
            prog.resolve_data_relocs(&data_table()).unwrap_err(),
            ElfError::UnsupportedReloc { offset: 0, r_type: Some(R_BPF_64_64), symbol: None }
        );
        // Non-`ld_imm_dw` target (the trailing `exit`).
        let mut prog = data_prog(16, Some(".rodata"), Some(R_BPF_64_64));
        assert_eq!(
            prog.resolve_data_relocs(&data_table()).unwrap_err(),
            ElfError::UnsupportedReloc {
                offset: 16,
                r_type: Some(R_BPF_64_64),
                symbol: Some(".rodata".into()),
            }
        );
        // Misaligned offset.
        let mut prog = data_prog(3, Some(".rodata"), Some(R_BPF_64_64));
        assert_eq!(
            prog.resolve_data_relocs(&data_table()).unwrap_err(),
            ElfError::RelocOutOfBounds { offset: 3, len: 24 }
        );
        // Offset past the section (slot math leaves the bytes).
        let mut prog = data_prog(24, Some(".rodata"), Some(R_BPF_64_64));
        assert_eq!(
            prog.resolve_data_relocs(&data_table()).unwrap_err(),
            ElfError::RelocOutOfBounds { offset: 24, len: 24 }
        );
        // `base + addend` overflow is not a linkable address.
        let mut prog = data_prog(0, Some(".rodata"), Some(R_BPF_64_64));
        let huge = std::collections::HashMap::from([(".rodata".to_string(), (i64::MAX, 20usize))]);
        assert_eq!(
            prog.resolve_data_relocs(&huge).unwrap_err(),
            ElfError::RelocOutOfBounds { offset: 0, len: 24 }
        );
    }

    #[test]
    fn data_section_names() {
        assert!(is_data_section(".rodata"));
        assert!(is_data_section(".rodata.cst16"));
        assert!(!is_data_section(".data"));
        assert!(!is_data_section(".bss"));
        assert!(!is_data_section(".rel.rodata"));
        assert!(!is_data_section(".BTF"));
        assert!(!is_data_section(".symtab"));
        assert!(!is_data_section("xdp"));
        assert!(is_writable_data_section(".data"));
        assert!(is_writable_data_section(".data.rel.ro"));
        assert!(is_writable_data_section(".bss"));
        assert!(is_writable_data_section(".bss.vars"));
        assert!(is_bss_section(".bss"));
        assert!(is_bss_section(".bss.vars"));
        assert!(!is_bss_section(".data"));
        assert!(!is_writable_data_section(".rodata"));
        assert!(!is_writable_data_section(".BTF"));
    }

    /// `fold_symbol_value` adds the section value into a wide-load
    /// placeholder and refuses anything else, leaving bytes untouched.
    #[test]
    fn fold_symbol_value_shapes() {
        // `ld_imm_dw` with low half `0x10`: folding 4 yields `0x14`.
        let mut bytes = vec![
            0x18, 0x01, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        assert!(fold_symbol_value(&mut bytes, 0, 4));
        assert_eq!(&bytes[4..8], &[0x14, 0x00, 0x00, 0x00]);
        // Non-wide slot: no fold, no rename downstream.
        let mut call = vec![0x85, 0x10, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff];
        assert!(!fold_symbol_value(&mut call, 0, 4));
        assert_eq!(&call[4..8], &[0xff, 0xff, 0xff, 0xff]);
        // Offset past the image: no fold.
        let mut short = vec![0x18, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(!fold_symbol_value(&mut short, 0, 4));
    }

    /// Mixed map + data relocations dispatch to their own tables, and the
    /// parsed relocation list is restored afterwards for listings.
    #[test]
    fn resolve_all_dispatches() {
        let mut prog = ElfProgram {
            name: "xdp".into(),
            prog_type: ProgType::Xdp,
            bytes: vec![
                // Slot 0: `ld_imm_dw r1, 1` (map fd placeholder).
                0x18, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, // Slot 2: `ld_imm_dw r2, 4` (data offset placeholder).
                0x18, 0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            relocations: vec![
                Relocation {
                    offset: 0,
                    symbol: Some("my_map".into()),
                    kind: 0,
                    r_type: Some(R_BPF_64_64),
                    addend: 0,
                },
                Relocation {
                    offset: 16,
                    symbol: Some(".rodata".into()),
                    kind: 0,
                    r_type: Some(R_BPF_64_64),
                    addend: 0,
                },
            ],
            data_sections: Vec::new(),
            core_relocations: Vec::new(),
            text_sections: Vec::new(),
            writable_data_sections: Vec::new(),
        };
        let data =
            std::collections::HashMap::from([(".rodata".to_string(), (0x5_0000i64, 20usize))]);
        let mut calls = Vec::new();
        prog.resolve_all_relocs(
            &fds(),
            &data,
            &mut calls,
            &mut Vec::new(),
            &mut Vec::new(),
            &mut Vec::new(),
            None,
            None,
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(&prog.bytes[4..8], &[1, 0, 0, 0]);
        assert_eq!(calls, []);
        assert_eq!(&prog.bytes[20..24], &[0x04, 0x00, 0x05, 0x00]);
        // Restored in original order for listings.
        assert_eq!(prog.relocations.len(), 2);
        assert_eq!(prog.relocations[0].symbol.as_deref(), Some("my_map"));
        assert_eq!(prog.relocations[1].symbol.as_deref(), Some(".rodata"));

        // A symbol in both tables is ambiguous: loud, not a guess.
        let mut prog = data_prog(0, Some("both"), Some(R_BPF_64_64));
        let maps =
            std::collections::HashMap::from([("both".to_string(), 1), ("my_map".to_string(), 1)]);
        let data = std::collections::HashMap::from([("both".to_string(), (0x5_0000i64, 20usize))]);
        let mut calls = Vec::new();
        assert_eq!(
            prog.resolve_all_relocs(
                &maps,
                &data,
                &mut calls,
                &mut Vec::new(),
                &mut Vec::new(),
                &mut Vec::new(),
                None,
                None,
                &mut Vec::new()
            )
            .unwrap_err(),
            ElfError::UnsupportedReloc {
                offset: 0,
                r_type: Some(R_BPF_64_64),
                symbol: Some("both".into()),
            }
        );
        assert_eq!(calls, []);
        // … and the list survives the failure too.
        assert_eq!(prog.relocations.len(), 1);
    }

    /// A kfunc call (`src_reg 2`) plus `exit`, with its BTF symbol.
    fn kfunc_prog(symbol: &str) -> ElfProgram {
        ElfProgram {
            name: "xdp".into(),
            prog_type: ProgType::Xdp,
            bytes: vec![
                0x85, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ],
            relocations: vec![Relocation {
                offset: 0,
                symbol: Some(symbol.to_string()),
                kind: 0,
                r_type: Some(R_BPF_64_32),
                addend: 0,
            }],
            data_sections: Vec::new(),
            core_relocations: Vec::new(),
            text_sections: Vec::new(),
            writable_data_sections: Vec::new(),
        }
    }

    /// A `BPF_PSEUDO_MAP_VALUE` `ld_imm64 r1, 4` plus `exit`.
    fn map_value_prog(symbol: &str) -> ElfProgram {
        ElfProgram {
            name: "xdp".into(),
            prog_type: ProgType::Xdp,
            bytes: vec![
                0x18, 0x21, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            relocations: vec![Relocation {
                offset: 0,
                symbol: Some(symbol.to_string()),
                kind: 0,
                r_type: Some(R_BPF_64_64),
                addend: 4,
            }],
            data_sections: Vec::new(),
            core_relocations: Vec::new(),
            text_sections: Vec::new(),
            writable_data_sections: Vec::new(),
        }
    }

    #[test]
    fn resolve_kfunc_reloc_patches_synthetic_id() {
        let mut prog = kfunc_prog("bpf_rdonly_cast");
        let mut calls = Vec::new();
        prog.resolve_kfunc_relocs(None, &mut calls).unwrap();
        assert_eq!(calls, vec![(0, KFUNC_RDONLY_CAST_ID, "bpf_rdonly_cast".to_string())]);
        assert_eq!(&prog.bytes[4..8], &1001i32.to_le_bytes());
        assert_eq!(prog.bytes[1], 0x20);
        let mut bad = kfunc_prog("bpf_unknown");
        assert!(matches!(
            bad.resolve_kfunc_relocs(None, &mut Vec::new()).unwrap_err(),
            ElfError::UnsupportedKfunc { .. }
        ));
    }

    #[test]
    fn resolve_map_value_reloc_patches_both_halves() {
        let mut prog = map_value_prog("my_map");
        let mut relocs = Vec::new();
        prog.resolve_map_value_relocs(&fds(), &mut relocs).unwrap();
        assert_eq!(relocs, vec![(0, 1, 4)]);
        assert_eq!(&prog.bytes[4..8], &1i32.to_le_bytes());
        assert_eq!(&prog.bytes[12..16], &4i32.to_le_bytes());
        assert_eq!(prog.bytes[1], 0x21);
        let mut bad = map_value_prog("nope");
        assert!(matches!(
            bad.resolve_map_value_relocs(&fds(), &mut Vec::new()).unwrap_err(),
            ElfError::UnresolvedMapValueSymbol { .. }
        ));
    }

    /// One `call -1` (pseudo-call source bit) plus `exit`, with a `.text`
    /// callee holding one `exit` and a `.text` reloc at `offset`.
    fn call_prog(offset: u64, symbol: Option<&str>, r_type: Option<u32>) -> ElfProgram {
        ElfProgram {
            name: "xdp".into(),
            prog_type: ProgType::Xdp,
            bytes: vec![
                0x85, 0x10, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ],
            relocations: vec![Relocation {
                offset,
                symbol: symbol.map(str::to_string),
                kind: 0,
                r_type,
                addend: 0,
            }],
            data_sections: Vec::new(),
            core_relocations: Vec::new(),
            text_sections: vec![DataSection {
                name: ".text".into(),
                bytes: vec![0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            }],
            writable_data_sections: Vec::new(),
        }
    }

    /// A relocated call links through the three-way dispatcher: the
    /// `.text` callee appends to the image, the caller patches absolute,
    /// and the caller index lands in `calls`. The `R_BPF_64_32`
    /// tolerance in the data arm never fires here — the dispatcher
    /// routes by shape first.
    #[test]
    fn resolve_all_links_call_reloc() {
        let mut prog = ElfProgram {
            name: "xdp".into(),
            prog_type: ProgType::Xdp,
            bytes: vec![
                ebpf_isa::opcode::JMP_CALL,
                0x10,
                0x00,
                0x00,
                0xff,
                0xff,
                0xff,
                0xff,
                0x95,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
            ],
            relocations: vec![Relocation {
                offset: 0,
                symbol: Some(".text".into()),
                kind: 0,
                r_type: Some(R_BPF_64_32),
                addend: 0,
            }],
            data_sections: Vec::new(),
            core_relocations: Vec::new(),
            text_sections: vec![DataSection {
                name: ".text".into(),
                bytes: vec![0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            }],
            writable_data_sections: Vec::new(),
        };
        let mut calls = Vec::new();
        prog.resolve_all_relocs(
            &fds(),
            &data_table(),
            &mut calls,
            &mut Vec::new(),
            &mut Vec::new(),
            &mut Vec::new(),
            None,
            None,
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(calls, vec![0]);
        // The callee appends at decoded index 2, patched absolute
        // (the `0x01` placeholder immediate is overwritten, not added to).
        assert_eq!(&prog.bytes[4..8], &[2, 0, 0, 0]);
        assert_eq!(prog.bytes.len(), 24);
        assert_eq!(prog.relocations.len(), 1);
    }

    /// Happy paths: relocated calls, direct relative calls, and decoded
    /// (not slot) caller indices past a wide load.
    #[test]
    fn resolve_call_happy_paths() {
        // Relocated: covered by the doctest; assert the same shape here
        // through the unit helper for the matrix below to reuse.
        let mut prog = call_prog(0, Some(".text"), Some(R_BPF_64_32));
        let mut calls = Vec::new();
        prog.resolve_call_relocs(&mut calls, &mut Vec::new()).unwrap();
        assert_eq!(calls, vec![0]);
        assert_eq!(&prog.bytes[4..8], &[2, 0, 0, 0]);
        assert_eq!(prog.bytes.len(), 24);

        // Direct: no relocation, `src == 1` with a relative immediate —
        // the shape clang emits inside `.text` (spike: rec.o slot 9).
        let mut prog = ElfProgram {
            name: "xdp".into(),
            prog_type: ProgType::Xdp,
            bytes: vec![
                0x85, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            relocations: Vec::new(),
            data_sections: Vec::new(),
            core_relocations: Vec::new(),
            text_sections: Vec::new(),
            writable_data_sections: Vec::new(),
        };
        let mut calls = Vec::new();
        prog.resolve_call_relocs(&mut calls, &mut Vec::new()).unwrap();
        assert_eq!(calls, vec![0]);
        assert_eq!(&prog.bytes[4..8], &[2, 0, 0, 0]);

        // Wide load before the call: caller and target count decoded
        // instructions, not raw slots.
        let mut prog = ElfProgram {
            name: "xdp".into(),
            prog_type: ProgType::Xdp,
            bytes: vec![
                0x18, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x85, 0x10, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x95, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
            ],
            relocations: vec![Relocation {
                offset: 16,
                symbol: Some(".text".into()),
                kind: 0,
                r_type: Some(R_BPF_64_32),
                addend: 0,
            }],
            data_sections: Vec::new(),
            core_relocations: Vec::new(),
            text_sections: vec![DataSection {
                name: ".text".into(),
                bytes: vec![0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            }],
            writable_data_sections: Vec::new(),
        };
        let mut calls = Vec::new();
        prog.resolve_call_relocs(&mut calls, &mut Vec::new()).unwrap();
        assert_eq!(calls, vec![1]);
        assert_eq!(&prog.bytes[20..24], &[3, 0, 0, 0]);
    }

    /// Every rejection names its site: shape before symbol, bounds
    /// before both (diagnostic-priority contract).
    #[test]
    fn resolve_call_error_matrix() {
        // Non-call target (the trailing `exit`).
        let mut prog = call_prog(8, Some(".text"), Some(R_BPF_64_32));
        let mut calls = Vec::new();
        assert_eq!(
            prog.resolve_call_relocs(&mut calls, &mut Vec::new()).unwrap_err(),
            ElfError::UnsupportedReloc {
                offset: 8,
                r_type: Some(R_BPF_64_32),
                symbol: Some(".text".into()),
            }
        );
        // Wrong raw code on a call slot.
        let mut prog = call_prog(0, Some(".text"), Some(R_BPF_64_64));
        let mut calls = Vec::new();
        assert_eq!(
            prog.resolve_call_relocs(&mut calls, &mut Vec::new()).unwrap_err(),
            ElfError::UnsupportedReloc {
                offset: 0,
                r_type: Some(R_BPF_64_64),
                symbol: Some(".text".into()),
            }
        );
        // Unknown section symbol.
        let mut prog = call_prog(0, Some("nope"), Some(R_BPF_64_32));
        let mut calls = Vec::new();
        assert_eq!(
            prog.resolve_call_relocs(&mut calls, &mut Vec::new()).unwrap_err(),
            ElfError::UnsupportedReloc {
                offset: 0,
                r_type: Some(R_BPF_64_32),
                symbol: Some("nope".into()),
            }
        );
        // Missing symbol.
        let mut prog = call_prog(0, None, Some(R_BPF_64_32));
        let mut calls = Vec::new();
        assert_eq!(
            prog.resolve_call_relocs(&mut calls, &mut Vec::new()).unwrap_err(),
            ElfError::UnsupportedReloc { offset: 0, r_type: Some(R_BPF_64_32), symbol: None }
        );
        // Misaligned offset.
        let mut prog = call_prog(3, Some(".text"), Some(R_BPF_64_32));
        let mut calls = Vec::new();
        assert_eq!(
            prog.resolve_call_relocs(&mut calls, &mut Vec::new()).unwrap_err(),
            ElfError::RelocOutOfBounds { offset: 3, len: 16 }
        );
        // Offset past the section.
        let mut prog = call_prog(64, Some(".text"), Some(R_BPF_64_32));
        let mut calls = Vec::new();
        assert_eq!(
            prog.resolve_call_relocs(&mut calls, &mut Vec::new()).unwrap_err(),
            ElfError::RelocOutOfBounds { offset: 64, len: 16 }
        );
        // Target past the image: the addend overshoots the section.
        let mut prog = call_prog(0, Some(".text"), Some(R_BPF_64_32));
        prog.relocations[0].addend = 8;
        let mut calls = Vec::new();
        assert_eq!(
            prog.resolve_call_relocs(&mut calls, &mut Vec::new()).unwrap_err(),
            ElfError::RelocOutOfBounds { offset: 0, len: 24 }
        );
        // Negative addend: the target precedes the section start.
        let mut prog = call_prog(0, Some(".text"), Some(R_BPF_64_32));
        prog.relocations[0].addend = -24;
        let mut calls = Vec::new();
        assert_eq!(
            prog.resolve_call_relocs(&mut calls, &mut Vec::new()).unwrap_err(),
            ElfError::RelocOutOfBounds { offset: 0, len: 24 }
        );
        // A call-shaped reloc naming a map symbol still reaches the map
        // resolver and fails its shape check there (table first, loud).
        let mut prog = call_prog(0, Some("my_map"), Some(R_BPF_64_32));
        let mut calls = Vec::new();
        assert_eq!(
            prog.resolve_all_relocs(
                &fds(),
                &data_table(),
                &mut calls,
                &mut Vec::new(),
                &mut Vec::new(),
                &mut Vec::new(),
                None,
                None,
                &mut Vec::new()
            )
            .unwrap_err(),
            ElfError::UnsupportedReloc {
                offset: 0,
                r_type: Some(R_BPF_64_32),
                symbol: Some("my_map".into()),
            }
        );
        assert_eq!(calls, []);
    }

    /// Function-address reloc fixture: `ld_imm64` at slot 0 naming a
    /// text section, plus one `exit`; the callee section holds one
    /// `exit`. The loop-only shape carries no `JMP_CALL`.
    fn func_prog(symbol: &str, text_name: &str) -> ElfProgram {
        ElfProgram {
            name: "xdp".into(),
            prog_type: ProgType::Xdp,
            bytes: vec![
                0x18, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            relocations: vec![Relocation {
                offset: 0,
                symbol: Some(symbol.into()),
                kind: 0,
                r_type: Some(R_BPF_64_64),
                addend: 0,
            }],
            data_sections: Vec::new(),
            core_relocations: Vec::new(),
            text_sections: vec![DataSection {
                name: text_name.into(),
                bytes: vec![0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            }],
            writable_data_sections: Vec::new(),
        }
    }

    /// Function-address relocs resolve to the linked decoded index
    /// (never a map fd) and record the entry; `calls` stays empty.
    /// The loop-only shape (no `JMP_CALL` anywhere) still appends
    /// `.text` — the reloc itself triggers the gate.
    #[test]
    fn resolve_func_reloc_patches_index() {
        // Slots 0-1: wide load; slot 2: exit. The `.text` callee appends
        // at slot 3 = decoded index 2.
        let mut prog = func_prog(".text", ".text");
        let mut calls = Vec::new();
        let mut funcs = Vec::new();
        prog.resolve_all_relocs(
            &fds(),
            &data_table(),
            &mut calls,
            &mut funcs,
            &mut Vec::new(),
            &mut Vec::new(),
            None,
            None,
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(calls, []);
        assert_eq!(funcs, vec![2]);
        assert_eq!(&prog.bytes[4..8], &[2, 0, 0, 0]);
        assert_eq!(&prog.bytes[12..16], &[0, 0, 0, 0]);
    }

    #[test]
    fn resolve_func_reloc_missing_section_errors() {
        // The symbol names `.text.hot` but only `.text` was captured:
        // no base to resolve against.
        let mut prog = func_prog(".text.hot", ".text");
        let mut calls = Vec::new();
        let mut funcs = Vec::new();
        assert_eq!(
            prog.resolve_all_relocs(
                &fds(),
                &data_table(),
                &mut calls,
                &mut funcs,
                &mut Vec::new(),
                &mut Vec::new(),
                None,
                None,
                &mut Vec::new()
            )
            .unwrap_err(),
            ElfError::UnsupportedReloc {
                offset: 0,
                r_type: Some(R_BPF_64_64),
                symbol: Some(".text.hot".into()),
            }
        );
        assert_eq!(funcs, []);
    }

    #[test]
    fn resolve_func_reloc_map_clash_errors() {
        // A map named `.text` collides with the section name: fail
        // closed instead of mislinking the callback as a map fd.
        let mut prog = func_prog(".text", ".text");
        let mut maps = fds();
        maps.insert(".text".into(), 9);
        let mut calls = Vec::new();
        let mut funcs = Vec::new();
        assert_eq!(
            prog.resolve_all_relocs(
                &maps,
                &data_table(),
                &mut calls,
                &mut funcs,
                &mut Vec::new(),
                &mut Vec::new(),
                None,
                None,
                &mut Vec::new()
            )
            .unwrap_err(),
            ElfError::UnsupportedReloc {
                offset: 0,
                r_type: Some(R_BPF_64_64),
                symbol: Some(".text".into()),
            }
        );
        assert_eq!(funcs, []);
    }

    /// A BTF-ID slot resolves its section symbol through local BTF and
    /// takes the target VAR id and size from target BTF.
    #[test]
    fn resolve_btf_id_reloc_patches_target_var() {
        use object::{Object, ObjectSection};

        let bytes = include_bytes!("../../../tests/fixtures/btf_typed_data.o");
        let obj = object::File::parse(&bytes[..]).unwrap();
        let btf = parse_btf_section(obj.section_by_name(".BTF").unwrap().data().unwrap()).unwrap();
        let mut prog = ElfProgram {
            name: "xdp".into(),
            prog_type: ProgType::Xdp,
            bytes: vec![
                0x18, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            relocations: vec![Relocation {
                offset: 0,
                symbol: Some(".rodata".into()),
                kind: 0,
                r_type: Some(R_BPF_64_64),
                addend: 0,
            }],
            data_sections: Vec::new(),
            core_relocations: Vec::new(),
            text_sections: Vec::new(),
            writable_data_sections: Vec::new(),
        };
        let mut relocs = Vec::new();
        prog.resolve_btf_id_relocs(Some(&btf), Some(&btf), &mut relocs).unwrap();
        assert_eq!(relocs, vec![(0, 10, 8, "ro_cfg".to_string())]);
        assert_eq!(&prog.bytes[4..8], &10u32.to_le_bytes());
        assert_eq!(&prog.bytes[12..16], &0u32.to_le_bytes());
        assert_eq!(prog.bytes[1] >> 4, BPF_PSEUDO_BTF_ID_SRC_REG);

        let mut bad = prog.clone();
        assert_eq!(
            bad.resolve_btf_id_relocs(Some(&btf), None, &mut Vec::new()).unwrap_err(),
            ElfError::MissingBtfIdTarget { symbol: ".rodata".into(), offset: 0 }
        );
    }
}
