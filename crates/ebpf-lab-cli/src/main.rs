//! `ebpf-lab` — inspect, disassemble, analyze, verify, execute, and optimize
//! eBPF programs.
//!
//! # Subcommands
//!
//! `inspect`, `disasm`, `cfg`, `verify`, `run`, `xdp`, and `optimize`.
//!
//! # Inputs
//!
//! Every command takes one program path: an ELF object (`.o`) or a flat
//! `.bin` of raw instruction slots. The CLI auto-detects: it parses the path
//! as ELF first, and falls back to raw bytes for a `.bin` file or when the
//! object contains no program sections. A `.o` holding several programs is
//! processed program by program (`optimize` accepts exactly one).
//!
//! # Exit codes
//!
//! Failures split into two classes:
//!
//! - **Fatal** — an [`anyhow::Error`] (unreadable file, malformed ELF, bad
//!   `--maps` JSON, configure/output I/O) is returned from `main`, printed as
//!   `error: …` on stderr, and exits non-zero.
//! - **Non-fatal** — a verifier rejection, an interpreter error, or an
//!   optimizer refusal is printed to **stdout** as `rejected: …` / `error: …`
//!   and the process still exits **0**. These are expected outcomes of
//!   running an untrusted program, not CLI failures, so scripts inspect the
//!   output rather than the exit status.
//!
//! Program output (`exit:`, `xdp:`, traces, disassembly) goes to stdout;
//! diagnostics and `-v` logs go to stderr, so piped output stays clean.

use anyhow::Context;
use clap::{Args, Parser, Subcommand};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};
use tracing::info;

/// An eBPF laboratory: inspect, verify, execute, optimize.
#[derive(Debug, Parser)]
#[command(name = "ebpf-lab", version, about)]
struct Cli {
    /// Increase log verbosity: `-v` for info, `-vv` (or more) for debug.
    /// Logs go to stderr.
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,
    #[command(subcommand)]
    command: Command,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
enum Command {
    /// Show program header (type, instruction count, relocations) plus
    /// disassembly.
    Inspect {
        /// Program input.
        #[command(flatten)]
        input: ProgramInput,
    },
    /// Print raw disassembly only.
    Disasm {
        /// Program input.
        #[command(flatten)]
        input: ProgramInput,
    },
    /// Print the control-flow graph (block listing, or DOT with `--dot`).
    Cfg {
        /// Program input.
        #[command(flatten)]
        input: ProgramInput,
        /// Emit Graphviz DOT instead of the block listing.
        #[arg(long)]
        dot: bool,
    },
    /// Execute the program in the interpreter (`r0` is the exit code).
    ///
    /// On success prints `exit: <code>`; an interpreter error prints
    /// `error: …` and still exits 0 (see the crate-level exit-code notes).
    Run {
        /// Program input.
        #[command(flatten)]
        input: ProgramInput,
        /// Print each step: the instruction plus registers it changed.
        #[arg(long)]
        trace: bool,
        /// Path to a `--maps` JSON file (map descriptors with initial values).
        #[arg(long)]
        maps: Option<PathBuf>,
        /// Raw BTF or an ELF object with BTF used to resolve CO-RE relocations.
        #[arg(long)]
        target_btf: Option<PathBuf>,
        /// Decoded indices of linked subprogram calls, comma-separated
        /// (e.g. `--call-sites 2,7`): for optimized flat output, which
        /// carries no ELF relocations. Linked objects already carry
        /// their sites; both sources merge.
        #[arg(long)]
        call_sites: Option<String>,
    },
    /// Verify the program statically (interval analysis, widening for loops).
    ///
    /// Accepts, or prints `rejected: …` and exits 0 (a rejection is a normal
    /// verdict, not a CLI failure; see the crate-level exit-code notes).
    Verify {
        /// Program input.
        #[command(flatten)]
        input: ProgramInput,
        /// Print the per-PC abstract-state trace as JSON.
        #[arg(long)]
        trace: bool,
        /// Widening threshold: max loop-header re-joins before widening fires.
        /// Bounds the analysis, not the program (see the bounded-loop
        /// contract in `ebpf-verifier` docs).
        #[arg(long, default_value_t = 16)]
        max_iterations: usize,
        /// Loop step budget: every proven loop trip-count must fit, else
        /// the program rejects. Acceptance then implies termination
        /// inside the run budget below.
        // `usize` to `u64` is exact on all targets (widening on 32-bit,
        // same size on 64-bit).
        #[arg(long, default_value_t = DEFAULT_MAX_STEPS as u64)]
        max_loop_steps: u64,
        /// Path to a `--maps` JSON file (map descriptors with initial values).
        #[arg(long)]
        maps: Option<PathBuf>,
        /// Raw BTF or an ELF object with BTF used to resolve CO-RE relocations.
        #[arg(long)]
        target_btf: Option<PathBuf>,
        /// Decoded indices of linked subprogram calls, comma-separated
        /// (for optimized flat output; merges with linked sites).
        #[arg(long)]
        call_sites: Option<String>,
        /// Path to a raw packet file (its length is the packet context).
        #[arg(long)]
        packet: Option<PathBuf>,
        /// Concrete packet length for bound checks. Ignored when `--packet`
        /// is also given.
        #[arg(long)]
        packet_len: Option<usize>,
    },
    /// Run an XDP program against a packet (verify, then execute).
    ///
    /// Prints `xdp: <action> (<code>)` on success; a rejection or interpreter
    /// error prints `rejected: …` / `error: …` and exits 0.
    Xdp {
        /// Program input.
        #[command(flatten)]
        input: ProgramInput,
        /// Path to a raw packet file.
        packet: PathBuf,
        /// Print each step: the instruction plus registers it changed.
        #[arg(long)]
        trace: bool,
        /// Path to a `--maps` JSON file (map descriptors with initial values).
        #[arg(long)]
        maps: Option<PathBuf>,
        /// Raw BTF or an ELF object with BTF used to resolve CO-RE relocations.
        #[arg(long)]
        target_btf: Option<PathBuf>,
        /// Decoded indices of linked subprogram calls, comma-separated
        /// (for optimized flat output; merges with linked sites).
        #[arg(long)]
        call_sites: Option<String>,
        /// Widening threshold for the pre-run verification (bounds the
        /// analysis, not the program).
        #[arg(long, default_value_t = 16)]
        max_iterations: usize,
        /// Loop step budget for the pre-run verification (see `verify`).
        // `usize` to `u64` is exact on all targets (widening on 32-bit,
        // same size on 64-bit).
        #[arg(long, default_value_t = DEFAULT_MAX_STEPS as u64)]
        max_loop_steps: u64,
    },
    /// Optimize a program (SSA constant folding, copy propagation, dead-code
    /// and unreachable-block elimination) and write flat bytecode.
    ///
    /// Accepts exactly one program. An analysis refusal prints `error: …` and
    /// exits 0; only I/O failures are fatal.
    Optimize {
        /// Program input (single-program `.bin` or `.o`).
        #[command(flatten)]
        input: ProgramInput,
        /// Output path for the optimized flat bytecode.
        #[arg(short, long)]
        output: PathBuf,
    },
}

/// Shared program-input argument: one definition, one doc comment, every
/// subcommand flattens it so the UX stays `ebpf-lab <cmd> <path>`.
#[derive(Debug, Clone, Args)]
struct ProgramInput {
    /// Path to a `.o` ELF object or a flat `.bin` of raw instructions.
    path: PathBuf,
}

/// Inputs used to resolve relocations before execution or verification.
#[derive(Clone, Copy)]
struct LinkOptions<'a> {
    maps: Option<&'a PathBuf>,
    target_btf: Option<&'a PathBuf>,
    call_sites: Option<&'a str>,
}

/// Parse `--call-sites 2,7` into decoded indices (empty when the flag
/// is absent). Non-numeric components reject with the flag's spelling.
fn parse_call_sites(flag: Option<&str>) -> anyhow::Result<Vec<usize>> {
    let Some(flag) = flag else { return Ok(Vec::new()) };
    flag.split(',')
        .map(|part| {
            part.trim().parse::<usize>().with_context(|| {
                format!("parsing --call-sites {flag:?}: {part:?} is not a decoded index")
            })
        })
        .collect()
}

/// Merge linked and CLI-supplied call sites (sorted, deduplicated) and
/// reject out-of-range entries before staging.
fn merge_call_sites(prog: &DecodedProgram, flag: Option<&str>) -> anyhow::Result<Vec<usize>> {
    let mut sites = prog.call_sites.clone();
    sites.extend(parse_call_sites(flag)?);
    sites.sort_unstable();
    sites.dedup();
    for &site in &sites {
        if site >= prog.insns.len() {
            anyhow::bail!("call site {site} out of range for {} instructions", prog.insns.len());
        }
    }
    Ok(sites)
}

/// Load map descriptors from a `--maps` JSON file.
///
/// Returns an empty vec when `path` is `None` (no maps: map-helper calls
/// reject). Validation (duplicate fds, bad sizes) happens when the table
/// is built downstream, so errors there name the real problem.
fn load_maps(path: Option<&PathBuf>) -> anyhow::Result<Vec<ebpf_vm::MapDesc>> {
    let Some(path) = path else { return Ok(Vec::new()) };
    let json = fs::read_to_string(path)
        .with_context(|| format!("reading maps file `{}`", path.display()))?;
    serde_json::from_str(&json).with_context(|| format!("parsing maps file `{}`", path.display()))
}

/// Load programs from `path`, accepting either ELF `.o` or flat `.bin`.
///
/// The object is parsed as ELF first. Raw bytes are used instead when:
///
/// - ELF parsing fails and the path has a `.bin` extension, or
/// - ELF parsing succeeds but finds no program sections
///   ([`ebpf_elf::ElfError::NoPrograms`]), regardless of extension.
///
/// Any other ELF failure is propagated.
#[tracing::instrument]
fn load_programs(path: &Path) -> anyhow::Result<Vec<ebpf_elf::ElfProgram>> {
    let is_bin = path.extension().is_some_and(|e| e == "bin");
    match ebpf_elf::load_object(path) {
        Ok(programs) => Ok(programs),
        Err(e) if is_bin => {
            info!("ELF parse failed for .bin input, trying raw bytes: {e:#}");
            Ok(vec![ebpf_elf::load_raw_bytes(path)?])
        }
        Err(ebpf_elf::ElfError::NoPrograms(_)) => Ok(vec![ebpf_elf::load_raw_bytes(path)?]),
        Err(e) => Err(e.into()),
    }
}

/// A program with its decoded instruction stream.
struct DecodedProgram {
    /// ELF metadata (section name, type, relocations).
    meta: ebpf_elf::ElfProgram,
    /// Decoded instructions shared by every downstream stage.
    insns: Vec<ebpf_isa::Insn>,
    /// Decoded indices of linked subprogram call instructions.
    call_sites: Vec<usize>,
    /// Linked static-function entry indices (`bpf_loop` callbacks).
    func_entries: Vec<usize>,
    /// Kfunc calls `(decoded_pc, synthetic_id, btf_name)` from the linker.
    kfunc_calls: Vec<(usize, u32, String)>,
    /// Direct map-value loads `(decoded_pc, fd, offset)` from the linker.
    map_value_relocs: Vec<(usize, i32, i32)>,
    /// BTF-ID loads `(decoded_pc, btf_id, size, var_name)` from the linker.
    btf_id_relocs: Vec<(usize, u32, u32, String)>,
}

impl DecodedProgram {
    /// Decode one loaded program, keeping its metadata alongside.
    fn decode(
        prog: ebpf_elf::ElfProgram,
        call_sites: Vec<usize>,
        func_entries: Vec<usize>,
        kfunc_calls: Vec<(usize, u32, String)>,
        map_value_relocs: Vec<(usize, i32, i32)>,
        btf_id_relocs: Vec<(usize, u32, u32, String)>,
    ) -> anyhow::Result<Self> {
        let mut insns = ebpf_isa::decode_program(&prog.bytes)
            .with_context(|| format!("decoding program `{}`", prog.name))?;
        // The ELF linker patches fd/offset into the pseudo load; the
        // staged address is a CLI/VM concern, so apply it after decode.
        for (pc, fd, offset) in &map_value_relocs {
            let Some(ebpf_isa::Insn::LoadImm64 { imm, .. }) = insns.get_mut(*pc) else {
                anyhow::bail!("map-value relocation pc {pc} is not a wide load");
            };
            let fd = i64::from(*fd);
            let base = fd
                .checked_mul(i64::try_from(ebpf_vm::memory::MAP_VALUE_STRIDE).unwrap_or(0))
                .and_then(|off| ebpf_vm::memory::MAP_VALUE_BASE.checked_add(off))
                .ok_or_else(|| anyhow::anyhow!("map-value fd {fd} overflows staged address"))?;
            *imm = base
                .checked_add(i64::from(*offset))
                .ok_or_else(|| anyhow::anyhow!("map-value offset {offset} overflows"))?;
        }
        for (pc, id, _, _) in &btf_id_relocs {
            let Some(ebpf_isa::Insn::LoadImm64 { imm, .. }) = insns.get_mut(*pc) else {
                anyhow::bail!("BTF-ID relocation pc {pc} is not a wide load");
            };

            let id = i64::from(*id);
            let slot = id
                .checked_mul(i64::try_from(ebpf_vm::memory::TYPED_GLOBAL_STRIDE).unwrap_or(0))
                .ok_or_else(|| anyhow::anyhow!("BTF id {id} overflows staged address"))?;
            *imm = ebpf_vm::memory::TYPED_GLOBAL_BASE
                .checked_add(slot)
                .ok_or_else(|| anyhow::anyhow!("BTF id {id} overflows staged address"))?;
        }
        Ok(Self {
            meta: prog,
            insns,
            call_sites,
            func_entries,
            kfunc_calls,
            map_value_relocs,
            btf_id_relocs,
        })
    }
}

/// Load and decode every program in `path` (ELF `.o` or flat `.bin`).
fn load_decoded(path: &Path) -> anyhow::Result<Vec<DecodedProgram>> {
    load_programs(path)?
        .into_iter()
        .map(|prog| {
            DecodedProgram::decode(prog, Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new())
        })
        .collect()
}

/// Descriptor table for direct map-value snapshots.
///
/// The linker patches pseudo map-value addresses from these descriptors;
/// values larger than one staged slot are a fatal config error, not a
/// silently truncated snapshot.
fn map_value_table(descs: &[ebpf_vm::MapDesc]) -> anyhow::Result<Vec<(i32, usize)>> {
    let mut table = Vec::new();
    for desc in descs {
        if desc.value_size > ebpf_vm::memory::MAP_VALUE_STRIDE {
            anyhow::bail!(
                "map fd {} value_size {} exceeds direct map-value slot {}",
                desc.fd,
                desc.value_size,
                ebpf_vm::memory::MAP_VALUE_STRIDE
            );
        }
        let fd = i32::try_from(desc.fd).map_err(|_| {
            anyhow::anyhow!("map fd {} exceeds maximum {}", desc.fd, ebpf_vm::maps::MAX_MAP_FD)
        })?;
        table.push((fd, desc.value_size));
    }
    Ok(table)
}

/// Build a `.maps` symbol-name → fd table from `--maps` descriptors.
///
/// Anonymous descriptors (`name: None`) are skipped: they still serve
/// `.bin` immediates. Duplicate names are a hard error — silently picking
/// one would mislink the program.
fn map_name_table(descs: &[ebpf_vm::MapDesc]) -> anyhow::Result<HashMap<String, i32>> {
    let mut table = HashMap::new();
    for desc in descs {
        let Some(name) = desc.name.as_ref() else { continue };
        let fd = i32::try_from(desc.fd)
            .with_context(|| format!("map `{name}` fd {} out of range", desc.fd))?;
        if table.insert(name.clone(), fd).is_some() {
            anyhow::bail!("duplicate map name `{name}` in --maps file");
        }
    }
    Ok(table)
}

/// Attach staged BTF value layouts to named maps from the object's own
/// `.BTF` (local types, not `--target-btf`). A resolved layout whose
/// size disagrees with the `--maps` `value_size` is a provably wrong
/// config and fails loudly; an unresolvable shape (old-style map
/// definitions, bitfields) silently keeps whole-value bounds. Objects
/// without BTF skip untouched.
fn attach_btf_layouts(path: &Path, descs: &mut [ebpf_vm::MapDesc]) -> anyhow::Result<()> {
    if !descs.iter().any(|desc| desc.name.is_some()) {
        return Ok(());
    }
    // Flat `.bin` files carry no BTF: nothing to stage.
    let Ok(sections) = ebpf_elf::btf_sections(
        &fs::read(path).with_context(|| format!("reading program file `{}`", path.display()))?,
    ) else {
        return Ok(());
    };
    if !sections.iter().any(|section| section.name == ".BTF") {
        return Ok(());
    }
    let bytes =
        fs::read(path).with_context(|| format!("reading program file `{}`", path.display()))?;
    let btf = ebpf_elf::parse_btf(&bytes)
        .with_context(|| format!("parsing local BTF from `{}`", path.display()))?;
    for desc in descs.iter_mut() {
        let Some(name) = desc.name.as_deref() else { continue };
        let Some(layout) = btf.map_value_layout(name) else { continue };
        if layout.size != desc.value_size {
            anyhow::bail!(
                "BTF value size {} for map `{name}` (fd {}) disagrees with --maps value_size {}",
                layout.size,
                desc.fd,
                desc.value_size
            );
        }
        desc.btf_value = Some(layout);
    }
    Ok(())
}

/// Stage every linked entry as a tail-call target, lowered once by the
/// callee. Empty when no prog-array map is staged, so plain runs pay
/// nothing for the table build.
fn tail_table(programs: &[DecodedProgram], has_prog_array: bool) -> Vec<ebpf_vm::TailProgram> {
    if !has_prog_array {
        return Vec::new();
    }
    programs
        .iter()
        .map(|prog| ebpf_vm::TailProgram {
            insns: prog.insns.clone(),
            rodata: stage_data(&prog.meta),
            writable: stage_writable_data(&prog.meta),
        })
        .collect()
}

/// Load, link, then decode every program in `path`.
///
/// CO-RE relocations resolve before linking, and map-fd and data relocations
/// resolve before decode. Anything unresolvable is a fatal error, never a
/// silent placeholder offset, fd, or address.
fn load_decoded_with_maps(
    path: &Path,
    descs: &[ebpf_vm::MapDesc],
    target_btf: Option<&PathBuf>,
) -> anyhow::Result<Vec<DecodedProgram>> {
    let table = map_name_table(descs)?;
    let mut programs = load_programs(path)?;
    let target = target_btf
        .map(|target_path| {
            let bytes = fs::read(target_path)
                .with_context(|| format!("reading target BTF file `{}`", target_path.display()))?;
            if bytes.starts_with(&[0x9f, 0xeb]) || bytes.starts_with(&[0xeb, 0x9f]) {
                ebpf_elf::parse_btf_section(&bytes)
                    .with_context(|| format!("parsing target BTF file `{}`", target_path.display()))
            } else {
                ebpf_elf::parse_btf(&bytes)
                    .with_context(|| format!("parsing target BTF file `{}`", target_path.display()))
            }
        })
        .transpose()?;
    if programs.iter().any(|prog| !prog.core_relocations.is_empty()) {
        let target = target.as_ref().ok_or_else(|| {
            anyhow::anyhow!("unresolved CO-RE relocations: --target-btf is required")
        })?;
        let bytes =
            fs::read(path).with_context(|| format!("reading program file `{}`", path.display()))?;
        let local = ebpf_elf::parse_btf(&bytes)
            .with_context(|| format!("parsing local BTF from `{}`", path.display()))?;
        for prog in &mut programs {
            prog.resolve_core_relocs(&local, target).with_context(|| {
                format!("resolving CO-RE relocations for program `{}`", prog.name)
            })?;
        }
    }
    let has_btf_id_reloc = programs.iter().any(|prog| {
        prog.relocations.iter().any(|reloc| {
            usize::try_from(reloc.offset)
                .ok()
                .and_then(|off| prog.bytes.get(off + 1))
                .is_some_and(|byte| *byte >> 4 == ebpf_elf::BPF_PSEUDO_BTF_ID_SRC_REG)
        })
    });
    if has_btf_id_reloc && target.is_none() {
        anyhow::bail!("BTF-ID relocations require --target-btf");
    }
    let needs_kfunc_btf = programs.iter().any(|prog| {
        prog.relocations.iter().any(|reloc| reloc.symbol.as_deref() == Some("bpf_rdonly_cast"))
    });
    let local_btf = if needs_kfunc_btf || has_btf_id_reloc {
        let bytes =
            fs::read(path).with_context(|| format!("reading program file `{}`", path.display()))?;
        Some(
            ebpf_elf::parse_btf(&bytes)
                .with_context(|| format!("parsing local BTF from `{}`", path.display()))?,
        )
    } else {
        None
    };
    programs
        .into_iter()
        .map(|mut prog| {
            let mut call_sites = Vec::new();
            let mut func_entries = Vec::new();
            let mut kfunc_calls = Vec::new();
            let mut map_value_relocs = Vec::new();
            let mut btf_id_relocs = Vec::new();
            if prog.relocations.is_empty() {
                prog.resolve_call_relocs(&mut call_sites, &mut func_entries)
                    .with_context(|| format!("linking program `{}`", prog.name))?;
            } else {
                let data = data_table(&prog);
                // A map name colliding with a data section name would
                // mislink silently one layer down (`resolve_all_relocs`
                // also rejects it); fail here with the file named.
                if let Some(clash) = table.keys().find(|name| data.contains_key(name.as_str())) {
                    anyhow::bail!(
                        "linking program `{}`: map name `{clash}` collides with a data section",
                        prog.name
                    );
                }
                prog.resolve_all_relocs(
                    &table,
                    &data,
                    &mut call_sites,
                    &mut func_entries,
                    &mut kfunc_calls,
                    &mut map_value_relocs,
                    local_btf.as_ref(),
                    target.as_ref(),
                    &mut btf_id_relocs,
                )
                .with_context(|| format!("linking program `{}`", prog.name))?;
            }
            DecodedProgram::decode(
                prog,
                call_sites,
                func_entries,
                kfunc_calls,
                map_value_relocs,
                btf_id_relocs,
            )
        })
        .collect()
}

/// Build a data-section name → (staged base, length) table.
///
/// Read-only sections concatenate in object order from
/// [`ebpf_vm::RODATA_BASE`], writable sections from
/// [`ebpf_vm::DATA_BASE`]; [`stage_data`] and [`stage_writable_data`]
/// must use the same layout so addresses agree.
fn data_table(prog: &ebpf_elf::ElfProgram) -> HashMap<String, (i64, usize)> {
    let mut table = HashMap::new();
    let mut base = ebpf_vm::RODATA_BASE;
    for section in &prog.data_sections {
        table.insert(section.name.clone(), (base, section.bytes.len()));
        base = base.saturating_add(i64::try_from(section.bytes.len()).unwrap_or(i64::MAX));
    }

    base = ebpf_vm::DATA_BASE;
    for section in &prog.writable_data_sections {
        table.insert(section.name.clone(), (base, section.bytes.len()));
        base = base.saturating_add(i64::try_from(section.bytes.len()).unwrap_or(i64::MAX));
    }
    table
}

/// Concatenate a program's read-only data sections in object order (the
/// layout [`data_table`] assigns addresses from).
fn stage_data(prog: &ebpf_elf::ElfProgram) -> Vec<u8> {
    let len = prog.data_sections.iter().map(|s| s.bytes.len()).sum();
    let mut out = Vec::with_capacity(len);
    for section in &prog.data_sections {
        out.extend_from_slice(&section.bytes);
    }
    out
}

/// Concatenate a program's writable data sections in object order (the
/// layout [`data_table`] assigns addresses from).
fn stage_writable_data(prog: &ebpf_elf::ElfProgram) -> Vec<u8> {
    let len = prog.writable_data_sections.iter().map(|s| s.bytes.len()).sum();
    let mut out = Vec::with_capacity(len);
    for section in &prog.writable_data_sections {
        out.extend_from_slice(&section.bytes);
    }
    out
}

/// Collect BTF layouts for the staged data sections of one program.
///
/// Returns empty vectors for flat binaries and objects without BTF:
/// those keep length-only data bounds. Section order mirrors
/// [`data_table`]; offsets are region-relative, like `DataPtr` offsets.
fn staged_data_layouts(
    path: &Path,
    prog: &ebpf_elf::ElfProgram,
) -> anyhow::Result<(Vec<ebpf_verifier::DataLayout>, Vec<ebpf_verifier::DataLayout>)> {
    let empty = (Vec::new(), Vec::new());
    let bytes =
        fs::read(path).with_context(|| format!("reading program file `{}`", path.display()))?;
    let has_btf = ebpf_elf::btf_sections(&bytes)
        .is_ok_and(|sections| sections.iter().any(|section| section.name == ".BTF"));
    if !has_btf {
        return Ok(empty);
    }

    let btf = ebpf_elf::parse_btf(&bytes)
        .with_context(|| format!("parsing local BTF from `{}`", path.display()))?;
    let collect = |sections: &[ebpf_elf::DataSection], base: i64| {
        let mut base = usize::try_from(base).unwrap_or(usize::MAX);
        let mut out = Vec::new();
        for section in sections {
            if let Some(layout) = btf.data_section_layout(&section.name, section.bytes.len()) {
                out.push(ebpf_verifier::DataLayout { offset: base, layout });
            }
            base = base.saturating_add(section.bytes.len());
        }
        out
    };
    Ok((collect(&prog.data_sections, 0), collect(&prog.writable_data_sections, 0)))
}

/// Print a header (name, type, instruction count, relocations) followed by
/// the program's disassembly.
fn cmd_inspect(path: &Path) -> anyhow::Result<()> {
    for prog in &load_decoded(path)? {
        println!("Program: {}", prog.meta.name);
        println!("Type: {}", prog.meta.prog_type);
        println!("Instructions: {}", prog.insns.len());
        println!("Relocations: {}", prog.meta.relocations.len());
        for reloc in &prog.meta.relocations {
            let symbol = reloc.symbol.as_deref().unwrap_or("?");
            let r_type = reloc.r_type.map_or_else(|| "?".to_string(), |t| t.to_string());
            println!(
                "  reloc {}: {symbol} (r_type {r_type}, addend {})",
                reloc.offset, reloc.addend
            );
        }

        println!(
            "Data sections: {}",
            prog.meta.data_sections.len() + prog.meta.writable_data_sections.len()
        );
        for section in &prog.meta.data_sections {
            println!("  data {} ({} bytes)", section.name, section.bytes.len());
        }
        for section in &prog.meta.writable_data_sections {
            println!("  data {} ({} bytes, writable)", section.name, section.bytes.len());
        }

        println!();
        print!("{}", ebpf_disasm::disassemble(&prog.insns));
    }
    // BTF is file-level metadata: one block after all programs. A `.bin`
    // has no ELF wrapper, so anything unparsable means "none", not an
    // error (`load_programs` above already rejected unreadable files).
    let btf = fs::read(path).ok().and_then(|bytes| {
        let sections = ebpf_elf::btf_sections(&bytes).ok()?;
        (!sections.is_empty()).then_some((bytes, sections))
    });
    match btf {
        Some((bytes, sections)) => {
            for section in &sections {
                println!("BTF: {} ({} bytes)", section.name, section.size);
            }
            if sections.iter().any(|section| section.name == ".BTF.ext") {
                let (functions, lines) = ebpf_elf::parse_btf_ext(&bytes)?;
                let mut start = 0;
                while start < functions.len() {
                    let name = &functions[start].section_name;
                    let mut end = start;
                    while end < functions.len() && functions[end].section_name == *name {
                        end += 1;
                    }

                    println!("BTF.ext func {name}: {}", end - start);
                    for info in &functions[start..end] {
                        println!("  {}: type_id {}", info.insn_offset, info.type_id);
                    }
                    start = end;
                }

                let mut start = 0;
                while start < lines.len() {
                    let name = &lines[start].section_name;
                    let mut end = start;
                    while end < lines.len() && lines[end].section_name == *name {
                        end += 1;
                    }

                    println!("BTF.ext line {name}: {}", end - start);
                    for info in &lines[start..end] {
                        println!(
                            "  {}: {}:{}:{}",
                            info.insn_offset,
                            source_basename(&info.file_name),
                            info.line,
                            info.column
                        );
                    }
                    start = end;
                }
            }
        }
        None => println!("BTF: none"),
    }
    Ok(())
}

/// Extract the file name from a BTF line-info source path.
fn source_basename(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

/// Stage read-only typed-global snapshots for BTF-ID relocations.
fn stage_typed_globals(
    path: &Path,
    prog: &ebpf_elf::ElfProgram,
    relocs: &[(usize, u32, u32, String)],
) -> anyhow::Result<Vec<(u32, Vec<u8>, ebpf_isa::BtfValueLayout)>> {
    if relocs.is_empty() {
        return Ok(Vec::new());
    }
    let bytes =
        fs::read(path).with_context(|| format!("reading program file `{}`", path.display()))?;
    let local = ebpf_elf::parse_btf(&bytes)
        .with_context(|| format!("parsing local BTF from `{}`", path.display()))?;

    let rodata = stage_data(prog);
    let writable = stage_writable_data(prog);
    let mut out = Vec::new();
    for (_, id, size, name) in relocs {
        let local_size = local
            .var_by_name(name)
            .and_then(|var| local.var_type_size(var))
            .ok_or_else(|| anyhow::anyhow!("local BTF has no typed global `{name}`"))?;
        if local_size != *size {
            anyhow::bail!("typed global `{name}` size {local_size} disagrees with target {size}");
        }

        let mut found = None;
        for (sections, staged) in
            [(&prog.data_sections, &rodata), (&prog.writable_data_sections, &writable)]
        {
            let mut base: usize = 0;
            for section in sections {
                if local.var_name_in_section(&section.name).as_deref() == Some(name.as_str()) {
                    let offset =
                        local.var_offset(&section.name, name, section.bytes.len()).ok_or_else(
                            || anyhow::anyhow!("typed global `{name}` has no section offset"),
                        )?;
                    let start = base
                        .checked_add(offset)
                        .ok_or_else(|| anyhow::anyhow!("typed global `{name}` offset overflows"))?;
                    let byte_size = usize::try_from(*size)
                        .map_err(|_| anyhow::anyhow!("typed global `{name}` size overflows"))?;
                    let end = start
                        .checked_add(byte_size)
                        .ok_or_else(|| anyhow::anyhow!("typed global `{name}` size overflows"))?;
                    let bytes = staged.get(start..end).ok_or_else(|| {
                        anyhow::anyhow!("typed global `{name}` is outside staged data")
                    })?;
                    let layout = local
                        .data_section_layout(&section.name, section.bytes.len())
                        .ok_or_else(|| anyhow::anyhow!("typed global `{name}` has no layout"))?;

                    found = Some((bytes.to_vec(), layout));
                    break;
                }
                base += section.bytes.len();
            }
            if found.is_some() {
                break;
            }
        }
        let (bytes, layout) = found.ok_or_else(|| {
            anyhow::anyhow!("typed global `{name}` is not in a staged data section")
        })?;
        out.push((*id, bytes, layout));
    }
    Ok(out)
}

/// Print each program's disassembly, with no header.
fn cmd_disasm(path: &Path) -> anyhow::Result<()> {
    for prog in &load_decoded(path)? {
        print!("{}", ebpf_disasm::disassemble(&prog.insns));
    }
    Ok(())
}

/// Print the CFG as a block listing, or as Graphviz DOT when `dot` is set.
///
/// The listing renders each block with program-global slot numbers, so it
/// lines up with the full-program disassembly.
fn cmd_cfg(path: &Path, dot: bool) -> anyhow::Result<()> {
    for prog in &load_decoded(path)? {
        let insns = &prog.insns;
        let cfg = ebpf_cfg::build_cfg(insns)
            .with_context(|| format!("building CFG for `{}`", prog.meta.name))?;
        if dot {
            print!("{}", ebpf_cfg::to_dot(&cfg, insns));
        } else {
            println!("Blocks: {}  Edges: {}", cfg.graph.node_count(), cfg.graph.edge_count());
            for node in cfg.graph.node_indices() {
                let bb = &cfg.graph[node];
                println!("block {}: [{}..{})", node.index(), bb.start.0, bb.end.0);
                let base = cfg.slot_at(bb.start).as_usize();
                print!("{}", ebpf_disasm::disassemble_from(&insns[bb.start.0..bb.end.0], base));
            }
        }
    }
    Ok(())
}

/// Verify every program, printing an accept line or `rejected: …`.
///
/// A `--packet` path supplies the context length by reading the file; it takes
/// precedence over `--packet-len`. With `--trace`, the JSON abstract-state
/// trace is printed instead of the summary line.
fn cmd_verify(
    path: &Path,
    trace: bool,
    max_iterations: usize,
    max_loop_steps: u64,
    link: LinkOptions<'_>,
    packet: Option<&PathBuf>,
    packet_len: Option<usize>,
) -> anyhow::Result<()> {
    let packet_len = match packet {
        Some(packet) => Some(
            fs::read(packet)
                .with_context(|| format!("reading packet file `{}`", packet.display()))?
                .len(),
        ),
        None => packet_len,
    };

    let mut descs = load_maps(link.maps)?;
    attach_btf_layouts(path, &mut descs)?;
    let map_values = map_value_table(&descs)?;
    let base_config = ebpf_verifier::VerifyConfig {
        widening_threshold: max_iterations,
        maps: descs.clone(),
        packet_len,
        data_len: None,
        writable_data_len: None,
        map_value_fds: map_values,
        typed_global_lens: Vec::new(),
        typed_global_layouts: Vec::new(),
        rodata_layouts: Vec::new(),
        writable_data_layouts: Vec::new(),
        max_loop_steps: Some(max_loop_steps),
        call_sites: Vec::new(),
        func_entries: Vec::new(),
    };
    for prog in &load_decoded_with_maps(path, &descs, link.target_btf)? {
        // Staged data length rides per program (sections live on the
        // metadata, not the flags); empty means unstaged (`None`).
        let staged = stage_data(&prog.meta);
        let writable = stage_writable_data(&prog.meta);
        let (rodata_layouts, writable_data_layouts) = staged_data_layouts(path, &prog.meta)?;
        let typed_globals = stage_typed_globals(path, &prog.meta, &prog.btf_id_relocs)?;
        let call_sites = match merge_call_sites(prog, link.call_sites) {
            Ok(sites) => sites,
            Err(e) => {
                println!("error: {e:#}");
                continue;
            }
        };
        let config = ebpf_verifier::VerifyConfig {
            data_len: (!staged.is_empty()).then_some(staged.len()),
            writable_data_len: (!writable.is_empty()).then_some(writable.len()),
            typed_global_lens: typed_globals
                .iter()
                .map(|(id, bytes, _)| (*id, bytes.len()))
                .collect(),
            typed_global_layouts: typed_globals
                .iter()
                .map(|(id, _, layout)| {
                    (*id, ebpf_verifier::DataLayout { offset: 0, layout: layout.clone() })
                })
                .collect(),
            rodata_layouts,
            writable_data_layouts,
            call_sites,
            func_entries: prog.func_entries.clone(),
            ..base_config.clone()
        };

        let insns = &prog.insns;
        let cfg = ebpf_cfg::build_cfg(insns)
            .with_context(|| format!("building CFG for `{}`", prog.meta.name))?;
        let outcome = if trace {
            ebpf_verifier::verify_traced(insns, &cfg, &config)
        } else {
            ebpf_verifier::verify_with_config(insns, &cfg, &config)
        };
        match outcome {
            Ok(result) => {
                if trace {
                    println!("{}", result.to_json()?);
                } else {
                    println!(
                        "verified: {} instructions, {} PCs visited",
                        insns.len(),
                        result.total_pc
                    );
                }
            }
            Err(e) => println!("rejected: {e}"),
        }
    }
    Ok(())
}

/// Default step budget for `run` (bounds infinite loops).
const DEFAULT_MAX_STEPS: usize = 1_000_000;

/// Execute every program in the interpreter, printing `exit: <code>` or
/// `error: …`.
///
/// With `--trace`, steps are printed directly (instruction plus changed
/// registers) instead of the final outcome. `maps` installs a map store when
/// present.
fn cmd_run(path: &Path, trace: bool, link: LinkOptions<'_>) -> anyhow::Result<()> {
    use ebpf_vm::StepResult;
    let mut descs = load_maps(link.maps)?;
    attach_btf_layouts(path, &mut descs)?;
    map_value_table(&descs)?;
    let programs = load_decoded_with_maps(path, &descs, link.target_btf)?;
    // Tail-call targets: every linked entry, lowered once (empty when no
    // prog-array map is staged, so plain runs pay nothing).
    let has_prog_array = descs.iter().any(|d| d.map_type == ebpf_vm::MapType::ProgArray);
    let tail_programs = tail_table(&programs, has_prog_array);
    let stores = if descs.is_empty() {
        Vec::new()
    } else {
        ebpf_vm::maps::build_stores(descs.clone()).with_context(|| "installing maps")?
    };
    for prog in programs {
        // Stage linked data before execution (empty when the object
        // carries no data sections).
        let staged = stage_data(&prog.meta);
        let writable = stage_writable_data(&prog.meta);
        let typed_globals = stage_typed_globals(path, &prog.meta, &prog.btf_id_relocs)?;
        let call_sites = match merge_call_sites(&prog, link.call_sites) {
            Ok(sites) => sites,
            Err(e) => {
                println!("error: {e:#}");
                continue;
            }
        };
        // Linker invariant: kfunc calls never become subprogram call
        // sites, and every pseudo map-value pc still carries an address.
        debug_assert!(prog.kfunc_calls.iter().all(|(pc, _, _)| !call_sites.contains(pc)));
        debug_assert!(prog.map_value_relocs.iter().all(|(pc, _, _)| {
            matches!(prog.insns.get(*pc), Some(ebpf_isa::Insn::LoadImm64 { .. }))
        }));
        let mut vm = if stores.is_empty() {
            ebpf_vm::Vm::new_with_builtins(prog.insns)
        } else {
            ebpf_vm::Vm::new_with_stores(prog.insns, stores.clone())
        };
        for (id, bytes, _) in &typed_globals {
            vm.install_typed_global(*id, bytes);
        }

        vm.install_map_values(&descs);
        vm.install_subprogram_calls(&call_sites);
        vm.install_tail_programs(tail_programs.clone());
        if !staged.is_empty() {
            vm.install_rodata(staged);
        }
        if !writable.is_empty() {
            vm.install_writable_data(writable);
        }
        if !trace {
            match vm.run(DEFAULT_MAX_STEPS) {
                Ok(code) => println!("exit: {code}"),
                Err(e) => println!("error: {e}"),
            }
            continue;
        }

        loop {
            let pc = vm.pc();
            let before = *vm.regs();
            match vm.step() {
                StepResult::Continue => {
                    let after = vm.regs();
                    let changed: Vec<String> = before
                        .iter()
                        .zip(after.iter())
                        .enumerate()
                        .filter(|(i, (a, b))| a != b && *i != ebpf_isa::Reg::FRAME_PTR.index())
                        .map(|(i, (_, b))| format!("r{i} = {b}"))
                        .collect();
                    println!("PC {pc}: {}  [{}]", vm.insns()[pc], changed.join(", "));
                }
                StepResult::Exit(code) => {
                    println!("exit: {code}");
                    break;
                }
                StepResult::Error(e) => {
                    println!("error at PC {pc}: {e}");
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Verify then execute an XDP program against a packet, printing
/// `xdp: <action> (<code>)`.
///
/// The program is verified against the packet length first; a rejection
/// prints `rejected: …` and skips execution. Verified programs stage the
/// packet and step manually rather than calling `run`, so `--trace` can
/// annotate packet loads with decoded header fields.
#[allow(clippy::too_many_lines)]
fn cmd_xdp(
    path: &Path,
    packet_path: &Path,
    trace: bool,
    link: LinkOptions<'_>,
    max_iterations: usize,
    max_loop_steps: u64,
) -> anyhow::Result<()> {
    use ebpf_vm::StepResult;
    let packet = fs::read(packet_path)
        .with_context(|| format!("reading packet file `{}`", packet_path.display()))?;
    let mut maps = load_maps(link.maps)?;
    attach_btf_layouts(path, &mut maps)?;
    let map_values = map_value_table(&maps)?;
    let config = ebpf_verifier::VerifyConfig {
        widening_threshold: max_iterations,
        maps,
        packet_len: Some(packet.len()),
        data_len: None,
        writable_data_len: None,
        map_value_fds: map_values,
        typed_global_lens: Vec::new(),
        typed_global_layouts: Vec::new(),
        rodata_layouts: Vec::new(),
        writable_data_layouts: Vec::new(),
        max_loop_steps: Some(max_loop_steps),
        call_sites: Vec::new(),
        func_entries: Vec::new(),
    };

    let programs = load_decoded_with_maps(path, &config.maps, link.target_btf)?;
    let has_prog_array = config.maps.iter().any(|d| d.map_type == ebpf_vm::MapType::ProgArray);
    let tail_programs = tail_table(&programs, has_prog_array);
    let descs = config.maps.clone();
    let stores = if descs.is_empty() {
        Vec::new()
    } else {
        ebpf_vm::maps::build_stores(descs.clone()).with_context(|| "installing maps")?
    };
    for prog in programs {
        let staged = stage_data(&prog.meta);
        let writable = stage_writable_data(&prog.meta);
        let (rodata_layouts, writable_data_layouts) = staged_data_layouts(path, &prog.meta)?;
        let typed_globals = stage_typed_globals(path, &prog.meta, &prog.btf_id_relocs)?;
        let call_sites = match merge_call_sites(&prog, link.call_sites) {
            Ok(sites) => sites,
            Err(e) => {
                println!("error: {e:#}");
                continue;
            }
        };
        let config = ebpf_verifier::VerifyConfig {
            data_len: (!staged.is_empty()).then_some(staged.len()),
            writable_data_len: (!writable.is_empty()).then_some(writable.len()),
            typed_global_lens: typed_globals
                .iter()
                .map(|(id, bytes, _)| (*id, bytes.len()))
                .collect(),
            typed_global_layouts: typed_globals
                .iter()
                .map(|(id, _, layout)| {
                    (*id, ebpf_verifier::DataLayout { offset: 0, layout: layout.clone() })
                })
                .collect(),
            rodata_layouts,
            writable_data_layouts,
            call_sites: call_sites.clone(),
            func_entries: prog.func_entries.clone(),
            ..config.clone()
        };

        let cfg = ebpf_cfg::build_cfg(&prog.insns)
            .with_context(|| format!("building CFG for `{}`", prog.meta.name))?;
        if let Err(e) = ebpf_verifier::verify_with_config(&prog.insns, &cfg, &config) {
            println!("rejected: {e}");
            continue;
        }

        // Verified: stage the packet and step manually so `--trace` can
        // annotate packet loads with decoded header fields.
        let mut vm = if stores.iter().all(Option::is_none) {
            ebpf_vm::Vm::new_with_builtins(prog.insns)
        } else {
            ebpf_vm::Vm::new_with_stores(prog.insns, stores.clone())
        };
        for (id, bytes, _) in &typed_globals {
            vm.install_typed_global(*id, bytes);
        }

        vm.install_map_values(&descs);
        vm.install_subprogram_calls(&call_sites);
        vm.install_tail_programs(tail_programs.clone());
        if !staged.is_empty() {
            vm.install_rodata(staged);
        }
        if !writable.is_empty() {
            vm.install_writable_data(writable);
        }

        vm.install_xdp_packet(ebpf_vm::PacketBuffer::from(packet.as_slice()));
        if !trace {
            match vm.run(DEFAULT_MAX_STEPS) {
                Ok(code) => {
                    let action = ebpf_vm::XdpAction::from_code(code);
                    println!("xdp: {action} ({code})");
                }
                Err(e) => println!("error: {e}"),
            }
            continue;
        }

        loop {
            let pc = vm.pc();
            let before = *vm.regs();
            let annotation = packet_annotation(&vm, pc, &packet);
            match vm.step() {
                StepResult::Continue => {
                    let after = vm.regs();
                    let changed: Vec<String> = before
                        .iter()
                        .zip(after.iter())
                        .enumerate()
                        .filter(|(i, (a, b))| a != b && *i != ebpf_isa::Reg::FRAME_PTR.index())
                        .map(|(i, (_, b))| format!("r{i} = {b}"))
                        .collect();
                    println!("PC {pc}: {}  [{}]{annotation}", vm.insns()[pc], changed.join(", "));
                }
                StepResult::Exit(code) => {
                    let action = ebpf_vm::XdpAction::from_code(code);
                    println!("xdp: {action} ({code})");
                    break;
                }
                StepResult::Error(e) => {
                    println!("error at PC {pc}: {e}");
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Best-effort packet-load annotation for `xdp --trace`.
///
/// Inspects the instruction at `pc`: when it is a load whose base register
/// currently holds a packet-derived address, resolve the concrete offset and
/// ask [`ebpf_vm::annotate_packet_load`] for a suffix (`" ; ethertype=IPv4"`),
/// else empty. Never fails — unknown shapes yield no annotation.
fn packet_annotation(vm: &ebpf_vm::Vm, pc: usize, packet: &[u8]) -> String {
    use ebpf_isa::Insn;
    let Some(insn) = vm.insns().get(pc) else { return String::new() };
    let (base, offset, size) = match insn {
        Insn::Load { base, offset, size, .. } => (*base, i64::from(*offset), size.bytes()),
        _ => return String::new(),
    };

    let base_val = vm.regs()[base];
    let pkt_base = ebpf_vm::PACKET_BASE;
    let pkt_end = pkt_base.saturating_add(i64::try_from(packet.len()).unwrap_or(i64::MAX));
    if base_val < pkt_base || base_val > pkt_end {
        return String::new();
    }

    let offset = base_val.wrapping_add(offset).wrapping_sub(pkt_base);
    ebpf_vm::annotate_packet_load(packet, offset, size)
        .map_or_else(String::new, |note| format!(" ; {note}"))
}

/// Optimize a single program and write the lowered flat bytecode to `output`.
///
/// Prints `optimized: <before> -> <after> instructions` on success. An
/// analysis refusal prints `error: …` and returns `Ok` (exit 0); only I/O
/// failures (unreadable input, unwritable output) are fatal.
fn cmd_optimize(path: &Path, output: &Path) -> anyhow::Result<()> {
    // No `--maps` here: any relocation is unresolvable, so linking with an
    // empty table turns it into a loud error instead of a silent fd-0 run.
    let programs = load_decoded_with_maps(path, &[], None)?;
    let [prog] = programs.as_slice() else {
        anyhow::bail!("optimize expects a single program, found {}", programs.len());
    };
    // Analysis refusals print like `verify`'s rejections and exit
    // zero; only IO failures are fatal.
    let outcome = (|| -> anyhow::Result<(usize, Vec<u8>, Vec<usize>)> {
        let cfg = ebpf_cfg::build_cfg(&prog.insns)
            .with_context(|| format!("building CFG for `{}`", prog.meta.name))?;
        let mut ssa = ebpf_ssa::build_ssa(&prog.insns, &cfg, &prog.call_sites)
            .with_context(|| format!("building SSA for `{}`", prog.meta.name))?;

        ebpf_ssa::optimize(&mut ssa);
        let (lowered, sites) =
            ebpf_ssa::lower(&ssa).with_context(|| format!("lowering `{}`", prog.meta.name))?;
        let bytes = ebpf_isa::encode_program(&lowered)
            .with_context(|| format!("encoding `{}`", prog.meta.name))?;
        Ok((lowered.len(), bytes, sites))
    })();

    match outcome {
        Ok((new_len, bytes, sites)) => {
            fs::write(output, &bytes)
                .with_context(|| format!("writing optimized output `{}`", output.display()))?;
            println!("optimized: {} -> {} instructions", prog.insns.len(), new_len);
            if !sites.is_empty() {
                let list = sites.iter().map(usize::to_string).collect::<Vec<_>>().join(",");
                println!("subprogram calls at: {list}");
            }
        }
        Err(e) => println!("error: {e:#}"),
    }
    Ok(())
}

/// Entry point: parse arguments, install the logger, dispatch the subcommand.
///
/// Verbosity maps to a `ebpf_lab` log filter: 0 → `warn`, 1 → `info`, 2+ →
/// `debug`. Logs are written to stderr; program output stays on stdout.
fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let filter = match cli.verbose {
        0 => "warn",
        1 => "info",
        _ => "debug",
    };

    tracing_subscriber::fmt()
        .with_env_filter(format!("ebpf_lab={filter}"))
        .with_writer(std::io::stderr)
        .init();

    match &cli.command {
        Command::Inspect { input } => cmd_inspect(&input.path),
        Command::Disasm { input } => cmd_disasm(&input.path),
        Command::Cfg { input, dot } => cmd_cfg(&input.path, *dot),
        Command::Run { input, trace, maps, target_btf, call_sites } => cmd_run(
            &input.path,
            *trace,
            LinkOptions {
                maps: maps.as_ref(),
                target_btf: target_btf.as_ref(),
                call_sites: call_sites.as_deref(),
            },
        ),
        Command::Verify {
            input,
            trace,
            max_iterations,
            max_loop_steps,
            maps,
            target_btf,
            call_sites,
            packet,
            packet_len,
        } => cmd_verify(
            &input.path,
            *trace,
            *max_iterations,
            *max_loop_steps,
            LinkOptions {
                maps: maps.as_ref(),
                target_btf: target_btf.as_ref(),
                call_sites: call_sites.as_deref(),
            },
            packet.as_ref(),
            *packet_len,
        ),
        Command::Xdp {
            input,
            packet,
            trace,
            maps,
            target_btf,
            call_sites,
            max_iterations,
            max_loop_steps,
        } => cmd_xdp(
            &input.path,
            packet,
            *trace,
            LinkOptions {
                maps: maps.as_ref(),
                target_btf: target_btf.as_ref(),
                call_sites: call_sites.as_deref(),
            },
            *max_iterations,
            *max_loop_steps,
        ),
        Command::Optimize { input, output } => cmd_optimize(&input.path, output),
    }
}
