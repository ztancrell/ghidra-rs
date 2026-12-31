//! Stage S10: the facts of ghidra-rs's own analysis (`analyze --facts <out>`), in the format
//! of `tools/ghidra/ExportFacts.java`, so `load facts` (decomp/facts.rs) needs no Java Ghidra
//! project. Each record is written as Java's `DecompileCallback` would send it for a listing
//! that held what this analysis found: functions, bodies, imports, data symbols at the
//! references, labels, strings, read-only blocks, tracked registers, flow overrides.
//!
//! What this analysis does not derive is named by an `underived <address> <what>` record, and
//! the loader fails when a decompile reads it (see `Underived`). `tools/facts-diff.sh` compares
//! the file with a Java project's, record by record.

use crate::analysis::{ascii_len, utf16_len, Analysis, Flow, Image, Ins};
use crate::fid::Applied;
use crate::pdb::applied::Name as PdbName;
use crate::sleigh::{Parse, Sleigh};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{self, Write};

/// `PcodeDataTypeManager.encodeCoreTypes` for x86:LE:32 with the Windows compiler spec: the
/// built-in data-types of Ghidra, which do not depend on the program (copied from an export).
const CORE_TYPES: &str = include_str!("facts_coretypes.xml");

/// The same for x86:LE:64 with the gcc compiler spec (ELF x86-64), copied from an export of
/// `tools/ghidra/ExportFacts.java` on `tools/corpus/elf64/t1.c`.
const CORE_TYPES64: &str = include_str!("facts_coretypes64.xml");

/// The same for x86:LE:64 with the Windows compiler spec (`long` 4 bytes, `wchar_t` 2), copied from
/// an export on a 64-bit PE; three programs gave the same text.
const CORE_TYPES64_WIN: &str = include_str!("facts_coretypes64win.xml");

/// The core types of a program: by its compiler spec and pointer size.
fn core_types(img: &Image) -> &'static str {
    match (img.is_elf(), img.ptr_size()) {
        (true, _) => CORE_TYPES64,
        (false, 8) => CORE_TYPES64_WIN,
        _ => CORE_TYPES,
    }
}

/// `undefined`, the data-type of a byte without one: built into Ghidra, but no core type, so
/// Java sends it as a `type` record (its id and text).
const UNDEFINED: (&str, &str) =
    ("c000000000000000", "<type name=\"undefined\" id=\"0xc000000000000000\" metatype=\"unknown\" size=\"1\"/>");

/// Where Ghidra's "Windows x86 Thread Environment Block" analyzer puts the TEB of a 32-bit
/// program (a block of its own) and the value it gives `FS_OFFSET` everywhere.
pub(crate) const TEB: (u64, u64) = (0xffdf_f000, 0x1000);

/// The same of a 64-bit program, where `GS_OFFSET` gets the address (`TEBAnalyzer.findBlockLocation`,
/// java:63-84, and `ThreadEnvironmentBlock.getBlockSize`).
const TEB64: (u64, u64) = (0xff_0000_0000, 0x1850);

/// The TEB block of a program, its address and size. A 64-bit PE has one where Java tells its
/// compiler for Visual Studio or Clang (`TEBAnalyzer.canAnalyze`), behind the last block where
/// memory is in its place already.
// lean: a 32-bit PE has it always and at the one address, as before. Upgrade: the same two rules
fn teb_block(img: &Image) -> Option<(u64, u64)> {
    if img.is_elf() {
        return None;
    }
    if img.ptr_size() == 4 {
        return Some(TEB);
    }
    if !crate::analysis::rtti::visual_studio_or_clang(img) {
        return None;
    }
    let (at, size) = TEB64;
    // a block's last address
    let last = |s: &crate::analysis::Section| s.addr + s.data.len() as u64 - 1;
    match img.sections.iter().any(|s| s.addr < at + size && last(s) >= at) {
        true => Some((img.sections.iter().map(last).fold(at, u64::max) + 1, size)),
        false => Some(TEB64),
    }
}

/// A TEB field's data-type, or the element of its array (`ThreadEnvironmentBlock.setupDataTypes`,
/// java:193-218).
#[derive(Clone, Copy)]
enum E {
    /// `PVOID`, `HANDLE`, `ULONG_PTR`: a pointer to void
    Ptr,
    Qword,
    /// `DWORD`, `ULONG`, `LONG`, `DWORDsize`
    Dword,
    Ushort,
    Uchar,
    Wchar16,
    ClientId,
    Guid,
}

/// The id `CLIENT_ID` is written with: Java's is a database key (`tools/facts-diff.sh` leaves
/// it out), which an archive's type can have too, so it gets a range of its own.
const CLIENT_ID_ID: &str = "de00000000000001";

/// The `type` records the TEB's fields refer to: the built-in `wchar16` and `GUID` with Java's
/// ids, and `CLIENT_ID` (java:215-217).
const TEB_TYPES: [(&str, &str); 3] = [
    ("c0000000000000d5", "<type name=\"wchar16\" id=\"0xc0000000000000d5\" metatype=\"int\" size=\"2\" utf=\"true\"/>"),
    ("c00000000000006a", "<type name=\"GUID\" id=\"0xc00000000000006a\" metatype=\"struct\" size=\"16\"/>"),
    (
        CLIENT_ID_ID,
        "<type name=\"CLIENT_ID\" id=\"0xde00000000000001\" metatype=\"struct\" size=\"8\" alignment=\"1\">\
         <field name=\"UniqueProcess\" offset=\"0\"><type name=\"\" metatype=\"ptr\" size=\"4\"><void/></type></field>\
         <field name=\"UniqueThread\" offset=\"4\"><type name=\"\" metatype=\"ptr\" size=\"4\"><void/></type></field></type>",
    ),
];

/// `CLIENT_ID` in a 64-bit program.
const CLIENT_ID64: &str =
    "<type name=\"CLIENT_ID\" id=\"0xde00000000000001\" metatype=\"struct\" size=\"16\" alignment=\"1\">\
     <field name=\"UniqueProcess\" offset=\"0\"><type name=\"\" metatype=\"ptr\" size=\"8\"><void/></type></field>\
     <field name=\"UniqueThread\" offset=\"8\"><type name=\"\" metatype=\"ptr\" size=\"8\"><void/></type></field></type>";

/// The fields `ThreadEnvironmentBlock.create` (java:226-682) lays down in a 32-bit program for
/// Windows 7 (`winVersion` 60001), the default of the analyzer's version option
/// (`TEBAnalyzer.java:44`): offset, name, data-type and array length (0: no array).
/// lean: the other Windows versions (an analysis option) are not ported; porting them means the `winVersion` conditions of `create` in place of this table.
const TEB_FIELDS: [(u64, &str, E, u64); 86] = [
    (0x0, "ExceptionList", E::Ptr, 0),
    (0x4, "StackBase", E::Ptr, 0),
    (0x8, "StackLimit", E::Ptr, 0),
    (0xc, "SubSystemTib", E::Ptr, 0),
    (0x10, "FiberData", E::Ptr, 0),
    (0x14, "ArbitraryUserPointer", E::Ptr, 0),
    (0x18, "Self", E::Ptr, 0),
    (0x1c, "EnvironmentPointer", E::Ptr, 0),
    (0x20, "ClientId", E::ClientId, 0),
    (0x28, "ActiveRpcHandle", E::Ptr, 0),
    (0x2c, "ThreadLocalStoragePointer", E::Ptr, 0),
    (0x30, "ProcessEnvironmentBlock", E::Ptr, 0),
    (0x34, "LastErrorValue", E::Dword, 0),
    (0x38, "CountOfOwnedCriticalSections", E::Dword, 0),
    (0x3c, "CsrClientThread", E::Ptr, 0),
    (0x40, "Win32ThreadInfo", E::Ptr, 0),
    (0x44, "User32Reserved", E::Dword, 26),
    (0xac, "UserReserved", E::Dword, 5),
    (0xc0, "WOW32Reserved", E::Ptr, 0),
    (0xc4, "CurrentLocale", E::Dword, 0),
    (0xc8, "FpSoftwareStatusRegister", E::Dword, 0),
    (0xcc, "SystemReserved1", E::Ptr, 54),
    (0x1a4, "ExceptionCode", E::Dword, 0),
    (0x1a8, "ActivationContextStackPointer", E::Ptr, 0),
    (0x1ac, "SpareBytes", E::Uchar, 36),
    (0x1d0, "TxFsContext", E::Dword, 0),
    (0x1d4, "GdiTebBatch", E::Dword, 0),
    (0x6b4, "RealClientId", E::ClientId, 0),
    (0x6bc, "GdiCachedProcessHandle", E::Ptr, 0),
    (0x6c0, "GdiClientPID", E::Dword, 0),
    (0x6c4, "GdiCLientTID", E::Dword, 0),
    (0x6c8, "GdiThreadLocalInfo", E::Ptr, 0),
    (0x6cc, "Win32ClientInfo", E::Ptr, 62),
    (0x7c4, "glDispatchTable", E::Ptr, 233),
    (0xb68, "glReserved1", E::Ptr, 29),
    (0xbdc, "glReserved2", E::Ptr, 0),
    (0xbe0, "glSectionInfo", E::Ptr, 0),
    (0xbe4, "glSection", E::Ptr, 0),
    (0xbe8, "glTable", E::Ptr, 0),
    (0xbec, "glCurrentRC", E::Ptr, 0),
    (0xbf0, "glContext", E::Ptr, 0),
    (0xbf4, "LastStatusValue", E::Dword, 0),
    (0xc00, "StaticUnicodeBuffer", E::Wchar16, 261),
    (0xe0c, "DeallocationStack", E::Ptr, 0),
    (0xe10, "TlsSlots", E::Ptr, 64),
    (0xf10, "TlsLinks.Flink", E::Ptr, 0),
    (0xf14, "TlsLinks.Blink", E::Ptr, 0),
    (0xf18, "Vdm", E::Ptr, 0),
    (0xf1c, "ReservedForNtRpc", E::Ptr, 0),
    (0xf20, "DbgSsReserved", E::Ptr, 2),
    (0xf28, "HardErrorMode", E::Dword, 0),
    (0xf2c, "Instrumentation", E::Ptr, 9),
    (0xf50, "ActivityId", E::Guid, 0),
    (0xf60, "SubProcessTag", E::Ptr, 0),
    (0xf64, "EtwLocalData", E::Ptr, 0),
    (0xf68, "EtwTraceData", E::Ptr, 0),
    (0xf6c, "WinSockData", E::Ptr, 0),
    (0xf70, "GdiBatchCount", E::Dword, 0),
    (0xf74, "IdealProcessorValue", E::Dword, 0),
    (0xf78, "GuaranteedStackBytes", E::Dword, 0),
    (0xf7c, "ReservedForPerf", E::Ptr, 0),
    (0xf80, "ReservedForOle", E::Ptr, 0),
    (0xf84, "WaitingOnLoaderLock", E::Dword, 0),
    (0xf88, "SavedPriorityState", E::Ptr, 0),
    (0xf8c, "SoftPatchPtr1", E::Ptr, 0),
    (0xf90, "ThreadPoolData", E::Ptr, 0),
    (0xf94, "TlsExpansionSlots", E::Ptr, 0),
    (0xf98, "MuiGeneration", E::Dword, 0),
    (0xf9c, "IsImpersonating", E::Dword, 0),
    (0xfa0, "NlsCache", E::Ptr, 0),
    (0xfa4, "pShimData", E::Ptr, 0),
    (0xfa8, "HeapVirtualAffinity", E::Dword, 0),
    (0xfac, "CurrentTransactionHandle", E::Ptr, 0),
    (0xfb0, "ActiveFrame", E::Ptr, 0),
    (0xfb4, "FlsData", E::Ptr, 0),
    (0xfb8, "PreferredLanguages", E::Ptr, 0),
    (0xfbc, "UserPrefLanguages", E::Ptr, 0),
    (0xfc0, "MergedPrefLanguages", E::Ptr, 0),
    (0xfc4, "MuiImpersonation", E::Dword, 0),
    (0xfc8, "CrossTebFlags", E::Ushort, 0),
    (0xfca, "SameTebFlags", E::Ushort, 0),
    (0xfcc, "TxnScopeEnterCallback", E::Ptr, 0),
    (0xfd0, "TxnScopeExitCallback", E::Ptr, 0),
    (0xfd4, "TxnScopeContext", E::Ptr, 0),
    (0xfd8, "LockCount", E::Dword, 0),
    (0xfe0, "ResourceRetValue", E::Ptr, 0),
];

/// The same in a 64-bit program.
const TEB_FIELDS64: [(u64, &str, E, u64); 89] = [
    (0x0, "ExceptionList", E::Ptr, 0),
    (0x8, "StackBase", E::Ptr, 0),
    (0x10, "StackLimit", E::Ptr, 0),
    (0x18, "SubSystemTib", E::Ptr, 0),
    (0x20, "FiberData", E::Ptr, 0),
    (0x28, "ArbitraryUserPointer", E::Ptr, 0),
    (0x30, "Self", E::Ptr, 0),
    (0x38, "EnvironmentPointer", E::Ptr, 0),
    (0x40, "ClientId", E::ClientId, 0),
    (0x50, "ActiveRpcHandle", E::Ptr, 0),
    (0x58, "ThreadLocalStoragePointer", E::Ptr, 0),
    (0x60, "ProcessEnvironmentBlock", E::Ptr, 0),
    (0x68, "LastErrorValue", E::Dword, 0),
    (0x6c, "CountOfOwnedCriticalSections", E::Dword, 0),
    (0x70, "CsrClientThread", E::Ptr, 0),
    (0x78, "Win32ThreadInfo", E::Ptr, 0),
    (0x80, "User32Reserved", E::Dword, 26),
    (0xe8, "UserReserved", E::Dword, 5),
    (0x100, "WOW32Reserved", E::Ptr, 0),
    (0x108, "CurrentLocale", E::Dword, 0),
    (0x10c, "FpSoftwareStatusRegister", E::Dword, 0),
    (0x110, "SystemReserved1", E::Ptr, 54),
    (0x2c0, "ExceptionCode", E::Dword, 0),
    (0x2c8, "ActivationContextStackPointer", E::Ptr, 0),
    (0x2d0, "SpareBytes", E::Uchar, 24),
    (0x2e8, "TxFsContext", E::Dword, 0),
    (0x2ee, "Padding1", E::Uchar, 2),
    (0x2f0, "GdiTebBatch", E::Qword, 0),
    (0x748, "GuaranteedStackBytes", E::Dword, 0),
    (0x7d8, "RealClientId", E::ClientId, 0),
    (0x7e8, "GdiCachedProcessHandle", E::Ptr, 0),
    (0x7f0, "GdiClientPID", E::Dword, 0),
    (0x7f4, "GdiCLientTID", E::Dword, 0),
    (0x7f8, "GdiThreadLocalInfo", E::Ptr, 0),
    (0x800, "Win32ClientInfo", E::Ptr, 62),
    (0x9f0, "glDispatchTable", E::Ptr, 233),
    (0x1138, "glReserved1", E::Ptr, 29),
    (0x1220, "glReserved2", E::Ptr, 0),
    (0x1228, "glSectionInfo", E::Ptr, 0),
    (0x1230, "glSection", E::Ptr, 0),
    (0x1238, "glTable", E::Ptr, 0),
    (0x1240, "glCurrentRC", E::Ptr, 0),
    (0x1248, "glContext", E::Ptr, 0),
    (0x1250, "LastStatusValue", E::Dword, 0),
    (0x1268, "StaticUnicodeBuffer", E::Wchar16, 261),
    (0x1478, "DeallocationStack", E::Ptr, 0),
    (0x1480, "TlsSlots", E::Ptr, 64),
    (0x1680, "TlsLinks.Flink", E::Ptr, 0),
    (0x1688, "TlsLinks.Blink", E::Ptr, 0),
    (0x1690, "Vdm", E::Ptr, 0),
    (0x1698, "ReservedForNtRpc", E::Ptr, 0),
    (0x16a0, "DbgSsReserved", E::Ptr, 2),
    (0x16b0, "HardErrorMode", E::Dword, 0),
    (0x16b8, "Instrumentation", E::Ptr, 11),
    (0x1710, "ActivityId", E::Guid, 0),
    (0x1720, "SubProcessTag", E::Ptr, 0),
    (0x1728, "EtwLocalData", E::Ptr, 0),
    (0x1730, "EtwTraceData", E::Ptr, 0),
    (0x1738, "WinSockData", E::Ptr, 0),
    (0x1740, "GdiBatchCount", E::Dword, 0),
    (0x1744, "IdealProcessorValue", E::Dword, 0),
    (0x1750, "ReservedForPerf", E::Ptr, 0),
    (0x1758, "ReservedForOle", E::Ptr, 0),
    (0x1760, "WaitingOnLoaderLock", E::Dword, 0),
    (0x1768, "SavedPriorityState", E::Ptr, 0),
    (0x1770, "SoftPatchPtr1", E::Ptr, 0),
    (0x1778, "ThreadPoolData", E::Ptr, 0),
    (0x1780, "TlsExpansionSlots", E::Ptr, 0),
    (0x1788, "DeallocationBStore", E::Ptr, 0),
    (0x1790, "BStoreLimit", E::Ptr, 0),
    (0x1798, "MuiGeneration", E::Dword, 0),
    (0x179c, "IsImpersonating", E::Dword, 0),
    (0x17a0, "NlsCache", E::Ptr, 0),
    (0x17a8, "pShimData", E::Ptr, 0),
    (0x17b0, "HeapVirtualAffinity", E::Dword, 0),
    (0x17b8, "CurrentTransactionHandle", E::Ptr, 0),
    (0x17c0, "ActiveFrame", E::Ptr, 0),
    (0x17c8, "FlsData", E::Ptr, 0),
    (0x17d0, "PreferredLanguages", E::Ptr, 0),
    (0x17d8, "UserPrefLanguages", E::Ptr, 0),
    (0x17e0, "MergedPrefLanguages", E::Ptr, 0),
    (0x17e8, "MuiImpersonation", E::Dword, 0),
    (0x17ec, "CrossTebFlags", E::Ushort, 0),
    (0x17ee, "SameTebFlags", E::Ushort, 0),
    (0x17f0, "TxnScopeEnterCallback", E::Ptr, 0),
    (0x17f8, "TxnScopeExitCallback", E::Ptr, 0),
    (0x1800, "TxnScopeContext", E::Ptr, 0),
    (0x1808, "LockCount", E::Dword, 0),
    (0x1810, "ResourceRetValue", E::Ptr, 0),
];

/// The TEB's data as `LayDownFlat.addEntry` creates it (java:162-179) in the block at `teb`, in a
/// program with pointers of `ptr` bytes: address, size, name and data-type of each field.
fn teb_fields(teb: u64, ptr: u64) -> impl Iterator<Item = (u64, u64, &'static str, String)> {
    let fields = if ptr == 8 { &TEB_FIELDS64[..] } else { &TEB_FIELDS[..] };
    fields.iter().map(move |&(off, name, elem, n)| {
        let (size, ty) = match elem {
            E::Ptr => (ptr, format!("<type name=\"\" metatype=\"ptr\" size=\"{ptr}\"><void/></type>")),
            E::Qword => {
                (8, "<type name=\"qword\" id=\"0xc0000000000000a7\" metatype=\"uint\" size=\"8\"/>".to_string())
            }
            E::Dword => {
                (4, "<type name=\"dword\" id=\"0xc00000000000007f\" metatype=\"uint\" size=\"4\"/>".to_string())
            }
            E::Ushort => {
                (2, "<type name=\"ushort\" id=\"0xc0000000000000d2\" metatype=\"uint\" size=\"2\"/>".to_string())
            }
            E::Uchar => (
                1,
                "<type name=\"uchar\" id=\"0xc0000000000000c7\" metatype=\"uint\" size=\"1\" char=\"true\"/>"
                    .to_string(),
            ),
            E::Wchar16 => (2, format!("<typeref name=\"wchar16\" id=\"0x{}\"/>", TEB_TYPES[0].0)),
            E::Guid => (16, format!("<typeref name=\"GUID\" id=\"0x{}\"/>", TEB_TYPES[1].0)),
            E::ClientId => (2 * ptr, format!("<typeref name=\"CLIENT_ID\" id=\"0x{CLIENT_ID_ID}\"/>")),
        };
        if n == 0 {
            return (teb + off, size, name, ty);
        }
        let all = size * n;
        (
            teb + off,
            all,
            name,
            format!("<type name=\"\" metatype=\"array\" size=\"{all}\" arraysize=\"{n}\">{ty}</type>"),
        )
    })
}

/// `DecompileCallback.MAX_FUNCTION_OFFCUT`
const MAX_FUNCTION_OFFCUT: u64 = 8;

/// What an `underived` record names: a part of the facts Java Ghidra has and this analysis
/// does not derive. The loader fails when a decompile reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Underived {
    /// a function's name, namespace and prototype (a C++ name the small demangler leaves, an
    /// import without the archive's prototypes)
    Function,
    /// the plate and pre comments of the listing (Function ID's and the demangler's)
    Comments,
    /// the label of a switch case (`caseD_3` in a `switchD_...` namespace)
    Label,
    /// a function's local variables (its `localdb` past the parameters), which only its own
    /// decompile reads: the DWARF import's committed locals, or a stack variable of the
    /// analysis a walk past visited code may have made (`Exporter::locals`)
    Locals,
    /// the prototype overrides at the call sites in a function's body, which only its own
    /// decompile reads (FormatStringAnalyzer)
    Overrides,
    /// the data from the record's address to this last one: its name and data-type (64-bit PE)
    Data(u64),
}

impl std::fmt::Display for Underived {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Underived::Data(last) => write!(f, "{}\t{last:x}", self.word()),
            _ => f.write_str(self.word()),
        }
    }
}

impl Underived {
    pub fn word(self) -> &'static str {
        match self {
            Underived::Function => "function",
            Underived::Comments => "comments",
            Underived::Label => "label",
            Underived::Locals => "locals",
            Underived::Overrides => "overrides",
            Underived::Data(_) => "data",
        }
    }
}

/// Function prototypes exported once from Ghidra's data-type archives
/// (`tools/ghidra/ExportArchiveProtos.java`): `proto <name> <xml>` with `@ADDR@` and `@SIZE@`
/// where the function's address and size go, and the `type` records they refer to.
#[derive(Default)]
pub struct Protos {
    by_name: HashMap<String, String>,
    types: HashMap<String, String>,
}

impl Protos {
    pub fn parse(text: &str) -> Result<Protos, String> {
        let mut lines = text.lines();
        if lines.next() != Some("ghidra-rs-protos 1") {
            return Err("not a prototype file of version 1 (tools/ghidra-protos.sh writes it)".into());
        }
        let mut p = Protos::default();
        for line in lines {
            let mut it = line.splitn(3, '\t');
            match (it.next(), it.next(), it.next()) {
                (Some("proto"), Some(name), Some(xml)) => p.by_name.insert(name.to_string(), xml.to_string()),
                (Some("type"), Some(id), Some(xml)) => p.types.insert(id.to_string(), xml.to_string()),
                _ => return Err(format!("bad prototype record: {}", line.chars().take(60).collect::<String>())),
            };
        }
        Ok(p)
    }
}

pub(crate) fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// A function as the records name it.
#[derive(Clone, Default)]
struct Func {
    name: String,
    /// a locked model (`__fastcall` of a `@name@4` symbol)
    model: Option<&'static str>,
    /// the import slot whose prototype a thunk takes
    import: Option<u64>,
    /// the function a thunk jumps to
    thunked: Option<u64>,
    underived: bool,
    /// ELF: the names of its namespaces, the outermost first
    ns: Vec<String>,
    /// a thunk with a label of the loader: the name it has without the label (`key`)
    behind: Option<String>,
}

impl Func {
    /// The name that finds its prototype: a thunk has that of the function at the end of its chain, whatever
    /// its own label is (FunctionDB.getParameters, getReturn, getCallingConventionName, getStackPurgeSize:
    /// FunctionDB.java:732, 320, 1322, 551).
    fn key(&self) -> &str {
        self.behind.as_deref().unwrap_or(&self.name)
    }

    /// The name that finds its call fixup: a thunk has that of the end of its chain too (getCallFixup,
    /// FunctionDB.java:1426), but an import has one only from the name of a thunk of it, as the installer
    /// looks at the functions in memory (CallFixupAnalyzer.java:78-90).
    // lean: another thunk of the import, without a label, would give it to this one as well. Upgrade: the
    // fixups by import slot
    fn fixup_key(&self) -> &str {
        if self.import.is_some() {
            &self.name
        } else {
            self.key()
        }
    }

    /// Take the name of a symbol through the demangler Ghidra picks by the program's format
    /// (`DemanglerAnalyzer`: GnuDemangler for ELF, MicrosoftDemangler for PE).
    /// `arch`: the pointer width of a PE, none for ELF (`ms_arch`).
    fn name_from(&mut self, raw: &str, arch: Option<u32>) {
        if let Some(arch) = arch {
            return self.named(raw, arch);
        }
        // a GNU name: Java takes the demangled name, puts it in its namespaces and gives the
        // function the signature of its mangling (DemangledFunction.applyTo); that signature
        // is not written here, so the function is not derived
        self.name = raw.to_string();
        if let Ok(Some(d)) = crate::gnudemangle::gnu_demangle(raw) {
            self.ns = demangled_ns(&d);
            if let Some(n) = d.name {
                self.name = n;
            }
            self.underived = true;
        }
    }

    /// Take the name of a symbol as Ghidra's demangler leaves it: `@name@4` is `name` with
    /// `__fastcall` locked, `_name` is `name` with `__cdecl` locked, `_name@12` and `__name`
    /// stay; a C++ name is not derived (Java has its namespace and the prototype of its
    /// mangling). In a 64-bit program a C name stays as it is (`MDObjectC.parseInternal`), but for
    /// `name@@8`: that is `name` with `__vectorcall`, which the Windows compiler spec has no
    /// prototype of, so the function is not derived.
    fn named(&mut self, raw: &str, arch: u32) {
        let sized = |s: &str| s.rsplit_once('@').is_some_and(|(_, n)| n.bytes().all(|b| b.is_ascii_digit()));
        if cpp_name(raw) {
            self.underived = true;
        } else if arch != 32 {
            self.name = raw.to_string();
            if let Some(d) = c_function(raw, arch).filter(|d| d.calling_convention.as_deref() == Some("__vectorcall")) {
                self.name = d.name.unwrap_or_else(|| raw.to_string());
                self.underived = true;
            }
        } else if let Some(n) = raw.strip_prefix('@').filter(|n| sized(n)) {
            (self.name, self.model) = (n.rsplit_once('@').map_or(n, |x| x.0).to_string(), Some("__fastcall"));
        } else if let Some(n) = raw.strip_prefix('_').filter(|n| !n.starts_with('_') && !n.contains('@')) {
            match cdecl_c_name(raw) {
                true => (self.name, self.model) = (n.to_string(), Some("__cdecl")),
                false => self.name = raw.to_string(),
            }
        } else {
            self.name = raw.to_string();
        }
    }
}

/// Whether the symbol of a PE's function is a C++ name, which `Func::named` leaves without a name.
fn cpp_name(raw: &str) -> bool {
    raw.starts_with('?') || raw.contains("::") || raw.contains('`') || raw.contains('<')
}

/// Whether `MicrosoftDemangler.demangle` at a function makes `_name` a `__cdecl` C function
/// (`MDObjectC`, `MicrosoftDemanglerUtil.processItem`). It does not where MDMang reads the name
/// as something else: `_CIpow` starts as the reserved `_C…` names do and stays as it is.
fn cdecl_c_name(raw: &str) -> bool {
    c_function(raw, 32).is_some_and(|d| d.calling_convention.as_deref() == Some("__cdecl"))
}

/// What the Microsoft demangler makes of the symbol of a function, where it takes it for one.
fn c_function(raw: &str, arch: u32) -> Option<crate::mdmang::GhidraDemangled> {
    let ctx = crate::mdmang::Context { arch, is_function: true };
    let d = crate::mdmang::microsoft_demangle(raw, ctx).ok()??;
    (d.kind == crate::mdmang::Kind::Function).then_some(d)
}

/// The architecture the Microsoft demangler is asked with, none for ELF (the GNU demangler's names).
fn ms_arch(img: &Image) -> Option<u32> {
    (!img.is_elf()).then(|| 8 * img.ptr_size())
}

/// The namespaces Java's demangler puts a symbol in, the outermost first
/// (DemangledObject.createNamespace and getNamespaceList, DemangledObject.java:600-660).
fn demangled_ns(d: &crate::gnuparse::GnuDemangled) -> Vec<String> {
    d.namespace.iter().rev().map(|n| ensure_name_length(&n.name)).collect()
}

/// `DemangledObject.ensureNameLength` (DemangledObject.java:683-699): a name of more than
/// `SymbolUtilities.MAX_SYMBOL_NAME_LENGTH` (2000) UTF-16 units is its first 1000 and `...`.
pub(crate) fn ensure_name_length(name: &str) -> String {
    let units: Vec<u16> = name.encode_utf16().collect();
    match units.len() <= 2000 {
        true => name.to_string(),
        false => format!("{}...", String::from_utf16_lossy(&units[..1000])),
    }
}

/// The type records of the RTTI analyzer's structures, by name, id and record: the ones Java makes
/// with `MSDataTypeUtils` and the `getDataType` of each model, in a program with 4-byte pointers.
/// The ids are this file's own, clear of the archives'.
const RTTI_TYPES: [(&str, &str, &str); 9] = [
    (
        "TypeDescriptor",
        "de00000000000010",
        "<type name=\"TypeDescriptor\" id=\"0xde00000000000010\" metatype=\"struct\" size=\"8\" alignment=\"4\">\
         <field name=\"pVFTable\" offset=\"0\"><type name=\"\" metatype=\"ptr\" size=\"4\"><void/></type></field>\
         <field name=\"spare\" offset=\"4\"><type name=\"\" metatype=\"ptr\" size=\"4\"><void/></type></field></type>",
    ),
    (
        "_s__RTTICompleteObjectLocator",
        "de00000000000011",
        "<type name=\"_s__RTTICompleteObjectLocator\" id=\"0xde00000000000011\" metatype=\"struct\" size=\"20\" \
         alignment=\"4\"><field name=\"signature\" offset=\"0\">DWORD</field><field name=\"offset\" offset=\"4\">DWORD\
         </field><field name=\"cdOffset\" offset=\"8\">DWORD</field><field name=\"pTypeDescriptor\" offset=\"12\">\
         <type name=\"\" metatype=\"ptr\" size=\"4\"><typeref name=\"TypeDescriptor\" id=\"0xde00000000000010\"/></type>\
         </field><field name=\"pClassDescriptor\" offset=\"16\"><type name=\"\" metatype=\"ptr\" size=\"4\">\
         <typeref name=\"RTTIClassHierarchyDescriptor\" id=\"0xde00000000000015\"/></type></field></type>",
    ),
    (
        "_s__RTTIClassHierarchyDescriptor",
        "de00000000000012",
        "<type name=\"_s__RTTIClassHierarchyDescriptor\" id=\"0xde00000000000012\" metatype=\"struct\" size=\"16\" \
         alignment=\"4\"><field name=\"signature\" offset=\"0\">DWORD</field><field name=\"attributes\" offset=\"4\">DWORD\
         </field><field name=\"numBaseClasses\" offset=\"8\">DWORD</field><field name=\"pBaseClassArray\" offset=\"12\">\
         <type name=\"\" metatype=\"ptr\" size=\"4\"><type name=\"\" metatype=\"ptr\" size=\"4\">\
         <typeref name=\"RTTIBaseClassDescriptor\" id=\"0xde00000000000016\"/></type></type></field></type>",
    ),
    (
        "_s__RTTIBaseClassDescriptor",
        "de00000000000013",
        "<type name=\"_s__RTTIBaseClassDescriptor\" id=\"0xde00000000000013\" metatype=\"struct\" size=\"28\" \
         alignment=\"4\"><field name=\"pTypeDescriptor\" offset=\"0\"><type name=\"\" metatype=\"ptr\" size=\"4\">\
         <typeref name=\"TypeDescriptor\" id=\"0xde00000000000010\"/></type></field><field name=\"numContainedBases\" \
         offset=\"4\">DWORD</field><field name=\"where\" offset=\"8\"><typeref name=\"PMD\" id=\"0xde00000000000017\"/>\
         </field><field name=\"attributes\" offset=\"20\">DWORD</field><field name=\"pClassHierarchyDescriptor\" \
         offset=\"24\"><type name=\"\" metatype=\"ptr\" size=\"4\"><typeref name=\"RTTIClassHierarchyDescriptor\" \
         id=\"0xde00000000000015\"/></type></field></type>",
    ),
    (
        "RTTICompleteObjectLocator",
        "de00000000000014",
        "<def name=\"RTTICompleteObjectLocator\" id=\"0xde00000000000014\">\
         <typeref name=\"_s__RTTICompleteObjectLocator\" id=\"0xde00000000000011\"/></def>",
    ),
    (
        "RTTIClassHierarchyDescriptor",
        "de00000000000015",
        "<def name=\"RTTIClassHierarchyDescriptor\" id=\"0xde00000000000015\">\
         <typeref name=\"_s__RTTIClassHierarchyDescriptor\" id=\"0xde00000000000012\"/></def>",
    ),
    (
        "RTTIBaseClassDescriptor",
        "de00000000000016",
        "<def name=\"RTTIBaseClassDescriptor\" id=\"0xde00000000000016\">\
         <typeref name=\"_s__RTTIBaseClassDescriptor\" id=\"0xde00000000000013\"/></def>",
    ),
    (
        "PMD",
        "de00000000000017",
        "<type name=\"PMD\" id=\"0xde00000000000017\" metatype=\"struct\" size=\"12\" alignment=\"4\">\
         <field name=\"mdisp\" offset=\"0\"><typeref name=\"ptrdiff_t\" id=\"0xde00000000000018\"/></field>\
         <field name=\"pdisp\" offset=\"4\"><typeref name=\"ptrdiff_t\" id=\"0xde00000000000018\"/></field>\
         <field name=\"vdisp\" offset=\"8\"><typeref name=\"ptrdiff_t\" id=\"0xde00000000000018\"/></field></type>",
    ),
    (
        "ptrdiff_t",
        "de00000000000018",
        "<def name=\"ptrdiff_t\" id=\"0xde00000000000018\">\
         <type name=\"int\" id=\"0xc000000000000099\" metatype=\"int\" size=\"4\"/></def>",
    ),
];

/// `RTTI_TYPES` in a program with 8-byte pointers, where the structures of `RTTIDataType` refer to each other by
/// image-base offsets (`ImageBaseOffset32DataType`, `IBO32DataType`). `ImageBaseOffset32` is a built-in, with
/// Java's id.
const RTTI_TYPES64: [(&str, &str, &str); 11] = [
    (
        "TypeDescriptor",
        "de00000000000010",
        "<type name=\"TypeDescriptor\" id=\"0xde00000000000010\" metatype=\"struct\" size=\"16\" alignment=\"8\">\
         <field name=\"pVFTable\" offset=\"0\"><type name=\"\" metatype=\"ptr\" size=\"8\"><void/></type></field>\
         <field name=\"spare\" offset=\"8\"><type name=\"\" metatype=\"ptr\" size=\"8\"><void/></type></field></type>",
    ),
    (
        "_s__RTTICompleteObjectLocator",
        "de00000000000011",
        "<type name=\"_s__RTTICompleteObjectLocator\" id=\"0xde00000000000011\" metatype=\"struct\" size=\"20\" \
         alignment=\"4\"><field name=\"signature\" offset=\"0\">DWORD</field><field name=\"offset\" offset=\"4\">DWORD\
         </field><field name=\"cdOffset\" offset=\"8\">DWORD</field><field name=\"pTypeDescriptor\" offset=\"12\">\
         <typeref name=\"ImageBaseOffset32\" id=\"0xc00000000000008c\"/></field><field name=\"pClassDescriptor\" offset=\"16\">\
         <typeref name=\"ImageBaseOffset32\" id=\"0xc00000000000008c\"/></field></type>",
    ),
    (
        "_s__RTTIClassHierarchyDescriptor",
        "de00000000000012",
        "<type name=\"_s__RTTIClassHierarchyDescriptor\" id=\"0xde00000000000012\" metatype=\"struct\" size=\"16\" \
         alignment=\"4\"><field name=\"signature\" offset=\"0\">DWORD</field><field name=\"attributes\" offset=\"4\">DWORD\
         </field><field name=\"numBaseClasses\" offset=\"8\">DWORD</field><field name=\"pBaseClassArray\" offset=\"12\">\
         <typeref name=\"RTTIBaseClassDescriptor *32 __((image-base-relative)) *32 __((image-base-relative))\" \
         id=\"0xde0000000000001a\"/></field></type>",
    ),
    (
        "_s__RTTIBaseClassDescriptor",
        "de00000000000013",
        "<type name=\"_s__RTTIBaseClassDescriptor\" id=\"0xde00000000000013\" metatype=\"struct\" size=\"28\" \
         alignment=\"4\"><field name=\"pTypeDescriptor\" offset=\"0\">\
         <typeref name=\"ImageBaseOffset32\" id=\"0xc00000000000008c\"/></field><field name=\"numContainedBases\" \
         offset=\"4\">DWORD</field><field name=\"where\" offset=\"8\"><typeref name=\"PMD\" id=\"0xde00000000000017\"/>\
         </field><field name=\"attributes\" offset=\"20\">DWORD</field><field name=\"pClassHierarchyDescriptor\" \
         offset=\"24\"><typeref name=\"ImageBaseOffset32\" id=\"0xc00000000000008c\"/></field></type>",
    ),
    RTTI_TYPES[4],
    RTTI_TYPES[5],
    RTTI_TYPES[6],
    (
        "PMD",
        "de00000000000017",
        "<type name=\"PMD\" id=\"0xde00000000000017\" metatype=\"struct\" size=\"12\" alignment=\"4\">\
         <field name=\"mdisp\" offset=\"0\"><type name=\"int\" id=\"0xc000000000000099\" metatype=\"int\" size=\"4\"/>\
         </field><field name=\"pdisp\" offset=\"4\"><type name=\"int\" id=\"0xc000000000000099\" metatype=\"int\" \
         size=\"4\"/></field><field name=\"vdisp\" offset=\"8\"><type name=\"int\" id=\"0xc000000000000099\" \
         metatype=\"int\" size=\"4\"/></field></type>",
    ),
    (
        "ImageBaseOffset32",
        "c00000000000008c",
        "<def name=\"ImageBaseOffset32\" id=\"0xc00000000000008c\">\
         <typeref name=\"undefined4\" id=\"0xc0000000000000c0\"/></def>",
    ),
    (
        "RTTIBaseClassDescriptor *32 __((image-base-relative))",
        "de00000000000019",
        "<def name=\"RTTIBaseClassDescriptor *32 __((image-base-relative))\" id=\"0xde00000000000019\">\
         <typeref name=\"undefined4\" id=\"0xc0000000000000c0\"/></def>",
    ),
    (
        "RTTIBaseClassDescriptor *32 __((image-base-relative)) *32 __((image-base-relative))",
        "de0000000000001a",
        "<def name=\"RTTIBaseClassDescriptor *32 __((image-base-relative)) *32 __((image-base-relative))\" \
         id=\"0xde0000000000001a\"><typeref name=\"undefined4\" id=\"0xc0000000000000c0\"/></def>",
    ),
];

/// The records of the RTTI analyzer's structures in a program whose pointers have `ptr` bytes.
fn rtti_types(ptr: u64) -> &'static [(&'static str, &'static str, &'static str)] {
    if ptr == 8 {
        &RTTI_TYPES64
    } else {
        &RTTI_TYPES
    }
}

/// `DWORD` of both
const DWORD: &str = "<type name=\"dword\" id=\"0xc00000000000007f\" metatype=\"uint\" size=\"4\"/>";

/// `char` as the name behind a type descriptor has it: the type itself, in Java's records
const CHAR: &str = "<type name=\"char\" id=\"0xc00000000000007b\" metatype=\"int\" size=\"1\" char=\"true\"/>";

/// `<typeref>` of one of `rtti_types`.
fn rtti_typeref(name: &str, ptr: u64) -> String {
    let id = rtti_types(ptr).iter().find(|t| t.0 == name).map_or("0", |t| t.1);
    format!("<typeref name=\"{name}\" id=\"0x{id}\"/>")
}

/// A record of the RTTI analyzer's data: its symbol, its size, its data-type, the namespace of the
/// class (empty: the global one) and, of a string, the characters it has.
struct RttiData {
    name: String,
    size: u64,
    ty: String,
    ns: Vec<String>,
    string: Option<usize>,
    /// the analyzer made no symbol there: `name` is the label of the data-type
    dynamic: bool,
}

/// The data the RTTI analyzer lays down (`Analysis::rtti`), with its symbols in the namespaces of the
/// classes. The name behind a type descriptor and the zero behind a vftable have no symbol of their
/// own: they get the label of their data-type (`s_<text>_<address>`, `PTR_<address>`), as Java's
/// dynamic symbols. `Err`: a class whose name is not derived (`mdmang::microsoft_demangle_type`), and
/// data without a symbol.
fn rtti_data(img: &Image, an: &Analysis, pointer: &str) -> BTreeMap<u64, Result<RttiData, ()>> {
    use crate::analysis::rtti::Kind;
    let ptr = u64::from(img.ptr_size());
    let array = |of: &str, n: u32, size: u64| {
        format!("<type name=\"\" metatype=\"array\" size=\"{size}\" arraysize=\"{n}\">{of}</type>")
    };
    // the namespaces with a descriptor of an underived name
    let underived: HashSet<usize> =
        an.rtti.underived.iter().filter_map(|a| Some(an.rtti.labels.get(a)?.last()?.ns)).collect();
    let mut out = BTreeMap::new();
    for (&a, &kind) in &an.rtti.data {
        let size = kind.size(ptr);
        let ty = match kind {
            Kind::TypeDescriptor => rtti_typeref("TypeDescriptor", ptr),
            Kind::TypeName(n) => array(CHAR, n, size),
            Kind::CompleteObjectLocator => rtti_typeref("RTTICompleteObjectLocator", ptr),
            Kind::ClassHierarchyDescriptor => rtti_typeref("RTTIClassHierarchyDescriptor", ptr),
            Kind::BaseClassArray(n) => {
                let of = match ptr {
                    8 => rtti_typeref("RTTIBaseClassDescriptor *32 __((image-base-relative))", ptr),
                    _ => format!(
                        "<type name=\"\" metatype=\"ptr\" size=\"4\">{}</type>",
                        rtti_typeref("RTTIBaseClassDescriptor", ptr)
                    ),
                };
                array(&of, n, size)
            }
            Kind::BaseClassDescriptor => rtti_typeref("RTTIBaseClassDescriptor", ptr),
            Kind::VfTable(n) => array(pointer, n, size),
            Kind::Pointer => pointer.to_string(),
        };
        let label = an.rtti.labels.get(&a).and_then(|l| l.last());
        let mut string = None;
        let rec = match (label, kind) {
            (Some(l), _) if !underived.contains(&l.ns) => Ok((l.name.clone(), an.rtti.namespaces[l.ns].clone())),
            (None, Kind::TypeName(_)) => {
                let text = img.block_of(a).map_or(&[][..], |s| &s.data[(a - s.addr) as usize..]);
                let text = text.iter().take(size as usize).take_while(|&&b| b != 0).map(|&b| char::from(b));
                string = Some(text.clone().count());
                Ok((format!("{}_{a:08x}", string_label("s_", text)), Vec::new()))
            }
            (None, Kind::Pointer) => Ok((format!("PTR_{a:08x}"), Vec::new())),
            _ => Err(()),
        };
        out.insert(a, rec.map(|(name, ns)| RttiData { name, size, ty, ns, string, dynamic: label.is_none() }));
    }
    out
}

/// The names of the PDB on the RTTI analyzer's data: that analyzer makes its symbol the primary one, and the
/// demangler, which runs later, that of a mangled public symbol there (`DemangledVariable.applyTo`), also
/// where a global or a C symbol has the address too. Any name of the PDB stays where the analyzer makes no
/// symbol (`CreateVfTableBackgroundCmd.createTableTerminator`), and on a type descriptor one that has the
/// analyzer's name in it, in the namespace of the class (`EHDataTypeUtilities.createSymbolIfNeeded`).
// `arch`: as `ms_arch`.
// lean: not on a class whose own name is not derived, whose record has no type here. Upgrade: `rtti_data` keeps it
fn public_names(
    rtti: &mut BTreeMap<u64, Result<RttiData, ()>>,
    debug: &BTreeMap<u64, crate::pdb::applied::Data>,
    arch: u32,
) {
    for (a, rec) in rtti.iter_mut() {
        let (Ok(rec), Some(d)) = (rec, debug.get(a)) else { continue };
        let demangled = d.mangled.as_ref().and_then(|raw| {
            let (ns, name) = pdb_data_name(&PdbName::Raw(raw.clone()), None, arch);
            (name != *raw).then_some((ns, name))
        });
        let kept = || {
            let (ns, name) = pdb_data_name(&d.name, None, arch);
            let same = rec.name.ends_with("RTTI_Type_Descriptor") && ns == rec.ns && name.contains(&rec.name);
            (rec.dynamic || same).then_some((ns, name))
        };
        if let Some(name) = demangled.or_else(kept) {
            (rec.ns, rec.name) = name;
        }
    }
}

/// Whether the RTTI analyzer laid data down in these addresses: it clears what the PDB defined there
/// (`DataApplyOptions.clearDefinedData`).
// lean: by the data that is left. What a later structure took away again (`Maker::lay`) had cleared the PDB's
// type in Java too, and does not here: only where RTTI structures overlap. Upgrade: `lay` keeps its ranges
fn under_rtti(an: &Analysis, ptr: u64, (at, end): (u64, u64)) -> bool {
    an.rtti.data.range(..end).next_back().is_some_and(|(&r, kind)| r + kind.size(ptr) > at)
}

/// One address something refers to.

#[derive(Clone, Copy, Default)]
struct Target {
    /// bytes of the last read or write with a size (constant propagation's `createData`)
    size: u64,
    /// every size seen, four bits each, the last one seen lowest
    sizes: u32,
    /// a write among the first 100 references (`MappedEntry.getMutabilityOfAddress`)
    write: bool,
    refs: u64,
    /// of `refs`, the memory operands of a computed jump or call through them (`JMP [slot]`:
    /// Ghidra's INDIRECTION reference, neither a read nor a write)
    indirect: u64,
}

impl Target {
    /// A read or write of `size` bytes (1 to 8) at the address.
    fn sized(&mut self, size: u64) {
        let (mut rest, mut shift, mut seen) = (0, 0, self.sizes);
        while seen != 0 {
            if u64::from(seen & 0xf) != size {
                rest |= (seen & 0xf) << shift;
                shift += 4;
            }
            seen >>= 4;
        }
        self.sizes = rest << 4 | size as u32;
        self.size = size;
    }

    /// The sizes seen, the last one first.
    fn seen(self) -> impl Iterator<Item = u64> + Clone {
        (0..8).map(move |i| u64::from(self.sizes >> (4 * i) & 0xf)).take_while(|&s| s != 0)
    }
}

/// Data the Reference analyzer defines at a reference target.
#[derive(Clone)]
enum Def {
    /// a pointer and its value
    Ptr(u64),
    /// a string: its bytes with the terminator, UTF-16 or not, and `s_<text>` for its name
    Str { len: u64, wide: bool, label: String },
}

impl Def {
    /// its bytes: a pointer is `ptr` bytes (4, or 8 on x86-64)
    fn len(&self, ptr: u64) -> u64 {
        match self {
            Def::Ptr(_) => ptr,
            Def::Str { len, .. } => *len,
        }
    }
}

/// `StringDataInstance.makeStringLabel`: the displayable characters, a run of others as one
/// `_`, up to the 32 characters of the default label length.
fn string_label(prefix: &str, text: impl Iterator<Item = char>) -> String {
    let (mut label, mut gap) = (String::new(), false);
    for c in text {
        if label.len() >= 32 {
            break;
        }
        if ('!'..='~').contains(&c) {
            if std::mem::take(&mut gap) && !label.is_empty() {
                label.push('_');
            }
            label.push(c);
        } else {
            gap = true;
        }
    }
    format!("{prefix}{label}")
}

struct Exporter<'a> {
    img: &'a Image,
    an: &'a Analysis,
    sl: &'a Sleigh,
    protos: &'a Protos,
    funcs: BTreeMap<u64, Func>,
    /// body ranges of every function: first -> (last, entry)
    ranges: BTreeMap<u64, (u64, u64)>,
    /// the `<callfixup>` of the compiler spec by target name
    fixups: HashMap<String, String>,
    underived: BTreeSet<(u64, Underived)>,
    /// ids of the `type` records the written records refer to
    types: BTreeSet<String>,
    core: HashMap<String, String>,
    /// the size of a pointer: 4, or 8 on x86-64
    ptr: u64,
    /// the TEB block (`teb_block`)
    teb: Option<(u64, u64)>,
    /// ELF: the `type` records of the DWARF import (`Inputs::dwarf_types`)
    dwarf_types: &'a HashMap<String, Result<String, String>>,
    /// the ids of those records that are not written or refer to one, directly or not
    /// (`bad_types`)
    dwarf_bad: HashMap<String, String>,
    /// the ids of the namespaces the written records are in, by path (the global one is 0)
    ns_ids: HashMap<Vec<String>, u64>,
    /// of `ns_ids`, the ones a record is in: Java writes an `ns` record for these
    ns_used: BTreeSet<u64>,
}

/// `name="..." ... id="0x..."` of every type in the core types.
fn core_ids(core: &str) -> HashMap<String, String> {
    let mut m = HashMap::from([("undefined".to_string(), format!("0x{}", UNDEFINED.0))]);
    for t in core.split("<type ").skip(1) {
        let attr = |a: &str| t.split(&format!("{a}=\"")).nth(1).and_then(|x| x.split('"').next());
        if let (Some(n), Some(id)) = (attr("name"), attr("id")) {
            m.insert(n.to_string(), id.to_string());
        }
    }
    m
}

/// Name -> id of the core types of x86:LE:64 with the gcc compiler spec, for
/// `crate::dwarf::pcode::facts`.
pub fn core_ids64() -> HashMap<String, String> {
    core_ids(CORE_TYPES64)
}

/// What Java's Call Convention ID analyzer (DecompilerCallConventionAnalyzer,
/// DecompilerParallelConventionAnalysisCmd) does to the prototype of a function in the global
/// namespace that an archive definition with a parameter of a defined type was applied to: the
/// model the decompiler reports, locked. x86-64-gcc.cspec has one model the decompiler can
/// report for a function sent as `unknown`, its default.
// ponytail: this takes Java's decompile of the function to complete, as all 2,602 such
// functions of Hatred did. Where it fails or runs over the analyzer's 60 s, Java keeps
// `unknown` and this record differs silently; running the decompiler here is the upgrade.
const CCID: (&str, &str) = (
    "</localdb><prototype extrapop=\"8\" model=\"unknown\"",
    "</localdb><prototype extrapop=\"8\" model=\"__stdcall\" modellock=\"true\"",
);

/// DecompilerCallConventionAnalyzer.hasDefinedParameterTypes on a prototype of the archive: a
/// parameter whose type is not `undefined` or `undefined<n>`.
fn has_defined_param(xml: &str) -> bool {
    xml.split("<mapsym><symbol ")
        .skip(1)
        .filter_map(|s| s.split_once("</symbol>"))
        .filter(|(s, _)| s.contains(" cat=\"0\""))
        .any(|(s, _)| !s.split_once('>').is_some_and(|(_, ty)| ty.starts_with("<typeref name=\"undefined")))
}

/// The call fixups of a compiler spec: target name -> fixup name.
pub fn callfixups(cspec: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for block in cspec.split("<callfixup name=\"").skip(1) {
        let Some((name, rest)) = block.split_once('"') else { continue };
        let rest = rest.split("</callfixup>").next().unwrap_or("");
        for t in rest.split("<target name=\"").skip(1) {
            if let Some(target) = t.split('"').next() {
                m.insert(target.to_string(), name.to_string());
            }
        }
    }
    m
}

/// The call fixup of a function named `name` (CallFixupAnalyzer.getCallFixupNameForFunction):
/// the name without a `libID_conflict_` prefix, else with `_` or `__` before it.
fn fixup_of<'a>(fixups: &'a HashMap<String, String>, name: &str) -> Option<&'a String> {
    let name = if name.starts_with("libID_conflict_") { name.replace("libID_conflict_", "") } else { name.to_string() };
    fixups.get(&name).or_else(|| fixups.get(&format!("_{name}"))).or_else(|| fixups.get(&format!("__{name}")))
}

/// The p-code of the call fixup of each function that has one, by entry, for the facts' walks
/// (`Analysis::swap_call_fixups`), and whether it was installed before Constant Propagation: the
/// Call-Fixup Installer (`AnalysisPriority.DISASSEMBLY.after()`) runs as a function gets its name,
/// and a name of Function ID's comes after Constant Propagation (mercs2's `__chkstk`).
pub fn call_fixups(
    img: &Image,
    an: &Analysis,
    sl: &Sleigh,
    inputs: &Inputs,
) -> Result<crate::analysis::Fixups, String> {
    let pcode = crate::decomp::callfixup_pcode(sl, inputs.cspec).map_err(|e| e.0)?;
    let names = callfixups(inputs.cspec);
    let none = Protos::default();
    let funcs = name_functions(img, an, inputs.fid, inputs.protos.unwrap_or(&none));
    let early = name_functions(img, an, &BTreeMap::new(), inputs.protos.unwrap_or(&none));
    let fixup = |func: &Func| pcode.get(fixup_of(&names, func.fixup_key())?);
    Ok(funcs
        .iter()
        .filter_map(|(&f, func)| Some((f, (early.get(&f).and_then(fixup).is_some(), fixup(func)?.clone()))))
        .collect())
}

/// The call fixups the Call-Fixup Installer (301) has set where Constant Propagation (596) runs:
/// those of the functions that names of the loader and thunks give one, before Function ID (799).
/// `names`: target -> fixup, `pcode`: fixup -> its p-code.
pub(crate) fn early_fixups(
    img: &Image,
    an: &Analysis,
    names: &HashMap<String, String>,
    pcode: &HashMap<String, Vec<crate::sleigh::PcodeOp>>,
) -> crate::analysis::Fixups {
    name_functions(img, an, &BTreeMap::new(), &Protos::default())
        .iter()
        .filter_map(|(&f, func)| Some((f, (true, pcode.get(fixup_of(names, func.fixup_key())?)?.clone()))))
        .collect()
}

impl Exporter<'_> {
    fn writable(&self, a: u64) -> bool {
        self.teb.is_some_and(|(at, size)| (at..at + size).contains(&a))
            || self.img.block_of(a).is_some_and(|s| !s.readonly && s.name != "Headers")
    }

    /// The body range holding `a`: (first, last, entry).
    fn range_at(&self, a: u64) -> Option<(u64, u64, u64)> {
        let (&first, &(last, entry)) = self.ranges.range(..=a).next_back()?;
        (a <= last).then_some((first, last, entry))
    }

    /// The instruction holding `a` and whether `a` is its first byte.
    fn insn_at(&self, a: u64) -> Option<(u64, bool)> {
        let (&start, i) = self.an.insns.range(..=a).next_back()?;
        (a < start + i.len as u64).then_some((start, a == start))
    }

    fn typeref(&self, name: &str) -> String {
        format!("<typeref name=\"{name}\" id=\"{}\"/>", self.core.get(name).map_or("0x0", |s| s.as_str()))
    }

    /// The function's symbol size: its first range from the entry on, at most 8 bytes.
    fn func_size(&self, f: u64) -> u64 {
        self.range_at(f).map_or(1, |(_, last, _)| (last - f + 1).clamp(1, MAX_FUNCTION_OFFCUT))
    }

    /// The `func` record of a function with the signature its PDB gives (`gdt::protos::Program`):
    /// its own name, namespace, place and stack variables in it.
    fn pdb_function_xml(&mut self, text: &str, f: &Func, addr: u64, size: u64, noreturn: bool, locals: &str) -> String {
        let (name, ns) = (esc(&f.name), self.ns_id(&f.ns));
        let mut xml = text
            .replacen("<doc id=\"0x0\">", &format!("<doc id=\"0x{ns:x}\">"), 1)
            .replacen("<parent id=\"0x0\"/>", &format!("<parent id=\"0x{ns:x}\"/>"), 1)
            .replacen(" name=\"f\" size=\"@SIZE@\"", &format!(" name=\"{name}\" size=\"@SIZE@\""), 1)
            .replacen("<scope name=\"f\">", &format!("<scope name=\"{name}\">"), 1);
        if !locals.is_empty() {
            xml = match xml.contains("<symbollist/>") {
                true => xml.replacen("<symbollist/>", &format!("<symbollist>{locals}</symbollist>"), 1),
                false => xml.replacen("</symbollist>", &format!("{locals}</symbollist>"), 1),
            };
        }
        if noreturn {
            xml = xml.replacen("size=\"@SIZE@\">", "size=\"@SIZE@\" noreturn=\"true\">", 1);
            if let Some(end) = xml.find("<prototype").and_then(|p| Some(p + xml[p..].find('>')?)) {
                xml.insert_str(end, " noreturn=\"true\"");
            }
        }
        if let Some(i) = fixup_of(&self.fixups, f.fixup_key()) {
            xml = xml.replacen("</prototype></function>", &format!("<inject>{i}</inject></prototype></function>"), 1);
        }
        xml.replace("@PC@", &format!("0x{:x}", addr.wrapping_sub(1)))
            .replace("@ADDR@", &format!("0x{addr:x}"))
            .replace("@SIZE@", &size.to_string())
    }

    /// `<doc>` of a function at `addr` (its entry, or the import slot it hangs on).
    #[allow(clippy::too_many_arguments)]
    fn function_xml(
        &mut self,
        f: &Func,
        addr: u64,
        size: u64,
        purge: Option<u32>,
        noreturn: bool,
        locals: &str,
        archived: Option<(&str, bool)>,
        dwarf: Option<(&crate::dwarf::pcode::Proto, &str)>,
    ) -> String {
        // PE: the prototype of an import by its name; ELF: of the definition Apply Data
        // Archives applied (`archived`)
        let proto = match archived {
            Some((n, _)) => self.protos.by_name.get(n),
            None => self.protos.by_name.get(f.key()).filter(|_| f.import.is_some() && !self.img.is_elf()),
        };
        if let Some(xml) = proto {
            let mut xml = xml.clone();
            // the function keeps its name (FunctionRenameOption.RENAME_IF_DEFAULT), a thunk its label
            let (from, to) = (esc(archived.map_or(f.key(), |a| a.0)), esc(&f.name));
            xml = xml
                .replacen(&format!(" name=\"{from}\" size=\"@SIZE@\""), &format!(" name=\"{to}\" size=\"@SIZE@\""), 1)
                .replacen(&format!("<scope name=\"{from}\">"), &format!("<scope name=\"{to}\">"), 1);
            if let Some((_, ccid)) = archived {
                // and its stack variables
                if !locals.is_empty() {
                    xml = match xml.contains("<symbollist/>") {
                        true => xml.replacen("<symbollist/>", &format!("<symbollist>{locals}</symbollist>"), 1),
                        false => xml.replacen("</symbollist>", &format!("{locals}</symbollist>"), 1),
                    };
                }
                if ccid && has_defined_param(&xml) {
                    xml = xml.replacen(CCID.0, CCID.1, 1);
                }
                xml = xml.replace("@PC@", &format!("0x{:x}", addr.wrapping_sub(1)));
            }
            if noreturn && !xml.contains(" noreturn=\"true\"") {
                // the no-return analyzers mark the function after the archive's prototype
                xml = xml.replacen("size=\"@SIZE@\">", "size=\"@SIZE@\" noreturn=\"true\">", 1);
                if let Some(end) = xml.find("<prototype").and_then(|p| Some(p + xml[p..].find('>')?)) {
                    xml.insert_str(end, " noreturn=\"true\"");
                }
            }
            let xml = xml.replace("@ADDR@", &format!("0x{addr:x}")).replace("@SIZE@", &size.to_string());
            let _ = self.note_types(&xml);
            return xml;
        }
        let name = esc(&f.name);
        let nr = if noreturn { " noreturn=\"true\"" } else { "" };
        // without a purge, the default model's extrapop: x86win.cspec's "unknown", 8 in
        // x86-64-gcc.cspec and x86-64-win.cspec (FunctionPrototype; the callee purge analyzer does
        // not run on x86-64: X86FunctionPurgeAnalyzer.canAnalyze, java:49-54)
        let extrapop = match purge {
            _ if self.ptr == 8 => "8".to_string(),
            Some(p) => (u64::from(p) + self.ptr).to_string(),
            None => "unknown".to_string(),
        };
        let (mut model, mut lock) = f.model.map_or(("unknown", ""), |m| (m, " modellock=\"true\""));
        let mut extrapop = extrapop;
        // ELF: the entry function has `processEntry` (ElfProgramBuilder.processEntryPoints),
        // extrapop 0 in x86-64-gcc.cspec
        if self.img.elf_process_entry == Some(addr) && f.thunked.is_none() && f.import.is_none() {
            (model, lock, extrapop) = ("processEntry", " modellock=\"true\"", "0".to_string());
        }
        // ELF: the prototype of the DWARF import (DWARFFunction.updateFunctionSignature): its
        // model locked, every parameter a locked symbol of the function (HighFunction's
        // `cat="0"` symbols; one in a register holds from the byte before the entry), the
        // return value locked with its storage
        let (mut params, mut proto) = (String::new(), format!("model=\"{model}\"{lock}{nr}><returnsym><addr/><void/>"));
        if let Some((p, model)) = dwarf {
            let lock = if model == "unknown" { "" } else { " modellock=\"true\"" };
            for (k, x) in p.params.iter().enumerate() {
                let range = match x.register {
                    true => format!(
                        "<rangelist><range space=\"ram\" first=\"0x{0:x}\" last=\"0x{0:x}\"/></rangelist>",
                        addr - 1
                    ),
                    false => "<rangelist/>".to_string(),
                };
                let _ = write!(
                    params,
                    "<mapsym><symbol name=\"{}\" typelock=\"true\" namelock=\"true\" merge=\"false\"{} cat=\"0\" \
                     index=\"0x{k:x}\">{}</symbol>{}{range}</mapsym>",
                    esc(&x.name),
                    x.flag,
                    x.ty,
                    x.addr
                );
            }
            let dots = if p.varargs { " dotdotdot=\"true\"" } else { "" };
            let void = if p.params.is_empty() { " voidlock=\"true\"" } else { "" };
            proto =
                format!("model=\"{model}\"{lock}{dots}{void}{nr}><returnsym typelock=\"true\">{}{}", p.ret.0, p.ret.1);
        }
        let symbols = match params.is_empty() && locals.is_empty() {
            true => "<symbollist/>".into(),
            false => format!("<symbollist>{params}{locals}</symbollist>"),
        };
        let ns = self.ns_id(&f.ns);
        let inject = fixup_of(&self.fixups, f.fixup_key()).map(|i| format!("<inject>{i}</inject>")).unwrap_or_default();
        format!(
            "<doc id=\"0x{ns:x}\"><mapsym><function id=\"0x0\" name=\"{name}\" size=\"{size}\"{nr}>\
             <addr space=\"ram\" offset=\"0x{addr:x}\"/><localdb lock=\"false\" main=\"stack\">\
             <scope name=\"{name}\"><parent id=\"0x{ns:x}\"/><rangelist/>{symbols}</scope></localdb>\
             <prototype extrapop=\"{extrapop}\" {proto}</returnsym>\
             {inject}</prototype></function><addr space=\"ram\" offset=\"0x{addr:x}\" size=\"{size}\"/>\
             <rangelist/></mapsym></doc>"
        )
    }

    /// Keep the `type` records `xml` refers to, and those they refer to. `Err`: one of them is
    /// a data type of the DWARF import that is not ported, with why that one is not.
    fn note_types(&mut self, xml: &str) -> Result<(), String> {
        let mut ok = Ok(());
        let mut todo: Vec<String> = Vec::new();
        let scan = |x: &str, todo: &mut Vec<String>| {
            for t in x.split("<typeref ").skip(1) {
                if let Some(id) = t.split(" id=\"0x").nth(1).and_then(|r| r.split('"').next()) {
                    todo.push(id.to_string());
                }
            }
        };
        scan(xml, &mut todo);
        while let Some(id) = todo.pop() {
            // a record noted before is not scanned again: whether what it refers to is written
            // is known of every record at once
            if let Some(why) = self.dwarf_bad.get(&id) {
                ok = Err(why.clone());
            }
            match (self.protos.types.get(&id), self.dwarf_types.get(&id)) {
                (Some(rec), _) | (None, Some(Ok(rec))) => {
                    if self.types.insert(id) {
                        scan(rec, &mut todo);
                    }
                }
                (None, Some(Err(why))) => ok = Err(why.clone()),
                (None, None) => {}
            }
        }
        ok
    }

    /// The id of the namespace `path` names (0: the global one), kept for its `ns` record.
    fn ns_id(&mut self, path: &[String]) -> u64 {
        for n in 1..=path.len() {
            let next = self.ns_ids.len() as u64 + 1;
            self.ns_ids.entry(path[..n].to_vec()).or_insert(next);
        }
        let id = self.ns_ids.get(path).copied().unwrap_or(0);
        if id != 0 {
            self.ns_used.insert(id);
        }
        id
    }

    /// `<doc>` of a data symbol.
    fn symbol_xml(&self, name: &str, addr: u64, size: u64, ty: &str) -> String {
        let ro = if self.writable(addr) { "" } else { " readonly=\"true\"" };
        format!(
            "<doc id=\"0x0\"><mapsym><symbol id=\"0x0\" name=\"{}\" typelock=\"true\" namelock=\"true\"{ro} \
             merge=\"false\" cat=\"-1\">{ty}</symbol><addr space=\"ram\" offset=\"0x{addr:x}\" size=\"{size}\"/>\
             <rangelist/></mapsym></doc>",
            esc(name)
        )
    }

    /// The constant addresses an instruction reads or writes, with the size of each access:
    /// what `SymbolicPropogator` hands `evaluateReference` for a LOAD or STORE.
    fn accesses(&self, p: &mut Parse, a: u64) -> Vec<(u64, u64, bool)> {
        let mut out = Vec::new();
        let Some(sec) = self.img.block_of(a) else { return out };
        if self.sl.decode(p, a, &sec.data[(a - sec.addr) as usize..]).is_err() {
            return out;
        }
        let Ok(ops) = self.sl.pcode(p) else { return out };
        let (code, uniq) = (self.sl.code_space(), self.sl.uniq_space());
        let mut consts: HashMap<u64, u64> = HashMap::new();
        // an address of a 32-bit program, or of a 64-bit one
        let wide = self.img.ptr_size() == 8;
        let cut = |v: u64| if wide { v } else { v & 0xffff_ffff };
        for op in &ops {
            let cv = |v: &crate::sleigh::Varnode, consts: &HashMap<u64, u64>| match v.space {
                0 => Some(v.offset),
                s if s == uniq => consts.get(&v.offset).copied(),
                _ => None,
            };
            // a COPY, INT_ZEXT or INT_SEXT from memory are the direct accesses the propagator
            // sizes (those cases of `SymbolicPropogator.applyPcode` make the reference with the
            // input varnode); a direct write only counts as a write
            if let Some(v) = op.ins.first().filter(|v| matches!(op.opc, 1 | 17 | 18) && v.space == code) {
                out.push((cut(v.offset), v.size.into(), false));
            }
            if let Some(o) = op.out.as_ref().filter(|o| o.space == code) {
                out.push((cut(o.offset), 0, true));
            }
            match (op.opc, op.out.as_ref()) {
                (1, Some(o)) if o.space == uniq => {
                    if let Some(c) = cv(&op.ins[0], &consts) {
                        consts.insert(o.offset, c);
                    }
                }
                (19, Some(o)) if o.space == uniq => {
                    if let (Some(x), Some(y)) = (cv(&op.ins[0], &consts), cv(&op.ins[1], &consts)) {
                        let sum = x.wrapping_add(y);
                        consts.insert(o.offset, if o.size == 8 { cut(sum) } else { sum & 0xffff_ffff });
                    }
                }
                (2, Some(o)) => out.extend(cv(&op.ins[1], &consts).map(|c| (cut(c), o.size.into(), false))),
                (3, None) => out.extend(cv(&op.ins[1], &consts).map(|c| (cut(c), op.ins[2].size.into(), true))),
                _ => {}
            }
        }
        out
    }

    /// Ghidra's Reference analyzer (`OperandReferenceAnalyzer`) over the reference targets
    /// that are not code: a string of 5 or more ASCII characters with its terminator
    /// (`checkForAscii`), a UTF-16 string of more than 3 (`checkForUnicode`), or a pointer
    /// (`checkForPointer`), whose target is looked at in turn. A reference into the bytes a
    /// string or pointer would take stops it. The slots of the address tables are pointers
    /// already. Pointer targets join `targets`.
    // ponytail: Ghidra looks at the references there are when a target comes up, and asks
    // its pseudo-disassembler whether a string in an executable block is code; here every
    // reference of the instructions counts from the start and no string is made in an
    // executable block
    fn reference_data(&self, targets: &mut BTreeMap<u64, Target>, code_refs: &BTreeSet<u64>) -> BTreeMap<u64, Def> {
        let (img, an) = (self.img, self.an);
        let mut defs: BTreeMap<u64, Def> = an.table_slots.iter().map(|(&s, &p)| (s, Def::Ptr(p))).collect();
        let mut refs: BTreeSet<u64> = targets.keys().chain(code_refs).copied().collect();
        let mut queue: std::collections::VecDeque<u64> = targets.keys().copied().collect();
        let mut checked = HashSet::new();
        // the defined data holding `a`: its first address
        let holding = |defs: &BTreeMap<u64, Def>, a: u64| {
            defs.range(..=a).next_back().filter(|(&s, d)| a < s + d.len(self.ptr)).map(|(&s, _)| s)
        };
        while let Some(t) = queue.pop_front() {
            let Some(sec) = img.block_of(t) else { continue };
            if !checked.insert(t) || img.imports.contains_key(&t) || self.insn_at(t).is_some() {
                continue;
            }
            if holding(&defs, t).is_some() {
                continue;
            }
            // a computed jump or call through it and no other reference (a read, a write, an
            // immediate such as `PUSH slot`): "assume someone else will handle this correctly"
            // (`hasDataAccessReferences`). Java's guards hold here: subroutinesEnabled is on by
            // default; isUndefinedStuff needs undefined data at the target, and the only data here
            // are pointers and strings, a target inside one skipped above; doneSubTest holds a
            // target inside an instruction (skipped above, `insn_at`) or one tested before, and
            // `checked` visits a target once
            // ponytail: Java skips at the first reference it comes to, so an immediate it looks
            // at after the jump would not count there; here any other reference does
            if targets.get(&t).is_some_and(|x| x.indirect > 0 && x.indirect == x.refs) && !code_refs.contains(&t) {
                continue;
            }
            let bytes = &sec.data[(t - sec.addr) as usize..];
            let within = |refs: &BTreeSet<u64>, len: u64| refs.range(t + 1..t.saturating_add(len)).next().is_some();
            let free = |defs: &BTreeMap<u64, Def>, len: u64| {
                len as usize <= bytes.len()
                    && defs.range(t..t + len).next().is_none()
                    && an.insns.range(t..t + len).next().is_none()
            };
            if let Some(n) = ascii_len(bytes) {
                if !within(&refs, n + 1) && free(&defs, n + 1) {
                    let label = string_label("s_", bytes[..n as usize].iter().map(|&b| b as char));
                    defs.insert(t, Def::Str { len: n + 1, wide: false, label });
                }
                continue;
            }
            if let Some(n) = utf16_len(sec, t, img.lang.big_endian) {
                if !within(&refs, n.into()) {
                    if free(&defs, (2 * (n + 1)).into()) {
                        let chars =
                            bytes[..2 * n as usize].chunks(2).map(|c| c[usize::from(img.lang.big_endian)] as char);
                        defs.insert(
                            t,
                            Def::Str { len: (2 * (n + 1)).into(), wide: true, label: string_label("u_", chars) },
                        );
                    }
                    continue;
                }
            }
            // isValidRelocationAddress (OperandReferenceAnalyzer.java:956)
            if !img.may_point(t) {
                continue;
            }
            let Some(v) = img.read_ptr(t).filter(|&v| v >= 4096 && img.block_of(v).is_some()) else {
                continue;
            };
            // the code unit at the value starts there; an instruction something falls into
            // must be a function's entry, any other must not lie inside another function
            let lands = match self.insn_at(v) {
                Some((_, false)) => false,
                Some(_)
                    if an
                        .insns
                        .range(v.saturating_sub(15)..v)
                        .any(|(&s, i)| s + i.len as u64 == v && i.falls_through()) =>
                {
                    an.funcs.contains(&v)
                }
                Some(_) => self.range_at(v).is_none_or(|(_, _, entry)| entry == v),
                None => holding(&defs, v).is_none_or(|s| s == v),
            };
            if lands && !within(&refs, self.ptr) && free(&defs, self.ptr) {
                defs.insert(t, Def::Ptr(v));
                targets.entry(v).or_default().refs += 1;
                refs.insert(v);
                queue.push_back(v);
            }
        }
        defs
    }

    /// Ghidra's ASCII Strings analyzer (`StringsAnalyzer` with its defaults, `crate::strings`)
    /// over the listing the reference analysis left: a string the search finds and the model
    /// accepts becomes data where its bytes are undefined (no instruction, pointer, string or
    /// import slot; `DataUtilities.isUndefinedRange`), or where only a string of its kind lies
    /// at its end ("Create Strings Containing Existing Strings"), which it takes over. Its
    /// length takes the zero bytes up to the next multiple of 4 ("String end alignment") when
    /// they are undefined.
    // ponytail: the listing is this analysis's (Ghidra's loader and RTTI structures are not
    // derived, so a string inside one is found here and not in Java); f64 `log10` is Rust's,
    // which can differ from Java's in the last bit of a score at its threshold
    fn ascii_strings(&self, defs: &mut BTreeMap<u64, Def>, model: &crate::strings::Model) {
        let (img, an) = (self.img, self.an);
        let slots: BTreeSet<u64> = img.imports.keys().copied().collect();
        // the first instruction or defined data that overlaps `first..=last`
        let defined = |defs: &BTreeMap<u64, Def>, first: u64, last: u64| -> Option<u64> {
            let ins = an.insns.range(..=last).next_back().filter(|(&a, i)| a + i.len as u64 > first).map(|(&a, _)| a);
            let def = defs.range(..=last).next_back().filter(|(&a, d)| a + d.len(self.ptr) > first).map(|(&a, _)| a);
            let slot = slots.range(..=last).next_back().filter(|&&a| a + self.ptr > first).copied();
            ins.or(def).or(slot)
        };
        // the ranges of initialized memory: sections that follow one another without a gap
        let mut runs: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut sections: Vec<&crate::analysis::Section> = img.sections.iter().collect();
        sections.sort_by_key(|s| s.addr);
        let mut open = false;
        for s in sections {
            let init = &s.data[..s.data.len() - (s.zero_tail as usize).min(s.data.len())];
            match runs.last_mut() {
                Some((base, bytes)) if open && *base + bytes.len() as u64 == s.addr => bytes.extend(init),
                _ => runs.push((s.addr, init.to_vec())),
            }
            open = s.zero_tail == 0;
        }
        for (base, bytes) in &runs {
            let mut found = Vec::new();
            crate::strings::search(bytes, &mut |f| found.push(f));
            for f in found {
                let (start, wide) = (base + f.offset as u64, f.wide);
                let end = start + f.len as u64 - 1;
                let step = if wide { 2 } else { 1 };
                let chars: Vec<u8> = bytes[f.offset..f.offset + f.len - step].iter().step_by(step).copied().collect();
                if !model.accepts(&chars) || img.block_of(start).is_none_or(|s| end >= s.addr + s.data.len() as u64) {
                    continue;
                }
                if defined(defs, start, end).is_some() {
                    // only a string of the same kind holding the end, after the start
                    let Some((&at, Def::Str { wide: w, .. })) = defs.range(..=end).next_back() else { continue };
                    if *w != wide
                        || at <= start
                        || at + defs[&at].len(self.ptr) <= end
                        || defined(defs, start, at - 1).is_some()
                    {
                        continue;
                    }
                }
                let mut len = f.len as u64;
                let pad = (u64::from(crate::strings::END_ALIGNMENT)
                    - (end + 1) % u64::from(crate::strings::END_ALIGNMENT))
                    % u64::from(crate::strings::END_ALIGNMENT);
                let zero = |a: u64| img.block_of(a).is_some_and(|s| s.data[(a - s.addr) as usize] == 0);
                if pad > 0 && (end + 1..=end + pad).all(zero) && defined(defs, end + 1, end + pad).is_none() {
                    len += pad;
                }
                let taken: Vec<u64> = defs.range(start..start + len).map(|(&a, _)| a).collect();
                taken.iter().for_each(|a| {
                    defs.remove(a);
                });
                let label = string_label(if wide { "u_" } else { "s_" }, chars.iter().map(|&c| c as char));
                defs.insert(start, Def::Str { len, wide, label });
            }
        }
    }

    /// Ghidra's stack analysis (`NewFunctionStackAnalysisCmd` with its defaults: local
    /// variables, no parameters) as the `<mapsym>` list of the function's scope. Constant
    /// propagation walks the function with ESP at the entry as the stack's origin; a read or
    /// write through a stack address that an operand names makes a variable of the bytes the
    /// instruction's last LOAD or STORE moves, an LEA of a stack address one of no size
    /// (`undefined`), and a variable that meets others becomes one over them all
    /// (`accumulateVariable`).
    // ponytail: getStackOpIndex reads the registers of the pointer's width only (an address-size
    // prefix's 32-bit register in x86-64 code finds no operand). A call
    // whose purge is unknown ends the stack tracking of its path; the purges are the ones
    // `call_purges` gives the analysis for this walk: those X86 Function Callee Purge (500) set
    // at its turns in the queue (`Analysis::callee_purges`), which all come before the Stack
    // analyzer's turn (903). Not modelled: Java's Stack also runs on each later batch of new
    // functions, before the purge of functions made after that
    /// The stack variables of `f` as `<mapsym>`s, and whether a walk of an instruction past code
    /// already walked made a stack reference its first walk did not, or an operand indexes a stack
    /// address with a register the walk does not know (not derived then). `an` is the analysis
    /// the Stack analyzer ran on (`Inputs::analyzed`, else this one).
    fn locals(&self, p: &mut Parse, an: &Analysis, f: u64) -> (String, bool) {
        const PREFIXES: [u8; 10] = [0x66, 0x67, 0xf2, 0xf3, 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65];
        let (rs, list) = self.sl.registers();
        // x86-64: RSP and 8-byte registers (RAX 0, RCX 8, ..., RDI 0x38; R8-R15 from 0x80)
        let (x64, w) = (self.ptr == 8, self.ptr);
        let sp_name = if x64 { "RSP" } else { "ESP" };
        let sp = list.iter().find(|r| r.0 == sp_name).map_or(4 * w, |r| r.1);
        // the stack pentry's offset, where the parameters start (getBaseStackParamOffset): 4,
        // x86-64-gcc.cspec 8, x86-64-win.cspec 40 (behind the home space of the registers)
        let first_param: i32 = match (x64, self.img.is_elf()) {
            (true, false) => 40,
            (true, true) => 8,
            _ => 4,
        };
        // offset -> (bytes, of no data-type)
        type Vars = BTreeMap<i32, (u32, bool)>;
        // the stack references of each instruction at its first walk; every reference in walk
        // order, with whether a jump-table case's walk past visited code made it and its first
        // walk did not
        let (mut first, mut log) = (HashMap::<u64, Vec<(i32, u32)>>::new(), Vec::new());
        // the offset of the stack reference on each operand (instruction, operand index), as
        // Instruction.getPrimaryReference finds it; the operand objects come from a parse of its own
        let mut op_refs: HashMap<(u64, usize), i32> = HashMap::new();
        let mut fp = self.sl.new_parse();
        fp.fid = true;
        // an indexed stack operand without a reference (below)
        let mut indexed = false;
        let accumulate = |vars: &mut Vars, offset: i32, ref_size: u32| {
            // MAX_LOCAL_OFFSET, MAX_PARAM_OFFSET; from `first_param` up are parameters
            if !(-(64 * 1024)..first_param).contains(&offset) {
                return;
            }
            let size = ref_size.max(1) as i32;
            // getVariablesIntersecting: at each probe from `offset` on, the variable
            // getVariableContaining finds (the one starting last at or before it, where it
            // reaches it); the probe then moves on by that variable's length from the probe, not
            // to its end, so a variable past it is missed and the variables can overlap
            let mut hits: Vec<(i32, u32)> = Vec::new();
            let mut o = offset;
            while o < offset + size {
                match vars.range(..=o).next_back() {
                    Some((&s, &(len, _))) if s + len as i32 > o => {
                        hits.push((s, len));
                        o += len as i32;
                    }
                    _ => o += 1,
                }
            }
            match (hits.first(), hits.last()) {
                (Some(&(_, len)), _) if len == size as u32 => {} // "exact match": the length alone
                (Some(&(first, _)), Some(&(last, len))) => {
                    let (min, max) = (first.min(offset), (last + len as i32).max(offset + size));
                    hits.iter().for_each(|h| {
                        vars.remove(&h.0);
                    });
                    vars.insert(min, ((max - min) as u32, false));
                }
                _ => {
                    vars.insert(offset, (size as u32, ref_size == 0));
                }
            }
        };
        an.flow_walk(self.img, self.sl, p, f, true, &mut |a, fold| {
            let Some(sec) = self.img.block_of(a) else { return };
            let bytes = &sec.data[(a - sec.addr) as usize..];
            let op = &bytes[bytes.iter().take_while(|b| PREFIXES.contains(b)).count()..];
            // x86-64: a REX prefix, before the opcode
            let rex = op.first().copied().filter(|b| x64 && (0x40..=0x4f).contains(b));
            let op = &op[rex.is_some() as usize..];
            let reg = |r: u64| fold.stack_offset(rs, sp, w as u32, r);
            let modrm = op.get(1).map_or(0, |m| (m >> 3) & 7);
            let first_op = op.first().copied().unwrap_or(0);
            // a return is terminal: evaluateSymbolicReference makes no reference there
            if matches!(first_op, 0xc2 | 0xc3 | 0xca | 0xcb | 0xcf) {
                return;
            }
            let pop = matches!(first_op, 0x58..=0x5f | 0x07 | 0x17 | 0x1f)
                || (first_op == 0x8f && modrm == 0)
                || (first_op == 0x0f && matches!(op.get(1), Some(0xa1 | 0xa9)));
            // (operand index, offset, bytes): the operand getStackOpIndex finds for each LOAD or
            // STORE through a stack address
            let mut refs = Vec::new();
            let mut ops = Vec::new();
            if !fold.stack.is_empty() || x64 {
                ops = match self.sl.decode(&mut fp, a, bytes) {
                    Ok(_) => self.sl.fid_parts(&fp).ops,
                    Err(_) => Vec::new(),
                };
                for (&(d, _, _), held) in fold.stack.iter().zip(&fold.stack_regs) {
                    let Some(i) = stack_op_index(&ops, held, d as i32) else { continue };
                    // "Dirty Dirty nasty Hack for POP EBP problem": a POP of a register named
                    // *BP makes no reference
                    let bp = |r: u64| list.iter().any(|x| x.1 == r && x.0.contains("BP"));
                    if pop && matches!(ops[i].objs.as_slice(), [crate::sleigh::FidObj::Reg(r)] if bp(*r)) {
                        continue;
                    }
                    refs.push((i, d as i32, fold.mem_size));
                }
            }
            // LEA: the stack address its register holds afterwards (x86-64 too: checkForX86
            // compares the pointer size in bytes with 32, NewFunctionStackAnalysisCmd.java:147-152);
            // REX.R extends the register field to R8-R15, which start at 0x80 (ia.sinc:19-24)
            if op.first() == Some(&0x8d) && !bytes[..bytes.len() - op.len()].contains(&0x66) {
                let at = match rex.filter(|r| r & 4 != 0) {
                    Some(_) => 0x80 + 8 * modrm as u64,
                    None => w * modrm as u64,
                };
                if let Some(d) = reg(at) {
                    refs.push((0, d as i32, fold.mem_size));
                }
            }
            // defineFuncVariable: an operand whose primary reference is not a stack reference
            // gets none. Constant Propagation's walks put a memory reference on the memory
            // operand (one per instruction here) where one of them knew its address (Hatred's
            // 0x1d461d0 `MOVUPS XMM0,[RCX]`, RCX 0x51ce518 on the path past a CMOVNZ)
            if an.insns.get(&a).is_some_and(|i| !i.rw.is_empty()) {
                refs.clear();
            }
            // ELF: an operand of a stack address plus a register the fold does not know (`[RSP +
            // RCX*4 + 0x10]`) that makes no reference here: Java's VarnodeContext knows that
            // register on some paths (a loop's counter) and makes references the fold cannot, so
            // the variables are not derived (Hatred's 0x1bb8950, 0x25c8930)
            use crate::sleigh::FidObj::Reg;
            if x64 && refs.is_empty() {
                indexed |= ops.iter().any(|o| {
                    o.objs.iter().any(|x| matches!(x, Reg(r) if reg(*r).is_some()))
                        && o.objs.iter().any(|x| matches!(x, Reg(r) if reg(*r).is_none()))
                });
            }
            // defineFuncVariable: an operand that has a stack reference already (an instruction
            // walked again) adds to the variable at that reference's offset; one in range
            // (MAX_LOCAL_OFFSET, MAX_PARAM_OFFSET) gets a reference
            let refs: Vec<(i32, u32)> = refs
                .into_iter()
                .filter(|&(_, d, _)| (-(64 * 1024)..=2048).contains(&d))
                .map(|(i, d, size)| (*op_refs.entry((a, i)).or_insert(d), size))
                .collect();
            // an instruction walked again past code already walked (MAX_EXTRA_INSTRUCTION_FLOW)
            // after a case of a jump table runs on the state that case brought; Java's walk of
            // Hatred's 0x16ee820 makes no stack reference there (its VarnodeContext.flowStart and
            // the state it merges were not traced). Any revisit is not the condition: mercs2 has
            // 1,055 functions with Java's stack variables where a revisit changes them
            let was = first.entry(a).or_insert_with(|| refs.clone());
            for r in refs {
                log.push((r, fold.via_table && !was.contains(&r)));
            }
        });
        let build = |all: bool| {
            let mut vars = Vars::new();
            for &((d, size), new) in &log {
                if all || !new {
                    accumulate(&mut vars, d, size);
                }
            }
            vars
        };
        let vars = build(true);
        // not derived where those references change the variables. ELF only: on mercs2 (PE) 3
        // of the 9 functions this finds have Java's stack variables, so it is not Java's rule,
        // and the PE facts stay as they were
        let revisit_new = x64 && (vars != build(false) || indexed);
        let mut xml = String::new();
        // addStackLocalVariables adds them in offset order; one that overlaps one added before
        // fails VariableUtilities.checkVariableConflict and is left out
        let mut end = i32::MIN;
        for (&offset, &(len, plain)) in &vars {
            if offset < end {
                continue;
            }
            end = offset + len as i32;
            let name = if offset < 0 { format!("local_{:x}", -offset) } else { format!("local_res{offset:x}") };
            let ty = match len {
                1 if plain => self.typeref("undefined"),
                1..=8 => self.typeref(&format!("undefined{len}")),
                _ => format!(
                    "<type name=\"\" metatype=\"array\" size=\"{len}\" arraysize=\"{len}\">{}</type>",
                    self.typeref("undefined1")
                ),
            };
            let _ = write!(
                xml,
                "<mapsym><symbol id=\"0x0\" name=\"{name}\" typelock=\"false\" namelock=\"true\" cat=\"-1\">{ty}</symbol>\
                 <addr space=\"stack\" offset=\"0x{:x}\" size=\"{len}\"/><rangelist/></mapsym>",
                // the stack space is as wide as a pointer
                if x64 { offset as i64 as u64 } else { u64::from(offset as u32) }
            );
        }
        (xml, revisit_new)
    }
}

/// A function's plate comment: Function ID's (`fid`: `Some(None)` where its demangled names are
/// not ported), then the Demangler analyzer's of the function's symbol `raw`
/// (`DemangledObject.applyPlateCommentOnly`: the original demangled string, appended on a line
/// of its own unless the comment already holds it). `Err` where a part is not derived.
fn plate_comment(fid: Option<&Option<String>>, raw: Option<&str>, arch: u32) -> Result<Option<String>, ()> {
    let ctx = crate::mdmang::Context { arch, is_function: true };
    let demangled = match raw.map(|r| crate::mdmang::microsoft_demangle(r, ctx)) {
        Some(Err(e)) if e.is_not_ported() => return Err(()),
        Some(Ok(Some(d))) if !d.original.is_empty() => Some(d.original),
        _ => None,
    };
    Ok(match (fid, demangled) {
        (Some(None), _) => return Err(()),
        (Some(Some(c)), Some(d)) if !c.contains(&d) => Some(format!("{c}\n{d}")),
        (Some(Some(c)), _) => Some(c.clone()),
        (None, d) => d,
    })
}

/// The names of the functions: the PDB's or the loader's, an export's, Function ID's, a thunk's, or `FUN_<address>`.
fn name_functions(img: &Image, an: &Analysis, fid: &BTreeMap<u64, Applied>, protos: &Protos) -> BTreeMap<u64, Func> {
    let mut exports: HashMap<u64, &str> = img.exports.iter().map(|(a, n)| (*a, n.as_str())).collect();
    // ELF: the symbol tables name every function, local ones too (ElfProgramBuilder), ahead of
    // the names of the entries
    // (a function of a PE's exception directory has no name)
    exports.extend(img.elf_funcs.iter().filter(|(_, n)| !n.is_empty()).map(|(a, n)| (*a, n.as_str())));
    let labels = loader_labels(img);
    let mut funcs: BTreeMap<u64, Func> = BTreeMap::new();
    for &f in &an.funcs {
        let mut func = Func { name: format!("FUN_{f:08x}"), ..Func::default() };
        // the PDB's name; a public symbol's only where nothing else has one
        let debug = img.pdb.as_deref().and_then(|p| p.functions.get(&f)).map(|d| &d.name);
        let label = labels.get(&f);
        if let Some(PdbName::Path(ns, name)) = debug.filter(|_| label.is_none()) {
            (func.name, func.ns) = (name.clone(), ns.clone());
            funcs.insert(f, func);
            continue;
        }
        let public = debug.and_then(|n| if let PdbName::Raw(n) = n { Some(n.as_str()) } else { None });
        let raw = exports
            .get(&f)
            .copied()
            // the loader's label is a label only: the function can be a thunk
            .or(public.filter(|_| label.is_none()))
            .or_else(|| fid.get(&f).map(|a| a.name.as_str()));
        if let Some(raw) = raw {
            func.name_from(raw, ms_arch(img));
            // a C++ name only the PDB has: the demangled one, without the signature of its mangling
            if cpp_name(raw) && public == Some(raw) {
                (func.ns, func.name) = pdb_data_name(&PdbName::Raw(raw.into()), None, 8 * img.ptr_size());
            }
        } else if let Some(&mark) = an.thunks.get(&f).filter(|t| t.is_none_or(|t| t != f && an.funcs.contains(&t))) {
            // the mark of the store wins (`Project::thunked`)
            func.thunked = mark;
        } else {
            // a thunk: one jump to a function or through an import slot, also after an entry
            // instruction without p-code (Analysis::thunk_jump)
            let jump = an.bodies.get(&f).and_then(|b| an.thunk_jump(f, b));
            match jump.map(|i| (i.flow, i.target, i.slot)) {
                Some((Flow::Jump, Some(t), _)) if t != f && an.funcs.contains(&t) => func.thunked = Some(t),
                Some((Flow::JumpInd, _, Some(s))) if img.imports.contains_key(&s) => func.import = Some(s),
                // through a pointer that holds a function's entry (SecuROM's slots)
                Some((Flow::JumpInd, _, Some(s))) => {
                    func.thunked = img.read_ptr(s).filter(|t| *t != f && an.funcs.contains(t))
                }
                _ => {}
            }
            // a thunk of more than one instruction, as CreateFunctionCmd made it: a compare before
            // the jump
            if func.thunked.is_none() && func.import.is_none() {
                func.thunked = an.stored_thunk(f);
            }
        }
        if let Some(label) = label {
            // the demangler gives the calling convention of a symbol behind the label, too
            // (AbstractDemanglerAnalyzer.demangleNonPrimarySymbols), and makes a thunk a function of its own
            // where it takes the symbol for a C function: `shouldThunkBePreserved` is false with two symbols
            // at the address (DemangledFunction.java:455-465, :535). A mark of the store stays
            let marked = an.thunks.get(&f).is_some_and(|t| t.is_some());
            let c = |raw: &str| ms_arch(img).is_some_and(|arch| c_function(raw, arch).is_some());
            let thunk = func.thunked.is_some() || func.import.is_some();
            if let Some(raw) = public.filter(|p| raw.is_none() && (!thunk || !marked && c(p))) {
                func.name_from(raw, ms_arch(img));
                (func.thunked, func.import) = (None, None);
            }
            (func.name, func.ns) = (label.clone(), Vec::new());
        }
        // the label of a labelled start pattern is the primary symbol, ahead of Function ID's
        // name (`Analysis::start_labels`), but where a symbol of the address has the label in its
        // name (`setFunctionLabel`, FunctionStartAnalyzer.java:340-361)
        // lean: only the loader's label, one export and the PDB's public name are compared; Java looks at
        // every symbol. Upgrade: all exports of the address, and the names of the COFF symbols
        if let Some(start) = an.start_labels.get(&f).map(String::as_str) {
            let symbols = [label.map(String::as_str), exports.get(&f).copied(), public];
            if func.name != start && !symbols.iter().flatten().any(|s| s.contains(start)) {
                func.name = start.to_string();
            }
        }
        funcs.insert(f, func);
    }
    // a thunk takes the name of the function at the end of its chain, `thunk_` before a
    // default one
    let entries: Vec<u64> = funcs.keys().copied().collect();
    // each function of a chain is asked for a name of its own in turn (FunctionSymbol.doGetName,
    // doGetParentNamespace): a chain through a function with a label of the loader has that name, without a
    // namespace. Found before the loop, which shortens the chains
    let labelled: BTreeMap<u64, String> = entries
        .iter()
        .filter_map(|&f| {
            let mut chain = std::iter::successors(Some(f), |t| funcs[t].thunked).take(17);
            Some((f, funcs[&chain.find(|t| labels.contains_key(t))?].name.clone()))
        })
        .collect();
    for f in entries {
        let (mut t, mut hops) = (f, 0);
        while let Some(next) = funcs[&t].thunked.filter(|_| hops < 16) {
            (t, hops) = (next, hops + 1);
        }
        if t != f {
            let end = funcs[&t].clone();
            let me = funcs.get_mut(&f).unwrap();
            me.name = if end.import.is_none() && end.name.starts_with("FUN_") {
                format!("thunk_{}", end.name)
            } else {
                end.name.clone()
            };
            (me.model, me.import, me.underived, me.ns) = (end.model, end.import, end.underived, end.ns);
            me.thunked = Some(t);
        }
        if let Some(slot) = funcs[&f].import {
            let (me, raw) = (funcs.get_mut(&f).unwrap(), &img.imports[&slot].1);
            me.name = raw.clone();
            // a name the archive has stays as it is (`_cexit`); the demangler has the others
            if !protos.by_name.contains_key(raw) {
                me.name_from(raw, ms_arch(img));
            }
        }
        if let Some(name) = labelled.get(&f) {
            let me = funcs.get_mut(&f).unwrap();
            let own = std::mem::replace(&mut me.name, name.clone());
            me.behind = (me.thunked.is_some() || me.import.is_some()).then_some(own);
            me.ns = Vec::new();
        }
    }
    funcs
}

/// The names the loader gives to functions (`pe::loader_names`) where no symbol of the COFF table
/// (`Image::coff_symbols`) or of the PDB is in front. One of the PDB takes the place of the loader's with a
/// signature, a namespace or a mangled name; a public C name does not
/// (`DefaultPdbApplicator.createSymbolInternal`).
fn loader_labels(img: &Image) -> BTreeMap<u64, String> {
    let of_pdb = |d: &crate::pdb::applied::Function| match &d.name {
        PdbName::Path(ns, _) => d.signature.is_some() || !ns.is_empty(),
        PdbName::Raw(raw) => raw.starts_with('?'),
    };
    let mut labels = crate::analysis::pe::loader_names(img);
    labels.retain(|f, _| !img.coff_symbols.contains(f));
    labels.retain(|f, _| !img.pdb.as_deref().and_then(|p| p.functions.get(f)).is_some_and(of_pdb));
    labels
}

/// Java's CALL_RETURN flow override at the instruction `i` at `a`, of function `f`: a jump to another
/// function is a call followed by a return (Ghidra's Shared Return Calls analyzer; the jump
/// that is a thunk's whole body is not, the jump that ends a longer thunk is:
/// `Analysis::thunked_addr`), and so is a call of a function that does not return (the
/// no-return analyzers).
fn call_return(an: &Analysis, funcs: &BTreeMap<u64, Func>, f: Option<u64>, a: u64, i: &Ins) -> bool {
    let one_jump = |f: u64| an.bodies.get(&f).is_some_and(|b| an.thunk_jump(f, b).is_some());
    if f.is_some_and(|f| funcs.get(&f).is_some_and(|x| x.thunked.is_some() || x.import.is_some()) && one_jump(f)) {
        return false;
    }
    match i.flow {
        Flow::Jump => i.target.is_some_and(|t| Some(t) != f && an.funcs.contains(&t)),
        Flow::Call => an.call_return(a, i),
        Flow::CallInd => i.slot.is_some_and(|s| an.noreturn.contains(&s)),
        _ => false,
    }
}

/// The function each instruction belongs to: the lowest entry whose body has it.
fn owners(an: &Analysis) -> HashMap<u64, u64> {
    let mut owner = HashMap::new();
    for (&f, body) in &an.bodies {
        for &a in body {
            owner.entry(a).or_insert(f);
        }
    }
    owner
}

/// The instructions `export` writes an `override ... CALL_RETURN` record for, for the
/// decompiler prelude (`console::prelude`).
pub fn call_returns(img: &Image, an: &Analysis, fid: &BTreeMap<u64, Applied>) -> BTreeSet<u64> {
    let funcs = name_functions(img, an, fid, &Protos::default());
    let owner = owners(an);
    an.insns.iter().filter(|(a, i)| call_return(an, &funcs, owner.get(a).copied(), **a, i)).map(|(&a, _)| a).collect()
}

/// `ApplyFunctionDataTypesCmd.getValidName`: the last identifier of a symbol's name.
fn valid_name(name: &str) -> &str {
    name.rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$')).next().unwrap_or("")
}

/// The addresses ApplyFunctionDataTypesCmd looks a function up at, with the name of the
/// archive's function definition it applies there (ApplyFunctionDataTypesCmd.java:138-176,
/// 196-262, 405-424): each definition goes to the symbols whose valid name is its name, or, when
/// no symbol has that, the name with one `_` before it. `None` where what Java applies is not
/// known here:
/// - two definitions reach the address (Java applies the first of its `HashMap`'s order; the
///   second has no higher `SourceType` than the first);
/// - the `_` form on an image with DWARF: the labels the DWARF importer makes are symbols too,
///   and one named as the definition takes it from the `_` form.
///
/// Java applies it to a function that is no thunk and whose signature has a lower source than
/// `IMPORTED`: not to one the DWARF importer gave a signature (`dwarf`, `IMPORTED` itself; no
/// address of those is returned). A GNU name is still mangled when the analyzer runs (the
/// demangler comes later), so its whole name is its valid name.
fn archive_applied<'a>(
    archive: &'a HashSet<String>,
    symbols: &[(u64, &str)],
    dwarf: &BTreeMap<u64, DwarfFunc>,
) -> HashMap<u64, Option<&'a str>> {
    let mut by_valid: HashMap<&str, Vec<u64>> = HashMap::new();
    for &(a, n) in symbols {
        by_valid.entry(valid_name(n)).or_default().push(a);
    }
    let mut out: HashMap<u64, Option<&str>> = HashMap::new();
    for def in archive {
        let (at, sure) = match by_valid.get(def.as_str()) {
            Some(at) => (at, true),
            None => match by_valid.get(format!("_{def}").as_str()) {
                Some(at) => (at, dwarf.is_empty()),
                None => continue,
            },
        };
        for a in at.iter().filter(|a| !dwarf.contains_key(a)) {
            let def = sure.then_some(def.as_str());
            out.entry(*a).and_modify(|d| *d = d.filter(|d| Some(*d) == def)).or_insert(def);
        }
    }
    out
}

/// The stack purges of the functions the imported libraries export: the `.exports` files of
/// Ghidra's `symbols/win32` directories (`LibraryLookupTable`), which Ghidra writes from a
/// library it finds on disk at import, by library name (lower case, no extension:
/// `LibraryLookupTable.stripPossibleExtensionFromFilename`, LibraryLookupTable.java:300-306).
// lean: the `.ord` files, the ordinals, the forwards and NO_RETURN are not read. Upgrade: the
// rest of `LibrarySymbolTable.read`.
#[derive(Default)]
pub struct Exports {
    libs: HashMap<String, HashMap<String, i32>>,
}

impl Exports {
    /// `LibrarySymbolTable.read` (LibrarySymbolTable.java:415-455) of one `.exports` file: the
    /// PURGE of each EXPORT by its NAME.
    pub fn parse(text: &str) -> Result<HashMap<String, i32>, String> {
        let attr = |line: &str, key: &str| {
            let at = line.find(&format!(" {key}=\""))? + key.len() + 3;
            let v = &line[at..line[at..].find('"')? + at];
            Some(
                v.replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&quot;", "\"")
                    .replace("&apos;", "'")
                    .replace("&amp;", "&"),
            )
        };
        let mut table = HashMap::new();
        for line in text.lines().filter(|l| l.trim_start().starts_with("<EXPORT ")) {
            let bad = || format!("bad EXPORT element: {}", line.trim().chars().take(80).collect::<String>());
            let name = attr(line, "NAME").ok_or_else(bad)?;
            let purge = attr(line, "PURGE").and_then(|p| p.parse::<i32>().ok()).ok_or_else(bad)?;
            table.insert(name, purge);
        }
        Ok(table)
    }

    /// The table of `<library>.exports`. The first one given for a library stays, as the user's
    /// directory comes before the install's (`LibraryLookupTable.getExistingExtensionedFile`).
    pub fn add(&mut self, library: &str, table: HashMap<String, i32>) {
        self.libs.entry(library.to_lowercase()).or_insert(table);
    }

    /// The purge `AbstractOrdinalSupportLoader` gives the external function `name` of `library`
    /// (AbstractOrdinalSupportLoader.java:262-319): the PURGE of the library's table, and none
    /// without a table, without the name in it, or for a PURGE that is -1 or outside
    /// -1024..=1024. `Err`: not ported, a name the table does not have that is an ordinal
    /// (`Ordinal_<n>`, java:285-302) and a negative purge.
    fn purge(&self, library: &str, name: &str) -> Result<Option<u32>, ()> {
        let stem = library.rfind('.').map_or(library, |dot| &library[..dot]).to_lowercase();
        let Some(table) = self.libs.get(&stem) else { return Ok(None) };
        match table.get(name) {
            None if name.starts_with("Ordinal_") => Err(()),
            None | Some(-1) => Ok(None),
            Some(&p) if !(-1024..=1024).contains(&p) => Ok(None),
            Some(&p) => u32::try_from(p).map(Some).map_err(|_| ()),
        }
    }
}

/// The purge the loader gave the external function of an import slot (`Exports::purge`).
/// `Err`: not derived, without the libraries' tables (`--exports`) or where `purge` is not
/// ported, and in a 64-bit program, where the prototype of an import is not derived at all
/// (`windows_vs12_64`, the archive of a 64-bit program, is not read).
fn loader_purge(img: &Image, exports: Option<&Exports>, slot: u64) -> Result<Option<u32>, ()> {
    if img.ptr_size() == 8 {
        return Err(());
    }
    let (Some(exports), Some((library, name))) = (exports, img.imports.get(&slot)) else { return Err(()) };
    exports.purge(library, name)
}

/// What `export` takes besides the analysis.
pub struct Inputs<'a> {
    /// the libraries' exported functions (`--exports`), for the purge of an import without a
    /// prototype
    pub exports: Option<&'a Exports>,
    /// Function ID's names
    pub fid: &'a BTreeMap<u64, Applied>,
    /// the prototypes of Ghidra's data-type archives, for the imports
    pub protos: Option<&'a Protos>,
    /// the analysis without seeds, where seeds were given: Ghidra's auto-analysis worked on its
    /// functions, a seeded one stands for a function a script made later. The Stack analyzer
    /// ran in auto-analysis too: the stack variables are walked on this analysis (its bodies,
    /// its thunks), which has its own call purges and call fixups swapped in
    pub analyzed: Option<&'a Analysis>,
    /// the purges X86 Function Callee Purge set in auto-analysis (`Analysis::callee_purges` of
    /// the run without seeds, where seeds were given): Ghidra's purge of each function
    pub purges: &'a HashMap<u64, u32>,
    /// the text of the compiler spec (its call fixups)
    pub cspec: &'a str,
    /// the trigram model of Ghidra's ASCII Strings analyzer; without it that analyzer does not run
    pub strings: Option<&'a crate::strings::Model>,
    /// ELF: the functions the DWARF importer (`crate::dwarf`) gives a signature, by entry
    pub dwarf: &'a BTreeMap<u64, DwarfFunc>,
    /// ELF: the `type` records of the data types the DWARF prototypes name, by id
    /// (`crate::dwarf::pcode::facts`); `Err`: a data type that is not ported
    pub dwarf_types: &'a HashMap<String, Result<String, String>>,
    /// ELF: the names of the function definitions of the data-type archive Java's Apply Data
    /// Archives analyzer applies (`generic_clib_64`). `protos` has the prototypes of those
    /// `gdt::protos::export_elf64` writes; a function another one is applied to is `underived`
    pub archive: Option<&'a HashSet<String>>,
    /// ELF: the call sites of the GCC exception tables (`crate::gccexcept::call_sites`); None:
    /// not read, every function's comments are not derived then
    pub eh_sites: Option<&'a [crate::gccexcept::CallSite]>,
    /// ELF: the DWARF importer's `Unresolved local var` PRE comments (`crate::dwarf::Import::unresolved`)
    pub dwarf_pre: &'a [(u64, Option<String>)],
}

/// The ids of the DWARF `type` records that are not written (`Err`) or refer to one through
/// their `<typeref>`s, directly or not, with why the one not written is not.
fn bad_types(types: &HashMap<String, Result<String, String>>) -> HashMap<String, String> {
    let mut by: HashMap<&str, Vec<&str>> = HashMap::new(); // id -> the records referring to it
    let mut todo: Vec<(&str, &String)> = Vec::new();
    for (id, rec) in types {
        match rec {
            Err(why) => todo.push((id, why)),
            Ok(x) => {
                for t in x.split("<typeref ").skip(1) {
                    if let Some(to) = t.split(" id=\"0x").nth(1).and_then(|r| r.split('"').next()) {
                        by.entry(to).or_default().push(id);
                    }
                }
            }
        }
    }
    let mut bad = HashMap::new();
    while let Some((id, why)) = todo.pop() {
        if bad.insert(id.to_string(), why.clone()).is_none() {
            todo.extend(by.get(id).into_iter().flatten().map(|&by| (by, why)));
        }
    }
    bad
}

/// NewFunctionStackAnalysisCmd.getStackOpIndex (NewFunctionStackAnalysisCmd.java:548-590): the
/// first operand whose objects, added up in order (a register only where it holds a stack
/// address, `held`; a scalar signed), reach the stack `offset`, in full or in its low 16 bits.
fn stack_op_index(ops: &[crate::sleigh::FidOperand], held: &[(u64, u32)], offset: i32) -> Option<usize> {
    use crate::sleigh::FidObj;
    ops.iter().position(|op| {
        let mut local: i32 = 0;
        op.objs.iter().any(|o| {
            match *o {
                FidObj::Reg(r) => match held.iter().find(|h| h.0 == r) {
                    Some(&(_, d)) => local = local.wrapping_add(d as i32),
                    None => return false,
                },
                FidObj::Scalar(s) => local = local.wrapping_add(s as i32),
                FidObj::Addr => return false,
            }
            local == offset || (local & 0xffff) == offset
        })
    })
}

/// What the facts take of a function the DWARF importer gives a signature.
pub struct DwarfFunc {
    /// its name with its namespaces (`a::b::f`)
    pub name: String,
    /// its plate comment (`crate::dwarf::Func::plate`)
    pub plate: Result<Option<String>, ()>,
    /// its namespaces, name and prototype
    pub facts: crate::dwarf::pcode::FuncFacts,
    /// what of its local variables is not ported (`crate::dwarf::Func::locals_underived`)
    pub locals: Option<String>,
}

/// The prototype Java has for a function of the DWARF import after the Demangler analyzer went
/// over the symbols at its entry (`names`), or what of it is not ported. The DWARF analyzer
/// runs first and sets the signature (DWARFFunction.updateFunctionSignature); for each GNU name
/// DemangledFunction.applyTo (DemangledFunction.java:430-520) then:
/// - does nothing when a symbol of the demangled name is at the address in a namespace
///   (isAlreadyDemangled, DemangledObject.java:400-420): the DWARF name;
/// - else adds its name and goes on to the calling convention and the signature of the
///   mangling (DemangledFunction.java:466-520). Not ported: on the small corpus Java then has
///   the default model's name locked (`__stdcall`) where the DWARF import alone leaves
///   `unknown`, and which call sets it was not traced.
///
/// With the prototype, the model's name: DWARF's `__thiscall`, else `unknown`.
fn dwarf_signature<'a>(
    d: &'a DwarfFunc,
    names: &[&str],
) -> Result<(&'a crate::dwarf::pcode::Proto, &'static str), String> {
    let proto = d.facts.proto.as_ref().map_err(Clone::clone)?;
    let model = if proto.this { "__thiscall" } else { "unknown" };
    for raw in names {
        let g = match crate::gnudemangle::gnu_demangle(raw) {
            Ok(Some(g)) => g,
            Ok(None) => continue,
            Err(e) => return Err(format!("the demangling of {raw}: {e}")),
        };
        let Some(name) = g.name.as_deref().map(ensure_name_length) else { continue };
        if g.kind != crate::gnuparse::GnuKind::Function {
            return Err(format!("the demangled {raw}, which is no function"));
        }
        if d.facts.ns.is_empty() || name != d.facts.base {
            return Err(format!(
                "the demangler's calling convention and signature for {raw} on a function of the DWARF import"
            ));
        }
    }
    Ok((proto, model))
}

/// The bytes a call pops besides the return address, as Ghidra's stack analysis has them at a
/// call site (`SymbolicPropogator.getFunctionPurge`), by function entry and by import slot: 0
/// for a calling convention with a known extrapop (`__cdecl`), whatever the function's purge
/// is; the prototype's for an import of the archive; else the purge
/// X86 Function Callee Purge gave the function at its turn (`Inputs::purges`), which only a
/// function of auto-analysis has. A thunk has its target's.
pub fn call_purges(img: &Image, an: &Analysis, inputs: &Inputs) -> HashMap<u64, u32> {
    // x86-64: every model of both compiler specs has the extrapop 8
    if img.ptr_size() == 8 {
        return HashMap::new();
    }
    let none = Protos::default();
    let protos = inputs.protos.unwrap_or(&none);
    // the prototype of the function itself comes after its symbols
    let proto_purge = |name: &str| {
        let xml = protos.by_name.get(name)?;
        let at = xml.find("</localdb><prototype extrapop=\"")? + "</localdb><prototype extrapop=\"".len();
        xml[at..].split('"').next()?.parse::<u32>().ok()?.checked_sub(4)
    };
    let mut out = HashMap::new();
    for (&slot, (_, name)) in &img.imports {
        // without a prototype, the purge the loader gave the external function
        let loader = || loader_purge(img, inputs.exports, slot).ok().flatten();
        if let Some(n) = proto_purge(name).or_else(loader) {
            out.insert(slot, n);
        }
    }
    for (&f, func) in &name_functions(img, an, inputs.fid, protos) {
        let end = func.thunked.unwrap_or(f);
        let purge = match func.import {
            _ if func.model == Some("__cdecl") => Some(0),
            Some(slot) => out.get(&slot).copied(),
            None => inputs.purges.get(&end).copied(),
        };
        if let Some(n) = purge {
            out.insert(f, n);
        }
    }
    out
}

/// [`export`], and the prototypes of Decompiler Parameter ID (`analysis/param_id.rs`) where Java runs that analyzer.
pub fn export_analyzed(
    img: &Image,
    an: &Analysis,
    sl: &Sleigh,
    inputs: &Inputs,
    out: &mut dyn Write,
) -> io::Result<()> {
    use crate::analysis::param_id;
    if !param_id::enabled(img, teb_block(img).map_or(0, |t| t.1)) {
        return export(img, an, sl, inputs, out);
    }
    let mut text = Vec::new();
    export(img, an, sl, inputs, &mut text)?;
    let text = String::from_utf8(text).map_err(io::Error::other)?;
    let funcs = name_functions(img, an, inputs.fid, inputs.protos.unwrap_or(&Protos::default()));
    let thunks = funcs.iter().filter(|(_, f)| f.thunked.is_some() || f.import.is_some());
    let thunks = thunks.map(|(&a, f)| (a, f.thunked.filter(|_| f.import.is_none()))).collect();
    match param_id::run(img, an, inputs.cspec, &thunks, &text) {
        Ok((text, report)) => {
            eprintln!("{report}");
            out.write_all(text.as_bytes())
        }
        Err(why) => {
            eprintln!("Decompiler Parameter ID did not run, no prototype is saved: {why}");
            out.write_all(text.as_bytes())
        }
    }
}

/// Write the facts of `an` to `out`.
pub fn export(img: &Image, an: &Analysis, sl: &Sleigh, inputs: &Inputs, out: &mut dyn Write) -> io::Result<()> {
    let Inputs {
        fid, protos, analyzed, purges, cspec, strings, dwarf, dwarf_types, archive, eh_sites, dwarf_pre, ..
    } = *inputs;
    let lib_exports = inputs.exports;
    let none = Protos::default();
    let mut ex = Exporter {
        img,
        an,
        sl,
        protos: protos.unwrap_or(&none),
        funcs: name_functions(img, an, fid, protos.unwrap_or(&none)),
        ranges: BTreeMap::new(),
        fixups: callfixups(cspec),
        underived: BTreeSet::new(),
        types: BTreeSet::new(),
        core: core_ids(core_types(img)),
        ptr: img.ptr_size().into(),
        teb: teb_block(img),
        dwarf_types,
        dwarf_bad: bad_types(dwarf_types),
        ns_ids: HashMap::new(),
        ns_used: BTreeSet::new(),
    };
    // bodies as ranges; where bodies overlap the lowest entry keeps the bytes
    let mut body_ranges: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for (&f, body) in &an.bodies {
        let mut v: Vec<(u64, u64)> = Vec::new();
        for &a in body {
            let end = a + an.insns[&a].len as u64 - 1;
            match v.last_mut() {
                Some(r) if r.1 + 1 == a => r.1 = end,
                _ => v.push((a, end)),
            }
        }
        for &(first, last) in &v {
            ex.ranges.entry(first).or_insert((last, f));
        }
        body_ranges.insert(f, v);
    }

    // GccExceptionAnalyzer's PRE and POST comments; a POST comment is at the start of the code
    // unit that holds the call site's last address (markEndOfTry: getCodeUnitContaining), here
    // the instruction of the finished analysis, else the address itself (an undefined byte)
    let unit = |a: u64| {
        let a32 = a;
        match an.insns.range(..=a32).next_back() {
            Some((&s, i)) if a32 - s < u64::from(i.len) => s,
            _ => a,
        }
    };
    // the DWARF importer's PRE comments come first (it runs before the exception analyzer):
    // DWARFUtil.appendComment (DWARFUtil.java:343-359) skips a comment the code unit's has,
    // AppendCommentCmd joins with a newline; an address whose comment is not known is noted
    let mut dwarf_unknown = std::collections::BTreeSet::new();
    // the code that flows from the fallthrough of a call to a non-returning function: where
    // Java learns that the callee does not return after the DWARF import, Find Non-Returning
    // Functions repairs the flow (ClearFlowAndRepairCmd with ClearOptions(true), comments too)
    // and the code is disassembled again from another reference without the comments (Hatred's
    // 0x2c153fd after `CALL AssertFailed` at 0x2c153e0); when Java learned it is not ported
    // ponytail: every such flow, not only the code ClearFlowAndRepairCmd clears (code with a
    // reference from outside it stays)
    let mut after_noreturn: HashSet<u64> = HashSet::new();
    for (&a, i) in &an.insns {
        if i.flow != Flow::Call || !an.call_return(a, i) {
            continue;
        }
        let mut todo = vec![a + u64::from(i.len)];
        while let Some(x) = todo.pop() {
            let Some(j) = an.insns.get(&x) else { continue };
            if an.funcs.contains(&x) || !after_noreturn.insert(x) {
                continue;
            }
            if j.falls_through() && !(j.flow == Flow::Call && an.call_return(x, j)) {
                todo.push(x + u64::from(j.len));
            }
            if matches!(j.flow, Flow::Jump | Flow::CondJump) {
                todo.extend(j.target);
            }
        }
    }
    let mut pre0: BTreeMap<u64, String> = BTreeMap::new();
    for (at, s) in dwarf_pre {
        let at = unit(*at);
        let s = s.as_ref().filter(|_| !after_noreturn.contains(&at));
        match s {
            None => {
                dwarf_unknown.insert(at);
            }
            Some(s) => match pre0.get_mut(&at) {
                Some(old) if old.contains(s.as_str()) => {}
                Some(old) => {
                    old.push_str("\nUnresolved local var: ");
                    old.push_str(s);
                }
                None => {
                    pre0.insert(at, format!("Unresolved local var: {s}"));
                }
            },
        }
    }
    let (eh_pre, eh_post) = crate::gccexcept::comments(eh_sites.unwrap_or(&[]), unit, pre0);

    writeln!(out, "ghidra-rs-facts 2")?;
    writeln!(out, "coretypes\t{}", core_types(img).trim_end())?;

    // every address something refers to, in the order of the functions and their instructions
    let mut targets: BTreeMap<u64, Target> = BTreeMap::new();
    let mut code_refs: BTreeSet<u64> = BTreeSet::new();
    let mut p = sl.new_parse();
    // the functions Ghidra's analyzers worked on: every one, or the ones found without the seeds
    let auto = |f: u64| analyzed.is_none_or(|s| s.funcs.contains(&f));
    // the analysis the Stack analyzer ran on, and its thunks (NewFunctionStackAnalysisCmd skips
    // a thunk): a script that set a body or removed a thunk's target afterwards changed no
    // stack variable and made none
    let stack_an = analyzed.unwrap_or(an);
    let stack_funcs = analyzed.map(|a| name_functions(img, a, fid, ex.protos));
    let owner = owners(an);
    for (&a, i) in &an.insns {
        // constant propagation sizes the data in the functions it ran on, and at the instructions
        // auto-analysis disassembled outside every function body: ConstantPropagationAnalyzer.added
        // starts at the call targets and range starts left after the bodies
        // (findLocationsRemoveFunctionBodies), then at every instruction not reached (analyzeSet)
        // lean: outside a body only the direct accesses of an instruction are sized; a LOAD or
        // STORE through a register (the flow walk below) needs Java's flow starts there
        let ran = match owner.get(&a) {
            Some(&f) if auto(f) => true,
            _ => analyzed.is_none_or(|s| s.insns.contains_key(&a)),
        };
        let sized = if ran && !i.refs.is_empty() { ex.accesses(&mut p, a) } else { Vec::new() };
        for &r in &i.refs {
            let t = targets.entry(r).or_default();
            t.refs += 1;
            t.indirect += u64::from(i.slot == Some(r) && matches!(i.flow, Flow::JumpInd | Flow::CallInd));
            for &(_, size, write) in sized.iter().filter(|x| x.0 == r) {
                if (1..=8).contains(&size) {
                    t.sized(size);
                }
                t.write |= write && t.refs <= 100;
            }
        }
        code_refs.extend(i.code_imms.iter().copied());
        if matches!(i.flow, Flow::Jump | Flow::CondJump | Flow::Call) {
            code_refs.extend(i.target);
        }
        code_refs.extend(i.computed);
    }
    // SymbolicPropogator's LOAD and STORE through an address a register holds: a reference to
    // the memory, of the bytes moved, where constant propagation ran
    //
    // Outside every memory block a known reference still gets its label (`outside`): Java
    // checks that memory holds the target only where the address is a suspect constant
    // (SymbolicPropogator.makeReference, java:2696)
    let mut outside: BTreeSet<u64> = BTreeSet::new();
    for &f in an.bodies.keys().filter(|&&f| auto(f)) {
        an.flow_walk(img, sl, &mut p, f, false, &mut |_, fold| {
            for &(x, size, write, known) in &fold.data {
                if img.block_of(x).is_none() {
                    // the TEB block (PE) is memory
                    if known && ex.teb.is_none_or(|(at, size)| !(at..at + size).contains(&x)) {
                        outside.insert(x);
                    }
                    continue;
                }
                let t = targets.entry(x).or_default();
                t.refs += 1;
                if (1..=8).contains(&size) {
                    t.sized(size.into());
                }
                t.write |= write && t.refs <= 100;
            }
        });
    }
    let mut cases: HashSet<u64> = HashSet::new();
    for c in an.tables.values() {
        cases.extend(c.iter().copied());
    }
    for (&slot, &ptr) in &an.table_slots {
        targets.entry(ptr).or_default().refs += 1;
        targets.entry(slot).or_default();
    }

    // memory blocks, and the addresses of the read-only ones that are written
    for s in &img.sections {
        let last = s.addr + s.data.len() as u64 - 1;
        writeln!(out, "block\t{:x}\t{last:x}\t{}", s.addr, if ex.writable(s.addr) { "w" } else { "r" })?;
    }
    // the TEB block is the Windows x86 Thread Environment Block analyzer's (PE only)
    if let Some((at, size)) = ex.teb {
        writeln!(out, "block\t{at:x}\t{:x}\tw", at + (size - 1))?;
    }
    // ELF: the EXTERNAL block, writable (ElfProgramBuilder.java:1553-1557)
    if let Some((first, last)) = img.external_block {
        writeln!(out, "block\t{first:x}\t{last:x}\tw")?;
    }
    for (&a, t) in &targets {
        if t.write && !ex.writable(a) && img.block_of(a).is_some() {
            writeln!(out, "wref\t{a:x}")?;
        }
    }

    // functions
    let (_, regs) = sl.registers();
    let mut sets: Vec<(u64, u32, u64)> = Vec::new();
    let segment = if ex.ptr == 8 { "GS_OFFSET" } else { "FS_OFFSET" };
    for (name, val) in
        sl.tracked.iter().map(|(n, v)| (n.as_str(), *v as u64)).chain(ex.teb.map(|(at, _)| (segment, at)))
    {
        if let Some(r) = regs.iter().find(|r| r.0 == name) {
            sets.push((r.1, r.2, val));
        }
    }
    sets.sort();
    let exports: HashMap<u64, &str> = img.exports.iter().map(|(a, n)| (*a, n.as_str())).collect();
    // ELF: the function definitions of Java's archive the Apply Data Archives analyzer applies,
    // by address, looked up among every symbol Java has when it runs: the symbol tables', the
    // entries' and the EXTERNAL block's
    let symbols: Vec<(u64, &str)> = (img.elf_symbols.iter())
        .chain(&img.exports)
        .chain(&img.elf_funcs)
        .map(|(a, n)| (*a, n.as_str()))
        .chain(img.externals.iter().map(|x| (x.addr, x.name.as_str())))
        .collect();
    let applied = archive.map_or_else(HashMap::new, |ar| archive_applied(ar, &symbols, dwarf));
    // the definition whose prototype the record of the function at `a` takes, or `Err` where
    // Java's is not derived: a definition `export_elf64` leaves out, or one on a function with
    // a call fixup
    let archived = |ex: &Exporter, a: Option<u64>, name: &str| match a.map(|a| applied.get(&a)) {
        Some(Some(Some(def))) if ex.protos.by_name.contains_key(*def) && fixup_of(&ex.fixups, name).is_none() => {
            Ok(Some(*def))
        }
        Some(None) => Ok(None),
        _ => Err(()),
    };
    // ELF: every symbol name at an address (the Demangler analyzer works on each)
    let mut names_at: HashMap<u64, Vec<&str>> = HashMap::new();
    if img.is_elf() {
        for &(a, n) in &symbols {
            let v = names_at.entry(a).or_default();
            if !v.contains(&n) {
                v.push(n);
            }
        }
    }
    let entries: Vec<u64> = an.funcs.iter().copied().filter(|f| an.bodies.contains_key(f)).collect();
    for (n, &f) in entries.iter().enumerate() {
        let func = ex.funcs[&f].clone();
        let end = func.thunked.unwrap_or(f);
        // a labelled start pattern with `noreturn` (`__break`) marks the function as well
        let noreturn = an.is_noreturn(f)
            || func.import.is_some_and(|s| an.noreturn.contains(&s))
            || an.start_noreturn.contains(&f);
        let size = ex.func_size(f);
        // an import without a prototype of the archives has the purge the loader gave it
        let loader = match func.import {
            Some(slot) if func.model != Some("__cdecl") && !ex.protos.by_name.contains_key(func.key()) => {
                loader_purge(img, lib_exports, slot)
            }
            _ => Ok(None),
        };
        let purge = match func.import {
            // an import: `__cdecl` pops nothing, any other is the prototype's business
            Some(_) => (func.model == Some("__cdecl")).then_some(0).or(loader.ok().flatten()),
            None => purges.get(&end).copied(),
        };
        let thunk = func.thunked.is_some() || func.import.is_some();
        let stack_thunk = match &stack_funcs {
            Some(funcs) => funcs.get(&f).is_none_or(|x| x.thunked.is_some() || x.import.is_some()),
            None => thunk,
        };
        let (locals, locals_revisit) = if auto(f) && !stack_thunk && stack_an.bodies.contains_key(&f) {
            ex.locals(&mut p, stack_an, f)
        } else {
            (String::new(), false)
        };
        // a PIC switch jump of the body whose table the pattern did not find: Java recovers it with
        // the decompiler (DecompilerSwitchAnalyzer), so the body, its stack variables and the
        // blocks its comments fall in are not known
        let pic_miss = an.bodies.get(&f).is_some_and(|b| b.iter().any(|a| an.pic_switch_misses.contains(a)));
        // ELF: a function with a symbol whose body is one jump to another function is a thunk in
        // Java, as one without a symbol is (`name_functions`): it keeps its name and has the
        // prototype of the function it jumps to (to: its entry, the GOT slot of an import,
        // whether that function is not derived)
        let jump = (img.is_elf() && !thunk && an.bodies[&f].len() == 1).then(|| an.insns.get(&f)).flatten();
        let via = match jump.map(|i| (i.flow, i.target, i.slot)) {
            Some((Flow::Jump, Some(t), _)) if t != f => {
                ex.funcs.get(&t).map(|x| (x.thunked.unwrap_or(t), x.import, x.underived))
            }
            Some((Flow::JumpInd, _, Some(s))) if img.imports.contains_key(&s) => Some((f, Some(s), false)),
            _ => None,
        };
        let (to, slot, to_underived) = via.unwrap_or((end, func.import, false));
        // ELF: the function the record's prototype is of: the end of a thunk chain, the
        // EXTERNAL entry of a thunk through a GOT slot
        let proto_of = match slot {
            Some(slot) => img.got_external.get(&slot).copied(),
            None => Some(to),
        };
        // a thunk is skipped (ApplyFunctionDataTypesCmd.java:206); whether a function with a
        // symbol of the archive was a thunk already when the analyzer ran is not known here
        let def = match img.is_elf() {
            true if (thunk || via.is_some()) && applied.contains_key(&f) => Err(()),
            true if to_underived || (via.is_some() && dwarf.contains_key(&to)) => Err(()),
            true => archived(&ex, proto_of, &func.name),
            false => Ok(None),
        };
        // Call Convention ID works on a function in memory, not on the EXTERNAL block's
        let archive_proto = def.unwrap_or(None).map(|d| (d, slot.is_none()));
        // ELF: the DWARF importer's symbol is the primary one, in its namespaces
        // (DWARFFunction.syncWithExistingGhidraFunction, DWARFFunction.java:389-395: the label
        // made primary); the Demangler analyzer then adds its own as another symbol
        // (AbstractDemanglerAnalyzer.java:157-177, DemangledFunction.java:466-474). A thunk
        // keeps the name of its end
        let dw = dwarf.get(&f);
        let sig = dw.filter(|_| !thunk).map(|d| dwarf_signature(d, names_at.get(&f).map_or(&[][..], |v| v)));
        let mut shown = func.clone();
        if let Some(d) = dw.filter(|_| !thunk) {
            (shown.name, shown.ns) = (d.facts.base.clone(), d.facts.ns.clone());
            if let Some(me) = ex.funcs.get_mut(&f) {
                (me.name, me.ns) = (shown.name.clone(), shown.ns.clone());
            }
        }
        let proto = sig.as_ref().and_then(|s| s.as_ref().ok()).copied();
        let noreturn = noreturn || proto.is_some_and(|p| p.0.noreturn);
        let signed = img.pdb.as_deref().and_then(|p| p.functions.get(&f)).and_then(|d| d.signature.as_ref());
        let xml = match signed {
            Some(Ok(text)) => ex.pdb_function_xml(text, &shown, f, size, noreturn, &locals),
            _ => ex.function_xml(&shown, f, size, purge, noreturn, &locals, archive_proto, proto),
        };
        // a prototype naming a data type that is not ported is not derived; neither is a DWARF
        // function that takes a prototype of the archive or of the function it jumps to (which
        // of the two Java keeps was seen once, DWARF's on Hatred's SDL_ThreadID_REAL, not traced)
        let types_ok = ex.note_types(&xml);
        let dwarf_ok = proto.is_some() && archive_proto.is_none() && via.is_none() && types_ok.is_ok();
        // Java's Variadic Function Signature Override analyzer (FormatStringAnalyzer) writes a
        // prototype override at a call of a function with a variable argument list that takes a
        // format string. Not ported: a function that calls one the archive gives such a list
        // (or a definition whose prototype is not written) is not derived
        let calls_varargs = img.is_elf()
            && !thunk
            && an.bodies[&f].iter().filter_map(|a| an.insns.get(a)).any(|i| {
                let callee = match (i.flow, i.target, i.slot) {
                    (Flow::Call, Some(t), _) => ex.funcs.get(&t).map(|x| (x.thunked.unwrap_or(t), x.import)),
                    (Flow::CallInd, _, Some(s)) if img.imports.contains_key(&s) => Some((s, Some(s))),
                    _ => None,
                };
                let at = callee.and_then(|(to, slot)| match slot {
                    Some(s) => img.got_external.get(&s).copied(),
                    None => Some(to),
                });
                at.and_then(|a| applied.get(&a)).is_some_and(|def| {
                    let proto = def.and_then(|d| ex.protos.by_name.get(d));
                    let tag = proto.and_then(|x| x.split("</localdb><prototype ").nth(1)?.split('>').next());
                    tag.is_none_or(|t| t.contains(" dotdotdot=\"true\""))
                })
            });
        writeln!(out, "func\t{f:x}\t{xml}")?;
        write!(out, "body\t{f:x}")?;
        for (first, last) in &body_ranges[&f] {
            write!(out, "\t{first:x}-{last:x}")?;
        }
        writeln!(out)?;
        if n == 0 {
            let mut x = format!("<tracked_pointset space=\"ram\" offset=\"0x{f:x}\">");
            for (off, size, val) in &sets {
                let _ = write!(x, "<set space=\"register\" offset=\"0x{off:x}\" size=\"{size}\" val=\"0x{val:x}\"/>");
            }
            writeln!(out, "tracked\t{f:x}\t{x}</tracked_pointset>")?;
        }
        // a function the DWARF importer gives a signature has it written (`dwarf_signature`),
        // or is not derived; a GNU name without one has the signature of its mangling in Java
        // what only the function's own decompile reads: a caller still has its prototype
        let locals_why = match dw.and_then(|d| d.locals.as_deref()) {
            Some(why) => Some(why),
            None if locals_revisit => Some(
                "a stack reference a jump-table case's walk makes past visited code (VarnodeContext.flowStart), \
                     or a stack operand indexed by a register the walk does not know",
            ),
            None if pic_miss => Some("a PIC switch jump whose table is not found (DecompilerSwitchAnalyzer)"),
            None => None,
        };
        if locals_why.is_some() {
            ex.underived.insert((f, Underived::Locals));
        }
        if calls_varargs {
            ex.underived.insert((f, Underived::Overrides));
        }
        if std::env::var_os("GHIDRA_RS_UNDERIVED_DEBUG").is_some() {
            if let Some(why) = locals_why {
                eprintln!("underived-locals\t{f:x}\t{why}");
            }
            if calls_varargs {
                eprintln!(
                    "underived-overrides\t{f:x}\tcalls a function with a variable argument list (FormatStringAnalyzer)"
                );
            }
        }
        if (dw.is_some() && !dwarf_ok)
            || signed.is_some_and(|d| d.is_err() || types_ok.is_err())
            || (dw.is_none() && func.underived)
            || def.is_err()
            || (!img.is_elf() && loader.is_err())
        {
            ex.underived.insert((f, Underived::Function));
            // GHIDRA_RS_UNDERIVED_DEBUG: why, one stderr line per function
            if std::env::var_os("GHIDRA_RS_UNDERIVED_DEBUG").is_some() {
                let mut why = Vec::new();
                match (dw, &sig) {
                    (Some(_), None) => why.push("dwarf: a thunk".to_string()),
                    (Some(_), Some(Err(e))) => why.push(format!("dwarf: {e}")),
                    _ => {}
                }
                if dw.is_some() && proto.is_some() {
                    if archive_proto.is_some() {
                        why.push("dwarf: an archive prototype too".into());
                    }
                    if via.is_some() {
                        why.push("dwarf: one jump to another function".into());
                    }
                    if !dwarf_ok && archive_proto.is_none() && via.is_none() {
                        let not = types_ok.as_ref().err().map_or("", |w| w.as_str());
                        why.push(format!("dwarf: a data type that is not written ({not})"));
                    }
                }
                if dw.is_none() && func.underived {
                    why.push("no dwarf: the function's own mark (GNU name, archive)".into());
                }
                if def.is_err() {
                    why.push("the archive definition of a thunk or of a function it jumps to".into());
                }
                eprintln!("underived-function\t{f:x}\t{}", why.join("; "));
            }
        }
        // Function ID's plate comment, then the Demangler analyzer's; on ELF the DWARF importer's
        // (it runs first). A GNU name's plate comment is not written: the demangler adds one
        // (DemangledObject.applyTo, applyPlateCommentOnly) unless a symbol of its name in a
        // namespace is at the address (isAlreadyDemangled, DemangledObject.java:400-420), as
        // the DWARF importer's of a function in a namespace
        let plate = match (img.is_elf(), dw) {
            (true, Some(d)) if !func.underived || d.name.rsplit_once("::").is_some_and(|(_, n)| n == func.name) => {
                d.plate.clone()
            }
            (true, _) if func.underived => Err(()),
            (true, _) => Ok(None),
            (false, _) => plate_comment(
                fid.get(&f).map(|a| &a.comment),
                (exports.get(&f).copied())
                    .or(match img.pdb.as_deref().and_then(|p| p.functions.get(&f)).map(|d| &d.name) {
                        Some(PdbName::Raw(raw)) => Some(raw.as_str()),
                        _ => None,
                    })
                    .or(fid.get(&f).map(|a| a.name.as_str())),
                8 * img.ptr_size(),
            ),
        };
        // the exception tables not read: no function's comments are known
        let plate = if (img.is_elf() && eh_sites.is_none()) || pic_miss { Err(()) } else { plate };
        // a DWARF comment whose text is not known in the body
        let plate = match body_ranges[&f].iter().any(|&(a, b)| dwarf_unknown.range(a..=b).next().is_some()) {
            true => Err(()),
            false => plate,
        };
        // DecompileCallback.encodeComments (620-640): the header, then the body's PRE (`user2`)
        // and POST (`user3`) comments by address (no EOL or other plate comment is written here)
        let item = |kind: &str, at: u64, text: &str| {
            format!(
                "<comment type=\"{kind}\"><addr space=\"ram\" offset=\"0x{f:x}\"/>\
                 <addr space=\"ram\" offset=\"0x{at:x}\"/><text>{}</text></comment>",
                esc(text).replace('\n', "&#10;")
            )
        };
        match plate {
            Ok(header) => {
                let mut x = header.map(|t| item("header", f, &t)).unwrap_or_default();
                for (kind, map) in [("user2", &eh_pre), ("user3", &eh_post)] {
                    for &(first, last) in &body_ranges[&f] {
                        for (&at, text) in map.range(first..=last) {
                            x.push_str(&item(kind, at, text));
                        }
                    }
                }
                if !x.is_empty() {
                    writeln!(out, "comments\t{f:x}\t<commentdb>{x}</commentdb>")?;
                }
            }
            Err(()) => {
                ex.underived.insert((f, Underived::Comments));
            }
        }
    }

    // imports: the pointer and the function Java hangs on it
    let mut slots: Vec<(&u64, &(String, String))> = img.imports.iter().collect();
    slots.sort();
    for (&slot, (_, raw)) in slots {
        if img.is_elf() {
            // the GOT markup below defines the slot: a pointer to the EXTERNAL block, no external reference
            targets.remove(&slot);
            continue;
        }
        let mut func = Func { name: raw.clone(), import: Some(slot), ..Func::default() };
        if !ex.protos.by_name.contains_key(raw) {
            func.name_from(raw, ms_arch(img));
        }
        let name = &func.name;
        let sym = format!(
            "<doc id=\"0x0\"><mapsym><externrefsymbol name=\"{}_exref\"><addr space=\"ram\" offset=\"0x{slot:x}\"/>\
             </externrefsymbol><addr space=\"ram\" offset=\"0x{slot:x}\" size=\"1\"/><rangelist/></mapsym></doc>",
            esc(name)
        );
        writeln!(out, "data\t{slot:x}\t{}\t{sym}", ex.ptr)?;
        // a `__cdecl` function pops nothing: its extrapop is known without a prototype
        let cdecl = func.model == Some("__cdecl");
        // without a prototype of the archives: the purge the loader gave it
        let loader = match cdecl || ex.protos.by_name.contains_key(name) {
            true => Ok(None),
            false => loader_purge(img, lib_exports, slot),
        };
        let purge = cdecl.then_some(0).or(loader.ok().flatten());
        let xml = ex.function_xml(&func, slot, 2, purge, an.noreturn.contains(&slot), "", None, None);
        writeln!(out, "extref\t{slot:x}\t{xml}")?;
        if func.underived || loader.is_err() {
            ex.underived.insert((slot, Underived::Function));
        }
        targets.remove(&slot);
    }

    // ELF: the EXTERNAL block's functions, one-byte thunks of the external functions
    // (ElfProgramBuilder.java:2140-2152), with the default model's extrapop and a PRE comment of
    // the versioned names (ElfProgramBuilder.java:2031-2041; DecompileCallback.java:583, `user2`).
    // One the archive has a definition for takes its prototype; a GNU name is the demangler's
    let mut ext_noreturn = HashSet::new();
    for (slot, to) in &img.got_external {
        if an.noreturn.contains(slot) {
            ext_noreturn.insert(*to);
        }
    }
    for x in img.externals.iter().filter(|x| x.func) {
        let a = x.addr;
        let mut func = Func::default();
        func.name_from(&x.name, None);
        let def = archived(&ex, Some(a), &func.name);
        let proto = def.unwrap_or(None).map(|d| (d, false));
        let xml = ex.function_xml(&func, a, 1, None, ext_noreturn.contains(&a), "", proto, None);
        writeln!(out, "func\t{a:x}\t{xml}\nbody\t{a:x}\t{a:x}-{a:x}")?;
        if func.underived || def.is_err() {
            ex.underived.insert((a, Underived::Function));
        }
        if !x.versions.is_empty() {
            writeln!(
                out,
                "comments\t{a:x}\t<commentdb><comment type=\"user2\"><addr space=\"ram\" offset=\"0x{a:x}\"/>\
                 <addr space=\"ram\" offset=\"0x{a:x}\"/><text>{}</text></comment></commentdb>",
                esc(&x.versions.join("\n")).replace('\n', "&#10;")
            )?;
        }
    }

    let mut defs = ex.reference_data(&mut targets, &code_refs);
    // ELF: the GOT markup (ElfDefaultGotPltMarkup.processGOTSections and processGOT,
    // ElfDefaultGotPltMarkup.java:78-93, 360-415): a pointer at every word of an initialized
    // `.got*` block, holding what the relocations wrote (an EXTERNAL entry for an import)
    if img.is_elf() {
        for s in img.sections.iter().filter(|s| s.name.starts_with(".got") && s.zero_tail == 0) {
            for a in (s.addr..s.addr + s.data.len() as u64 / 8 * 8).step_by(8) {
                // as it is: the EXTERNAL block of an image above 4 GiB is out of `read_ptr`'s reach
                let o = (a - s.addr) as usize;
                let v = crate::analysis::ptr_value(&s.data[o..o + 8], img.lang.big_endian).unwrap_or(0);
                defs.insert(a, Def::Ptr(v));
            }
        }
    }
    if let Some(model) = strings {
        ex.ascii_strings(&mut defs, model);
    }

    // labels at instructions: a function's name, `LAB_` where something refers to one
    for (&a, i) in &an.insns {
        let _ = i;
        if let Some(f) = ex.funcs.get(&a).filter(|_| an.bodies.contains_key(&a)) {
            // a function of the PDB is labelled with its namespaces
            let ns = if img.pdb.is_some() { f.ns.as_slice() } else { &[] };
            let name = ns.iter().chain([&f.name]).map(String::as_str).collect::<Vec<_>>().join("_");
            writeln!(out, "label\t{a:x}\t{name}")?;
        } else if cases.contains(&a) {
            ex.underived.insert((a, Underived::Label));
        } else if code_refs.contains(&a) || targets.contains_key(&a) {
            writeln!(out, "label\t{a:x}\tLAB_{a:08x}")?;
            if ex.range_at(a).is_none() {
                // code outside every function: a label without data
                let ro = if ex.writable(a) { "" } else { " readonly=\"true\"" };
                writeln!(
                    out,
                    "data\t{a:x}\t1\t<doc id=\"0x0\"><mapsym><labelsym id=\"0x0\" name=\"LAB_{a:08x}\" typelock=\"true\" \
                     namelock=\"true\"{ro} merge=\"false\" cat=\"-1\"/><addr space=\"ram\" offset=\"0x{a:x}\" size=\"1\"/>\
                     <rangelist/></mapsym></doc>"
                )?;
            }
        }
    }

    // data symbols: what the references define, and a plain symbol at every other reference
    let undefined = ex.typeref("undefined");
    let pointer = format!("<type name=\"\" metatype=\"ptr\" size=\"{}\">{undefined}</type>", ex.ptr);
    let mut covered = 0u64; // the end of the data symbol before
    let mut defined: Vec<(u64, u64)> = Vec::new(); // instructions and data with a data-type
                                                   // the RTTI analyzer runs before the Reference analyzer (priority 599), so what that one would
                                                   // define over its data is not made
    let mut rtti = rtti_data(img, an, &pointer);
    // the data the PDB has a type for; what the analyzers would define in it is not made
    let debug = img.pdb.as_deref().map(|p| &p.data).filter(|d| !d.is_empty());
    // `cleared`: what the RTTI analyzer took away of it. The PDB's type lay there when constant propagation
    // ran, so that one sized nothing in it
    let (cleared, typed): (Vec<(u64, u64)>, Vec<_>) = debug.map_or_else(Default::default, |d| {
        let ranges = d.iter().filter_map(|(&a, d)| Some((a, a + d.ty.as_ref()?.1)));
        ranges.filter(|r| img.block_of(r.0).is_some()).partition(|r| under_rtti(an, ex.ptr, *r))
    });
    if let Some(debug) = debug {
        public_names(&mut rtti, debug, 8 * img.ptr_size());
        let clear = |a: u64, end: u64| {
            let next = typed.partition_point(|r| r.0 < end);
            next == 0 || typed[next - 1].1 <= a
        };
        let ptr = ex.ptr;
        // a string of a public symbol's name is one of any length (DemangledString.applyTo)
        // lean: not a UTF-16 one that no reference made. Upgrade: its length and `u_` label
        for (&a, _) in debug.iter().filter(|(_, d)| matches!(&d.name, PdbName::Raw(n) if n.starts_with("??_C@_0"))) {
            let Some(s) = img.block_of(a) else { continue };
            let text: Vec<u8> = s.data[(a - s.addr) as usize..].iter().copied().take_while(|b| *b != 0).collect();
            let label = string_label("s_", text.iter().map(|b| char::from(*b)));
            defs.entry(a).or_insert(Def::Str { len: text.len() as u64 + 1, wide: false, label });
        }
        defs.retain(|&a, d| clear(a, a + d.len(ptr)));
        for &a in debug.keys().filter(|a| img.block_of(**a).is_some()) {
            targets.entry(a).or_default();
        }
    }
    let addrs: BTreeSet<u64> = targets.keys().chain(defs.keys()).chain(rtti.keys()).chain(&outside).copied().collect();
    // the last address of the program's space
    let space_end = if ex.ptr == 8 { u64::MAX } else { u32::MAX.into() };
    for &a in &addrs {
        if outside.contains(&a) {
            // no data is made outside memory (`createPointedToData`,
            // ConstantPropagationContextEvaluator.java:254): the reference's label alone
            writeln!(
                out,
                "data\t{a:x}\t1\t<doc id=\"0x0\"><mapsym><labelsym id=\"0x0\" name=\"DAT_{a:08x}\" typelock=\"true\" \
                 namelock=\"true\" merge=\"false\" cat=\"-1\"/><addr space=\"ram\" offset=\"0x{a:x}\" size=\"1\"/>\
                 <rangelist/></mapsym></doc>"
            )?;
            continue;
        }
        match rtti.get(&a) {
            Some(Ok(RttiData { name, size, ty, ns, string, .. })) => {
                if let Some(chars) = string {
                    writeln!(out, "string\t{a:x}\t{size}\t{chars}")?;
                }
                let doc = format!("<doc id=\"0x{:x}\">", ex.ns_id(ns));
                let sym = ex.symbol_xml(name, a, *size, ty).replacen("<doc id=\"0x0\">", &doc, 1);
                writeln!(out, "data\t{a:x}\t{size}\t{sym}")?;
                covered = a + size;
                defined.push((a, a + size));
                continue;
            }
            Some(Err(())) => {
                if ex.ptr == 8 {
                    covered = a + an.rtti.data[&a].size(ex.ptr).max(1);
                    ex.underived.insert((a, Underived::Data(covered - 1)));
                    defined.push((a, covered));
                } else {
                    ex.underived.insert((a, Underived::Label));
                }
                continue;
            }
            None => {}
        }
        let skip = a < covered || img.block_of(a).is_none() || (!img.is_elf() && img.imports.contains_key(&a));
        if skip || ex.range_at(a).is_some() || ex.insn_at(a).is_some() {
            continue; // code: its label is written above
        }
        let debug = debug.and_then(|d| d.get(&a));
        let of_type =
            debug.and_then(|d| Some((d, d.ty.as_ref()?))).filter(|(_, t)| !under_rtti(an, ex.ptr, (a, a + t.1)));
        if let Some((d, (ty, size))) = of_type {
            if ex.note_types(ty).is_err() {
                if ex.ptr == 8 {
                    covered = a + (*size).max(1);
                    ex.underived.insert((a, Underived::Data(covered - 1)));
                    defined.push((a, covered));
                    continue;
                }
                ex.underived.insert((a, Underived::Label));
            }
            let (ns, name) = pdb_data_name(&d.name, None, 8 * img.ptr_size());
            let doc = format!("<doc id=\"0x{:x}\">", ex.ns_id(&ns));
            let sym = ex.symbol_xml(&name, a, *size, ty).replacen("<doc id=\"0x0\">", &doc, 1);
            writeln!(out, "data\t{a:x}\t{size}\t{sym}")?;
            covered = a + size;
            defined.push((a, a + size));
            continue;
        }
        // room up to the next reference or defined data
        let next = addrs.range(a + 1..).next().copied().unwrap_or(space_end);
        // room for the data constant propagation sizes: `createData`
        // (ConstantPropagationContextEvaluator.java:292-362) asks only for undefined data starting
        // at the address and clears the undefined data in its way (CLEAR_ALL_UNDEFINED_CONFLICT_DATA),
        // so a plain reference inside becomes offcut and has no data of its own. An instruction or the
        // block's end there keeps the data from being made (the exception of DataUtilities.createData).
        // A pointer or a string inside is made later, by the Reference analyzer, which clears the sized
        // data again (OperandReferenceAnalyzer.clearAllUndefined, java:890-921): the same single byte.
        // A vftable inside is taken the same way (its order in Java was not read)
        // lean: the lower address wins whatever the order; Java goes by the order the accesses were
        // walked in where three sized accesses overlap in a chain
        let room = |size: u64| {
            let end = a.saturating_add(size);
            let inside = |x: &u64| !outside.contains(x) && !defs.contains_key(x) && !rtti.contains_key(x);
            addrs.range(a + 1..end).all(inside)
                && (a + 1..end).all(|x| ex.range_at(x).is_none() && ex.insn_at(x).is_none())
                && img.block_of(a).is_some_and(|s| end <= s.addr + s.data.len() as u64)
        };
        // an import's slot inside is a pointer the loader made: `createData` fails on it
        // (DataUtilities.checkEnoughSpace), also where no reference lies between
        let free = |size: u64| !(a + 1..a.saturating_add(size)).any(|x| img.imports.contains_key(&x));
        // lean: one size seen: that size. Several: the last one seen that ends before the next
        // reference, as the order here (instruction addresses, then the walks) is not the order of
        // Java's walks, whose last access wins (java:292-297, 356); a wide access seen last here
        // would take a neighbor Java keeps (mercs2's 0xb93b78: 4 and 8 bytes, 0xb93b7c behind it).
        // Where none ends before it, the last one seen that has room, as with one size: Java never
        // leaves a single byte there (mercs2's 0x179b800: 4 and 8 bytes, 0x179b801 referenced).
        // The upgrade is the sized accesses in the order of `constprop.rs`'s walks
        let seen = targets.get(&a).map_or(Target::default(), |t| *t).seen();
        let mut first = seen.clone();
        let sized = match (first.next(), first.next()) {
            (Some(s), None) => Some(s).filter(|&s| free(s) && (a + s <= next || room(s))),
            (Some(_), Some(_)) => {
                seen.clone().find(|&s| a + s <= next && free(s)).or_else(|| seen.clone().find(|&s| free(s) && room(s)))
            }
            _ => None,
        }
        .filter(|_| {
            let before = cleared.partition_point(|r| r.0 <= a);
            before == 0 || cleared[before - 1].1 <= a
        })
        .unwrap_or(0);
        let def = defs.get(&a).filter(|d| rtti.range(a + 1..a.saturating_add(d.len(ex.ptr))).next().is_none());
        let (name, size, ty) = match def {
            Some(Def::Ptr(to)) if img.is_elf() => {
                // SymbolUtilities.getDynamicName: `PTR_<pointee>_<address>`; `PTR_<address>` where the
                // value is no memory address, as the GOT markup removes its reference
                // (ElfDefaultGotPltMarkup.isValidPointer, java:603-615); a symbol of the symbol
                // tables there (`_GLOBAL_OFFSET_TABLE_`) or a pointer into an EXTERNAL entry: data
                // labels and offcut names are not ported
                let ext = img.external_block.filter(|(f, l)| (*f..=*l).contains(to));
                let name = match ext.map(|_| img.externals.iter().find(|x| x.addr == *to)) {
                    _ if img.elf_named.contains(&a) => None,
                    Some(x) => x.map(|x| format!("PTR_{}_{a:08x}", x.name)),
                    None if img.block_of(*to).is_none() => Some(format!("PTR_{a:08x}")),
                    None => Some(format!("PTR_{}_{a:08x}", pointee_name(&ex, &defs, &rtti, *to))),
                };
                let Some(name) = name else {
                    ex.underived.insert((a, Underived::Label));
                    continue;
                };
                (name, ex.ptr, pointer.clone())
            }
            Some(Def::Ptr(to)) if ex.ptr == 8 && matches!(rtti.get(to), Some(Err(()))) => {
                // named after RTTI data whose name is not derived
                covered = a + ex.ptr;
                ex.underived.insert((a, Underived::Data(covered - 1)));
                defined.push((a, covered));
                continue;
            }
            Some(Def::Ptr(to)) => {
                (format!("PTR_{}_{a:08x}", pointee_name(&ex, &defs, &rtti, *to)), ex.ptr, pointer.clone())
            }
            Some(Def::Str { len, wide, label }) => {
                let (elem, n) = if *wide { ("wchar_t", len / 2) } else { ("char", *len) };
                let ty = format!(
                    "<type name=\"\" metatype=\"array\" size=\"{len}\" arraysize=\"{n}\">{}</type>",
                    ex.typeref(elem)
                );
                // the characters before the terminator (zero bytes may follow it)
                let chars = img.block_of(a).map_or(0, |s| {
                    s.data[(a - s.addr) as usize..].iter().take(*len as usize).take_while(|&&b| b != 0).count()
                });
                let plain = if *wide { "-".to_string() } else { chars.to_string() };
                writeln!(out, "string\t{a:x}\t{len}\t{plain}")?;
                (format!("{label}_{a:08x}"), *len, ty)
            }
            None if sized >= 1 => (format!("DAT_{a:08x}"), sized, ex.typeref(&format!("undefined{sized}"))),
            None => (format!("DAT_{a:08x}"), 1, undefined.clone()),
        };
        let (ns, name) = match debug {
            Some(d) => pdb_data_name(&d.name, def, 8 * img.ptr_size()),
            None => (Vec::new(), name),
        };
        let doc = format!("<doc id=\"0x{:x}\">", ex.ns_id(&ns));
        let sym = ex.symbol_xml(&name, a, size, &ty).replacen("<doc id=\"0x0\">", &doc, 1);
        writeln!(out, "data\t{a:x}\t{size}\t{sym}")?;
        covered = a + size;
        if ty != undefined {
            defined.push((a, a + size));
        }
    }

    // the fields of the TEB block (`ThreadEnvironmentBlock.createBlocksAndSymbols`,
    // java:793-815): the block's bytes are zero, so a character array is an empty string, and
    // `Self` is marked constant (`markDataAsConstant`)
    if let Some((teb, _)) = ex.teb {
        for (a, size, name, ty) in teb_fields(teb, ex.ptr) {
            if ty.contains("char") {
                writeln!(out, "string\t{a:x}\t{size}\t0")?;
            }
            let mut sym = ex.symbol_xml(name, a, size, &ty);
            if name == "Self" {
                sym = sym.replacen(" merge=", " readonly=\"true\" merge=", 1);
            }
            writeln!(out, "data\t{a:x}\t{size}\t{sym}")?;
        }
    }

    // the undefined bytes of the blocks that are not writable: Java gives each one without a
    // symbol a read-only `UNK_` symbol of one byte
    defined.extend(an.insns.iter().map(|(&a, i)| (a, a + i.len as u64)));
    defined.extend(img.imports.keys().map(|&s| (s, s + ex.ptr)));
    defined.sort_unstable();
    for s in img.sections.iter().filter(|s| !ex.writable(s.addr)) {
        let end = s.addr + s.data.len() as u64;
        let mut at = s.addr;
        let lo = defined.partition_point(|d| d.1 <= s.addr);
        for &(first, last) in defined[lo..].iter().take_while(|d| d.0 < end).chain([&(end, end)]) {
            if first > at && !(at..first).all(|b| targets.contains_key(&b)) {
                writeln!(out, "undef\t{at:x}\t{:x}\tUNK_", first - 1)?;
            }
            at = at.max(last);
        }
    }

    // flow overrides (`call_return`)
    for (&a, i) in &an.insns {
        if call_return(an, &ex.funcs, owner.get(&a).copied(), a, i) {
            writeln!(out, "override\t{a:x}\tCALL_RETURN")?;
        }
    }

    // the namespaces of the records (`getNamespacePath`: the global one, then each by its id)
    let mut spaces: Vec<(&Vec<String>, &u64)> = ex.ns_ids.iter().collect();
    spaces.sort_by_key(|s| s.1);
    for (path, id) in spaces.into_iter().filter(|s| ex.ns_used.contains(s.1)) {
        let mut x = "<parent><val/>".to_string();
        for n in 1..=path.len() {
            let _ = write!(x, "<val id=\"0x{:x}\">{}</val>", ex.ns_ids[&path[..n]], esc(&path[n - 1]));
        }
        writeln!(out, "ns\t{id:x}\t{x}</parent>")?;
    }
    for (a, what) in &ex.underived {
        writeln!(out, "underived\t{a:x}\t{what}")?;
    }
    for id in &ex.types {
        match (ex.protos.types.get(id), dwarf_types.get(id)) {
            (Some(rec), _) | (None, Some(Ok(rec))) => writeln!(out, "type\t{id}\t{rec}")?,
            _ => {}
        }
    }
    if !ex.types.contains(UNDEFINED.0) {
        writeln!(out, "type\t{}\t{}", UNDEFINED.0, UNDEFINED.1)?;
    }
    if !rtti.is_empty() {
        for (_, id, rec) in rtti_types(ex.ptr) {
            writeln!(out, "type\t{id}\t{}", rec.replace("DWORD", DWORD))?;
        }
    }
    if ex.teb.is_some() {
        for (id, rec) in TEB_TYPES.iter().filter(|t| !ex.types.contains(t.0)) {
            let rec = if ex.ptr == 8 && *id == CLIENT_ID_ID { CLIENT_ID64 } else { rec };
            writeln!(out, "type\t{id}\t{rec}")?;
        }
    }
    Ok(())
}

/// The namespaces and the name the data of a PDB symbol has: a mangled name as the Demangler analyzer
/// leaves it, a string's by its text (`DemangledString`). `arch`: as `ms_arch`.
fn pdb_data_name(name: &PdbName, def: Option<&Def>, arch: u32) -> (Vec<String>, String) {
    let raw = match name {
        PdbName::Path(ns, name) => return (ns.clone(), name.clone()),
        PdbName::Raw(raw) => raw,
    };
    if let (true, Some(Def::Str { label, .. })) = (raw.starts_with("??_C@"), def) {
        return (Vec::new(), label.clone());
    }
    let ctx = crate::mdmang::Context { arch, is_function: false };
    match crate::mdmang::microsoft_demangle(raw, ctx) {
        Ok(Some(d)) if raw.starts_with('?') => {
            let ns = d.namespace.iter().rev().map(|n| ensure_name_length(&n.name)).collect();
            (ns, d.name.map_or_else(|| raw.clone(), |n| ensure_name_length(&n)))
        }
        _ => (Vec::new(), raw.clone()),
    }
}

/// The names functions have from the PDB (of its own symbol, else of a public one) and from the loader
/// (`loader_labels`), as the facts have them: ahead of an export's and of Function ID's.
pub(crate) fn symbol_names(img: &Image) -> BTreeMap<u64, String> {
    let functions = img.pdb.iter().flat_map(|p| &p.functions);
    let mut names: BTreeMap<u64, String> =
        functions.map(|(&f, d)| (f, function_name(&d.name, 8 * img.ptr_size()))).collect();
    names.extend(loader_labels(img));
    names
}

fn function_name(name: &PdbName, arch: u32) -> String {
    let mut func = Func::default();
    if let PdbName::Raw(raw) = name {
        func.name_from(raw, Some(arch));
    }
    let (ns, name) = match name {
        PdbName::Raw(raw) if !cpp_name(raw) => (func.ns, func.name),
        _ => pdb_data_name(name, None, arch),
    };
    ns.into_iter().chain([name]).collect::<Vec<_>>().join("::")
}

/// The part of a pointer's name that names what it points to: the label there without its
/// address (`SymbolUtilities.getDynamicName`: `PTR_FUN_`, `PTR_DAT_`, `PTR_LAB_`, `PTR_PTR_`).
fn pointee_name(
    ex: &Exporter,
    defs: &BTreeMap<u64, Def>,
    rtti: &BTreeMap<u64, Result<RttiData, ()>>,
    to: u64,
) -> String {
    if let Some(f) = ex.funcs.get(&to).filter(|_| ex.an.bodies.contains_key(&to)) {
        return if f.name.ends_with(&format!("_{to:08x}")) {
            f.name[..f.name.len() - 9].to_string()
        } else {
            f.name.clone()
        };
    }
    if let Some(Ok(rec)) = rtti.get(&to) {
        return rec.name.strip_suffix(&format!("_{to:08x}")).unwrap_or(&rec.name).to_string();
    }
    if let Some(d) = ex.img.pdb.as_deref().and_then(|p| p.data.get(&to)) {
        return pdb_data_name(&d.name, defs.get(&to), 8 * ex.img.ptr_size()).1;
    }
    match defs.get(&to) {
        _ if ex.an.insns.contains_key(&to) => "LAB".into(),
        Some(Def::Ptr(_)) => "PTR".into(),
        Some(Def::Str { label, .. }) => label.clone(),
        None => "DAT".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names of `--functions` are those of the facts.
    #[test]
    fn the_names_of_public_symbols() {
        let name = |raw: &str| function_name(&PdbName::Raw(raw.into()), 32);
        assert_eq!([name("_main"), name("@Fast@8"), name("?f@ns@@YAHXZ")], ["main", "Fast", "ns::f"]);
        // `_Init@8` stays, as in the facts
        let mut f = Func::default();
        f.named("_Init@8", 32);
        assert_eq!((f.name.as_str(), name("_Init@8").as_str()), ("_Init@8", "_Init@8"));
        // 64 bits: only `__vectorcall` decorates a C name, and its prototype is not derived
        for (raw, shown, underived) in [
            ("_main", "_main", false),
            ("@Fast@8", "@Fast@8", false),
            ("_Init@8", "_Init@8", false),
            ("Vec@@16", "Vec", true),
        ] {
            let mut f = Func::default();
            f.named(raw, 64);
            assert_eq!((f.name.as_str(), f.model, f.underived), (shown, None, underived));
            assert_eq!(function_name(&PdbName::Raw(raw.into()), 64), shown);
        }
    }

    /// A 64-bit program at 0x140001000 whose entry point is a jump to the function at 0x140001010, with data
    /// at 0x140002000 the code reads, and a PDB with these names.
    fn entry_that_jumps(entry: Option<PdbName>) -> (Image, Sleigh) {
        let lang = &crate::lang::x86::X86_64_WIN;
        let sl = lang.load_sleigh(&lang.sla_path()).unwrap();
        let section = |name: &str, exec, addr, data| crate::analysis::Section {
            name: name.into(),
            exec,
            readonly: true,
            zero_tail: 0,
            addr,
            data,
        };
        let mut text = vec![0xcc; 0x20];
        text[..5].copy_from_slice(&[0xe9, 0x0b, 0, 0, 0]); // JMP 0x140001010
        text[0x10..0x17].copy_from_slice(&[0x8b, 5, 0xea, 0x0f, 0, 0, 0xc3]); // MOV EAX,[0x140002000]; RET
        let sections =
            vec![section(".text", true, 0x1_4000_1000, text), section(".rdata", false, 0x1_4000_2000, vec![0; 0x20])];
        let function = |name| crate::pdb::applied::Function { name, signature: None, noreturn: false, purge: None };
        let mut pdb = crate::pdb::applied::Applied::default();
        pdb.functions.extend(entry.map(|n| (0x1_4000_1000, function(n))));
        pdb.functions.insert(0x1_4000_1010, function(PdbName::Raw("Vec@@16".into())));
        let ty = Some(("<typeref name=\"node\" id=\"0x1\"/>".to_string(), 16));
        let record = "<type name=\"node\" id=\"0x1\" metatype=\"struct\" size=\"16\" alignment=\"8\"/>";
        pdb.types.insert("1".into(), Ok(record.into()));
        let name = PdbName::Path(Vec::new(), "g_node".into());
        pdb.data.insert(0x1_4000_2000, crate::pdb::applied::Data { name, ty, mangled: None });
        let img = Image { sections, lang, entry: Some(0x1_4000_1000), pdb: Some(pdb.into()), ..Image::default() };
        (img, sl)
    }

    /// The entry point of a 64-bit program that is only a jump is a thunk named `entry`, also over a public C
    /// name of the PDB; a `__vectorcall` name of the PDB is without its `@@16`, and typed data of the PDB has
    /// its type.
    #[test]
    fn a_64_bit_entry_that_is_a_jump() {
        let raw = |n: &str| Some(PdbName::Raw(n.into()));
        for (pdb, name) in [(None, "entry"), (raw("mainCRTStartup"), "entry"), (raw("?start@@YAHXZ"), "start")] {
            let (img, sl) = entry_that_jumps(pdb.clone());
            let an = Analysis::run(&img, &sl, &[0x1_4000_1000, 0x1_4000_1010], true).unwrap();
            let funcs = name_functions(&img, &an, &BTreeMap::new(), &Protos::default());
            assert_eq!(funcs[&0x1_4000_1000].name, name);
            assert_eq!(symbol_names(&img)[&0x1_4000_1000], name);
            assert_eq!(funcs[&0x1_4000_1010].name, "Vec");
            assert_eq!(symbol_names(&img).get(&0x1_4000_1010).map(String::as_str), Some("Vec"));
            let out = facts(&img, &an, &sl);
            assert!(out.contains("data\t140002000\t16\t") && out.contains("<typeref name=\"node\""), "{out}");
            assert!(out.contains("type\t1\t<type name=\"node\""), "{out}");
            assert!(!out.contains("underived\t140002000"), "{out}");
            if name == "entry" {
                assert_eq!(funcs[&0x1_4000_1000].thunked, Some(0x1_4000_1010));
                assert!(call_returns(&img, &an, &BTreeMap::new()).is_empty());
                assert!(out.contains("label\t140001000\tentry") && !out.contains("override\t"), "{out}");
            }
        }
    }

    /// Data of a 64-bit program whose type is not written is marked to its last byte: a read inside it fails.
    #[test]
    fn data_of_a_type_that_is_not_written_is_marked_whole() {
        let (mut img, sl) = entry_that_jumps(None);
        img.pdb.as_mut().unwrap().types.insert("1".into(), Err("not ported".into()));
        let an = Analysis::run(&img, &sl, &[0x1_4000_1000, 0x1_4000_1010], true).unwrap();
        let out = facts(&img, &an, &sl);
        assert!(out.contains("underived\t140002000\tdata\t14000200f") && !out.contains("data\t140002000\t16"), "{out}");
    }

    /// A thunk of the entry point is named `entry` as that is, whichever comes first, with the prototype of
    /// the end of the chain: a function, or an import.
    #[test]
    fn a_thunk_of_a_64_bit_entry_that_is_a_jump() {
        let (below, entry, above, end, slot) =
            (0x1_4000_1000, 0x1_4000_1010, 0x1_4000_1020, 0x1_4000_1030, 0x1_4000_2000);
        for import in [false, true] {
            let (mut img, sl) = entry_that_jumps(None);
            let mut text = vec![0xcc; 0x40];
            text[..5].copy_from_slice(&[0xe9, 0x0b, 0, 0, 0]); // JMP entry
            text[0x10..0x15].copy_from_slice(&[0xe9, 0x1b, 0, 0, 0]); // JMP end
            text[0x20..0x25].copy_from_slice(&[0xe9, 0xeb, 0xff, 0xff, 0xff]); // JMP entry
            if import {
                text[0x30..0x36].copy_from_slice(&[0xff, 0x25, 0xca, 0x0f, 0, 0]); // JMP [slot]
                img.imports.insert(slot, ("a.dll".into(), "Far".into()));
            } else {
                text[0x30..0x33].copy_from_slice(&[0x31, 0xc0, 0xc3]); // XOR EAX,EAX; RET
            }
            img.sections[0].data = text;
            (img.entry, img.pdb) = (Some(entry), None);
            let an = Analysis::run(&img, &sl, &[below, entry, above, end], true).unwrap();
            let funcs = name_functions(&img, &an, &BTreeMap::new(), &Protos::default());
            assert_eq!(funcs[&end].name, if import { "Far" } else { "FUN_140001030" });
            for f in [below, entry, above] {
                assert_eq!((funcs[&f].name.as_str(), funcs[&f].ns.len()), ("entry", 0), "{f:x}");
                assert_eq!((funcs[&f].thunked, funcs[&f].import), (Some(end), import.then_some(slot)), "{f:x}");
            }
        }
    }

    /// The names of the loader in the facts, the CSV and the console prelude, in 32 and 64 bits: a callback
    /// that is a jump is a thunk with its own name, one that is exported has the callback's name and the
    /// export's calling convention, and the entry has one in 64 bits. A symbol of a PDB with a signature is
    /// ahead of them, a public C name is not.
    #[test]
    fn the_names_of_the_loader() {
        use crate::analysis::pe::tests::{with_tls, BASE};
        let (entry, jump, exported, end) = (BASE + 0x1000, BASE + 0x1010, BASE + 0x1020, BASE + 0x1030);
        for lang in [&crate::lang::x86::X86, &crate::lang::x86::X86_64_WIN] {
            let wide = lang.ptr_size == 8;
            let sl = lang.load_sleigh(&lang.sla_path()).unwrap();
            // `jump` is in the list again: the first label names it
            let mut img = with_tls(lang, 16, 0x2000, &[jump, exported, jump]);
            let mut data = vec![0xcc; 0x40];
            for (at, code) in [(0, &[0xc3][..]), (0x10, &[0xe9, 0x1b, 0, 0, 0]), (0x20, &[0xc3]), (0x30, &[0xc3])] {
                data[at..at + code.len()].copy_from_slice(code);
            }
            let text = crate::analysis::Section {
                name: ".text".into(),
                exec: true,
                readonly: true,
                zero_tail: 0,
                addr: entry,
                data,
            };
            img.sections.insert(1, text);
            img.exports = vec![(exported, "@cb@12".into())];
            let an = Analysis::run(&img, &sl, &[entry, jump, exported, end], true).unwrap();
            let first = if wide { "entry" } else { "FUN_00401000" };

            let funcs = name_functions(&img, &an, &BTreeMap::new(), &Protos::default());
            let names: Vec<&str> = funcs.values().map(|f| f.name.as_str()).collect();
            assert_eq!(names, [first, "tls_callback_0", "tls_callback_1", "FUN_00401030"]);
            assert_eq!(funcs[&jump].thunked, Some(end));
            if !wide {
                assert_eq!(funcs[&exported].model, Some("__fastcall"));
            }
            let out = facts(&img, &an, &sl);
            for (f, name) in [(jump, "tls_callback_0"), (exported, "tls_callback_1"), (entry, first)] {
                assert!(out.contains(&format!("label\t{f:x}\t{name}")), "{name}: {out}");
            }

            let mut csv = Vec::new();
            crate::scripts::export_functions(&img, &an, &BTreeMap::new(), &mut csv).unwrap();
            let csv = String::from_utf8(csv).unwrap();
            let named: Vec<&str> = csv.lines().skip(1).filter_map(|l| l.split(',').nth(2)).collect();
            let quoted = |n: &str| csv.contains(&format!(",\"{n}\",")) || named.contains(&n);
            assert!(quoted("tls_callback_0") && quoted("tls_callback_1") && quoted("entry") == wide, "{csv}");

            let prelude = crate::console::prelude(&img, &an, &BTreeMap::new());
            let maps: Vec<&str> = prelude.lines().filter(|l| l.starts_with("map function")).collect();
            assert!(maps[1].ends_with(" tls_callback_0") && maps[2].ends_with(" tls_callback_1"), "{prelude}");
            assert_eq!(maps[0].ends_with(" entry"), wide, "{prelude}");

            let function =
                |name, signature| crate::pdb::applied::Function { name, signature, noreturn: false, purge: None };
            let mut pdb = crate::pdb::applied::Applied::default();
            let path = PdbName::Path(Vec::new(), "on_thread".into());
            pdb.functions.insert(jump, function(path, Some(Ok(String::new()))));
            pdb.functions.insert(exported, function(PdbName::Raw("@cb@12".into()), None));
            (img.pdb, img.exports) = (Some(pdb.into()), Vec::new());
            let funcs = name_functions(&img, &an, &BTreeMap::new(), &Protos::default());
            assert_eq!((funcs[&jump].name.as_str(), funcs[&exported].name.as_str()), ("on_thread", "tls_callback_1"));
            assert_eq!(funcs[&exported].model, (!wide).then_some("__fastcall"));
            let names = symbol_names(&img);
            assert_eq!((names[&jump].as_str(), names[&exported].as_str()), ("on_thread", "tls_callback_1"));
        }
    }

    /// A callback, or the entry in 64 bits, that is a jump through an import slot, and a thunk of it: the
    /// record has the loader's label as name, and the prototype and the purge of the import. One that jumps to a
    /// function has the call fixup of that.
    #[test]
    fn a_labelled_thunk_has_the_prototype_of_its_import() {
        use crate::analysis::pe::tests::{with_tls, BASE};
        let (label, thunk, end, slot) = (BASE + 0x1000, BASE + 0x1010, BASE + 0x1020, BASE + 0x2200);
        let far = "<doc id=\"0x0\"><mapsym><function id=\"0x0\" name=\"Far\" size=\"@SIZE@\">\
                   <addr space=\"ram\" offset=\"@ADDR@\"/><localdb lock=\"false\" main=\"stack\"><scope name=\"Far\">\
                   <parent id=\"0x0\"/><rangelist/><symbollist><mapsym><symbol name=\"reason\"/></mapsym></symbollist>\
                   </scope></localdb><prototype extrapop=\"16\" model=\"__stdcall\"/></function></mapsym></doc>";
        let protos = Protos::parse(&format!("ghidra-rs-protos 1\nproto\tFar\t{far}\n")).unwrap();
        for (lang, name) in [(&crate::lang::x86::X86, "tls_callback_0"), (&crate::lang::x86::X86_64_WIN, "entry")] {
            let wide = lang.ptr_size == 8;
            let sl = lang.load_sleigh(&lang.sla_path()).unwrap();
            let mut img = with_tls(lang, 16, 0x2000, &[label][usize::from(wide)..]);
            let mut data = vec![0xcc; 0x30];
            data[..2].copy_from_slice(&[0xff, 0x25]); // JMP [slot]
            let to = if wide { slot - (label + 6) } else { slot };
            data[2..6].copy_from_slice(&(to as u32).to_le_bytes());
            data[0x10..0x15].copy_from_slice(&[0xe9, 0xeb, 0xff, 0xff, 0xff]); // JMP label
            data[0x20] = 0xc3; // RET
            let text = crate::analysis::Section {
                name: ".text".into(),
                exec: true,
                readonly: true,
                zero_tail: 0,
                addr: label,
                data,
            };
            img.sections.insert(1, text);
            img.imports.insert(slot, ("a.dll".into(), "Far".into()));
            for import in [true, false] {
                if !import {
                    img.sections[1].data[..5].copy_from_slice(&[0xe9, 0x1b, 0, 0, 0]); // JMP end
                    img.exports = vec![(end, "__chkstk".into())];
                }
                let an = Analysis::run(&img, &sl, &[label, thunk, end], true).unwrap();
                let out = facts_with(&img, &an, &sl, Some(&protos));
                for f in [label, thunk] {
                    let rec = out.lines().find(|l| l.starts_with(&format!("func\t{f:x}\t"))).unwrap();
                    assert!(rec.contains(&format!(" name=\"{name}\" size=")), "{rec}");
                    assert!(rec.contains(&format!("<scope name=\"{name}\">")), "{rec}");
                    if import {
                        assert!(rec.contains("name=\"reason\"") && rec.contains("extrapop=\"16\""), "{rec}");
                        assert!(!out.contains(&format!("underived\t{f:x}\tfunction")), "{out}");
                    } else {
                        assert!(rec.contains("<inject>"), "{rec}");
                    }
                }
            }
        }
    }

    /// A callback that is one jump, with a public C name in the PDB: a function of its own where the demangler
    /// takes that for a C function, with its calling convention, and a thunk of it is one of that function; the
    /// thunk stays where the demangler makes nothing of the name, or the store marks it.
    #[test]
    fn a_public_c_name_behind_the_label_breaks_the_thunk() {
        use crate::analysis::pe::tests::{with_tls, BASE};
        let (label, thunk, end, slot) = (BASE + 0x1000, BASE + 0x1010, BASE + 0x1020, BASE + 0x2200);
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        for import in [false, true] {
            let mut img = with_tls(&crate::lang::x86::X86, 16, 0x2000, &[label]);
            let mut data = vec![0xcc; 0x30];
            data[..5].copy_from_slice(&[0xe9, 0x1b, 0, 0, 0]); // JMP end
            if import {
                data[..2].copy_from_slice(&[0xff, 0x25]); // JMP [slot]
                data[2..6].copy_from_slice(&(slot as u32).to_le_bytes());
                img.imports.insert(slot, ("a.dll".into(), "Far".into()));
            }
            data[0x10..0x15].copy_from_slice(&[0xe9, 0xeb, 0xff, 0xff, 0xff]); // JMP label
            data[0x20] = 0xc3; // RET
            let text = crate::analysis::Section {
                name: ".text".into(),
                exec: true,
                readonly: true,
                zero_tail: 0,
                addr: label,
                data,
            };
            img.sections.insert(1, text);
            let mut an = Analysis::run(&img, &sl, &[label, thunk, end], true).unwrap();
            for (raw, marked) in [("_cb", false), ("cb", false), ("_cb", true)] {
                let mut pdb = crate::pdb::applied::Applied::default();
                let public = crate::pdb::applied::Function {
                    name: PdbName::Raw(raw.into()),
                    signature: None,
                    noreturn: false,
                    purge: None,
                };
                pdb.functions.insert(label, public);
                img.pdb = Some(pdb.into());
                an.thunks.remove(&label);
                if marked {
                    an.thunks.insert(label, Some(end));
                }
                let funcs = name_functions(&img, &an, &BTreeMap::new(), &Protos::default());
                let (me, of_me) = (&funcs[&label], &funcs[&thunk]);
                assert_eq!((me.name.as_str(), of_me.name.as_str()), ("tls_callback_0", "tls_callback_0"));
                if raw == "_cb" && !marked {
                    assert_eq!((me.thunked, me.import, me.model), (None, None, Some("__cdecl")));
                    assert_eq!((me.behind.as_deref(), me.key()), (None, "tls_callback_0"));
                    assert_eq!((of_me.thunked, of_me.import, of_me.model), (Some(label), None, Some("__cdecl")));
                    assert_eq!(of_me.key(), "tls_callback_0");
                } else {
                    assert!(me.thunked.is_some() || me.import.is_some(), "{raw} {marked}");
                    assert_eq!(me.model, None);
                    let far = import && !marked;
                    assert_eq!(me.key(), if far { "Far" } else { "thunk_FUN_00401020" });
                }
            }
        }
    }

    /// `setFunctionLabel`: the label of a start pattern is no name where a symbol of the address has it in its
    /// own: the loader's, an export behind that, or a public name of the PDB.
    #[test]
    fn a_start_label_looks_at_every_symbol() {
        use crate::analysis::pe::tests::{with_tls, BASE};
        let at = BASE + 0x1000;
        let mut img = with_tls(&crate::lang::x86::X86, 16, 0x2000, &[at]);
        let (mut an, _) = crate::analysis::tests::bare(&[], &[]);
        an.funcs = [at].into();
        an.start_labels.insert(at, "start_pat".into());
        let public = |raw: &str| {
            let mut pdb = crate::pdb::applied::Applied::default();
            let name = PdbName::Raw(raw.into());
            pdb.functions
                .insert(at, crate::pdb::applied::Function { name, signature: None, noreturn: false, purge: None });
            Some(Box::new(pdb))
        };
        let name = |img: &Image, an: &Analysis| {
            name_functions(img, an, &BTreeMap::new(), &Protos::default())[&at].name.clone()
        };
        assert_eq!(name(&img, &an), "start_pat");
        img.pdb = public("other");
        assert_eq!(name(&img, &an), "start_pat");
        img.pdb = public("my_start_pat");
        assert_eq!(name(&img, &an), "tls_callback_0");
        (img.pdb, img.exports) = (None, vec![(at, "a_start_pat".into())]);
        assert_eq!(name(&img, &an), "tls_callback_0");
    }

    /// The demangler at a function: `_initterm` is the C function `initterm`, `_CIpow` stays.
    #[test]
    fn c_names_the_demangler_takes() {
        assert!(cdecl_c_name("_initterm"));
        assert!(cdecl_c_name("_purecall"));
        assert!(!cdecl_c_name("_CIpow"));
        assert!(!cdecl_c_name("_CIacos"));
        let mut f = Func::default();
        f.named("_CIpow", 32);
        assert_eq!((f.name.as_str(), f.model), ("_CIpow", None));
        f.named("_initterm", 32);
        assert_eq!((f.name.as_str(), f.model), ("initterm", Some("__cdecl")));
    }

    /// `AbstractOrdinalSupportLoader`: the purge of a library's `.exports` file, none for -1, a
    /// value past 1024, a name or a library without one; an ordinal is not ported.
    #[test]
    fn loader_purges_from_an_exports_file() {
        let text = "<?xml version=\"1.0\"?>\n<LIBRARY NAME=\"d3dx9_36.dll\" PATH=\"x\">\n\
                    \x20   <EXPORT ORDINAL=\"1\" NAME=\"D3DXAssembleShader\" PURGE=\"28\" COMMENT=\"\" />\n\
                    \x20   <EXPORT ORDINAL=\"2\" NAME=\"D3DXVec3TransformCoord\" PURGE=\"-1\" COMMENT=\"\" />\n\
                    \x20   <EXPORT ORDINAL=\"3\" NAME=\"Far\" PURGE=\"2048\" COMMENT=\"\" />\n\
                    \x20   <EXPORT ORDINAL=\"4\" NAME=\"operator&lt;\" PURGE=\"0\" COMMENT=\"\" />\n</LIBRARY>\n";
        let mut ex = Exports::default();
        ex.add("d3dx9_36", Exports::parse(text).unwrap_or_default());
        assert_eq!(ex.purge("D3DX9_36.dll", "D3DXAssembleShader"), Ok(Some(28)));
        assert_eq!(ex.purge("d3dx9_36.dll", "D3DXVec3TransformCoord"), Ok(None));
        assert_eq!(ex.purge("d3dx9_36.dll", "Far"), Ok(None));
        assert_eq!(ex.purge("d3dx9_36.dll", "operator<"), Ok(Some(0)));
        assert_eq!(ex.purge("d3dx9_36.dll", "NotThere"), Ok(None));
        assert_eq!(ex.purge("d3dx9_36.dll", "Ordinal_7"), Err(()));
        assert_eq!(ex.purge("binkw32.dll", "_BinkPause@8"), Ok(None));
        assert!(Exports::parse("<EXPORT ORDINAL=\"1\" NAME=\"x\" />").is_err());
    }

    /// The records of the RTTI analyzer's data: the symbol in the namespace of the class, a type
    /// record behind every reference to one, the text of a type descriptor's name and the labels of
    /// data without a symbol.
    #[test]
    fn records_of_the_rtti_structures() {
        use crate::analysis::rtti::{Kind, Label};
        let mut data = b"\x10\0\0\0\0\0\0\0.?AVBase@@\0\0".to_vec();
        data.resize(0x40, 0);
        let block = crate::analysis::Section {
            name: ".data".into(),
            exec: false,
            readonly: false,
            zero_tail: 0,
            addr: 0x1000,
            data,
        };
        let img = Image { sections: vec![block], ..Image::default() };
        let mut an = crate::analysis::tests::bare(&[], &[]).0;
        an.rtti.data = BTreeMap::from([
            (0x1000, Kind::TypeDescriptor),
            (0x1008, Kind::TypeName(12)),
            (0x1020, Kind::BaseClassArray(2)),
            (0x1030, Kind::VfTable(1)),
            (0x1034, Kind::Pointer),
        ]);
        an.rtti.namespaces = vec![vec!["outer".into(), "Base".into()]];
        for (at, name) in [(0x1000, "RTTI_Type_Descriptor"), (0x1020, "RTTI_Base_Class_Array"), (0x1030, "vftable")] {
            an.rtti.labels.insert(at, vec![Label { name: name.into(), ns: 0 }]);
        }
        let recs = rtti_data(&img, &an, "<ptr/>");
        let rec = |a: u64| recs[&a].as_ref().unwrap();
        assert_eq!((rec(0x1000).name.as_str(), rec(0x1000).size), ("RTTI_Type_Descriptor", 8));
        assert_eq!(rec(0x1000).ns.join("::"), "outer::Base");
        assert_eq!((rec(0x1008).name.as_str(), rec(0x1008).string), ("s_.?AVBase@@_00001008", Some(10)));
        assert!(rec(0x1008)
            .ty
            .starts_with("<type name=\"\" metatype=\"array\" size=\"12\" arraysize=\"12\"><type name=\"char\""));
        assert_eq!((rec(0x1020).size, rec(0x1030).size), (8, 4));
        assert_eq!((rec(0x1034).name.as_str(), rec(0x1034).ns.len()), ("PTR_00001034", 0));
        // a PDB: the demangler's name of a mangled symbol wins, also with another symbol there; any other
        // name is the analyzer's where it makes a symbol, which it does not behind a vftable
        let debug = |name, mangled: Option<&str>| crate::pdb::applied::Data {
            name,
            ty: None,
            mangled: mangled.map(Into::into),
        };
        let raw = |name: &str| debug(PdbName::Raw(name.into()), Some(name).filter(|n| n.starts_with('?')));
        let path = |ns: &[&str], name: &str| PdbName::Path(ns.iter().map(|n| n.to_string()).collect(), name.into());
        let names = |public: Vec<_>| {
            let mut named = rtti_data(&img, &an, "<ptr/>");
            public_names(&mut named, &public.into_iter().collect(), 32);
            named
        };
        let named = names(vec![
            (0x1000, debug(path(&[], "typed"), Some("??_R0?AVBase@outer@@@8"))),
            (0x1020, debug(path(&[], "bases"), None)),
            (0x1030, raw("??_7Base@outer@@6BOther@@@")),
            (0x1034, raw("_plain")),
        ]);
        let name = |a: u64| named[&a].as_ref().map(|r| (r.ns.join("::"), r.name.clone())).unwrap();
        let pair = |ns: &str, name: &str| (ns.to_string(), name.to_string());
        assert_eq!(name(0x1000), pair("", "class_outer::Base_`RTTI_Type_Descriptor'"));
        assert_eq!(name(0x1020), pair("outer::Base", "RTTI_Base_Class_Array"));
        assert_eq!(name(0x1030), pair("outer::Base", "`vftable'{for_`Other'}"));
        assert_eq!(name(0x1034), pair("", "_plain"));
        // a descriptor's own name of the PDB stays in the namespace of the class alone
        for (ns, kept) in [(&["outer", "Base"][..], "`RTTI_Type_Descriptor'"), (&["outer"], "RTTI_Type_Descriptor")] {
            let named = names(vec![(0x1000, debug(path(ns, "`RTTI_Type_Descriptor'"), None))]);
            assert_eq!(named[&0x1000].as_ref().map(|r| r.name.as_str()), Ok(kept), "{ns:?}");
        }
        // typed data of the PDB goes where the analyzer's lies
        let under = [(0x1014, 0x1020), (0x1014, 0x1021), (0x1027, 0x1028), (0x1028, 0x1030)];
        assert_eq!(under.map(|r| under_rtti(&an, 4, r)), [false, true, true, false]);
        // a class whose name the demangler does not convert
        an.rtti.underived.insert(0x1000);
        assert!(rtti_data(&img, &an, "")[&0x1030].is_err());
        // every type a record refers to has a record
        for types in [4, 8].map(rtti_types) {
            let refers = |rec: &'static str| {
                rec.split("<typeref ").skip(1).filter_map(|t| t.split("id=\"0x").nth(1)?.split('"').next())
            };
            // `undefined4` is a type of the decompiler
            for id in types.iter().flat_map(|t| refers(t.2)).filter(|id| *id != "c0000000000000c0") {
                assert!(types.iter().any(|t| t.1 == id), "{id}");
            }
        }
    }

    #[test]
    fn teb_fields_as_java_lays_them_down_for_windows_7() {
        let fields: Vec<_> = teb_fields(TEB.0, 4).collect();
        let at = |name: &str| fields.iter().find(|f| f.2 == name).map(|f| (f.0, f.1, f.3.as_str()));
        let ptr = "<type name=\"\" metatype=\"ptr\" size=\"4\"><void/></type>";
        assert_eq!(at("ThreadLocalStoragePointer"), Some((0xffdf_f02c, 4, ptr)));
        assert_eq!(at("Self"), Some((0xffdf_f018, 4, ptr)));
        assert_eq!(at("ClientId").map(|f| (f.0, f.1)), Some((0xffdf_f020, 8)));
        let buffer = "<type name=\"\" metatype=\"array\" size=\"522\" arraysize=\"261\">\
                      <typeref name=\"wchar16\" id=\"0xc0000000000000d5\"/></type>";
        assert_eq!(at("StaticUnicodeBuffer"), Some((0xffdf_fc00, 522, buffer)));
        // Windows 7 has `SpareBytes` (0x24 bytes at 0x1ac), not the `SpareBytes1` of the others
        assert_eq!(at("SpareBytes").map(|f| (f.0, f.1)), Some((0xffdf_f1ac, 0x24)));
        assert_eq!(at("SpareBytes1"), None);
        // in the order of the addresses, none over the one after it or the block's end
        assert!(fields.windows(2).all(|w| w[0].0 + w[0].1 <= w[1].0));
        assert!(fields.last().is_some_and(|f| f.0 + f.1 <= TEB.0 + TEB.1));
    }

    /// A 64-bit program: the TEB block, its fields and `GS_OFFSET` where the compiler is Visual
    /// Studio's; memory above the block keeps its own permissions; a block in its place moves it
    /// behind the last one.
    #[test]
    fn the_teb_of_a_64_bit_program() {
        let lang = &crate::lang::x86::X86_64_WIN;
        let sl = lang.load_sleigh(&lang.sla_path()).unwrap();
        // the DOS stub of a linker and a "Rich" header in front of the PE header at 0x100
        let mut headers = vec![0; 0x200];
        headers[0x3c..0x40].copy_from_slice(&0x100u32.to_le_bytes());
        headers[0x40..0x4e]
            .copy_from_slice(&[0x0e, 0x1f, 0xba, 0x0e, 0, 0xb4, 9, 0xcd, 0x21, 0xb8, 1, 0x4c, 0xcd, 0x21]);
        headers[0x80..0x88].copy_from_slice(&[0x44 ^ 1, 0x61, 0x6e, 0x53, 1, 0, 0, 0]);
        let image = |headers: &[u8], far: u64| {
            let section = |name: &str, exec, addr, data| crate::analysis::Section {
                name: name.into(),
                exec,
                readonly: true,
                zero_tail: 0,
                addr,
                data,
            };
            let sections = vec![
                section("Headers", false, 0x1_4000_0000, headers.to_vec()),
                section(".text", true, 0x1_4000_1000, vec![0xc3]),
                section(".far", false, far, vec![0; 0x10]),
            ];
            Image { sections, lang, ..Image::default() }
        };
        let text = |img: &Image| facts(img, &Analysis::run(img, &sl, &[0x1_4000_1000], true).unwrap(), &sl);
        let img = image(&headers, 0xff_0000_2000);
        let out = text(&img);
        assert!(out.contains("block\tff00000000\tff0000184f\tw\n"));
        assert!(out.contains("block\tff00002000\tff0000200f\tr\n"), "not every address above the TEB is writable");
        assert!(out.contains("offset=\"0x118\" size=\"8\" val=\"0xff00000000\""), "GS_OFFSET");
        assert!(out.contains("data\tff00000060\t8\t") && out.contains("name=\"ProcessEnvironmentBlock\""));
        assert!(out.contains("<prototype extrapop=\"8\" model=\"unknown\""));
        let fields: Vec<_> = teb_fields(TEB64.0, 8).collect();
        assert!(fields.windows(2).all(|w| w[0].0 + w[0].1 <= w[1].0));
        assert!(fields.last().is_some_and(|f| f.0 + f.1 <= TEB64.0 + TEB64.1));
        assert_eq!(teb_block(&image(&headers, 0xff_0000_1000)), Some((0xff_0000_1010, 0x1850)));
        // no compiler told: Java's analyzer does not run
        let img = image(&[0; 0x200], 0xff_0000_2000);
        let out = text(&img);
        assert!(teb_block(&img).is_none() && !out.contains("ff00000000") && !out.contains("ProcessEnvironmentBlock"));
    }

    #[test]
    fn stack_op_index_adds_up_registers_and_scalars() {
        use crate::sleigh::{FidObj, FidOperand};
        let op = |objs: Vec<FidObj>| FidOperand { mask: Vec::new(), objs, scalar: false };
        // RSP (0x20) at -0x948, RBX (0x18) at -0x838 (Hatred's 0x199b200)
        let held = [(0x20, (-0x948i32) as u32), (0x18, (-0x838i32) as u32)];
        // `MOV dword ptr [RSP + 0xc],ESI`: the memory operand
        let mov = [op(vec![FidObj::Reg(0x20), FidObj::Scalar(0xc)]), op(vec![FidObj::Reg(0x30)])];
        assert_eq!(stack_op_index(&mov, &held, -0x93c), Some(0));
        // `MOV dword ptr [RBX + RAX*4],0x0` with RAX -1: RAX holds no stack address, so the
        // sum is RBX + 4, not the address -0x83c (Java makes no reference)
        let store = [op(vec![FidObj::Reg(0x18), FidObj::Reg(0x0), FidObj::Scalar(4)]), op(vec![FidObj::Scalar(0)])];
        assert_eq!(stack_op_index(&store, &held, -0x83c), None);
        assert_eq!(stack_op_index(&store, &held, -0x838), Some(0));
    }

    #[test]
    fn strings_as_the_reference_analyzer_reads_them() {
        assert_eq!(ascii_len(b"hello\0"), Some(5));
        assert_eq!(ascii_len(b"four\0"), None); // fewer than 5 characters
        assert_eq!(ascii_len(b"hello"), None); // no terminator
        assert_eq!(ascii_len(b"hel\x01lo\0"), None);
        // a run of spaces is one `_`, and the label stops after 32 characters
        assert_eq!(string_label("s_", "a  b %d".chars()), "s_a_b_%d");
        assert_eq!(string_label("s_", " x".chars()), "s_x");
        assert_eq!(string_label("s_", "x".repeat(40).chars()).len(), 34);
    }

    #[test]
    fn long_demangled_names_are_cut_as_java_cuts_them() {
        assert_eq!(ensure_name_length("abc"), "abc");
        assert_eq!(ensure_name_length(&"x".repeat(2000)).len(), 2000);
        assert_eq!(ensure_name_length(&"x".repeat(2001)), format!("{}...", "x".repeat(1000)));
    }

    #[test]
    fn call_fixups_and_prototypes() {
        let spec = "<callfixup name=\"EH_prolog\">\n<target name=\"__EH_prolog\"/><target name=\"_EH_prolog\"/>\n\
                    <pcode/></callfixup><callfixup name=\"x\"><target name=\"y\"/></callfixup>";
        let m = callfixups(spec);
        assert_eq!((m.len(), m["_EH_prolog"].as_str(), m["y"].as_str()), (3, "EH_prolog", "x"));
        let p = Protos::parse("ghidra-rs-protos 1\nproto\tSleep\t<doc/>\ntype\t5\t<type/>\n").unwrap();
        assert_eq!((p.by_name["Sleep"].as_str(), p.types["5"].as_str()), ("<doc/>", "<type/>"));
        assert!(Protos::parse("ghidra-rs-protos 0\n").is_err());
        assert!(Protos::parse("ghidra-rs-protos 1\nbad\n").is_err());
    }

    #[test]
    fn archive_names_as_apply_function_data_types_looks_them_up() {
        let ar: HashSet<String> = ["malloc", "init", "open", "read", "close"].map(String::from).into();
        let symbols = [
            (1, "malloc"),
            (2, "_malloc"),
            (3, "std::malloc"),
            (4, "__malloc"),
            (5, "_init"),
            (6, "open"),
            (6, "_read"),
        ];
        let dwarf = BTreeMap::new();
        let at = archive_applied(&ar, &symbols, &dwarf);
        // `_malloc` is not looked at: a symbol has the name itself; `_init` is
        assert_eq!((at[&1], at[&3], at[&5]), (Some("malloc"), Some("malloc"), Some("init")));
        assert!(!at.contains_key(&2) && !at.contains_key(&4));
        // two definitions at one address
        assert_eq!(at[&6], None);
        // the `_` form is not known where the DWARF importer made labels; its functions keep
        // their signature
        let dwarf = BTreeMap::from([(
            1,
            DwarfFunc {
                name: "malloc".into(),
                plate: Ok(None),
                facts: crate::dwarf::pcode::FuncFacts {
                    ns: Vec::new(),
                    base: "malloc".into(),
                    proto: Err(String::new()),
                },
                locals: None,
            },
        )]);
        let at = archive_applied(&ar, &symbols, &dwarf);
        assert_eq!((at.get(&1), at[&3], at[&5]), (None, Some("malloc"), None));
        assert!(has_defined_param("<mapsym><symbol name=\"a\" cat=\"0\" index=\"0x0\"><type/></symbol>"));
        assert!(!has_defined_param(
            "<mapsym><symbol name=\"a\" cat=\"0\" index=\"0x0\"><typeref name=\"undefined4\"/></symbol>\
             <mapsym><symbol name=\"local_8\" cat=\"-1\"><type/></symbol>"
        ));
    }

    /// Decompiler Parameter ID on a caller that lies below its callee: the callee is decompiled first, so the
    /// caller passes on what the callee's saved prototype says. A program of 2 MiB is left alone.
    #[test]
    fn the_parameters_of_a_callee_reach_its_caller() {
        let (mut img, sl) = entry_that_jumps(None);
        img.pdb = None;
        let caller = [0x48, 0x83, 0xec, 0x28, 0xe8, 7, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3];
        img.sections[0].data[..14].copy_from_slice(&caller); // SUB RSP,0x28; CALL 0x140001010; ADD RSP,0x28; RET
        img.sections[0].data[0x10..0x14].copy_from_slice(&[0x48, 0x8b, 1, 0xc3]); // MOV RAX,[RCX]; RET
        let analyzed = |img: &Image| {
            let an = Analysis::run(img, &sl, &[0x1_4000_1000, 0x1_4000_1010], true).unwrap();
            let crate::lang::CallRules::Cspec(cspec) = img.lang.call_rules else { panic!("no compiler spec") };
            let mut out = Vec::new();
            with_inputs(img, None, cspec, |inputs| export_analyzed(img, &an, &sl, inputs, &mut out)).unwrap();
            String::from_utf8(out).unwrap()
        };
        let out = analyzed(&img);
        // the caller returns nothing it sets itself: its return value is not saved
        let ret = "<addr space=\"register\" offset=\"0x0\" size=\"8\"/><typeref name=\"undefined8\"";
        for (entry, ret) in [
            ("140001000", "<returnsym><addr/><void/>".to_string()),
            ("140001010", format!("<returnsym typelock=\"true\">{ret}")),
        ] {
            let func = out.lines().find(|l| l.starts_with(&format!("func\t{entry}\t"))).unwrap();
            assert_eq!(func.matches("cat=\"0\"").count(), 1, "{func}");
            assert!(func.contains(
                "cat=\"0\" index=\"0x0\"><type name=\"\" metatype=\"ptr\" size=\"8\"><typeref name=\"undefined8\""
            ));
            assert!(func.contains(&format!("model=\"__fastcall\" modellock=\"true\">{ret}")), "{func}");
        }
        img.sections[1].data.resize(2 << 20, 0);
        assert!(!analyzed(&img).contains("cat=\"0\""));
    }

    /// The finder of Decompiler Parameter ID on a program with these functions.
    fn finder(img: Image, sl: Sleigh, cspec: &str, funcs: &[u64]) -> crate::decomp::ParamFinder {
        let an = Analysis::run(&img, &sl, funcs, true).unwrap();
        let mut text = Vec::new();
        with_inputs(&img, None, cspec, |inputs| export(&img, &an, &sl, inputs, &mut text)).unwrap();
        let arch = crate::decomp::Arch::new(sl, img, cspec).unwrap();
        crate::decomp::ParamFinder::new(arch, String::from_utf8(text).unwrap()).unwrap()
    }

    /// A function the decompiler panics on, or takes too long for, fails alone: the next one is found.
    #[test]
    fn a_panic_or_a_timeout_is_of_one_function() {
        let (mut img, sl) = entry_that_jumps(None);
        img.pdb = None;
        img.sections[0].data[0x10..0x14].copy_from_slice(&[0x48, 0x8b, 1, 0xc3]); // MOV RAX,[RCX]; RET
        let crate::lang::CallRules::Cspec(cspec) = img.lang.call_rules else { panic!("no compiler spec") };
        let f = 0x1_4000_1010;
        let mut finder = finder(img, sl, cspec, &[0x1_4000_1000, f]);
        let found = finder.find(f).unwrap();
        assert_eq!(found.params.len(), 1);
        let e = finder.guarded(|_| panic!("on purpose")).unwrap_err();
        assert_eq!(e.to_string(), "the decompiler panicked");
        assert_eq!(finder.find(f).unwrap(), found);
        let limit = std::mem::take(&mut finder.limit);
        assert_eq!(finder.find(f).unwrap_err().to_string(), "the decompile took too long");
        finder.limit = limit;
        assert_eq!(finder.find(f).unwrap(), found);
    }

    /// The finder on a 32-bit program of the functions `text` holds, 16 bytes each from 0x401000.
    fn finder32(text: Vec<u8>, cspec: &str) -> crate::decomp::ParamFinder {
        let funcs: Vec<u64> = (0..text.len() as u64 / 16).map(|n| 0x401000 + 16 * n).collect();
        let img = Image { lang: &crate::lang::x86::X86, ..text_and_data(text, vec![0; 0x20]) };
        let sl = img.lang.load_sleigh(&img.lang.sla_path()).unwrap();
        finder(img, sl, cspec, &funcs)
    }

    /// Two 32-bit `__thiscall`s: `MOV EAX,[ECX]; ADD EAX,[ESP+4]; RET 4`, and the same with `MOVZX EAX,CL`.
    fn two_thiscalls() -> crate::decomp::ParamFinder {
        let mut text = vec![0xcc; 0x20];
        text[..9].copy_from_slice(&[0x8b, 0x01, 0x03, 0x44, 0x24, 4, 0xc2, 4, 0]);
        text[0x10..0x1a].copy_from_slice(&[0x0f, 0xb6, 0xc1, 0x03, 0x44, 0x24, 4, 0xc2, 4, 0]);
        finder32(text, crate::analysis::X86_WIN_CSPEC)
    }

    /// The `this` of a 32-bit `__thiscall` is a pointer. A first parameter of another size is not taken for
    /// it: Java puts its own `this` before it, so the storage is custom and the parameters stay as found.
    #[test]
    fn this_has_the_size_of_a_pointer() {
        let mut finder = two_thiscalls();
        let whole = finder.find(0x401000).unwrap();
        assert_eq!((whole.model.as_str(), whole.params[0].this, whole.params[0].size), ("__thiscall", true, 4));
        assert!(!whole.custom);
        let byte = finder.find(0x401010).unwrap();
        assert_eq!((byte.model.as_str(), byte.custom, byte.params.len()), ("__thiscall", true, 2));
        let first = &byte.params[0];
        assert_eq!((first.name.as_str(), first.this, first.size), ("param_1", false, 1));
        assert!(!first.ty.contains("<void/>"), "{}", first.ty);
        assert_eq!(byte.params[1].name, "param_2");
    }

    /// The parameters after Ghidra's own `this` have Java's default names, which count from `param_1`.
    #[test]
    fn the_parameters_after_this_count_from_one() {
        let whole = two_thiscalls().find(0x401000).unwrap();
        let names: Vec<&str> = whole.params.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["this", "param_1"]);
    }

    /// Parameters the model has no place for have custom storage: Java leaves them without storage
    /// (`ParamListStandard.assignMap`), which is not the storage found.
    #[test]
    fn parameters_the_model_cannot_place_have_custom_storage() {
        let mut text = vec![0xcc; 0x10];
        text[..7].copy_from_slice(&[0x8b, 0x44, 0x24, 4, 0xc2, 4, 0]); // MOV EAX,[ESP+4]; RET 4
                                                                       // a stack that takes only floating-point numbers has no place for the whole number found on it
        let stack = "<pentry minsize=\"1\" maxsize=\"500\" align=\"4\">";
        let floats = "<pentry minsize=\"1\" maxsize=\"500\" align=\"4\" metatype=\"float\">";
        let cspec = crate::analysis::X86_WIN_CSPEC.replacen(stack, floats, 1); // of `__stdcall`
        assert!(cspec.contains(floats));
        let found = finder32(text, &cspec).find(0x401000).unwrap();
        assert_eq!((found.model.as_str(), found.params.len(), found.custom), ("__stdcall", 1, true));
    }

    /// A thunk without a record does not stop the analyzer, and one with a signature of its own keeps it.
    #[test]
    fn a_thunk_the_prototype_is_not_for() {
        use crate::analysis::param_id;
        let (mut img, sl) = entry_that_jumps(None);
        img.pdb = None;
        img.sections[0].data[..5].copy_from_slice(&[0xe9, 0x0b, 0, 0, 0]); // JMP 0x140001010
        img.sections[0].data[0x10..0x14].copy_from_slice(&[0x48, 0x8b, 1, 0xc3]); // MOV RAX,[RCX]; RET
        let an = Analysis::run(&img, &sl, &[0x1_4000_1000, 0x1_4000_1010], true).unwrap();
        let crate::lang::CallRules::Cspec(cspec) = img.lang.call_rules else { panic!("no compiler spec") };
        let mut text = Vec::new();
        with_inputs(&img, None, cspec, |inputs| export(&img, &an, &sl, inputs, &mut text)).unwrap();
        let text = String::from_utf8(text).unwrap();
        let func =
            |text: &str, at: &str| text.lines().find(|l| l.starts_with(&format!("func\t{at}\t"))).map(str::to_string);
        let thunk = func(&text, "140001000").unwrap();
        let signed = thunk.replacen("<returnsym>", "<returnsym typelock=\"true\">", 1);
        assert_ne!(signed, thunk);
        let thunks = HashMap::from([(0x1_4000_1000, Some(0x1_4000_1010))]);
        let run = |text: &str| param_id::run(&img, &an, cspec, &thunks, text).unwrap().0;
        let found = |text: &str, at| func(text, at).unwrap().contains("cat=\"0\"");
        let plain = run(&text);
        assert!(found(&plain, "140001000") && found(&plain, "140001010"));
        let without = run(&text.replace(&format!("{thunk}\n"), ""));
        assert!(func(&without, "140001000").is_none() && found(&without, "140001010"));
        let own = run(&text.replace(&thunk, &signed));
        assert_eq!(func(&own, "140001000"), Some(signed));
        assert!(found(&own, "140001010"));
    }

    /// A 64-bit program before Decompiler Parameter ID, with its facts: a function at 0x140001000 that calls
    /// `MOV RAX,[RCX]; RET` at 0x140001010.
    fn caller_and_callee() -> (Image, Analysis, &'static str, String) {
        let (mut img, sl) = entry_that_jumps(None);
        img.pdb = None;
        let caller = [0x48, 0x83, 0xec, 0x28, 0xe8, 7, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3];
        img.sections[0].data[..14].copy_from_slice(&caller); // SUB RSP,0x28; CALL 0x140001010; ADD RSP,0x28; RET
        img.sections[0].data[0x10..0x14].copy_from_slice(&[0x48, 0x8b, 1, 0xc3]); // MOV RAX,[RCX]; RET
        let an = Analysis::run(&img, &sl, &[0x1_4000_1000, 0x1_4000_1010], true).unwrap();
        let crate::lang::CallRules::Cspec(cspec) = img.lang.call_rules else { panic!("no compiler spec") };
        let mut text = Vec::new();
        with_inputs(&img, None, cspec, |inputs| export(&img, &an, &sl, inputs, &mut text)).unwrap();
        (img, an, cspec, String::from_utf8(text).unwrap())
    }

    /// The `func` record at the address `at`, in hex, of the facts `text`.
    fn func_at<'a>(text: &'a str, at: &str) -> &'a str {
        text.lines().find(|l| l.starts_with(&format!("func\t{at}\t"))).unwrap()
    }

    /// A locked model the compiler spec lacks is saved as the default one (`getPrototypeModelForCommit`).
    #[test]
    fn a_model_the_spec_lacks_is_saved_as_the_default_one() {
        use crate::analysis::param_id;
        let (img, an, cspec, text) = caller_and_callee();
        let callee = func_at(&text, "140001010");
        let named = callee.replacen(" model=\"unknown\"", " model=\"__pascal\" modellock=\"true\"", 1);
        assert_ne!(named, callee);
        let (out, _) = param_id::run(&img, &an, cspec, &HashMap::new(), &text.replace(callee, &named)).unwrap();
        let callee = func_at(&out, "140001010");
        assert!(callee.contains(" model=\"__fastcall\" modellock=\"true\""), "{callee}");
    }

    /// A `func` record of a form the analyzer does not write fails its function alone. The function and
    /// its thunks keep their records, none is changed without the others, and the report names the record.
    #[test]
    fn a_record_of_another_form_fails_one_function() {
        use crate::analysis::param_id;
        let (img, an, cspec, text) = caller_and_callee();
        // the first function, taken for a thunk of the second: the same XML, the attributes of its
        // prototype the other way round
        let thunks = HashMap::from([(0x1_4000_1000, Some(0x1_4000_1010))]);
        let thunk = func_at(&text, "140001000");
        let (head, tail) = thunk.split_once("<prototype ").unwrap();
        let (tag, tail) = tail.split_once('>').unwrap();
        let turned: Vec<&str> = tag.split(' ').rev().collect();
        let odd = format!("{head}<prototype {}>{tail}", turned.join(" "));
        assert_ne!(odd, thunk);
        let (out, report) = param_id::run(&img, &an, cspec, &thunks, &text.replace(thunk, &odd)).unwrap();
        assert_eq!(func_at(&out, "140001000"), odd);
        assert_eq!(func_at(&out, "140001010"), func_at(&text, "140001010"));
        let report = report.to_string();
        let named = "1 not decompiled, the first 0x140001010: the func record of 0x... is not of the form";
        assert!(report.contains(named), "{report}");
    }

    /// A built-in data-type that only the record of a function names (`uchar`, of an archive's prototype)
    /// is written in full for the caller that takes it over, as the character it is.
    #[test]
    fn a_built_in_type_only_a_function_names() {
        use crate::analysis::param_id;
        let (img, an, cspec, text) = caller_and_callee();
        let run = |text: &str| param_id::run(&img, &an, cspec, &HashMap::new(), text).unwrap();
        // the callee with a signature: the one found, its parameter a pointer to `uchar`
        let (found, _) = run(&text);
        let uchar = "<type name=\"uchar\" id=\"0xc0000000000000c7\" metatype=\"uint\" size=\"1\" char=\"true\"/>";
        let undefined8 = "<typeref name=\"undefined8\" id=\"0xc0000000000000c4\"/>";
        let signed = func_at(&found, "140001010").replacen(undefined8, uchar, 1);
        assert!(signed.contains(uchar), "{signed}");
        let (out, report) = run(&text.replace(func_at(&text, "140001010"), &signed));
        let caller = func_at(&out, "140001000");
        let taken = format!("index=\"0x0\"><type name=\"\" metatype=\"ptr\" size=\"8\">{uchar}");
        assert!(caller.contains(&taken), "{report}\n{caller}");
    }

    /// The facts of an analysis without any input of Ghidra's.
    fn facts(img: &Image, an: &Analysis, sl: &Sleigh) -> String {
        facts_with(img, an, sl, None)
    }

    /// Runs `f` with inputs that hold only `protos`, the types of the PDB of `img` and the text of the
    /// compiler spec.
    fn with_inputs<T>(img: &Image, protos: Option<&Protos>, cspec: &str, f: impl FnOnce(&Inputs) -> T) -> T {
        let no_types = HashMap::new();
        f(&Inputs {
            exports: None,
            fid: &BTreeMap::new(),
            protos,
            analyzed: None,
            purges: &HashMap::new(),
            cspec,
            strings: None,
            dwarf: &BTreeMap::new(),
            dwarf_types: img.pdb.as_ref().map_or(&no_types, |p| &p.types),
            archive: None,
            eh_sites: None,
            dwarf_pre: &[],
        })
    }

    fn facts_with(img: &Image, an: &Analysis, sl: &Sleigh, protos: Option<&Protos>) -> String {
        let mut out = Vec::new();
        with_inputs(img, protos, crate::analysis::X86_WIN_CSPEC, |inputs| export(img, an, sl, inputs, &mut out))
            .unwrap();
        String::from_utf8(out).unwrap()
    }

    /// A `.text` at 0x401000 and a writable `.data` at 0x402000.
    fn text_and_data(text: Vec<u8>, data: Vec<u8>) -> Image {
        let section = |name: &str, exec, addr, data| crate::analysis::Section {
            name: name.into(),
            exec,
            readonly: exec,
            zero_tail: 0,
            addr,
            data,
        };
        let sections = vec![section(".text", true, 0x401000, text), section(".data", false, 0x402000, data)];
        Image { sections, ..Image::default() }
    }

    /// `isValidRelocationAddress` (OperandReferenceAnalyzer.java:956): a relocatable program has a
    /// pointer only at a relocation, in the facts too.
    #[test]
    fn a_word_without_a_relocation_is_no_pointer_of_the_facts() {
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let text = vec![0xc7, 0x01, 0x20, 0x20, 0x40, 0x00, 0xc3]; // MOV dword ptr [ECX],0x402020; RET
        let mut data = vec![0; 0x40];
        data[0x20..0x24].copy_from_slice(&0x402030u32.to_le_bytes());
        for (relocations, pointer) in [(vec![], true), (vec![0x401002], false), (vec![0x401002, 0x402020], true)] {
            let mut img = text_and_data(text.clone(), data.clone());
            img.relocations = relocations.iter().copied().collect();
            let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
            assert_eq!(facts(&img, &an, &sl).contains("PTR_DAT_00402020"), pointer, "{relocations:x?}");
        }
    }

    /// `createData` (ConstantPropagationContextEvaluator.java:292-362) clears the undefined data in
    /// its way: a read of four bytes makes them one `undefined4`, though a byte inside is read too.
    #[test]
    fn a_sized_read_keeps_its_size_over_a_reference_inside() {
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        // MOV EAX,[0x402010]; MOV CL,[0x402011]; MOV EDX,[0x402022]; MOV ESI,0x402024; RET
        let mut text = vec![0xa1, 0x10, 0x20, 0x40, 0, 0x8a, 0x0d, 0x11, 0x20, 0x40, 0];
        text.extend([0x8b, 0x15, 0x22, 0x20, 0x40, 0, 0xbe, 0x24, 0x20, 0x40, 0, 0xc3]);
        let mut data = vec![0; 0x40];
        // a pointer in the read at 0x402022: defined data, which is in the way
        data[0x24..0x28].copy_from_slice(&0x402030u32.to_le_bytes());
        let img = text_and_data(text, data);
        let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
        let facts = facts(&img, &an, &sl);
        assert!(facts.contains("data\t402010\t4\t"), "the read of four bytes");
        assert!(!facts.contains("DAT_00402011"), "the byte inside is offcut");
        assert!(facts.contains("data\t402022\t1\t"), "a pointer inside is made later and leaves one byte");
    }

    /// Two sizes at one address: Java keeps the one its walk saw last (`createData`, java:292-297,
    /// 356). The order here is not Java's, so the last one that ends before the next reference
    /// stays, and that reference keeps its own data.
    #[test]
    fn two_sizes_at_one_address_leave_the_reference_behind_them() {
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        // MOVZX EAX,byte ptr [0x402010]; MOV EAX,[0x402010]; MOV CL,[0x402011]
        let mut text = vec![0x0f, 0xb6, 0x05, 0x10, 0x20, 0x40, 0, 0xa1, 0x10, 0x20, 0x40, 0];
        text.extend([0x8a, 0x0d, 0x11, 0x20, 0x40, 0]);
        // MOV AX,[0x402020]; MOV EAX,[0x402020]; MOV CL,[0x402022]; RET
        text.extend([0x66, 0xa1, 0x20, 0x20, 0x40, 0, 0xa1, 0x20, 0x20, 0x40, 0]);
        text.extend([0x8a, 0x0d, 0x22, 0x20, 0x40, 0, 0xc3]);
        let img = text_and_data(text, vec![0; 0x40]);
        let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
        let facts = facts(&img, &an, &sl);
        assert!(facts.contains("data\t402010\t1\t"), "one byte, then four: the byte fits");
        assert!(facts.contains("DAT_00402011"), "the byte behind it");
        assert!(facts.contains("data\t402020\t2\t"), "two bytes, then four: the two fit");
        assert!(facts.contains("DAT_00402022"), "the byte behind them");
    }

    /// An import's slot is a pointer before constant propagation runs: sized data does not reach
    /// over it, with or without a reference between (`DataUtilities.checkEnoughSpace`).
    #[test]
    fn a_sized_read_does_not_reach_over_an_import_slot() {
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        // MOV EAX,[0x402012]; MOV EAX,[0x402022]; MOV CL,[0x402023]; RET
        let mut text = vec![0xa1, 0x12, 0x20, 0x40, 0, 0xa1, 0x22, 0x20, 0x40, 0];
        text.extend([0x8a, 0x0d, 0x23, 0x20, 0x40, 0, 0xc3]);
        let mut img = text_and_data(text, vec![0; 0x40]);
        for slot in [0x402014, 0x402024] {
            img.imports.insert(slot, ("KERNEL32.DLL".into(), "ExitProcess".into()));
        }
        let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
        let facts = facts(&img, &an, &sl);
        assert!(facts.contains("data\t402012\t1\t"), "no reference between");
        assert!(facts.contains("data\t402022\t1\t"), "a reference between");
    }

    /// A zero read back from the stack is no value (`VarnodeContext.getValue`: a constant 0 or -1
    /// loaded from a symbolic space returns null), so the address it would index is not folded and
    /// sizes no data.
    #[test]
    fn a_zero_from_a_stack_slot_sizes_no_data() {
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        // XOR EBP,EBP; MOV [ESP+4],EBP; MOV EAX,[ESP+4]; SHL EAX,4; MOV ECX,[EAX+0x402010]; RET
        let mut text = vec![0x31, 0xed, 0x89, 0x6c, 0x24, 0x04, 0x8b, 0x44, 0x24, 0x04, 0xc1, 0xe0, 0x04];
        text.extend([0x8b, 0x88, 0x10, 0x20, 0x40, 0, 0xc3]);
        let img = text_and_data(text, vec![0; 0x40]);
        let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
        assert!(facts(&img, &an, &sl).contains("data\t402010\t1\t"));
    }

    /// Two sizes at one address and a reference right behind it: neither size ends before the
    /// reference, so the last one seen stays, as one size would (Java's `createData` never leaves a
    /// single byte there).
    #[test]
    fn two_sizes_that_both_reach_over_a_reference_keep_the_last() {
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        // MOV AX,[0x402020]; MOV EAX,[0x402020]; MOV CL,[0x402021]; RET
        let mut text = vec![0x66, 0xa1, 0x20, 0x20, 0x40, 0, 0xa1, 0x20, 0x20, 0x40, 0];
        text.extend([0x8a, 0x0d, 0x21, 0x20, 0x40, 0, 0xc3]);
        let img = text_and_data(text, vec![0; 0x40]);
        let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
        let facts = facts(&img, &an, &sl);
        assert!(facts.contains("data\t402020\t4\t"), "two bytes, then four: the four stay");
        assert!(!facts.contains("DAT_00402021"), "the byte inside is offcut");
    }

    /// A 4-byte 0xffffffff read back from the stack is a value: Java compares the offset, a long,
    /// with -1 (`VarnodeContext.getValue`, java:515-516), so only a 64-bit -1 is dropped (mercs2's
    /// 0x14153c0: `[ESP + 0x20]` holds -1, `SHL EAX,5`, `FSTP [EAX + 0x14153e0]`).
    #[test]
    fn all_ones_in_four_bytes_from_a_stack_slot_is_a_value() {
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        // MOV dword ptr [ESP+4],0xffffffff; MOV EAX,[ESP+4]; SHL EAX,4; MOV ECX,[EAX+0x402020]; RET
        let mut text = vec![0xc7, 0x44, 0x24, 0x04, 0xff, 0xff, 0xff, 0xff, 0x8b, 0x44, 0x24, 0x04, 0xc1, 0xe0, 0x04];
        text.extend([0x8b, 0x88, 0x20, 0x20, 0x40, 0, 0xc3]);
        let img = text_and_data(text, vec![0; 0x40]);
        let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
        assert!(facts(&img, &an, &sl).contains("data\t402010\t4\t"));
    }

    /// The label of a UTF-16 string has its characters, in the byte order of the program.
    #[test]
    fn a_utf16_string_of_the_facts_in_both_byte_orders() {
        for id in ["MIPS:LE:32:default", "MIPS:BE:32:default"] {
            let lang = crate::lang::by_id(id).unwrap();
            let sl = lang.load_sleigh(&lang.sla_path()).unwrap();
            let word = |w: u32| if lang.big_endian { w.to_be_bytes() } else { w.to_le_bytes() };
            let half = |h: u16| if lang.big_endian { h.to_be_bytes() } else { h.to_le_bytes() };
            // lui a0,0x40; lw a0,0x2010(a0); jr ra; nop
            let text = [0x3c04_0040, 0x8c84_2010, 0x03e0_0008, 0].into_iter().flat_map(word).collect();
            let mut data = vec![0; 0x40];
            let string: Vec<u8> = "ADCB".encode_utf16().flat_map(half).collect();
            data[0x10..0x18].copy_from_slice(&string);
            let img = Image { lang, ..text_and_data(text, data) };
            let an = Analysis::run(&img, &sl, &[0x401000], true).unwrap();
            assert!(facts(&img, &an, &sl).contains("u_ADCB_00402010"), "{id}");
        }
    }

    /// The facts go by the flags as Java has them: a thunk's no-return flag is its end's, and a call
    /// that kept its fallthrough has no CALL_RETURN.
    #[test]
    fn no_return_facts_of_a_thunk_marked_before_it_was_one() {
        let mut data = vec![0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]; // 401000 CALL 0x401010; RET
        data.resize(0x10, 0);
        data.extend([0xeb, 0x0e]); // 401010 JMP 0x401020
        data.resize(0x20, 0);
        data.push(0xc3); // 401020 RET
        let text = crate::analysis::Section {
            name: ".text".into(),
            exec: true,
            readonly: true,
            zero_tail: 0,
            addr: 0x401000,
            data,
        };
        let img = Image { sections: vec![text], ..Image::default() };
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let mut an = Analysis::run(&img, &sl, &[0x401000, 0x401010, 0x401020], true).unwrap();
        an.noreturn.insert(0x401010);
        assert_eq!(call_returns(&img, &an, &BTreeMap::new()), BTreeSet::from([0x401000]));
        an.fallthru.insert(0x401000);
        assert_eq!(call_returns(&img, &an, &BTreeMap::new()), BTreeSet::new());
        let out = facts(&img, &an, &sl);
        let func = out.lines().find(|l| l.starts_with("func\t401010\t")).unwrap();
        assert!(!func.contains("noreturn=\"true\""), "{func}");
    }

    /// A thunk that compares before its jump is one until something unthunks it (FunctionDB.isThunk),
    /// also when an edit clears the jump; a mark of the store wins.
    #[test]
    fn a_thunk_of_the_facts_is_one_until_the_store_says_no() {
        let mut data = vec![0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3]; // 401000 CALL 0x401010; RET
        data.resize(0x10, 0);
        // 401010 CMP byte ptr [0x401040],0; JMP 0x401030
        data.extend([0x80, 0x3d, 0x40, 0x10, 0x40, 0x00, 0x00, 0xeb, 0x17]);
        data.resize(0x20, 0);
        data.extend([0xeb, 0x0e]); // 401020 JMP 0x401030
        data.resize(0x30, 0);
        data.push(0xc3); // 401030 RET
        data.resize(0x48, 0);
        let text = crate::analysis::Section {
            name: ".text".into(),
            exec: true,
            readonly: true,
            zero_tail: 0,
            addr: 0x401000,
            data,
        };
        let img = Image { sections: vec![text], ..Image::default() };
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let base = Analysis::run(&img, &sl, &[0x401000, 0x401010, 0x401020, 0x401030], true).unwrap();
        let thunked = |records: &str| {
            let mut an = base.clone();
            let store = format!("{}{records}", crate::store::Store::default());
            crate::store::Store::parse(&store).unwrap().apply(&mut an, &img, &sl).unwrap();
            let funcs = name_functions(&img, &an, &BTreeMap::new(), &Protos::default());
            [0x401010, 0x401020].map(|f| funcs[&f].thunked)
        };
        assert_eq!(thunked(""), [Some(0x401030); 2]);
        // the jump is gone
        assert_eq!(thunked("clear 0x00401017-0x00401018\n"), [Some(0x401030); 2]);
        assert_eq!(thunked("thunk 0x00401010 off\nthunk 0x00401020 off\n"), [None; 2]);
        assert_eq!(thunked("thunk 0x00401010 0x00401000\nthunk 0x00401020 0x00401000\n"), [Some(0x401000); 2]);
    }

    /// `__break` of x86win_patterns.xml (`CC`, `validcode="function" noreturn="true"`): a store that
    /// turns the mark off wins, one that makes a thunk of the function leaves it
    /// (FunctionDB.setNoReturn, setThunkedFunction), and a function the store makes gets the label
    /// and the mark (FunctionStartFuncAnalyzer).
    #[test]
    fn a_start_pattern_and_the_edits_of_a_store() {
        use crate::store::{Project, Store};
        let mut data = vec![0xe8, 0x1b, 0x00, 0x00, 0x00, 0x75, 0x39, 0xc3]; // CALL 0x401020; JNZ 0x401040; RET
        for (at, code) in [(0x10, [0xcc, 0xc3]), (0x20, [0xeb, 0x0e]), (0x30, [0xc3, 0x00]), (0x40, [0xcc, 0xc3])] {
            data.resize(at, 0);
            data.extend(code); // INT3; RET, JMP 0x401030, RET, INT3; RET
        }
        let text = crate::analysis::Section {
            name: ".text".into(),
            exec: true,
            readonly: true,
            zero_tail: 0,
            addr: 0x401000,
            data,
        };
        let img = Image { sections: vec![text], ..Image::default() };
        let sl = Sleigh::load(&Sleigh::sla_path("x86")).unwrap();
        let base = Analysis::run(&img, &sl, &[0x401000, 0x401010, 0x401020, 0x401030], true).unwrap();
        let marks = |an: &Analysis| {
            let funcs = name_functions(&img, an, &BTreeMap::new(), &Protos::default());
            let marked = |f: &u64| an.is_noreturn(*f) || an.start_noreturn.contains(f);
            let named = funcs.iter().filter(|(_, x)| x.name == "__break");
            named.map(|(f, _)| (*f, marked(f))).collect::<Vec<_>>()
        };
        let after = |records: &str| {
            let mut an = base.clone();
            Store::parse(&format!("{}{records}", Store::default())).unwrap().apply(&mut an, &img, &sl).unwrap();
            marks(&an)
        };
        assert_eq!(after(""), [(0x401010, true)]);
        assert_eq!(after("noreturn 0x00401010 off\n"), [(0x401010, false)]);
        assert_eq!(after("thunk 0x00401010 off\n"), [(0x401010, true)]);
        assert_eq!(after("thunk 0x00401020 0x00401010\n")[0], (0x401010, true));
        assert_eq!(after("function 0x00401040 create\n"), [(0x401010, true), (0x401040, true)]);
        assert_eq!(
            after("noreturn 0x00401040 off\nfunction 0x00401040 create\n"),
            [(0x401010, true), (0x401040, false)]
        );
        // the edits as they are made, and their store
        let mut p = Project::new(&img, &sl, base.clone(), Store::default());
        p.set_thunk(0x401020, Some(0x401010)).unwrap();
        assert_eq!(marks(&p.an)[0], (0x401010, true));
        p.set_noreturn(0x401010, false);
        assert_eq!(marks(&p.an)[0], (0x401010, false));
        let store = p.finish(base.clone()).unwrap();
        assert_eq!(after(store.to_string().split_once('\n').unwrap().1)[0], (0x401010, false));
        // a mark of its own ahead of the thunk: the end keeps the mark its pattern made, live and on replay
        for on in [false, true] {
            let mut p = Project::new(&img, &sl, base.clone(), Store::default());
            p.set_noreturn(0x401020, on);
            p.set_thunk(0x401020, Some(0x401010)).unwrap();
            assert_eq!(marks(&p.an)[0], (0x401010, true));
            let store = p.finish(base.clone()).unwrap().to_string();
            assert!(store.contains("noreturn 0x00401020 end 0x00401010\n"), "{store}");
            assert_eq!(after(store.split_once('\n').unwrap().1)[0], (0x401010, true));
        }
        // a function made live has its pattern's label and mark at once
        let mut p = Project::new(&img, &sl, base.clone(), Store::default());
        assert!(p.create_function(0x401040));
        assert_eq!(marks(&p.an), [(0x401010, true), (0x401040, true)]);
        p.set_thunk(0x401020, Some(0x401040)).unwrap();
        assert_eq!(marks(&p.an).last(), Some(&(0x401040, true)));
        p.finish(base.clone()).unwrap();
    }
}
