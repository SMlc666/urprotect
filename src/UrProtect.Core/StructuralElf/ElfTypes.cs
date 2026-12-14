using UrProtect.Core.Diagnostics;

namespace UrProtect.Core.StructuralElf;

public static class ElfConstants
{
    public const byte Class64 = 2;
    public const byte LittleEndian = 1;
    public const byte IdentificationVersionCurrent = 1;
    public const uint HeaderVersionCurrent = 1;
    public const ushort TypeExec = 2;
    public const ushort TypeDyn = 3;
    public const ushort MachineAarch64 = 183;
    public const ushort HeaderSize64 = 64;
    public const ushort ProgramHeaderSize64 = 56;
    public const ushort SectionHeaderSize64 = 64;
    public const ushort DynamicEntrySize64 = 16;
    public const ushort SymbolEntrySize64 = 24;
    public const ushort RelaEntrySize64 = 24;
    public const ushort RelrEntrySize64 = 8;
    public const uint ShtSymTab = 2;
    public const uint ShtStrTab = 3;
    public const uint ShtProgbits = 1;
    public const uint ShtRela = 4;
    public const uint ShtRel = 9;
    public const uint ShtRelr = 19;
    public const uint ShtInitArray = 14;
    public const uint ShtFiniArray = 15;
    public const uint ShtPreinitArray = 16;
    public const uint ShtAndroidRel = 0x60000001;
    public const uint ShtAndroidRela = 0x60000002;
    public const uint ShtAndroidRelr = 0x6FFFFF00;
    public const uint ShtGnuVerdef = 0x6FFFFFFD;
    public const uint ShtGnuVerneed = 0x6FFFFFFE;
    public const uint ShtGnuVersym = 0x6FFFFFFF;
    public const uint ShtNobits = 8;
    public const uint ShtDynSym = 11;
    public const ulong ShfExecInstr = 0x4;
    public const byte SttObject = 1;
    public const byte SttFunc = 2;
    public const byte SttTls = 6;
    public const byte SttGnuIfunc = 10;
    public const ushort PnXnum = ushort.MaxValue;
    public const ushort ShnUndefined = 0;
    public const ushort ShnLoReserve = 0xFF00;
    public const ushort ShnAbs = 0xFFF1;
    public const ushort ShnCommon = 0xFFF2;
    public const ushort ShnXindex = ushort.MaxValue;
    public const ulong ShfWrite = 0x1;
    public const ulong ShfAlloc = 0x2;

    public const uint PtNull = 0;
    public const uint PtLoad = 1;
    public const uint PtDynamic = 2;
    public const uint PtInterp = 3;
    public const uint PtNote = 4;
    public const uint PtPhdr = 6;
    public const uint PtTls = 7;
    public const uint PtGnuEhFrame = 0x6474E550;
    public const uint PtGnuStack = 0x6474E551;
    public const uint PtGnuRelro = 0x6474E552;
    public const uint PtGnuProperty = 0x6474E553;

    public const uint PfX = 1;
    public const uint PfW = 2;
    public const uint PfR = 4;

    public const ulong DtNull = 0;
    public const ulong DtNeeded = 1;
    public const ulong DtPltRelSz = 2;
    public const ulong DtPltGot = 3;
    public const ulong DtHash = 4;
    public const ulong DtStrTab = 5;
    public const ulong DtSymTab = 6;
    public const ulong DtRela = 7;
    public const ulong DtRelaSz = 8;
    public const ulong DtRelaEnt = 9;
    public const ulong DtStrSz = 10;
    public const ulong DtSymEnt = 11;
    public const ulong DtInit = 12;
    public const ulong DtFini = 13;
    public const ulong DtSoname = 14;
    public const ulong DtRpath = 15;
    public const ulong DtSymbolic = 16;
    public const ulong DtTextRel = 22;
    public const ulong DtRel = 17;
    public const ulong DtRelSz = 18;
    public const ulong DtRelEnt = 19;
    public const ulong DtPltRel = 20;
    public const ulong DtRelCount = 0x6FFFFFFA;
    public const ulong DtRelaCount = 0x6FFFFFF9;
    public const ulong DtJmpRel = 23;
    public const ulong DtBindNow = 24;
    public const ulong DtInitArray = 25;
    public const ulong DtFiniArray = 26;
    public const ulong DtInitArraySz = 27;
    public const ulong DtFiniArraySz = 28;
    public const ulong DtPreinitArray = 32;
    public const ulong DtPreinitArraySz = 33;
    public const ulong DtRunPath = 29;
    public const ulong DtFlags = 30;
    public const ulong DtFlags1 = 0x6FFFFFFB;
    public const ulong DfTextRel = 0x00000004;
    public const ulong DfBindNow = 0x00000008;
    public const ulong Df1Now = 0x00000001;
    public const ulong Df1Pie = 0x08000000;
    public const ulong DtGnuHash = 0x6FFFFEF5;
    public const ulong DtConfig = 0x6FFFFEFA;
    public const ulong DtDepAudit = 0x6FFFFEFB;
    public const ulong DtAudit = 0x6FFFFEFC;
    public const ulong DtVersym = 0x6FFFFFF0;
    public const ulong DtVerdef = 0x6FFFFFFC;
    public const ulong DtVerdefNum = 0x6FFFFFFD;
    public const ulong DtVerneed = 0x6FFFFFFE;
    public const ulong DtVerneedNum = 0x6FFFFFFF;
    public const ulong DtRelr = 36;
    public const ulong DtRelrSz = 35;
    public const ulong DtRelrEnt = 37;
    public const ulong DtTlsDescPlt = 0x6FFFFEF6;
    public const ulong DtTlsDescGot = 0x6FFFFEF7;
    public const ulong DtAndroidRel = 0x6000000F;
    public const ulong DtAndroidRelsz = 0x60000010;
    public const ulong DtAndroidRela = 0x60000011;
    public const ulong DtAndroidRelasz = 0x60000012;
    public const ulong DtAndroidRelr = 0x6FFFE000;
    public const ulong DtAndroidRelrsz = 0x6FFFE001;
    public const ulong DtAndroidRelrent = 0x6FFFE003;
    public const ulong DtAndroidRelrCount = 0x6FFFE005;
    public const ulong DtAuxiliary = 0x7FFFFFFD;
    public const ulong DtFilter = 0x7FFFFFFF;

    public static IReadOnlyList<ulong> AndroidPackedRelocationTags { get; } = Array.AsReadOnly(new[]
    {
        DtAndroidRel,
        DtAndroidRelsz,
        DtAndroidRela,
        DtAndroidRelasz,
        DtAndroidRelr,
        DtAndroidRelrCount,
        DtAndroidRelrsz,
        DtAndroidRelrent,
    });

    public const uint RArm64None = 0;
    public const uint RArm64Abs64 = 257;
    public const uint RArm64Abs32 = 258;
    public const uint RArm64Prel64 = 260;
    public const uint RArm64Prel32 = 261;
    public const uint RArm64LdPrelLo19 = 273;
    public const uint RArm64AdrPrelLo21 = 274;
    public const uint RArm64AdrPrelPgHi21 = 275;
    public const uint RArm64AdrPrelPgHi21Nc = 276;
    public const uint RArm64AddAbsLo12Nc = 277;
    public const uint RArm64Ldst8AbsLo12Nc = 278;
    public const uint RArm64Tstbr14 = 279;
    public const uint RArm64CondBr19 = 280;
    public const uint RArm64Jump26 = 282;
    public const uint RArm64Call26 = 283;
    public const uint RArm64Ldst16AbsLo12Nc = 284;
    public const uint RArm64Ldst32AbsLo12Nc = 285;
    public const uint RArm64Ldst64AbsLo12Nc = 286;
    public const uint RArm64Ldst128AbsLo12Nc = 299;
    public const uint RArm64Copy = 1024;
    public const uint RArm64GlobDat = 1025;
    public const uint RArm64JumpSlot = 1026;
    public const uint RArm64Relative = 1027;
    public const uint RArm64TlsGdAdrPrel21 = 512;
    public const uint RArm64TlsGdAdrPage21 = 513;
    public const uint RArm64TlsGdAddLo12Nc = 514;
    public const uint RArm64TlsGdMovwG1 = 515;
    public const uint RArm64TlsGdMovwG0Nc = 516;
    public const uint RArm64TlsLdAdrPrel21 = 517;
    public const uint RArm64TlsLdAdrPage21 = 518;
    public const uint RArm64TlsLdAddLo12Nc = 519;
    public const uint RArm64TlsLdMovwG1 = 520;
    public const uint RArm64TlsLdMovwG0Nc = 521;
    public const uint RArm64TlsLdLdPrel19 = 522;
    public const uint RArm64TlsLdMovwDtprelG2 = 523;
    public const uint RArm64TlsLdMovwDtprelG1 = 524;
    public const uint RArm64TlsLdMovwDtprelG1Nc = 525;
    public const uint RArm64TlsLdMovwDtprelG0 = 526;
    public const uint RArm64TlsLdMovwDtprelG0Nc = 527;
    public const uint RArm64TlsLdAddDtprelHi12 = 528;
    public const uint RArm64TlsLdAddDtprelLo12 = 529;
    public const uint RArm64TlsLdAddDtprelLo12Nc = 530;
    public const uint RArm64TlsLdLdst8DtprelLo12 = 531;
    public const uint RArm64TlsLdLdst8DtprelLo12Nc = 532;
    public const uint RArm64TlsLdLdst16DtprelLo12 = 533;
    public const uint RArm64TlsLdLdst16DtprelLo12Nc = 534;
    public const uint RArm64TlsLdLdst32DtprelLo12 = 535;
    public const uint RArm64TlsLdLdst32DtprelLo12Nc = 536;
    public const uint RArm64TlsLdLdst64DtprelLo12 = 537;
    public const uint RArm64TlsLdLdst64DtprelLo12Nc = 538;
    public const uint RArm64TlsIeMovwGottprelG1 = 539;
    public const uint RArm64TlsIeMovwGottprelG0Nc = 540;
    public const uint RArm64TlsIeAdrGottprelPage21 = 541;
    public const uint RArm64TlsIeLd64GottprelLo12Nc = 542;
    public const uint RArm64TlsIeLdGottprelPrel19 = 543;
    public const uint RArm64TlsLeMovwTprelG2 = 544;
    public const uint RArm64TlsLeMovwTprelG1 = 545;
    public const uint RArm64TlsLeMovwTprelG1Nc = 546;
    public const uint RArm64TlsLeMovwTprelG0 = 547;
    public const uint RArm64TlsLeMovwTprelG0Nc = 548;
    public const uint RArm64TlsLeAddTprelHi12 = 549;
    public const uint RArm64TlsLeAddTprelLo12 = 550;
    public const uint RArm64TlsLeAddTprelLo12Nc = 551;
    public const uint RArm64TlsLeLdst8TprelLo12 = 552;
    public const uint RArm64TlsLeLdst8TprelLo12Nc = 553;
    public const uint RArm64TlsLeLdst16TprelLo12 = 554;
    public const uint RArm64TlsLeLdst16TprelLo12Nc = 555;
    public const uint RArm64TlsLeLdst32TprelLo12 = 556;
    public const uint RArm64TlsLeLdst32TprelLo12Nc = 557;
    public const uint RArm64TlsLeLdst64TprelLo12 = 558;
    public const uint RArm64TlsLeLdst64TprelLo12Nc = 559;
    public const uint RArm64TlsDescLdPrel19 = 560;
    public const uint RArm64TlsDescAdrPrel21 = 561;
    public const uint RArm64TlsDescAdrPage21 = 562;
    public const uint RArm64TlsDescLd64Lo12 = 563;
    public const uint RArm64TlsDescAddLo12 = 564;
    public const uint RArm64TlsDescOffG1 = 565;
    public const uint RArm64TlsDescOffG0Nc = 566;
    public const uint RArm64TlsDescLdr = 567;
    public const uint RArm64TlsDescAdd = 568;
    public const uint RArm64TlsDescCall = 569;
    public const uint RArm64TlsLeLdst128TprelLo12 = 570;
    public const uint RArm64TlsLeLdst128TprelLo12Nc = 571;
    public const uint RArm64TlsLdLdst128DtprelLo12 = 572;
    public const uint RArm64TlsLdLdst128DtprelLo12Nc = 573;
    public const uint RArm64TlsDtpMod64 = 1028;
    public const uint RArm64TlsDtpRel64 = 1029;
    public const uint RArm64TlsTprel64 = 1030;
    public const uint RArm64TlsDesc = 1031;
    public const uint RArm64IRelative = 1032;
}

public static class ElfHeaderOffsets
{
    public const int Magic = 0;
    public const int Class = 4;
    public const int DataEncoding = 5;
    public const int IdentificationVersion = 6;
    public const int Type = 16;
    public const int Machine = 18;
    public const int Version = 20;
    public const int Entry = 24;
    public const int ProgramHeaderOffset = 32;
    public const int SectionHeaderOffset = 40;
    public const int Flags = 48;
    public const int HeaderSize = 52;
    public const int ProgramHeaderEntrySize = 54;
    public const int ProgramHeaderCount = 56;
    public const int SectionHeaderEntrySize = 58;
    public const int SectionHeaderCount = 60;
    public const int SectionNameIndex = 62;
}

public static class ElfProgramHeaderOffsets
{
    public const int Type = 0;
    public const int Flags = 4;
    public const int FileOffset = 8;
    public const int VirtualAddress = 16;
    public const int PhysicalAddress = 24;
    public const int FileSize = 32;
    public const int MemorySize = 40;
    public const int Alignment = 48;
}

public enum ElfFileKind
{
    Unknown,
    PieExecutable,
    StaticPieExecutable,
    DynamicExecutable,
    StaticExecutable,
    SharedObject,
}

public readonly record struct ElfHeader(
    ushort Type,
    ushort Machine,
    uint Version,
    ulong Entry,
    ulong ProgramHeaderOffset,
    ulong SectionHeaderOffset,
    uint Flags,
    ushort HeaderSize,
    ushort ProgramHeaderEntrySize,
    ushort ProgramHeaderCount,
    ushort SectionHeaderEntrySize,
    ushort SectionHeaderCount,
    ushort SectionNameIndex)
{
    public bool IsAarch64 => Machine == ElfConstants.MachineAarch64;

    public bool IsDynamic => Type == ElfConstants.TypeDyn;

    public string TypeName => Type switch
    {
        ElfConstants.TypeDyn => "ET_DYN",
        ElfConstants.TypeExec => "ET_EXEC",
        _ => $"0x{Type:X}",
    };
}

public enum ProgramHeaderKind
{
    Unknown,
    Null,
    Load,
    Dynamic,
    Interp,
    Note,
    Phdr,
    Tls,
    GnuEhFrame,
    GnuStack,
    GnuRelro,
    GnuProperty,
}

public readonly record struct ProgramHeader(
    uint Type,
    uint Flags,
    ulong Offset,
    ulong VirtualAddress,
    ulong PhysicalAddress,
    ulong FileSize,
    ulong MemorySize,
    ulong Alignment)
{
    public ProgramHeaderKind Kind => Type switch
    {
        ElfConstants.PtNull => ProgramHeaderKind.Null,
        ElfConstants.PtLoad => ProgramHeaderKind.Load,
        ElfConstants.PtDynamic => ProgramHeaderKind.Dynamic,
        ElfConstants.PtInterp => ProgramHeaderKind.Interp,
        ElfConstants.PtNote => ProgramHeaderKind.Note,
        ElfConstants.PtPhdr => ProgramHeaderKind.Phdr,
        ElfConstants.PtTls => ProgramHeaderKind.Tls,
        ElfConstants.PtGnuEhFrame => ProgramHeaderKind.GnuEhFrame,
        ElfConstants.PtGnuStack => ProgramHeaderKind.GnuStack,
        ElfConstants.PtGnuRelro => ProgramHeaderKind.GnuRelro,
        ElfConstants.PtGnuProperty => ProgramHeaderKind.GnuProperty,
        _ => ProgramHeaderKind.Unknown,
    };

    public bool IsKnownType => Kind != ProgramHeaderKind.Unknown;

    public bool IsLoadable => Type == ElfConstants.PtLoad;

    public bool IsExecutable => (Flags & ElfConstants.PfX) != 0;

    public bool IsWritable => (Flags & ElfConstants.PfW) != 0;

    public bool IsReadable => (Flags & ElfConstants.PfR) != 0;
}

public readonly record struct SectionHeader(
    uint Name,
    uint Type,
    ulong Flags,
    ulong Address,
    ulong Offset,
    ulong Size,
    uint Link,
    uint Info,
    ulong AddressAlignment,
    ulong EntrySize);

public readonly record struct DynamicEntry(ulong Tag, ulong Value)
{
    public bool IsTerminator => Tag == ElfConstants.DtNull;
}

public readonly record struct DynamicSymbol(
    uint Name,
    byte Info,
    byte Other,
    ushort SectionIndex,
    ulong Value,
    ulong Size);

public enum ElfSymbolTableKind
{
    Static,
    Dynamic,
}

public readonly record struct ElfFunctionSymbol(
    string Name,
    ElfSymbolTableKind Table,
    uint TableIndex,
    byte Binding,
    byte Other,
    ushort SectionIndex,
    ulong Value,
    ulong Size)
{
    public ulong End => TryGetEnd(out var end) ? end : ulong.MaxValue;

    public bool TryGetEnd(out ulong end)
    {
        end = Value + Size;
        return end >= Value;
    }

    public bool IsDynamic => Table == ElfSymbolTableKind.Dynamic;
}

public readonly record struct SymbolVersionIndex(ushort RawValue)
{
    public const ushort HiddenMask = 0x8000;
    public const ushort IndexMask = 0x7FFF;

    public bool IsHidden => (RawValue & HiddenMask) != 0;

    public ushort Index => (ushort)(RawValue & IndexMask);
}

public readonly record struct VersionNeedAuxiliary(
    uint Hash,
    ushort Flags,
    ushort Other,
    uint NameOffset,
    string Name,
    ReadOnlyMemory<byte> RawBytes);

public sealed record VersionNeed(
    ushort Version,
    ushort AuxiliaryCount,
    uint FileNameOffset,
    uint AuxiliaryOffset,
    uint NextOffset,
    string FileName,
    IReadOnlyList<VersionNeedAuxiliary> Auxiliaries,
    ReadOnlyMemory<byte> RawBytes);

public readonly record struct VersionDefinitionAuxiliary(
    uint NameOffset,
    uint NextOffset,
    string Name,
    ReadOnlyMemory<byte> RawBytes);

public sealed record VersionDefinition(
    ushort Version,
    ushort Flags,
    ushort Index,
    ushort AuxiliaryCount,
    uint Hash,
    uint AuxiliaryOffset,
    uint NextOffset,
    string Name,
    IReadOnlyList<VersionDefinitionAuxiliary> Auxiliaries,
    ReadOnlyMemory<byte> RawBytes);

public sealed record ElfSymbolVersionMetadata(
    ulong VersionTableAddress,
    ReadOnlyMemory<byte> VersionTableBytes,
    IReadOnlyList<SymbolVersionIndex> VersionIndices,
    ulong VersionNeedAddress,
    ReadOnlyMemory<byte> VersionNeedBytes,
    IReadOnlyList<VersionNeed> NeededVersions)
{
    public VirtualAddress VersionDefinitionAddress { get; init; }

    public ReadOnlyMemory<byte> VersionDefinitionBytes { get; init; }

    public IReadOnlyList<VersionDefinition> DefinedVersions { get; init; } = Array.Empty<VersionDefinition>();

    public static ElfSymbolVersionMetadata Empty { get; } = new(
        0,
        ReadOnlyMemory<byte>.Empty,
        Array.Empty<SymbolVersionIndex>(),
        0,
        ReadOnlyMemory<byte>.Empty,
        Array.Empty<VersionNeed>());
}

public enum Aarch64RelocationKind
{
    Unknown,
    None,
    Absolute64,
    Absolute32,
    Prel64,
    Prel32,
    Relative,
    GlobalData,
    JumpSlot,
    Copy,
    Call26,
    Jump26,
    ConditionalBranch19,
    AdrPrelLo21,
    AdrPrelPgHi21,
    TestBranch14,
    Literal19,
    AddAbsLo12,
    LoadStore,
    ThreadLocal,
    IRelative,
}

public readonly record struct RelaRelocation(
    ulong Offset,
    ulong Info,
    long Addend,
    ulong SourceAddress,
    bool IsPlt)
{
    public uint Type => unchecked((uint)(Info & 0xFFFFFFFF));

    public uint SymbolIndex => unchecked((uint)(Info >> 32));

    public Aarch64RelocationKind Kind => Classify(Type);

    public static Aarch64RelocationKind Classify(uint type) => type switch
    {
        ElfConstants.RArm64None => Aarch64RelocationKind.None,
        ElfConstants.RArm64Abs64 => Aarch64RelocationKind.Absolute64,
        ElfConstants.RArm64Abs32 => Aarch64RelocationKind.Absolute32,
        ElfConstants.RArm64Prel64 => Aarch64RelocationKind.Prel64,
        ElfConstants.RArm64Prel32 => Aarch64RelocationKind.Prel32,
        ElfConstants.RArm64Relative => Aarch64RelocationKind.Relative,
        ElfConstants.RArm64GlobDat => Aarch64RelocationKind.GlobalData,
        ElfConstants.RArm64JumpSlot => Aarch64RelocationKind.JumpSlot,
        ElfConstants.RArm64Copy => Aarch64RelocationKind.Copy,
        ElfConstants.RArm64Call26 => Aarch64RelocationKind.Call26,
        ElfConstants.RArm64Jump26 => Aarch64RelocationKind.Jump26,
        ElfConstants.RArm64CondBr19 => Aarch64RelocationKind.ConditionalBranch19,
        ElfConstants.RArm64AdrPrelLo21 => Aarch64RelocationKind.AdrPrelLo21,
        ElfConstants.RArm64AdrPrelPgHi21
            or ElfConstants.RArm64AdrPrelPgHi21Nc => Aarch64RelocationKind.AdrPrelPgHi21,
        ElfConstants.RArm64Tstbr14 => Aarch64RelocationKind.TestBranch14,
        ElfConstants.RArm64LdPrelLo19 => Aarch64RelocationKind.Literal19,
        ElfConstants.RArm64AddAbsLo12Nc => Aarch64RelocationKind.AddAbsLo12,
        ElfConstants.RArm64Ldst8AbsLo12Nc
            or ElfConstants.RArm64Ldst16AbsLo12Nc
            or ElfConstants.RArm64Ldst32AbsLo12Nc
            or ElfConstants.RArm64Ldst64AbsLo12Nc
            or ElfConstants.RArm64Ldst128AbsLo12Nc => Aarch64RelocationKind.LoadStore,
        >= ElfConstants.RArm64TlsGdAdrPrel21 and <= ElfConstants.RArm64TlsLdLdst128DtprelLo12Nc
            or ElfConstants.RArm64TlsDtpMod64
            or ElfConstants.RArm64TlsDtpRel64
            or ElfConstants.RArm64TlsTprel64
            or ElfConstants.RArm64TlsDesc => Aarch64RelocationKind.ThreadLocal,
        ElfConstants.RArm64IRelative => Aarch64RelocationKind.IRelative,
        _ => Aarch64RelocationKind.Unknown,
    };
}

public readonly record struct RelrWord(ulong Value, ulong SourceAddress);

public readonly record struct AndroidPackedRelocationTable(
    ulong Address,
    ulong Size,
    bool IsRela,
    ReadOnlyMemory<byte> RawBytes);

public readonly record struct ElfNote(
    uint SegmentType,
    uint Type,
    ReadOnlyMemory<byte> Name,
    ReadOnlyMemory<byte> Descriptor,
    ulong FileOffset);

public sealed record ElfDynamicMetadata(
    IReadOnlyList<string> NeededLibraries,
    string? Soname,
    string? Rpath,
    string? RunPath,
    ReadOnlyMemory<byte> StringTable)
{
    public static ElfDynamicMetadata Empty { get; } = new(
        Array.Empty<string>(),
        null,
        null,
        null,
        ReadOnlyMemory<byte>.Empty);
}

public readonly record struct FileRange(ulong Offset, ulong Size)
{
    public bool TryGetEnd(out ulong end)
    {
        end = Offset + Size;
        return end >= Offset;
    }

    public bool Contains(ulong offset, ulong size = 1)
    {
        return TryGetEnd(out var end)
            && offset >= Offset
            && offset - Offset <= Size
            && size <= Size - (offset - Offset);
    }
}

public sealed class ElfFile
{
    public ElfFile(
        ReadOnlyMemory<byte> bytes,
        ElfHeader header,
        IReadOnlyList<ProgramHeader> programHeaders,
        IReadOnlyList<SectionHeader> sectionHeaders,
        LoadMap loadMap,
        IReadOnlyList<ElfNote> notes,
        ElfDynamicMetadata dynamicMetadata,
        ElfSymbolVersionMetadata symbolVersions,
        IReadOnlyList<DynamicEntry> dynamicEntries,
        IReadOnlyList<RelaRelocation> relaRelocations,
        IReadOnlyList<ElfSectionRelocation> sectionRelocations,
        IReadOnlyList<RelrWord> relrWords,
        IReadOnlyList<AndroidPackedRelocationTable> androidPackedRelocations,
        IReadOnlyList<DynamicSymbol> dynamicSymbols,
        IReadOnlyList<ElfFunctionSymbol> functionSymbols,
        ElfTlsMetadata tlsMetadata)
    {
        Bytes = bytes;
        Header = header;
        ProgramHeaders = programHeaders;
        SectionHeaders = sectionHeaders;
        LoadMap = loadMap;
        Notes = notes;
        DynamicMetadata = dynamicMetadata;
        SymbolVersions = symbolVersions;
        DynamicEntries = dynamicEntries;
        RelaRelocations = relaRelocations;
        SectionRelocations = sectionRelocations;
        RelrWords = relrWords;
        AndroidPackedRelocations = androidPackedRelocations;
        DynamicSymbols = dynamicSymbols;
        FunctionSymbols = functionSymbols;
        TlsMetadata = tlsMetadata;
    }

    public ReadOnlyMemory<byte> Bytes { get; }

    public ElfHeader Header { get; }

    public IReadOnlyList<ProgramHeader> ProgramHeaders { get; }

    public IReadOnlyList<SectionHeader> SectionHeaders { get; }

    public LoadMap LoadMap { get; }

    public IReadOnlyList<ElfNote> Notes { get; }

    public ElfDynamicMetadata DynamicMetadata { get; }

    public ElfSymbolVersionMetadata SymbolVersions { get; }

    public IReadOnlyList<DynamicEntry> DynamicEntries { get; }

    public IReadOnlyList<RelaRelocation> RelaRelocations { get; }

    /// <summary>Section-owned static RELA rows, empty for sectionless or stripped ELF inputs.</summary>
    public IReadOnlyList<ElfSectionRelocation> SectionRelocations { get; }

    public IReadOnlyList<RelrWord> RelrWords { get; }

    public IReadOnlyList<AndroidPackedRelocationTable> AndroidPackedRelocations { get; }

    public IReadOnlyList<DynamicSymbol> DynamicSymbols { get; }

    public IReadOnlyList<ElfFunctionSymbol> FunctionSymbols { get; }

    public ElfTlsMetadata TlsMetadata { get; }

    public ElfFileKind Kind =>
        Header.Type == ElfConstants.TypeExec
            ? (ProgramHeaders.Any(header => header.Type == ElfConstants.PtInterp)
                ? ElfFileKind.DynamicExecutable
                : ElfFileKind.StaticExecutable)
            : ProgramHeaders.Any(header => header.Type == ElfConstants.PtInterp)
                ? ElfFileKind.PieExecutable
                : Header.Entry != 0
                    && ProgramHeaders.Any(header =>
                        header.IsExecutable
                        && Header.Entry >= header.VirtualAddress
                        && Header.Entry - header.VirtualAddress < header.FileSize)
                    ? ElfFileKind.StaticPieExecutable
                : ElfFileKind.SharedObject;
}

public sealed record ElfParseResult(
    ElfFile? File,
    IReadOnlyList<Diagnostic> Diagnostics)
{
    public bool IsSuccess => File is not null && Diagnostics.All(diagnostic => !diagnostic.IsError);
}

public sealed record ElfValidationReport(IReadOnlyList<Diagnostic> Diagnostics)
{
    public bool IsValid => Diagnostics.All(diagnostic => !diagnostic.IsError);
}
