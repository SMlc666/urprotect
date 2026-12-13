using System.Buffers.Binary;
using System.Text;
using UrProtect.Core.Binary;
using UrProtect.Core.Diagnostics;

namespace UrProtect.Core.StructuralElf;

internal readonly record struct ElfAddressRange(ulong Start, ulong Size);

internal static class ElfParserUtilities
{
    private const ulong MaximumStaticExportSymbolRows = 2_000_000;

    internal static bool TryFindDefinedLoaderVisibleDynamicSymbol(
        ElfFile file,
        string symbolName,
        out bool found)
    {
        ArgumentNullException.ThrowIfNull(file);
        found = false;
        if (string.IsNullOrEmpty(symbolName))
        {
            return false;
        }

        foreach (var symbol in file.DynamicSymbols)
        {
            var binding = (byte)(symbol.Info >> 4);
            var visibility = (byte)(symbol.Other & 0x03);
            if (symbol.SectionIndex == 0
                || binding is not (1 or 2 or 10) // GLOBAL, WEAK, or GNU_UNIQUE.
                || visibility is not (0 or 3)) // DEFAULT or PROTECTED.
            {
                continue;
            }

            if (!TryReadString(file.DynamicMetadata.StringTable, symbol.Name, out var definedName))
            {
                return false;
            }

            if (string.Equals(definedName, symbolName, StringComparison.Ordinal))
            {
                found = true;
                return true;
            }
        }

        return true;
    }

    internal static bool TryGetDefinedLoaderVisibleSymbolNames(
        ElfFile file,
        out HashSet<string> symbolNames)
    {
        ArgumentNullException.ThrowIfNull(file);
        symbolNames = new HashSet<string>(StringComparer.Ordinal);
        // FunctionSymbols omits STT_OBJECT and other non-function rows. Read
        // the bounded static tables directly so a same-name definition cannot
        // masquerade as an unresolved weak import.
        foreach (var symbol in file.DynamicSymbols)
        {
            var binding = (byte)(symbol.Info >> 4);
            var visibility = (byte)(symbol.Other & 0x03);
            if (symbol.SectionIndex == 0
                || binding is not (1 or 2 or 10) // GLOBAL, WEAK, or GNU_UNIQUE.
                || visibility is not (0 or 3)) // DEFAULT or PROTECTED.
            {
                continue;
            }

            if (!TryReadString(file.DynamicMetadata.StringTable, symbol.Name, out var name))
            {
                return false;
            }

            symbolNames.Add(name);
        }

        var examinedStaticSymbolRows = 0UL;
        foreach (var symbolTable in file.SectionHeaders.Where(section => section.Type == ElfConstants.ShtSymTab))
        {
            if (symbolTable.EntrySize != ElfConstants.SymbolEntrySize64
                || symbolTable.Size % symbolTable.EntrySize != 0
                || symbolTable.Link >= (uint)file.SectionHeaders.Count
                || symbolTable.Offset > (ulong)file.Bytes.Length
                || symbolTable.Size > (ulong)file.Bytes.Length - symbolTable.Offset)
            {
                return false;
            }

            var stringTable = file.SectionHeaders[checked((int)symbolTable.Link)];
            if (stringTable.Type != ElfConstants.ShtStrTab
                || stringTable.Offset > (ulong)file.Bytes.Length
                || stringTable.Size > (ulong)file.Bytes.Length - stringTable.Offset)
            {
                return false;
            }

            var symbolCount = symbolTable.Size / symbolTable.EntrySize;
            if (symbolCount > MaximumStaticExportSymbolRows - examinedStaticSymbolRows)
            {
                return false;
            }

            examinedStaticSymbolRows += symbolCount;
            var strings = file.Bytes.Slice(
                checked((int)stringTable.Offset),
                checked((int)stringTable.Size));
            for (var index = 0UL; index < symbolCount; index++)
            {
                if (!TryElementOffset(
                        symbolTable.Offset,
                        symbolTable.EntrySize,
                        index,
                        out var symbolOffset))
                {
                    return false;
                }

                var entry = file.Bytes.Span.Slice(
                    checked((int)symbolOffset),
                    ElfConstants.SymbolEntrySize64);
                var nameOffset = BinaryPrimitives.ReadUInt32LittleEndian(entry);
                var binding = (byte)(entry[4] >> 4);
                var visibility = (byte)(entry[5] & 0x03);
                var sectionIndex = BinaryPrimitives.ReadUInt16LittleEndian(entry[6..]);
                if (sectionIndex == 0
                    || binding is not (1 or 2 or 10) // GLOBAL, WEAK, or GNU_UNIQUE.
                    || visibility is not (0 or 3)) // DEFAULT or PROTECTED.
                {
                    continue;
                }

                if (!TryReadString(strings, nameOffset, out var name))
                {
                    return false;
                }

                symbolNames.Add(name);
            }
        }

        return true;
    }

    internal static bool TryResolveVirtualRange(
        BoundedReader reader,
        LoadMap loadMap,
        ulong virtualAddress,
        ulong size,
        out ulong fileOffset)
    {
        fileOffset = default;
        if (!loadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(virtualAddress),
                size,
                out var mappedOffset)
            || !reader.Contains(mappedOffset.Value, size))
        {
            return false;
        }

        fileOffset = mappedOffset.Value;
        return true;
    }

    internal static bool TryGetDynamicValue(
        IReadOnlyList<DynamicEntry> entries,
        ulong tag,
        out ulong value)
    {
        if (IsDynamicSymbolMetadataTag(tag))
        {
            return TryGetUniqueDynamicValue(entries, tag, out value);
        }

        for (var index = 0; index < entries.Count; index++)
        {
            var entry = entries[index];
            if (entry.Tag == tag)
            {
                value = entry.Value;
                return true;
            }
        }

        value = default;
        return false;
    }

    internal static bool TryGetUniqueDynamicValue(
        IReadOnlyList<DynamicEntry> entries,
        ulong tag,
        out ulong value)
    {
        value = default;
        var found = false;
        foreach (var entry in entries)
        {
            if (entry.Tag != tag)
            {
                continue;
            }

            if (found)
            {
                value = default;
                return false;
            }

            value = entry.Value;
            found = true;
        }

        return found;
    }

    internal static bool TryValidateUniqueDynamicSymbolMetadataTags(
        IReadOnlyList<DynamicEntry> entries,
        DiagnosticBag diagnostics)
    {
        ArgumentNullException.ThrowIfNull(entries);
        ArgumentNullException.ThrowIfNull(diagnostics);
        var valid = true;
        foreach (var tag in DynamicSymbolMetadataTags)
        {
            var matches = 0;
            foreach (var entry in entries)
            {
                if (entry.Tag != tag)
                {
                    continue;
                }

                matches++;
                if (matches == 2)
                {
                    diagnostics.Error(
                        DiagnosticCode.DynamicTableMalformed,
                        $"Dynamic symbol, string, hash, or version metadata tag 0x{tag:X} is duplicated.",
                        entry.Value);
                    valid = false;
                    break;
                }
            }
        }

        return valid;
    }

    private static readonly ulong[] DynamicSymbolMetadataTags =
    [
        ElfConstants.DtSymTab,
        ElfConstants.DtSymEnt,
        ElfConstants.DtStrTab,
        ElfConstants.DtStrSz,
        ElfConstants.DtHash,
        ElfConstants.DtGnuHash,
        ElfConstants.DtVersym,
        ElfConstants.DtVerneed,
        ElfConstants.DtVerneedNum,
        ElfConstants.DtVerdef,
        ElfConstants.DtVerdefNum,
    ];

    private static bool IsDynamicSymbolMetadataTag(ulong tag) =>
        tag is ElfConstants.DtSymTab
            or ElfConstants.DtSymEnt
            or ElfConstants.DtStrTab
            or ElfConstants.DtStrSz
            or ElfConstants.DtHash
            or ElfConstants.DtGnuHash
            or ElfConstants.DtVersym
            or ElfConstants.DtVerneed
            or ElfConstants.DtVerneedNum
            or ElfConstants.DtVerdef
            or ElfConstants.DtVerdefNum;

    internal static bool TryReadString(
        ReadOnlyMemory<byte> table,
        ulong offset,
        out string value) =>
        TryReadString(table, offset, out value, workBudget: null, diagnostics: null);

    internal static bool TryReadString(
        ReadOnlyMemory<byte> table,
        ulong offset,
        out string value,
        ElfParserWorkBudget? workBudget,
        DiagnosticBag? diagnostics)
    {
        value = string.Empty;
        if (offset >= (ulong)table.Length)
        {
            return false;
        }

        var remaining = (ulong)table.Length - offset;
        var scanLength = remaining;
        if (workBudget is not null
            && !workBudget.TryGetStringScanLength(remaining, offset, diagnostics!, out scanLength))
        {
            return false;
        }

        var bytes = table.Span.Slice(checked((int)offset), checked((int)scanLength));
        var terminator = bytes.IndexOf((byte)0);
        if (terminator < 0)
        {
            if (workBudget is not null && remaining > scanLength)
            {
                workBudget.Fail(
                    $"a dynamic/static symbol string exceeds the {workBudget.Limits.MaximumStringScanBytes - 1}-byte name limit before UTF-8 decoding",
                    diagnostics!,
                    offset);
            }

            return false;
        }

        value = Encoding.UTF8.GetString(bytes[..terminator]);
        return true;
    }

    internal static bool TryTableRange(
        ulong offset,
        ulong entrySize,
        ulong count,
        int sourceLength,
        out ulong size)
    {
        size = 0;
        if (!TryMultiply(entrySize, count, out size))
        {
            return false;
        }

        return TryAdd(offset, size, out var end) && end <= (ulong)sourceLength;
    }

    internal static bool TryElementOffset(
        ulong baseOffset,
        ulong entrySize,
        ulong index,
        out ulong offset)
    {
        offset = default;
        return TryMultiply(entrySize, index, out var delta)
            && TryAdd(baseOffset, delta, out offset)
            && offset <= int.MaxValue;
    }

    internal static bool TryAlign4(ulong value, out ulong aligned)
    {
        if (value > ulong.MaxValue - 3)
        {
            aligned = default;
            return false;
        }

        aligned = (value + 3) & ~3UL;
        return true;
    }

    internal static bool TryAdd(ulong left, ulong right, out ulong result)
    {
        result = left + right;
        return result >= left;
    }

    internal static bool TrySubtract(ulong left, ulong right, out ulong result)
    {
        if (left < right)
        {
            result = default;
            return false;
        }

        result = left - right;
        return true;
    }

    internal static bool TryMultiply(ulong left, ulong right, out ulong result)
    {
        if (left != 0 && right > ulong.MaxValue / left)
        {
            result = default;
            return false;
        }

        result = left * right;
        return true;
    }

    private const int MaximumRelrRelocationSlots = 1_048_576;

    internal readonly record struct DynamicRelocationTableSpec(
        ulong AddressTag,
        ulong SizeTag,
        ulong? EntrySizeTag,
        ulong? FormatTag,
        ulong? CountTag,
        ulong? ExpectedEntrySize,
        ulong? ExpectedFormat,
        string TableLabel);

    internal readonly record struct DynamicRelocationTableValues(
        bool IsPresent,
        ulong Address,
        ulong Size,
        ulong EntrySize);

    internal static readonly DynamicRelocationTableSpec RelaTableSpec = new(
        ElfConstants.DtRela,
        ElfConstants.DtRelaSz,
        ElfConstants.DtRelaEnt,
        null,
        null,
        ElfConstants.RelaEntrySize64,
        null,
        "RELA");

    internal static readonly DynamicRelocationTableSpec PltRelaTableSpec = new(
        ElfConstants.DtJmpRel,
        ElfConstants.DtPltRelSz,
        null,
        ElfConstants.DtPltRel,
        null,
        ElfConstants.RelaEntrySize64,
        ElfConstants.DtRela,
        "PLT RELA");

    internal static readonly DynamicRelocationTableSpec RelrTableSpec = new(
        ElfConstants.DtRelr,
        ElfConstants.DtRelrSz,
        ElfConstants.DtRelrEnt,
        null,
        null,
        ElfConstants.RelrEntrySize64,
        null,
        "RELR");

    internal static readonly DynamicRelocationTableSpec AndroidRelrTableSpec = new(
        ElfConstants.DtAndroidRelr,
        ElfConstants.DtAndroidRelrsz,
        ElfConstants.DtAndroidRelrent,
        null,
        ElfConstants.DtAndroidRelrCount,
        ElfConstants.RelrEntrySize64,
        null,
        "Android RELR");

    internal static readonly DynamicRelocationTableSpec AndroidRelTableSpec = new(
        ElfConstants.DtAndroidRel,
        ElfConstants.DtAndroidRelsz,
        null,
        null,
        null,
        null,
        null,
        "Android packed REL");

    internal static readonly DynamicRelocationTableSpec AndroidRelaTableSpec = new(
        ElfConstants.DtAndroidRela,
        ElfConstants.DtAndroidRelasz,
        null,
        null,
        null,
        null,
        null,
        "Android packed RELA");

    internal static bool TryReadDynamicRelocationTableMetadata(
        IReadOnlyList<DynamicEntry> dynamicEntries,
        DynamicRelocationTableSpec spec,
        out DynamicRelocationTableValues values,
        DiagnosticBag? diagnostics = null)
    {
        ArgumentNullException.ThrowIfNull(dynamicEntries);
        values = default;

        var addressMatches = CollectMatches(dynamicEntries, spec.AddressTag);
        var sizeMatches = CollectMatches(dynamicEntries, spec.SizeTag);
        var entrySizeMatches = spec.EntrySizeTag is { } entryTag
            ? CollectMatches(dynamicEntries, entryTag)
            : Array.Empty<DynamicEntry>();
        var formatMatches = spec.FormatTag is { } formatTag
            ? CollectMatches(dynamicEntries, formatTag)
            : Array.Empty<DynamicEntry>();
        var countMatches = spec.CountTag is { } countTag
            ? CollectMatches(dynamicEntries, countTag)
            : Array.Empty<DynamicEntry>();

        var hasDuplicate = false;
        CheckDuplicate(spec.AddressTag, addressMatches);
        CheckDuplicate(spec.SizeTag, sizeMatches);
        if (spec.EntrySizeTag is { } entrySizeTag)
        {
            CheckDuplicate(entrySizeTag, entrySizeMatches);
        }

        if (spec.FormatTag is { } fmtTag)
        {
            CheckDuplicate(fmtTag, formatMatches);
        }

        if (spec.CountTag is { } cntTag)
        {
            CheckDuplicate(cntTag, countMatches);
        }

        var totalMatches = addressMatches.Length
            + sizeMatches.Length
            + entrySizeMatches.Length
            + formatMatches.Length
            + countMatches.Length;
        if (totalMatches == 0)
        {
            return true;
        }

        if (hasDuplicate)
        {
            return false;
        }

        if (addressMatches.Length != 1
            || sizeMatches.Length != 1
            || (spec.FormatTag.HasValue && formatMatches.Length != 1))
        {
            var firstValue = addressMatches.Length > 0 ? addressMatches[0].Value
                : sizeMatches.Length > 0 ? sizeMatches[0].Value
                : entrySizeMatches.Length > 0 ? entrySizeMatches[0].Value
                : formatMatches.Length > 0 ? formatMatches[0].Value
                : countMatches[0].Value;
            diagnostics?.Error(
                DiagnosticCode.RelocationTableMalformed,
                $"The {spec.TableLabel} relocation metadata is partial or inconsistent.",
                firstValue);
            return false;
        }

        var address = addressMatches[0].Value;
        var size = sizeMatches[0].Value;
        var entrySize = entrySizeMatches.Length == 1
            ? entrySizeMatches[0].Value
            : (spec.ExpectedEntrySize ?? 0);

        if (spec.ExpectedFormat is { } expectedFormat && formatMatches[0].Value != expectedFormat)
        {
            diagnostics?.Error(
                DiagnosticCode.RelocationTableMalformed,
                $"The {spec.TableLabel} relocation table does not use the required format.",
                address);
            return false;
        }

        if (spec.ExpectedEntrySize is { } expectedEntrySize
            && (entrySize != expectedEntrySize || size % entrySize != 0))
        {
            diagnostics?.Error(
                DiagnosticCode.RelocationTableMalformed,
                $"The {spec.TableLabel} relocation table has an unsupported entry size or a partial entry.",
                address);
            return false;
        }

        if (countMatches.Length == 1 && size == 0 && countMatches[0].Value != 0)
        {
            diagnostics?.Error(
                DiagnosticCode.RelocationTableMalformed,
                $"The {spec.TableLabel} relocation count is non-zero for a zero-sized table.",
                address);
            return false;
        }

        values = new DynamicRelocationTableValues(true, address, size, entrySize);
        return true;

        void CheckDuplicate(ulong tag, DynamicEntry[] matches)
        {
            if (matches.Length > 1)
            {
                diagnostics?.Error(
                    DiagnosticCode.RelocationTableMalformed,
                    $"{spec.TableLabel} relocation metadata tag 0x{tag:X} is duplicated.",
                    matches[1].Value);
                hasDuplicate = true;
            }
        }

        static DynamicEntry[] CollectMatches(IReadOnlyList<DynamicEntry> entries, ulong tag)
        {
            var list = new List<DynamicEntry>();
            for (var index = 0; index < entries.Count; index++)
            {
                if (entries[index].Tag == tag)
                {
                    list.Add(entries[index]);
                }
            }

            return list.ToArray();
        }
    }

    internal static bool HasUnsupportedDynamicRelocationMetadata(
        ElfFile file,
        ulong? actualDynamicNonPltCount = null,
        ulong? actualDynamicPltCount = null,
        IReadOnlyList<RelaRelocation>? knownDynamicRelocations = null)
    {
        ArgumentNullException.ThrowIfNull(file);
        var dynamicHeaderCount = file.ProgramHeaders.Count(header => header.Type == ElfConstants.PtDynamic);
        if (dynamicHeaderCount > 1
            || (dynamicHeaderCount == 1 && (file.DynamicEntries.Count == 0 || !file.DynamicEntries[^1].IsTerminator))
            || (dynamicHeaderCount == 0 && file.DynamicEntries.Count != 0)
            || file.AndroidPackedRelocations.Count != 0)
        {
            return true;
        }

        for (var index = 0; index < file.DynamicEntries.Count; index++)
        {
            var entry = file.DynamicEntries[index];
            if (entry.Tag is ElfConstants.DtRel
                or ElfConstants.DtRelSz
                or ElfConstants.DtRelEnt
                or ElfConstants.DtRelCount
                or ElfConstants.DtAndroidRel
                or ElfConstants.DtAndroidRelsz
                or ElfConstants.DtAndroidRela
                or ElfConstants.DtAndroidRelasz
                or ElfConstants.DtAndroidRelr
                or ElfConstants.DtAndroidRelrsz
                or ElfConstants.DtAndroidRelrent
                or ElfConstants.DtAndroidRelrCount
                || (entry.Tag == ElfConstants.DtPltRel && entry.Value != ElfConstants.DtRela))
            {
                return true;
            }
        }

        return !TryValidateDynamicRelaTables(
            file,
            actualDynamicNonPltCount,
            actualDynamicPltCount,
            knownDynamicRelocations);
    }

    /// <summary>
    /// Proves that one dynamic RELA row is the only loader writer overlapping
    /// its complete width, with RELR, packed metadata, and the loader-written
    /// PLTGOT header checked as competing writers. A bounded caller may supply
    /// its ordered snapshot and row counts to avoid re-enumerating source lists.
    /// </summary>
    internal static bool HasExclusiveRelocationWriteRange(
        ElfFile file,
        RelaRelocation approved,
        ulong writeSize,
        IReadOnlyList<RelaRelocation>? knownDynamicRelocations = null,
        ulong? actualDynamicNonPltCount = null,
        ulong? actualDynamicPltCount = null)
    {
        ArgumentNullException.ThrowIfNull(file);
        return HasExclusiveRelocationOwnership(
            file,
            approved,
            new ElfAddressRange(approved.Offset, writeSize),
            Array.Empty<ElfAddressRange>(),
            requireZeroAddend: false,
            knownDynamicRelocations,
            actualDynamicNonPltCount,
            actualDynamicPltCount);
    }

    /// <summary>
    /// Proves one approved dynamic writer, or proves a range has no loader
    /// writer, using the same width, metadata, RELR, PLTGOT, and forbidden-range
    /// rules. Callers with a bounded index pass its ordered snapshot and counts.
    /// </summary>
    internal static bool HasExclusiveRelocationOwnership(
        ElfFile file,
        RelaRelocation? approved,
        ElfAddressRange approvedRange,
        IReadOnlyList<ElfAddressRange> forbiddenRanges,
        bool requireZeroAddend = true,
        IReadOnlyList<RelaRelocation>? knownDynamicRelocations = null,
        ulong? actualDynamicNonPltCount = null,
        ulong? actualDynamicPltCount = null)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(forbiddenRanges);
        if ((approved is { } approvedRelocation
                && requireZeroAddend
                && approvedRelocation.Addend != 0)
            || approvedRange.Size == 0
            || (approved is { } owner && approvedRange.Start != owner.Offset)
            || approvedRange.Size > ulong.MaxValue - approvedRange.Start)
        {
            return false;
        }

        var effectiveForbiddenRanges = new List<ElfAddressRange>(forbiddenRanges.Count + 1);
        foreach (var forbidden in forbiddenRanges)
        {
            if (forbidden.Size == 0
                || forbidden.Size > ulong.MaxValue - forbidden.Start
                || RangesOverlap(approvedRange.Start, approvedRange.Size, forbidden.Start, forbidden.Size))
            {
                return false;
            }

            effectiveForbiddenRanges.Add(forbidden);
        }

        var pltGotEntries = file.DynamicEntries
            .Where(entry => entry.Tag == ElfConstants.DtPltGot)
            .ToArray();
        if (pltGotEntries.Length > 1)
        {
            return false;
        }

        if (pltGotEntries.Length == 1)
        {
            var pltGotAddress = pltGotEntries[0].Value;
            if (pltGotAddress % sizeof(ulong) != 0
                || !IsWritableFileBackedRange(file, pltGotAddress, 3 * sizeof(ulong)))
            {
                return false;
            }

            var pltGotHeader = new ElfAddressRange(pltGotAddress, 3 * sizeof(ulong));
            if (RangesOverlap(
                approvedRange.Start,
                approvedRange.Size,
                pltGotHeader.Start,
                pltGotHeader.Size))
            {
                return false;
            }

            effectiveForbiddenRanges.Add(pltGotHeader);
        }

        if (HasUnsupportedDynamicRelocationMetadata(
                file,
                actualDynamicNonPltCount,
                actualDynamicPltCount,
                knownDynamicRelocations)
            || !TryGetRelrRelocationSlots(file, out var relativeSlots)
            || relativeSlots.Any(address =>
                RangesOverlap(address, sizeof(ulong), approvedRange.Start, approvedRange.Size)
                || OverlapsAnyForbidden(address, sizeof(ulong))))
        {
            return false;
        }

        var writers = 0;
        foreach (var relocation in knownDynamicRelocations ?? file.RelaRelocations)
        {
            if (relocation.Kind == Aarch64RelocationKind.None)
            {
                continue;
            }

            if (!TryGetRelocationWriteSize(file, relocation, out var size))
            {
                return false;
            }

            if (OverlapsAnyForbidden(relocation.Offset, size))
            {
                return false;
            }

            if (!RangesOverlap(relocation.Offset, size, approvedRange.Start, approvedRange.Size))
            {
                continue;
            }

            if (approved is not { } approvedOwner
                || relocation != approvedOwner
                || size != approvedRange.Size
                || ++writers > 1)
            {
                return false;
            }
        }

        return approved is null ? writers == 0 : writers == 1;

        bool OverlapsAnyForbidden(ulong address, ulong size)
        {
            foreach (var forbidden in effectiveForbiddenRanges)
            {
                if (RangesOverlap(address, size, forbidden.Start, forbidden.Size))
                {
                    return true;
                }
            }

            return false;
        }
    }

    /// <summary>
    /// Returns true when a GOT[2] resolver alias could also be initialized by a
    /// lazy PLT JUMP_SLOT. Duplicate or malformed binding metadata fails closed.
    /// </summary>
    internal static bool HasLazyPltJumpSlotWithoutBindNow(
        ElfFile file,
        IReadOnlyList<RelaRelocation>? knownDynamicRelocations = null,
        ulong? actualDynamicNonPltCount = null,
        ulong? actualDynamicPltCount = null)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (HasUnsupportedDynamicRelocationMetadata(
                file,
                actualDynamicNonPltCount,
                actualDynamicPltCount,
                knownDynamicRelocations)
            || !TryReadOptionalUniqueDynamicValue(file.DynamicEntries, ElfConstants.DtBindNow, out var hasBindNowTag, out _)
            || !TryReadOptionalUniqueDynamicValue(file.DynamicEntries, ElfConstants.DtFlags, out _, out var flags)
            || !TryReadOptionalUniqueDynamicValue(file.DynamicEntries, ElfConstants.DtFlags1, out _, out var flags1))
        {
            return true;
        }

        var eagerBinding = hasBindNowTag
            || (flags & ElfConstants.DfBindNow) != 0
            || (flags1 & ElfConstants.Df1Now) != 0;
        if (eagerBinding)
        {
            return false;
        }

        return (knownDynamicRelocations ?? file.RelaRelocations).Any(relocation =>
            relocation.IsPlt && relocation.Type == ElfConstants.RArm64JumpSlot);
    }

    private static bool TryReadOptionalUniqueDynamicValue(
        IReadOnlyList<DynamicEntry> entries,
        ulong tag,
        out bool isPresent,
        out ulong value)
    {
        isPresent = false;
        value = default;
        foreach (var entry in entries)
        {
            if (entry.Tag != tag)
            {
                continue;
            }

            if (isPresent)
            {
                return false;
            }

            isPresent = true;
            value = entry.Value;
        }

        return true;
    }

    /// <summary>Returns the bounded loader-effective width of one AArch64 RELA write.</summary>
    internal static bool TryGetRelocationWriteSize(
        ElfFile file,
        RelaRelocation relocation,
        out ulong writeSize)
    {
        ArgumentNullException.ThrowIfNull(file);
        writeSize = 0;
        if (relocation.Kind == Aarch64RelocationKind.None)
        {
            return true;
        }

        if (relocation.Type == ElfConstants.RArm64TlsDesc)
        {
            writeSize = 2UL * sizeof(ulong);
        }
        else if (relocation.Type == ElfConstants.RArm64Copy
            && relocation.SymbolIndex < (uint)file.DynamicSymbols.Count)
        {
            writeSize = file.DynamicSymbols[checked((int)relocation.SymbolIndex)].Size;
        }
        else
        {
            writeSize = relocation.Kind switch
            {
                Aarch64RelocationKind.Absolute64
                    or Aarch64RelocationKind.Prel64
                    or Aarch64RelocationKind.Relative
                    or Aarch64RelocationKind.GlobalData
                    or Aarch64RelocationKind.JumpSlot
                    or Aarch64RelocationKind.ThreadLocal
                    or Aarch64RelocationKind.IRelative => sizeof(ulong),
                Aarch64RelocationKind.Absolute32
                    or Aarch64RelocationKind.Prel32
                    or Aarch64RelocationKind.Call26
                    or Aarch64RelocationKind.Jump26
                    or Aarch64RelocationKind.ConditionalBranch19
                    or Aarch64RelocationKind.TestBranch14
                    or Aarch64RelocationKind.AdrPrelLo21
                    or Aarch64RelocationKind.AdrPrelPgHi21
                    or Aarch64RelocationKind.Literal19
                    or Aarch64RelocationKind.AddAbsLo12
                    or Aarch64RelocationKind.LoadStore => sizeof(uint),
                _ => 0,
            };
        }

        return writeSize != 0 && writeSize <= ulong.MaxValue - relocation.Offset;
    }

    private static bool IsWritableFileBackedRange(ElfFile file, ulong address, ulong size)
    {
        if (size == 0
            || !file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(address), size, out var fileOffset))
        {
            return false;
        }

        return file.LoadMap.Segments.Count(segment =>
            segment.ContainsVirtualAddress(address, size)
            && segment.ContainsFileOffset(fileOffset.Value, size)
            && (segment.Flags & ElfConstants.PfW) != 0) == 1;
    }

    private static bool RangesOverlap(ulong leftStart, ulong leftSize, ulong rightStart, ulong rightSize) =>
        leftSize > ulong.MaxValue - leftStart
        || rightSize > ulong.MaxValue - rightStart
        || leftStart < rightStart + rightSize && rightStart < leftStart + leftSize;

    internal static bool TryValidateDynamicRelaTables(
        ElfFile file,
        ulong? actualDynamicNonPltCount = null,
        ulong? actualDynamicPltCount = null,
        IReadOnlyList<RelaRelocation>? knownDynamicRelocations = null)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (!TryReadDynamicRelocationTableMetadata(file.DynamicEntries, RelaTableSpec, out var rela)
            || !TryReadDynamicRelocationTableMetadata(file.DynamicEntries, PltRelaTableSpec, out var pltRela))
        {
            return false;
        }

        if (!IsMappedTable(rela) || !IsMappedTable(pltRela))
        {
            return false;
        }

        var expectedNonPlt = rela.IsPresent ? rela.Size / ElfConstants.RelaEntrySize64 : 0UL;
        var expectedPlt = pltRela.IsPresent ? pltRela.Size / ElfConstants.RelaEntrySize64 : 0UL;
        ulong actualNonPlt;
        ulong actualPlt;
        if (actualDynamicNonPltCount.HasValue && actualDynamicPltCount.HasValue)
        {
            actualNonPlt = actualDynamicNonPltCount.Value;
            actualPlt = actualDynamicPltCount.Value;
        }
        else
        {
            actualNonPlt = 0UL;
            actualPlt = 0UL;
            foreach (var relocation in knownDynamicRelocations ?? file.RelaRelocations)
            {
                if (relocation.IsPlt)
                {
                    actualPlt++;
                }
                else
                {
                    actualNonPlt++;
                }
            }
        }

        ulong? relaRelativeCount = null;
        for (var index = 0; index < file.DynamicEntries.Count; index++)
        {
            var entry = file.DynamicEntries[index];
            if (entry.Tag != ElfConstants.DtRelaCount)
            {
                continue;
            }

            if (relaRelativeCount.HasValue)
            {
                return false;
            }

            relaRelativeCount = entry.Value;
        }

        if (relaRelativeCount is { } relativeCount)
        {
            if (relativeCount > expectedNonPlt || relativeCount > actualNonPlt)
            {
                return false;
            }

            // glibc dispatches this prefix to its relative handler without
            // consulting r_info. The ownership scan may treat those rows as
            // ordinary RELATIVE writers only after proving each type.
            ulong prefixIndex = 0;
            foreach (var relocation in knownDynamicRelocations ?? file.RelaRelocations)
            {
                if (relocation.IsPlt || prefixIndex >= relativeCount)
                {
                    continue;
                }

                if (relocation.Type != ElfConstants.RArm64Relative)
                {
                    return false;
                }

                prefixIndex++;
            }

            if (prefixIndex != relativeCount)
            {
                return false;
            }
        }

        return actualNonPlt == expectedNonPlt && actualPlt == expectedPlt;

        bool IsMappedTable(DynamicRelocationTableValues table) =>
            !table.IsPresent
            || table.Size == 0
            || (file.LoadMap.TryVirtualAddressToFileOffset(
                    new VirtualAddress(table.Address),
                    table.Size,
                    out var fileOffset)
                && fileOffset.Value <= (ulong)file.Bytes.Length
                && table.Size <= (ulong)file.Bytes.Length - fileOffset.Value);
    }

    internal static bool TryGetRelrRelocationSlots(ElfFile file, out ulong[] slots)
    {
        ArgumentNullException.ThrowIfNull(file);
        slots = Array.Empty<ulong>();
        if (file.ProgramHeaders.Count(header => header.Type == ElfConstants.PtDynamic) > 1)
        {
            return false;
        }

        for (var index = 0; index < file.DynamicEntries.Count; index++)
        {
            if (file.DynamicEntries[index].Tag is ElfConstants.DtAndroidRelr
                or ElfConstants.DtAndroidRelrsz
                or ElfConstants.DtAndroidRelrent
                or ElfConstants.DtAndroidRelrCount)
            {
                return false;
            }
        }

        if (!TryReadDynamicRelocationTableMetadata(file.DynamicEntries, RelrTableSpec, out var relr))
        {
            return false;
        }

        if (!relr.IsPresent)
        {
            return file.RelrWords.Count == 0;
        }

        if (relr.Size == 0
            || !file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(relr.Address),
                relr.Size,
                out var tableOffset)
            || tableOffset.Value > (ulong)file.Bytes.Length
            || relr.Size > (ulong)file.Bytes.Length - tableOffset.Value)
        {
            return false;
        }

        var expectedCount = relr.Size / ElfConstants.RelrEntrySize64;
        if (expectedCount != (ulong)file.RelrWords.Count)
        {
            return false;
        }

        for (var index = 0; index < file.RelrWords.Count; index++)
        {
            var word = file.RelrWords[index];
            var delta = (ulong)index * ElfConstants.RelrEntrySize64;
            if (relr.Address > ulong.MaxValue - delta
                || word.SourceAddress != relr.Address + delta)
            {
                return false;
            }

            var rawWord = BinaryPrimitives.ReadUInt64LittleEndian(
                file.Bytes.Span.Slice(checked((int)(tableOffset.Value + delta)), ElfConstants.RelrEntrySize64));
            if (word.Value != rawWord)
            {
                return false;
            }
        }

        var result = new List<ulong>();
        var seen = new HashSet<ulong>();
        var cursor = 0UL;
        var hasCursor = false;
        foreach (var word in file.RelrWords)
        {
            if ((word.Value & 1) == 0)
            {
                if (word.Value % sizeof(ulong) != 0
                    || !AddSlot(word.Value)
                    || word.Value > ulong.MaxValue - sizeof(ulong))
                {
                    return false;
                }

                cursor = word.Value + sizeof(ulong);
                hasCursor = true;
                continue;
            }

            if (!hasCursor || cursor > ulong.MaxValue - (63 * sizeof(ulong)))
            {
                return false;
            }

            var bitmap = word.Value >> 1;
            for (var bit = 0; bit < 63; bit++)
            {
                if ((bitmap & (1UL << bit)) == 0)
                {
                    continue;
                }

                var address = cursor + checked((ulong)bit * sizeof(ulong));
                if (!AddSlot(address))
                {
                    return false;
                }
            }

            cursor += 63 * sizeof(ulong);
        }

        slots = result.ToArray();
        return true;

        bool AddSlot(ulong address)
        {
            if (result.Count >= MaximumRelrRelocationSlots
                || !seen.Add(address)
                || !file.LoadMap.TryVirtualAddressToFileOffset(
                    new VirtualAddress(address),
                    sizeof(ulong),
                    out var fileOffset)
                || fileOffset.Value > (ulong)file.Bytes.Length
                || sizeof(ulong) > (ulong)file.Bytes.Length - fileOffset.Value)
            {
                return false;
            }

            result.Add(address);
            return true;
        }
    }

    internal static uint ComputeElfHash(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        uint hash = 0;
        foreach (var current in Encoding.UTF8.GetBytes(value))
        {
            unchecked
            {
                hash = (hash << 4) + current;
            }

            var high = hash & 0xF0000000U;
            if (high != 0)
            {
                hash ^= high >> 24;
            }

            hash &= ~high;
        }

        return hash;
    }

    internal static bool TryResolveUniqueNeededVersionOwner(
        ElfFile file,
        SymbolVersionIndex versionIndex,
        out VersionNeed? need,
        out VersionNeedAuxiliary auxiliary,
        out string? failure)
    {
        ArgumentNullException.ThrowIfNull(file);
        need = null;
        auxiliary = default;
        failure = null;
        if (versionIndex.IsHidden || versionIndex.Index <= 1)
        {
            failure = "The dynamic import's DT_VERSYM index is hidden or non-versioned.";
            return false;
        }

        if (file.SymbolVersions.DefinedVersions.Any(definition =>
                new SymbolVersionIndex(definition.Index).Index == versionIndex.Index))
        {
            failure = "The dynamic import's non-global DT_VERSYM index collides with a DT_VERDEF definition and has no unique DT_VERNEED owner.";
            return false;
        }

        var versionOwners = file.SymbolVersions.NeededVersions
            .SelectMany(candidate => candidate.Auxiliaries.Select(item => (Need: candidate, Auxiliary: item)))
            .Where(pair => new SymbolVersionIndex(pair.Auxiliary.Other).Index == versionIndex.Index)
            .ToArray();
        if (versionOwners.Length != 1)
        {
            failure = "The dynamic import's non-global DT_VERSYM index has no unique DT_VERNEED/Vernaux owner.";
            return false;
        }

        var owner = versionOwners[0];
        if (owner.Auxiliary.Other != versionIndex.Index
            || owner.Need.Version != 1
            || owner.Need.AuxiliaryCount == 0
            || owner.Need.AuxiliaryCount != owner.Need.Auxiliaries.Count
            || string.IsNullOrWhiteSpace(owner.Need.FileName)
            || string.IsNullOrWhiteSpace(owner.Auxiliary.Name)
            || owner.Auxiliary.Hash != ComputeElfHash(owner.Auxiliary.Name)
            || file.DynamicMetadata.NeededLibraries.Count(library =>
                string.Equals(library, owner.Need.FileName, StringComparison.Ordinal)) != 1)
        {
            failure = "The dynamic import's DT_VERNEED owner does not match one complete declared dependency/version requirement.";
            return false;
        }

        need = owner.Need;
        auxiliary = owner.Auxiliary;
        return true;
    }

    internal static bool IsPowerOfTwo(ulong value) => (value & (value - 1)) == 0;
}
