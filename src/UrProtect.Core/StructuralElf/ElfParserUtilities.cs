using System.Text;
using UrProtect.Core.Binary;
using UrProtect.Core.Diagnostics;

namespace UrProtect.Core.StructuralElf;

internal static class ElfParserUtilities
{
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

    internal static bool TryGetRelrRelocationSlots(ElfFile file, out ulong[] slots)
    {
        ArgumentNullException.ThrowIfNull(file);
        slots = Array.Empty<ulong>();
        if (file.RelrWords.Count == 0)
        {
            return !file.DynamicEntries.Any(entry => entry.Tag is ElfConstants.DtRelr
                or ElfConstants.DtRelrSz
                or ElfConstants.DtRelrEnt
                or ElfConstants.DtAndroidRelr
                or ElfConstants.DtAndroidRelrsz
                or ElfConstants.DtAndroidRelrent);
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
