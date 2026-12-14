using UrProtect.Core.StructuralElf;
using UrProtect.Core.SemanticPlanning;

namespace UrProtect.Core.Application.Protection;

/// <summary>
/// A one-pass, bounded index over dynamic and section-owned RELA records.
/// All callers share this index so per-instruction checks do not rescan the
/// complete relocation tables. The row cap charges every source row examined,
/// including duplicate dynamic/section representations.
/// </summary>
internal sealed class BoundedRelocationOffsetIndex
{
    internal const int MaximumRows = 262_144;

    private readonly Dictionary<RelocationIdentity, IndexedRelocation> rowsByIdentity;
    private readonly Dictionary<ulong, RelocationIdentity> uniqueIdentityByOffset;
    private readonly HashSet<ulong> ambiguousOffsets;
    private readonly IReadOnlyList<RelaRelocation> dynamicRelocations;
    private readonly IReadOnlyList<ElfSectionRelocation> sectionRelocations;

    private BoundedRelocationOffsetIndex(
        Dictionary<RelocationIdentity, IndexedRelocation> rowsByIdentity,
        Dictionary<ulong, RelocationIdentity> uniqueIdentityByOffset,
        HashSet<ulong> ambiguousOffsets,
        IReadOnlyList<RelaRelocation> dynamicRelocations,
        IReadOnlyList<ElfSectionRelocation> sectionRelocations,
        int rowsExamined,
        ulong dynamicNonPltCount,
        ulong dynamicPltCount)
    {
        this.rowsByIdentity = rowsByIdentity;
        this.uniqueIdentityByOffset = uniqueIdentityByOffset;
        this.ambiguousOffsets = ambiguousOffsets;
        this.dynamicRelocations = dynamicRelocations;
        this.sectionRelocations = sectionRelocations;
        RowsExamined = rowsExamined;
        DynamicNonPltCount = dynamicNonPltCount;
        DynamicPltCount = dynamicPltCount;
    }

    internal int RowsExamined { get; }

    internal ulong DynamicNonPltCount { get; }

    internal ulong DynamicPltCount { get; }

    internal IEnumerable<IndexedRelocation> Rows => rowsByIdentity.Values;

    /// <summary>
    /// Ordered dynamic RELA snapshot captured during the bounded index pass.
    /// This preserves DT_RELACOUNT prefix order without re-enumerating the
    /// caller's relocation table for repeated ownership proofs.
    /// </summary>
    internal IReadOnlyList<RelaRelocation> DynamicRelocations => dynamicRelocations;

    /// <summary>
    /// Ordered section-linked RELA snapshot captured during the bounded index
    /// pass for repeated source-site owner proofs.
    /// </summary>
    internal IReadOnlyList<ElfSectionRelocation> SectionRelocations => sectionRelocations;

    internal static bool TryCreate(
        IEnumerable<RelaRelocation> dynamicRelocations,
        IEnumerable<ElfSectionRelocation> sectionRelocations,
        out BoundedRelocationOffsetIndex? index) =>
        TryCreate(dynamicRelocations, sectionRelocations, MaximumRows, out index);

    internal static bool TryCreate(
        IEnumerable<RelaRelocation> dynamicRelocations,
        IEnumerable<ElfSectionRelocation> sectionRelocations,
        int maximumRows,
        out BoundedRelocationOffsetIndex? index)
    {
        ArgumentNullException.ThrowIfNull(dynamicRelocations);
        ArgumentNullException.ThrowIfNull(sectionRelocations);
        index = null;
        if (maximumRows < 0)
        {
            return false;
        }

        var rowsByIdentity = new Dictionary<RelocationIdentity, IndexedRelocation>();
        var uniqueIdentityByOffset = new Dictionary<ulong, RelocationIdentity>();
        var ambiguousOffsets = new HashSet<ulong>();
        var dynamicRows = new List<RelaRelocation>();
        var sectionRows = new List<ElfSectionRelocation>();
        var rowsExamined = 0;
        var dynamicNonPltCount = 0UL;
        var dynamicPltCount = 0UL;
        foreach (var relocation in dynamicRelocations)
        {
            dynamicRows.Add(relocation);
            if (relocation.IsPlt)
            {
                dynamicPltCount++;
            }
            else
            {
                dynamicNonPltCount++;
            }

            if (!Add(relocation, null, isDynamic: true))
            {
                return false;
            }
        }

        foreach (var sectionRow in sectionRelocations)
        {
            sectionRows.Add(sectionRow);
            if (!Add(sectionRow.Relocation, sectionRow.Symbol, isDynamic: false))
            {
                return false;
            }
        }

        index = new BoundedRelocationOffsetIndex(
            rowsByIdentity,
            uniqueIdentityByOffset,
            ambiguousOffsets,
            dynamicRows.ToArray(),
            sectionRows.ToArray(),
            rowsExamined,
            dynamicNonPltCount,
            dynamicPltCount);
        return true;

        bool Add(
            RelaRelocation relocation,
            ElfSectionSymbolIdentity? sectionSymbol,
            bool isDynamic)
        {
            if (++rowsExamined > maximumRows)
            {
                return false;
            }

            var identity = new RelocationIdentity(
                relocation.Offset,
                relocation.Info,
                relocation.Addend,
                relocation.SourceAddress,
                relocation.IsPlt);
            if (rowsByIdentity.TryGetValue(identity, out var existing))
            {
                if (existing.SectionSymbol is not null
                    && sectionSymbol is not null
                    && existing.SectionSymbol != sectionSymbol)
                {
                    // The same relocation identity cannot have two different
                    // section symbol owners. Refuse to build an index rather
                    // than let whole-image target scans choose one arbitrarily.
                    return false;
                }
                else if (existing.SectionSymbol is null && sectionSymbol is not null)
                {
                    rowsByIdentity[identity] = existing with { SectionSymbol = sectionSymbol };
                }

                if (isDynamic && !existing.IsDynamic)
                {
                    rowsByIdentity[identity] = rowsByIdentity[identity] with { IsDynamic = true };
                }

                return true;
            }

            rowsByIdentity.Add(identity, new IndexedRelocation(relocation, sectionSymbol, isDynamic));
            if (uniqueIdentityByOffset.TryGetValue(relocation.Offset, out var previous)
                && previous != identity)
            {
                ambiguousOffsets.Add(relocation.Offset);
            }
            else
            {
                uniqueIdentityByOffset[relocation.Offset] = identity;
            }

            return true;
        }
    }

    /// <summary>Returns false only when multiple non-identical owners share this offset.</summary>
    internal bool TryGetUnique(ulong offset, out IndexedRelocation? row)
    {
        row = null;
        if (ambiguousOffsets.Contains(offset))
        {
            return false;
        }

        if (!uniqueIdentityByOffset.TryGetValue(offset, out var identity))
        {
            return true;
        }

        row = rowsByIdentity[identity];
        return true;
    }

    /// <summary>
    /// Returns the unique indexed RELA owner intersecting a complete range.
    /// Partial, oversized, or multiple writers fail closed even when their
    /// starting offsets differ from the queried slot.
    /// </summary>
    internal bool TryGetUniqueForRange(
        ElfFile file,
        ulong address,
        ulong size,
        out IndexedRelocation? row)
    {
        ArgumentNullException.ThrowIfNull(file);
        row = null;
        if (size == 0 || size > ulong.MaxValue - address)
        {
            return false;
        }

        foreach (var candidate in rowsByIdentity.Values)
        {
            if (candidate.Relocation.Kind == Aarch64RelocationKind.None)
            {
                continue;
            }

            if (!ElfParserUtilities.TryGetRelocationWriteSize(file, candidate.Relocation, out var candidateSize))
            {
                return false;
            }

            if (candidateSize == 0
                || !RangesOverlap(address, size, candidate.Relocation.Offset, candidateSize))
            {
                continue;
            }

            if (candidate.Relocation.Offset != address || candidateSize != size || row is not null)
            {
                return false;
            }

            row = candidate;
        }

        return true;
    }

    internal bool HasAny(ulong offset) =>
        ambiguousOffsets.Contains(offset) || uniqueIdentityByOffset.ContainsKey(offset);

    internal bool HasAnyInRange(ElfFile file, ulong address, ulong size)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (size == 0 || size > ulong.MaxValue - address)
        {
            return true;
        }

        foreach (var candidate in rowsByIdentity.Values)
        {
            if (candidate.Relocation.Kind == Aarch64RelocationKind.None)
            {
                continue;
            }

            if (!ElfParserUtilities.TryGetRelocationWriteSize(file, candidate.Relocation, out var writeSize))
            {
                return true;
            }

            if (writeSize != 0 && RangesOverlap(address, size, candidate.Relocation.Offset, writeSize))
            {
                return true;
            }
        }

        return false;
    }

    internal bool TryResolve(ElfFile file, ulong slotAddress, ulong rawTarget, out ulong target)
    {
        target = rawTarget;
        if (!TryGetUniqueForRange(file, slotAddress, sizeof(ulong), out var row))
        {
            return false;
        }

        if (row is null)
        {
            return TlsStructuralAdapter.HasNoRelocationWriteOverlap(
                file,
                slotAddress,
                sizeof(ulong),
                dynamicRelocations,
                DynamicNonPltCount,
                DynamicPltCount);
        }

        var relocation = row.Relocation;
        if (!row.IsDynamic
            || relocation.Type != ElfConstants.RArm64Relative
            || relocation.SymbolIndex != 0
            || relocation.Addend < 0)
        {
            return false;
        }

        if (!TlsStructuralAdapter.HasExclusiveRelocationWriteRange(
                file,
                relocation,
                sizeof(ulong),
                dynamicRelocations,
                DynamicNonPltCount,
                DynamicPltCount))
        {
            return false;
        }

        target = checked((ulong)relocation.Addend);
        return true;
    }

    private static bool RangesOverlap(ulong leftStart, ulong leftSize, ulong rightStart, ulong rightSize) =>
        leftSize > ulong.MaxValue - leftStart
        || rightSize > ulong.MaxValue - rightStart
        || leftStart < rightStart + rightSize && rightStart < leftStart + leftSize;

    internal sealed record IndexedRelocation(
        RelaRelocation Relocation,
        ElfSectionSymbolIdentity? SectionSymbol,
        bool IsDynamic);

    private readonly record struct RelocationIdentity(
        ulong Offset,
        ulong Info,
        long Addend,
        ulong SourceAddress,
        bool IsPlt);
}
