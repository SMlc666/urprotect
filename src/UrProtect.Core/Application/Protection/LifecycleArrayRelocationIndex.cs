using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Application.Protection;

/// <summary>
/// A bounded, one-pass index used to resolve lifecycle-array slots. Slot lookup
/// is constant-time and never rescans the complete dynamic/section RELA tables.
/// </summary>
internal sealed class LifecycleArrayRelocationIndex
{
    internal const int MaximumRows = 262_144;

    private readonly Dictionary<ulong, RelaRelocation> uniqueByOffset;
    private readonly HashSet<ulong> ambiguousOffsets;

    private LifecycleArrayRelocationIndex(
        Dictionary<ulong, RelaRelocation> uniqueByOffset,
        HashSet<ulong> ambiguousOffsets)
    {
        this.uniqueByOffset = uniqueByOffset;
        this.ambiguousOffsets = ambiguousOffsets;
    }

    internal static bool TryCreate(
        IEnumerable<RelaRelocation> dynamicRelocations,
        IEnumerable<RelaRelocation> sectionRelocations,
        out LifecycleArrayRelocationIndex? index) =>
        TryCreate(dynamicRelocations, sectionRelocations, MaximumRows, out index);

    internal static bool TryCreate(
        IEnumerable<RelaRelocation> dynamicRelocations,
        IEnumerable<RelaRelocation> sectionRelocations,
        int maximumRows,
        out LifecycleArrayRelocationIndex? index)
    {
        ArgumentNullException.ThrowIfNull(dynamicRelocations);
        ArgumentNullException.ThrowIfNull(sectionRelocations);
        index = null;
        if (maximumRows < 0)
        {
            return false;
        }

        var uniqueByOffset = new Dictionary<ulong, RelaRelocation>();
        var ambiguousOffsets = new HashSet<ulong>();
        var identities = new HashSet<RelocationIdentity>();
        var examinedRows = 0;
        foreach (var relocation in dynamicRelocations.Concat(sectionRelocations))
        {
            if (++examinedRows > maximumRows)
            {
                return false;
            }

            var identity = new RelocationIdentity(
                relocation.Offset,
                relocation.Info,
                relocation.Addend,
                relocation.SourceAddress,
                relocation.IsPlt);
            if (!identities.Add(identity))
            {
                continue;
            }

            if (!uniqueByOffset.TryAdd(relocation.Offset, relocation))
            {
                ambiguousOffsets.Add(relocation.Offset);
            }
        }

        index = new LifecycleArrayRelocationIndex(uniqueByOffset, ambiguousOffsets);
        return true;
    }

    internal bool TryResolve(ulong slotAddress, ulong rawTarget, out ulong target)
    {
        target = rawTarget;
        if (!uniqueByOffset.TryGetValue(slotAddress, out var relocation))
        {
            return !ambiguousOffsets.Contains(slotAddress);
        }

        if (ambiguousOffsets.Contains(slotAddress)
            || relocation.Type != ElfConstants.RArm64Relative
            || relocation.Addend < 0)
        {
            return false;
        }

        target = checked((ulong)relocation.Addend);
        return true;
    }

    private readonly record struct RelocationIdentity(
        ulong Offset,
        ulong Info,
        long Addend,
        ulong SourceAddress,
        bool IsPlt);
}
