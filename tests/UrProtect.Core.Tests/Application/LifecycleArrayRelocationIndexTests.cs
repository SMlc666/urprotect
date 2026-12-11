using UrProtect.Core.Application.Protection;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Tests.Application;

public sealed class LifecycleArrayRelocationIndexTests
{
    [Fact]
    [Trait("Category", "Protect")]
    public void LifecycleSlotsUseOneBoundedRelocationPassAndRejectAmbiguousOwners()
    {
        const ulong slot = 0x5000;
        var relative = new RelaRelocation(
            slot,
            ElfConstants.RArm64Relative,
            0x1800,
            0x7000,
            false);
        var unrelated = new RelaRelocation(
            0x6000,
            ElfConstants.RArm64GlobDat,
            0,
            0x7008,
            false);
        var dynamicRows = new CountingRelocations(new[] { relative, unrelated });
        var sectionRows = new CountingRelocations(new[] { relative });

        Assert.True(LifecycleArrayRelocationIndex.TryCreate(
            dynamicRows,
            sectionRows,
            maximumRows: 3,
            out var index));
        Assert.NotNull(index);
        Assert.Equal(1, dynamicRows.Enumerations);
        Assert.Equal(1, sectionRows.Enumerations);

        for (var lookup = 0; lookup < 4096; lookup++)
        {
            Assert.True(index!.TryResolve(slot, 0, out var target));
            Assert.Equal(0x1800UL, target);
        }

        Assert.Equal(1, dynamicRows.Enumerations);
        Assert.Equal(1, sectionRows.Enumerations);

        var conflicting = new CountingRelocations(new[]
        {
            relative,
            relative with { SourceAddress = relative.SourceAddress + sizeof(ulong) },
        });
        Assert.True(LifecycleArrayRelocationIndex.TryCreate(
            conflicting,
            Array.Empty<RelaRelocation>(),
            maximumRows: 2,
            out var ambiguousIndex));
        Assert.False(ambiguousIndex!.TryResolve(slot, 0, out _));

        var overBudget = new CountingRelocations(new[] { relative, unrelated, relative with { Offset = 0x6008 } });
        Assert.False(LifecycleArrayRelocationIndex.TryCreate(
            overBudget,
            Array.Empty<RelaRelocation>(),
            maximumRows: 2,
            out _));
        Assert.Equal(1, overBudget.Enumerations);
    }

    private sealed class CountingRelocations(IReadOnlyList<RelaRelocation> rows) : IEnumerable<RelaRelocation>
    {
        public int Enumerations { get; private set; }

        public IEnumerator<RelaRelocation> GetEnumerator()
        {
            Enumerations++;
            return rows.GetEnumerator();
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
