using UrProtect.Core.Application.Protection;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Tests.Application;

public sealed class BoundedRelocationOffsetIndexTests
{
    [Fact]
    [Trait("Category", "Protect")]
    public void AllRelocationConsumersUseOneBoundedPassAndRejectAmbiguousOwners()
    {
        const ulong slot = 0x5000;
        var relative = new RelaRelocation(slot, ElfConstants.RArm64Relative, 0x1800, 0x7000, false);
        var unrelated = new RelaRelocation(0x6000, ElfConstants.RArm64GlobDat, 0, 0x7008, false);
        var dynamicRows = new CountingRelocations(new[] { relative, unrelated });
        var sectionRows = new CountingSectionRelocations(new[] { SectionRow(relative) });

        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            dynamicRows,
            sectionRows,
            maximumRows: 3,
            out var index));
        Assert.NotNull(index);
        Assert.Equal(1, dynamicRows.Enumerations);
        Assert.Equal(1, sectionRows.Enumerations);
        Assert.Equal(3, index!.RowsExamined);
        Assert.Equal(2, index.Rows.Count());
        Assert.True(index.TryGetUnique(slot, out var dynamicAndSection));
        Assert.True(dynamicAndSection!.IsDynamic);
        Assert.True(index.TryGetUnique(0x6000, out var dynamicOnly));
        Assert.True(dynamicOnly!.IsDynamic);

        for (var lookup = 0; lookup < 4096; lookup++)
        {
            Assert.True(index.TryResolve(slot, 0, out var target));
            Assert.Equal(0x1800UL, target);
            Assert.True(index.TryGetUnique(0x6000, out var nonRelative));
            Assert.NotNull(nonRelative);
            Assert.True(index.HasAny(0x6000));
            Assert.False(index.HasAny(0x9999));
        }

        Assert.Equal(1, dynamicRows.Enumerations);
        Assert.Equal(1, sectionRows.Enumerations);

        var conflicting = new CountingRelocations(new[]
        {
            relative,
            relative with { SourceAddress = relative.SourceAddress + sizeof(ulong) },
        });
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            conflicting,
            Array.Empty<ElfSectionRelocation>(),
            maximumRows: 2,
            out var ambiguousIndex));
        Assert.False(ambiguousIndex!.TryResolve(slot, 0, out _));
        Assert.False(ambiguousIndex.TryGetUnique(slot, out _));

        var conflictingSectionOwners = new[]
        {
            SectionRow(relative, SectionSymbol("owner-a", 0x1000)),
            SectionRow(relative, SectionSymbol("owner-b", 0x2000)),
        };
        Assert.False(BoundedRelocationOffsetIndex.TryCreate(
            Array.Empty<RelaRelocation>(),
            conflictingSectionOwners,
            maximumRows: 2,
            out _));

        var sectionOnlyRelocation = unrelated with { Offset = 0x7000 };
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            Array.Empty<RelaRelocation>(),
            new[] { SectionRow(sectionOnlyRelocation) },
            maximumRows: 1,
            out var sectionOnlyIndex));
        Assert.True(sectionOnlyIndex!.TryGetUnique(0x7000, out var sectionOnly));
        Assert.False(sectionOnly!.IsDynamic);

        var overBudget = new CountingRelocations(new[]
        {
            relative,
            unrelated,
            relative with { Offset = 0x6008 },
        });
        Assert.False(BoundedRelocationOffsetIndex.TryCreate(
            overBudget,
            Array.Empty<ElfSectionRelocation>(),
            maximumRows: 2,
            out _));
        Assert.Equal(1, overBudget.Enumerations);
    }

    private static ElfSectionRelocation SectionRow(
        RelaRelocation relocation,
        ElfSectionSymbolIdentity? symbol = null) => new(
        0,
        new FileOffset(0),
        new VirtualAddress(0),
        0,
        0,
        relocation,
        symbol);

    private static ElfSectionSymbolIdentity SectionSymbol(string name, ulong value) => new(
        0,
        1,
        0,
        name,
        0,
        0,
        1,
        value,
        sizeof(ulong));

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

    private sealed class CountingSectionRelocations(IReadOnlyList<ElfSectionRelocation> rows)
        : IEnumerable<ElfSectionRelocation>
    {
        public int Enumerations { get; private set; }

        public IEnumerator<ElfSectionRelocation> GetEnumerator()
        {
            Enumerations++;
            return rows.GetEnumerator();
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
