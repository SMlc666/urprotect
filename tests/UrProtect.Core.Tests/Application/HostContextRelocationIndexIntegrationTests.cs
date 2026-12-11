using UrProtect.Core.Application.Protection;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Tests.Application;

public sealed class HostContextRelocationIndexIntegrationTests
{
    [Fact]
    [Trait("Category", "Protect")]
    public void ClosedEntryAnalysisEnumeratesSourceRelocationTablesOnce()
    {
        var bytes = HostContextClosedEntryInventoryTests.MakeFixtureLoadSegmentsNonExecutableMetadata(
            File.ReadAllBytes(Path.Combine(
                AppContext.BaseDirectory,
                "Fixtures/HostContextCfi/host-context-cfi-fixture.so")));
        var parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var source = parsed.File!;
        var selected = Assert.Single(source.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == "urp_entry");
        var dynamicRelocations = new CountingReadOnlyList<RelaRelocation>(source.RelaRelocations);
        var sectionRelocations = new CountingReadOnlyList<ElfSectionRelocation>(source.SectionRelocations);
        var instrumented = new ElfFile(
            source.Bytes,
            source.Header,
            source.ProgramHeaders,
            source.SectionHeaders,
            source.LoadMap,
            source.Notes,
            source.DynamicMetadata,
            source.SymbolVersions,
            source.DynamicEntries,
            dynamicRelocations,
            sectionRelocations,
            source.RelrWords,
            source.AndroidPackedRelocations,
            source.DynamicSymbols,
            source.FunctionSymbols,
            source.TlsMetadata);

        var ownerProvider = new IndirectCallFunctionOwnerEvidenceProvider(
            new UnwindFdeOwnerEvidenceProvider(instrumented));
        Assert.True(ownerProvider.TryProveClosedFunctionEntry(
            instrumented,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var closedEntry));
        Assert.NotNull(closedEntry);
        Assert.Equal(1, dynamicRelocations.Enumerations);
        Assert.Equal(1, sectionRelocations.Enumerations);
    }

    private sealed class CountingReadOnlyList<T>(IReadOnlyList<T> items) : IReadOnlyList<T>
    {
        public int Enumerations { get; private set; }

        public int Count => items.Count;

        public T this[int index] => items[index];

        public IEnumerator<T> GetEnumerator()
        {
            Enumerations++;
            return items.GetEnumerator();
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
