using System.Buffers.Binary;
using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.StructuralElf;
using UrProtect.Core.Tests.Structural;

namespace UrProtect.Core.Tests.Application;

public sealed class IndirectCallFunctionOwnerEvidenceProviderTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [Trait("Category", "Protect")]
    public void RelativeFunctionPointerOwnerRequiresLoaderRelroCoverage(
        bool relroCovered,
        bool expectedToResolve)
    {
        var source = ElfFixture.RelativeGotAddressReferencePie(
            relativeAddend: 0x1200,
            relroCovered: relroCovered);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var relocation = Assert.Single(file.RelaRelocations);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        var resolved = provider.TryResolveRelativeFunctionPointerOwner(
            file,
            relocation.Offset,
            relocation,
            out var owner);

        Assert.Equal(expectedToResolve, resolved);
        Assert.Equal(expectedToResolve, owner is not null);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeFunctionPointerOwnerRejectsPltGotHeaderOverlap()
    {
        var source = ElfFixture.RelativeGotAddressReferencePie(
            relativeAddend: 0x1200,
            relroCovered: true);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(0x800), 0x2010);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(0x300 + (6 * ElfConstants.SectionHeaderSize64) + 16),
            0x2010);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(0x300 + (6 * ElfConstants.SectionHeaderSize64) + 24),
            0x1010);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var relocation = Assert.Single(file.RelaRelocations);
        var pltGot = relocation.Offset - (2 * sizeof(ulong));
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(pltGot),
            3 * sizeof(ulong),
            out _));
        var mutated = WithPltGotAddress(file, pltGot);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(mutated));

        Assert.False(provider.TryResolveRelativeFunctionPointerOwner(
            mutated,
            relocation.Offset,
            relocation,
            out var owner));
        Assert.Null(owner);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RepeatedRelativeOwnerLookupsEnumerateRelocationTablesOnce()
    {
        var source = ElfFixture.RelativeGotAddressReferencePie(
            relativeAddend: 0x1200,
            relroCovered: true);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var relocation = Assert.Single(file.RelaRelocations);
        var dynamicRelocations = new CountingReadOnlyList<RelaRelocation>(file.RelaRelocations);
        var sectionRelocations = new CountingReadOnlyList<ElfSectionRelocation>(file.SectionRelocations);
        var dynamicEntries = file.DynamicEntries.ToList();
        Assert.True(dynamicEntries.Count > 0 && dynamicEntries[^1].IsTerminator);
        dynamicEntries.Insert(dynamicEntries.Count - 1, new DynamicEntry(ElfConstants.DtRelaCount, 1));
        var instrumented = new ElfFile(
            file.Bytes,
            file.Header,
            file.ProgramHeaders,
            file.SectionHeaders,
            file.LoadMap,
            file.Notes,
            file.DynamicMetadata,
            file.SymbolVersions,
            dynamicEntries,
            dynamicRelocations,
            sectionRelocations,
            file.RelrWords,
            file.AndroidPackedRelocations,
            file.DynamicSymbols,
            file.FunctionSymbols,
            file.TlsMetadata);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(instrumented));

        for (var lookup = 0; lookup < 8; lookup++)
        {
            Assert.True(provider.TryResolveRelativeFunctionPointerOwner(
                instrumented,
                relocation.Offset,
                relocation,
                out var owner));
            Assert.NotNull(owner);
        }

        Assert.Equal(1, dynamicRelocations.Enumerations);
        Assert.Equal(1, sectionRelocations.Enumerations);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoPclntabOwnerRequiresExactFunctionEntryAndReturnsBoundedExtent()
    {
        var file = CreateGoPclntabElf();
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.True(provider.TryResolveFunctionOwner(file, 0x1208, out var owner));
        Assert.NotNull(owner);
        Assert.Equal(0x1208UL, owner.FunctionAddress);
        Assert.Equal(8UL, owner.FunctionSize);
        Assert.StartsWith("go-pclntab:1:1208:8", owner.OwnerIdentity, StringComparison.Ordinal);
        Assert.False(provider.TryResolveFunctionOwner(file, 0x1209, out _));
    }

    [Theory]
    [InlineData("non-monotonic-pcs")]
    [InlineData("function-data-out-of-range")]
    [InlineData("name-out-of-range")]
    [InlineData("quantum-one")]
    [InlineData("unaligned-text-start")]
    [InlineData("unaligned-entry")]
    [InlineData("unaligned-range-end")]
    [InlineData("unsupported-magic")]
    [Trait("Category", "Protect")]
    public void GoPclntabOwnerRejectsMalformedMetadata(string mutation)
    {
        var bytes = CreateGoPclntabBytes();
        switch (mutation)
        {
            case "non-monotonic-pcs":
                WriteUInt32(bytes, 0x80 + 96 + 8, 4);
                break;
            case "function-data-out-of-range":
                WriteUInt32(bytes, 0x80 + 96 + 4, uint.MaxValue);
                break;
            case "name-out-of-range":
                WriteUInt32(bytes, 0x80 + 96 + 20 + 4, uint.MaxValue);
                break;
            case "quantum-one":
                bytes[0x86] = 1;
                break;
            case "unaligned-text-start":
                WriteUInt64(bytes, 0x80 + 24, 0x1201);
                break;
            case "unaligned-entry":
                WriteUInt32(bytes, 0x80 + 96 + 8, 9);
                WriteUInt32(bytes, 0x80 + 96 + 36, 9);
                break;
            case "unaligned-range-end":
                WriteUInt32(bytes, 0x80 + 96 + 16, 15);
                break;
            case "unsupported-magic":
                WriteUInt32(bytes, 0x80, 0xFFFFFFF1);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(mutation));
        }

        var parsed = GoPclntabFunctionTable.TryParse(CreateGoPclntabElf(bytes), 64 * 1024 * 1024, 2_000_000);

        Assert.Null(parsed);
    }

    private static ElfFile WithPltGotAddress(ElfFile file, ulong address)
    {
        var entries = file.DynamicEntries.ToList();
        var indices = entries.Select((entry, index) => (entry, index))
            .Where(row => row.entry.Tag == ElfConstants.DtPltGot)
            .Select(row => row.index)
            .ToArray();
        Assert.True(indices.Length <= 1);
        if (indices.Length == 1)
        {
            entries[indices[0]] = new DynamicEntry(ElfConstants.DtPltGot, address);
        }
        else
        {
            entries.Insert(entries.Count - 1, new DynamicEntry(ElfConstants.DtPltGot, address));
        }

        return new ElfFile(
            file.Bytes,
            file.Header,
            file.ProgramHeaders,
            file.SectionHeaders,
            file.LoadMap,
            file.Notes,
            file.DynamicMetadata,
            file.SymbolVersions,
            entries,
            file.RelaRelocations,
            file.SectionRelocations,
            file.RelrWords,
            file.AndroidPackedRelocations,
            file.DynamicSymbols,
            file.FunctionSymbols,
            file.TlsMetadata);
    }

    private static ElfFile CreateGoPclntabElf(byte[]? source = null)
    {
        var bytes = source ?? CreateGoPclntabBytes();
        var sectionHeaders = new SectionHeader[]
        {
            default,
            new(0, ElfConstants.ShtStrTab, 0, 0, 0x40, 18, 0, 0, 1, 0),
            new(1, ElfConstants.ShtProgbits, ElfConstants.ShfAlloc, 0x2080, 0x80, 140, 0, 0, 8, 0),
            new(12, ElfConstants.ShtProgbits, ElfConstants.ShfAlloc | ElfConstants.ShfExecInstr, 0x1200, 0x200, 16, 0, 0, 4, 0),
        };
        var programHeaders = new ProgramHeader[]
        {
            new(ElfConstants.PtLoad, ElfConstants.PfR, 0x80, 0x2080, 0, 140, 140, 0x1000),
            new(ElfConstants.PtLoad, ElfConstants.PfR | ElfConstants.PfX, 0x200, 0x1200, 0, 16, 16, 0x1000),
        };
        return new ElfFile(
            bytes,
            new ElfHeader(
                ElfConstants.TypeDyn,
                ElfConstants.MachineAarch64,
                ElfConstants.HeaderVersionCurrent,
                0x1200,
                0,
                0,
                0,
                ElfConstants.HeaderSize64,
                ElfConstants.ProgramHeaderSize64,
                checked((ushort)programHeaders.Length),
                ElfConstants.SectionHeaderSize64,
                checked((ushort)sectionHeaders.Length),
                1),
            programHeaders,
            sectionHeaders,
            LoadMap.Create(programHeaders),
            Array.Empty<ElfNote>(),
            ElfDynamicMetadata.Empty,
            ElfSymbolVersionMetadata.Empty,
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<ElfSectionRelocation>(),
            Array.Empty<RelrWord>(),
            Array.Empty<AndroidPackedRelocationTable>(),
            Array.Empty<DynamicSymbol>(),
            Array.Empty<ElfFunctionSymbol>(),
            ElfTlsMetadata.Empty);
    }

    private static byte[] CreateGoPclntabBytes()
    {
        var bytes = new byte[0x210];
        Encoding.ASCII.GetBytes("\0.gopclntab\0.text\0").CopyTo(bytes.AsSpan(0x40));
        WriteUInt32(bytes, 0x80, 0xFFFFFFF0);
        bytes[0x86] = 4;
        bytes[0x87] = 8;
        WriteUInt64(bytes, 0x88, 2);
        WriteUInt64(bytes, 0x90, 0);
        WriteUInt64(bytes, 0x98, 0x1200);
        WriteUInt64(bytes, 0xA0, 72);
        WriteUInt64(bytes, 0xA8, 80);
        WriteUInt64(bytes, 0xB0, 84);
        WriteUInt64(bytes, 0xB8, 88);
        WriteUInt64(bytes, 0xC0, 96);
        Encoding.ASCII.GetBytes("fn0\0fn1\0").CopyTo(bytes.AsSpan(0x80 + 72));
        WriteUInt32(bytes, 0x80 + 96, 0);
        WriteUInt32(bytes, 0x80 + 100, 20);
        WriteUInt32(bytes, 0x80 + 104, 8);
        WriteUInt32(bytes, 0x80 + 108, 36);
        WriteUInt32(bytes, 0x80 + 112, 16);
        WriteUInt32(bytes, 0x80 + 116, 0);
        WriteUInt32(bytes, 0x80 + 120, 0);
        WriteUInt32(bytes, 0x80 + 132, 8);
        WriteUInt32(bytes, 0x80 + 136, 4);
        WriteUInt32(bytes, 0x80 + 140, 16);
        return bytes;
    }

    private static void WriteUInt32(byte[] bytes, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset, sizeof(uint)), value);

    private static void WriteUInt64(byte[] bytes, int offset, ulong value) =>
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset, sizeof(ulong)), value);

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
