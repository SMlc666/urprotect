using System.Buffers.Binary;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.StructuralElf;
using UrProtect.Core.Tests.Structural;

namespace UrProtect.Core.Tests.Application;

public sealed class HostContextClosedEntryReviewRegressionTests
{
    private const string StaticFixturePath = "Fixtures/StaticFunctionPointers/liburp-static-function-pointer.so";
    private const string DynamicFixturePath = "Fixtures/DynamicImports/liburp-glob-dat-indirect.so";

    [Theory]
    [InlineData(Aarch64InstructionEncodingFamily.Branch26)]
    [InlineData(Aarch64InstructionEncodingFamily.Call26)]
    [Trait("Category", "Protect")]
    public void ExternalDirectTransferToSelectedEntryInvalidatesClosedEntryInventory(
        Aarch64InstructionEncodingFamily family)
    {
        var (source, file, selected, observer) = ReadStaticFixture();
        var observerOffset = FileOffsetOf(file, observer.Value);
        var branch = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            family,
            observer.Value,
            selected.Value));
        Assert.True(branch.IsSuccess, branch.Diagnostic);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(observerOffset), branch.Encoding);

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void FallthroughFromPrecedingExecutableInstructionInvalidatesClosedEntryInventory()
    {
        var (source, _, selected, _) = ReadStaticFixture();
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(FileOffsetOf(ElfParser.Parse(source).File!, selected.Value - sizeof(uint))),
            0xD503201Fu); // NOP; execution falls through to the selected entry.

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SelectedNonCallComputedBranchInvalidatesClosedEntryInventory()
    {
        var (source, _, selected, _) = ReadStaticFixture();
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(FileOffsetOf(ElfParser.Parse(source).File!, selected.Value)),
            0xD61F0000u); // BR X0 has an unbounded destination.

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RegisterReturnInSelectedExtentInvalidatesClosedEntryInventory()
    {
        var (source, _, selected, _) = ReadStaticFixture();
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(FileOffsetOf(ElfParser.Parse(source).File!, selected.Value)),
            0xD65F0000u); // RET X0 is not the ABI link-register return.

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ExternalRegisterReturnCannotSupplyAnUnmodeledSelectedEntry()
    {
        var (source, file, selected, observer) = ReadStaticFixture();
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(FileOffsetOf(file, observer.Value)),
            0xD65F0000u); // RET X0 can transfer to any address, including selected code.

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SvcInstructionInvalidatesClosedEntryInventory()
    {
        var (source, _, selected, observer) = ReadStaticFixture();
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(FileOffsetOf(ElfParser.Parse(source).File!, observer.Value)),
            0xD4000001u); // SVC #0 may restore a signal frame or otherwise alter control state.

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void IRelativeResolverTargetingSelectedExtentInvalidatesClosedEntryInventory()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var rela = Assert.Single(file.SectionHeaders.Select((section, index) => (section, index)),
            row => row.section.Type == ElfConstants.ShtRela);
        Assert.Equal(ElfConstants.RelaEntrySize64, rela.section.EntrySize);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)rela.section.Offset + 8)),
            ElfConstants.RArm64IRelative);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)rela.section.Offset + 16)),
            selected.Value);

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void IfuncResolverEntryInsideSelectedExtentInvalidatesClosedEntryInventory()
    {
        var (fixture, original, selected, _) = ReadStaticFixture();
        var dynsym = Assert.Single(original.SectionHeaders.Select((section, index) => (section, index)),
            row => row.section.Type == ElfConstants.ShtDynSym);
        var dynamicFunction = Assert.Single(original.DynamicSymbols.Select((symbol, index) => (symbol, index)),
            row => row.symbol.Value == 0x228 && row.symbol.Size > 0
                && (row.symbol.Info & 0x0Fu) == ElfConstants.SttFunc);
        var symbolInfoOffset = checked((int)dynsym.section.Offset
            + (dynamicFunction.index * ElfConstants.SymbolEntrySize64) + 4);
        fixture[symbolInfoOffset] = (byte)((fixture[symbolInfoOffset] & 0xF0) | 10); // STT_GNU_IFUNC
        BinaryPrimitives.WriteUInt64LittleEndian(fixture.AsSpan(symbolInfoOffset + 4), selected.Value);

        AssertInventoryRejects(fixture, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void LiveBranchInNonExecutableFlagSectionInsideExecutableLoadInvalidatesInventory()
    {
        var (source, file, selected, _) = ReadStaticFixture();
        var hiddenSection = Assert.Single(file.SectionHeaders.Select((section, index) => (section, index)),
            row => NameOf(file, row.section) == ".note.GNU-stack");
        var executableLoad = Assert.Single(file.ProgramHeaders, header =>
            header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0);
        var hiddenOffset = executableLoad.Offset + executableLoad.FileSize;
        var hiddenAddress = executableLoad.VirtualAddress + executableLoad.FileSize;
        var hiddenBranch = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Branch26,
            hiddenAddress,
            selected.Value));
        Assert.True(hiddenBranch.IsSuccess, hiddenBranch.Diagnostic);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(checked((int)hiddenOffset)), hiddenBranch.Encoding);

        var sectionHeader = checked((int)(file.Header.SectionHeaderOffset
            + ((ulong)hiddenSection.index * file.Header.SectionHeaderEntrySize)));
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(sectionHeader + 8), ElfConstants.ShfAlloc);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(sectionHeader + 16), hiddenAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(sectionHeader + 24), hiddenOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(sectionHeader + 32), sizeof(uint));

        var loadIndex = Assert.Single(file.ProgramHeaders.Select((header, index) => (header, index)),
            row => row.header == executableLoad).index;
        var loadHeader = checked((int)(file.Header.ProgramHeaderOffset
            + ((ulong)loadIndex * file.Header.ProgramHeaderEntrySize)));
        var executableSizeThroughHiddenInstruction = checked(hiddenAddress - executableLoad.VirtualAddress + sizeof(uint));
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(loadHeader + 32), executableSizeThroughHiddenInstruction);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(loadHeader + 40), executableSizeThroughHiddenInstruction);

        var changed = ElfParser.Parse(source);
        Assert.True(changed.IsSuccess, string.Join(Environment.NewLine, changed.Diagnostics));
        var changedFile = changed.File!;
        var changedSection = changedFile.SectionHeaders[hiddenSection.index];
        Assert.Equal(ElfConstants.ShfAlloc, changedSection.Flags);
        Assert.Contains(changedFile.ProgramHeaders, header => header.Type == ElfConstants.PtLoad
            && (header.Flags & ElfConstants.PfX) != 0
            && header.VirtualAddress <= hiddenAddress
            && hiddenAddress - header.VirtualAddress <= header.FileSize - sizeof(uint));
        var decodedBranch = new AsmStoneAdapter().Decode(hiddenBranch.Encoding, hiddenAddress);
        Assert.True(decodedBranch.IsSuccess);
        Assert.Equal(selected.Value, decodedBranch.Instruction!.DirectTarget);

        AssertInventoryRejects(source, selected);
    }

    private static (byte[] Source, ElfFile File, ElfFunctionSymbol Selected, ElfFunctionSymbol Observer)
        ReadStaticFixture()
    {
        var bytes = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, StaticFixturePath));
        bytes = FixtureClosedEntryInventoryEvidenceProvider.CreateStaticFunctionPointerClosedEntryVariant(bytes);
        var parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        IsolateExecutableSectionInItsOwnLoad(bytes, file);
        parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        file = parsed.File!;
        var selected = Assert.Single(file.FunctionSymbols,
            function => function.IsDynamic && function.Name == "urp_entry");
        var baseline = HostContextClosedEntryInventory.TryCreate(file, selected, out var baselineFailure);
        Assert.True(baseline is not null, baselineFailure?.Message);
        return (
            bytes,
            file,
            selected,
            Assert.Single(file.FunctionSymbols, function => function.IsDynamic && function.Name == "urp_observer"));
    }

    private static void IsolateExecutableSectionInItsOwnLoad(byte[] source, ElfFile file)
    {
        var text = Assert.Single(file.SectionHeaders.Select((section, index) => (section, index)), row =>
            NameOf(file, row.section) == ".text").section;
        Assert.DoesNotContain(file.SectionHeaders, section => NameOf(file, section) is ".eh_frame" or ".eh_frame_hdr");
        Assert.DoesNotContain(file.ProgramHeaders, header => header.Type == ElfConstants.PtGnuEhFrame);
        Assert.DoesNotContain(file.DynamicEntries, entry => entry.Tag == 0x6FFFFEF8);
        var existing = Assert.Single(file.ProgramHeaders.Select((header, index) => (header, index)), row =>
            row.header.Type == ElfConstants.PtLoad
            && (row.header.Flags & ElfConstants.PfX) != 0
            && row.header.VirtualAddress <= text.Address
            && text.Address - row.header.VirtualAddress < row.header.FileSize);
        var replacementIndex = file.ProgramHeaders.Select((header, index) => (header, index))
            .Where(row => row.header.Type is ElfConstants.PtGnuStack or ElfConstants.PtGnuRelro)
            .Select(row => row.index)
            .First();
        Assert.Equal(text.Offset - existing.header.Offset, text.Address - existing.header.VirtualAddress);

        WriteProgramHeader(source, file, existing.index, ElfConstants.PtLoad, ElfConstants.PfR,
            existing.header.Offset, existing.header.VirtualAddress,
            text.Offset - existing.header.Offset,
            text.Address - existing.header.VirtualAddress,
            existing.header.Alignment);
        WriteProgramHeader(source, file, replacementIndex, ElfConstants.PtLoad, ElfConstants.PfR | ElfConstants.PfX,
            text.Offset, text.Address, text.Size, text.Size, sizeof(uint));
    }

    private static void WriteProgramHeader(
        byte[] source,
        ElfFile file,
        int index,
        uint type,
        uint flags,
        ulong offset,
        ulong address,
        ulong fileSize,
        ulong memorySize,
        ulong alignment)
    {
        var start = checked((int)(file.Header.ProgramHeaderOffset
            + ((ulong)index * file.Header.ProgramHeaderEntrySize)));
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(start), type);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(start + 4), flags);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(start + 8), offset);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(start + 16), address);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(start + 24), address);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(start + 32), fileSize);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(start + 40), memorySize);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(start + 48), alignment);
    }

    private static (byte[] Source, ElfFile File, ElfFunctionSymbol Selected) ReadDynamicFixture()
    {
        var bytes = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, DynamicFixturePath));
        var parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        IsolateExecutableSectionInItsOwnLoad(bytes, file);
        parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        file = parsed.File!;
        var selected = Assert.Single(file.FunctionSymbols,
            function => function.IsDynamic && function.Name == "urp_entry");
        var baseline = HostContextClosedEntryInventory.TryCreate(file, selected, out var baselineFailure);
        Assert.True(baseline is not null, baselineFailure?.Message);
        return (bytes, file, selected);
    }

    private static void AssertInventoryRejects(byte[] source, ElfFunctionSymbol originalSelected)
    {
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var selected = Assert.Single(file.FunctionSymbols, function => function.Table == originalSelected.Table
            && function.TableIndex == originalSelected.TableIndex);
        Assert.Null(HostContextClosedEntryInventory.TryCreate(file, selected, out _));
    }

    private static int FileOffsetOf(ElfFile file, ulong address)
    {
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(address), sizeof(uint), out var offset));
        return checked((int)offset.Value);
    }

    private static string NameOf(ElfFile file, SectionHeader section)
    {
        var nameTable = file.SectionHeaders[file.Header.SectionNameIndex];
        return ElfParserUtilities.TryReadString(
            file.Bytes.Slice(checked((int)nameTable.Offset), checked((int)nameTable.Size)),
            section.Name,
            out var name)
            ? name
            : throw new InvalidOperationException("Fixture section name is malformed.");
    }
}
