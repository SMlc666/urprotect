using System.Buffers.Binary;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.SemanticPlanning;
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

        var parsedElf = ElfParser.Parse(ElfFixture.TlsLocalDynamicFunctionPie());
        Assert.True(parsedElf.IsSuccess, string.Join(Environment.NewLine, parsedElf.Diagnostics));
        var file = parsedElf.File!;

        for (var lookup = 0; lookup < 4096; lookup++)
        {
            Assert.True(index.TryGetUniqueForRange(file, slot, sizeof(ulong), out var uniqueRangeOwner));
            Assert.Equal(relative, uniqueRangeOwner!.Relocation);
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
        Assert.False(ambiguousIndex!.TryGetUniqueForRange(file, slot, sizeof(ulong), out _));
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

    [Fact]
    [Trait("Category", "Protect")]
    public void RangeLookupRejectsPartialWritersThatStartAtAnotherOffset()
    {
        const ulong slot = 0x5000;
        var owner = new RelaRelocation(slot, ElfConstants.RArm64Relative, 0x1800, 0x7000, false);
        var partialWriter = new RelaRelocation(slot + 4, ElfConstants.RArm64Abs32, 0, 0x7008, false);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            new[] { owner, partialWriter },
            Array.Empty<ElfSectionRelocation>(),
            out var index));
        var parsedElf = ElfParser.Parse(ElfFixture.TlsLocalDynamicFunctionPie());
        Assert.True(parsedElf.IsSuccess, string.Join(Environment.NewLine, parsedElf.Diagnostics));

        Assert.False(index!.TryGetUniqueForRange(parsedElf.File!, slot, sizeof(ulong), out _));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Trait("Category", "Protect")]
    public void LifecycleResolutionRequiresDynamicZeroSymbolRelativeRelocation(bool useDynamicNonzeroSymbol)
    {
        var source = ElfFixture.RelativeGotAddressReferencePie(
            relativeAddend: 0x1200,
            relroCovered: true);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        if (!useDynamicNonzeroSymbol)
        {
            var sectionOnly = new RelaRelocation(
                0x7000,
                ElfConstants.RArm64Relative,
                0x1200,
                0x7100,
                IsPlt: false);
            Assert.True(BoundedRelocationOffsetIndex.TryCreate(
                file.RelaRelocations,
                new[] { SectionRow(sectionOnly) },
                out var sectionIndex));
            Assert.False(sectionIndex!.TryResolve(file, sectionOnly.Offset, rawTarget: 0, out _));
            return;
        }

        var dynamicRelative = Assert.Single(file.RelaRelocations);
        Assert.Equal(0u, dynamicRelative.SymbolIndex);
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(dynamicRelative.SourceAddress),
            ElfConstants.RelaEntrySize64,
            out var sourceOffset));
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)sourceOffset.Value + sizeof(ulong))),
            (1UL << 32) | ElfConstants.RArm64Relative);
        var changed = ElfParser.Parse(source);
        Assert.True(changed.IsSuccess, string.Join(Environment.NewLine, changed.Diagnostics));
        file = changed.File!;
        dynamicRelative = Assert.Single(file.RelaRelocations);
        Assert.Equal(1u, dynamicRelative.SymbolIndex);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var dynamicIndex));

        Assert.False(dynamicIndex!.TryResolve(file, dynamicRelative.Offset, rawTarget: 0, out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void HostContextPointerRoutesRejectMutableSlotsWhileLifecycleResolutionRemainsCallerGuarded()
    {
        const ulong slot = 0x2D0;
        var parsed = ElfParser.Parse(ElfFixture.TlsLocalDynamicFunctionPie());
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(slot),
            sizeof(ulong),
            out _));
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var cleanIndex));
        Assert.False(HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer(
            file,
            cleanIndex!,
            slot,
            out _));
        Assert.True(HostContextLinkRegisterRouteInventory.TryReadLifecycleArrayPointer(
            file,
            slot,
            cleanIndex!,
            out _));

        var mutated = WithPltGotAddress(file, slot - (2 * sizeof(ulong)));
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            mutated.RelaRelocations,
            mutated.SectionRelocations,
            out var mutatedIndex));
        Assert.False(HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer(
            mutated,
            mutatedIndex!,
            slot,
            out _));
        Assert.False(HostContextLinkRegisterRouteInventory.TryReadLifecycleArrayPointer(
            mutated,
            slot,
            mutatedIndex!,
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void HostContextPointerRouteAcceptsReadOnlyAndExactRelroSlots()
    {
        const ulong slot = 0x2D0;
        var parsed = ElfParser.Parse(ElfFixture.TlsLocalDynamicFunctionPie());
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;

        const ulong readOnlySlot = 0x7000;
        var readOnly = WithReadOnlySlotMapping(file, readOnlySlot);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            readOnly.RelaRelocations,
            readOnly.SectionRelocations,
            out var readOnlyIndex));
        Assert.True(HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer(
            readOnly,
            readOnlyIndex!,
            readOnlySlot,
            out _));

        var relro = WithExactRelro(file, slot, sizeof(ulong));
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            relro.RelaRelocations,
            relro.SectionRelocations,
            out var relroIndex));
        Assert.True(HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer(
            relro,
            relroIndex!,
            slot,
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void HostContextPointerRoutesRejectMultipleRelroHeadersEvenWhenOnlyOneOverlapsTheSlot()
    {
        const ulong slot = 0x2D0;
        var parsed = ElfParser.Parse(ElfFixture.TlsLocalDynamicFunctionPie());
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var exactRelro = WithExactRelro(parsed.File!, slot, sizeof(ulong));
        var disjointRelro = new ProgramHeader(
            ElfConstants.PtGnuRelro,
            ElfConstants.PfR,
            0,
            0x7000,
            0x7000,
            sizeof(ulong),
            sizeof(ulong),
            sizeof(ulong));
        var multipleRelro = WithProgramHeaders(
            exactRelro,
            exactRelro.ProgramHeaders.Append(disjointRelro).ToArray());

        Assert.False(HostContextClosedEntryInventory.IsLoaderStableFileBackedRange(
            multipleRelro,
            slot,
            sizeof(ulong)));
        Assert.False(HostContextClosedEntryInventory.IsLoaderRelroProtectedRange(
            multipleRelro,
            slot,
            sizeof(ulong)));
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            multipleRelro.RelaRelocations,
            multipleRelro.SectionRelocations,
            out var index));
        Assert.False(HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer(
            multipleRelro,
            index!,
            slot,
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void HostContextPointerRouteRejectsRelroInStaticPieWithoutRuntimeLoader()
    {
        const ulong slot = 0x2D0;
        var parsed = ElfParser.Parse(ElfFixture.TlsLocalDynamicFunctionPie());
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var relro = WithExactRelro(parsed.File!, slot, sizeof(ulong));
        var executableLoad = Assert.Single(relro.ProgramHeaders, header =>
            header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0);
        var headers = relro.ProgramHeaders
            .Where(header => header.Type != ElfConstants.PtInterp)
            .ToArray();
        Assert.NotEqual(relro.ProgramHeaders.Count, headers.Length);
        var staticPie = new ElfFile(
            relro.Bytes,
            relro.Header with
            {
                Entry = executableLoad.VirtualAddress,
                ProgramHeaderCount = checked((ushort)headers.Length),
            },
            headers,
            relro.SectionHeaders,
            LoadMap.Create(headers),
            relro.Notes,
            relro.DynamicMetadata,
            relro.SymbolVersions,
            relro.DynamicEntries,
            relro.RelaRelocations,
            relro.SectionRelocations,
            relro.RelrWords,
            relro.AndroidPackedRelocations,
            relro.DynamicSymbols,
            relro.FunctionSymbols,
            relro.TlsMetadata);

        Assert.Equal(ElfFileKind.StaticPieExecutable, staticPie.Kind);
        Assert.True(HostContextClosedEntryInventory.IsLoaderStableFileBackedRange(
            relro,
            slot,
            sizeof(ulong)));
        Assert.False(HostContextClosedEntryInventory.IsLoaderStableFileBackedRange(
            staticPie,
            slot,
            sizeof(ulong)));
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            staticPie.RelaRelocations,
            staticPie.SectionRelocations,
            out var staticPieIndex));
        Assert.False(HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer(
            staticPie,
            staticPieIndex!,
            slot,
            out _));

        var sharedObject = new ElfFile(
            relro.Bytes,
            relro.Header with
            {
                Entry = 0,
                ProgramHeaderCount = checked((ushort)headers.Length),
            },
            headers,
            relro.SectionHeaders,
            LoadMap.Create(headers),
            relro.Notes,
            relro.DynamicMetadata,
            relro.SymbolVersions,
            relro.DynamicEntries,
            relro.RelaRelocations,
            relro.SectionRelocations,
            relro.RelrWords,
            relro.AndroidPackedRelocations,
            relro.DynamicSymbols,
            relro.FunctionSymbols,
            relro.TlsMetadata);
        Assert.Equal(ElfFileKind.SharedObject, sharedObject.Kind);
        Assert.True(HostContextClosedEntryInventory.IsLoaderStableFileBackedRange(
            sharedObject,
            slot,
            sizeof(ulong)));
        Assert.True(HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer(
            sharedObject,
            staticPieIndex!,
            slot,
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void HostContextPointerRoutePreservesSignedSectionAbsolute64Addends()
    {
        const ulong slot = 0x2D0;
        const ulong selectedEnd = 0x1610;
        var parsed = ElfParser.Parse(ElfFixture.TlsLocalDynamicFunctionPie());
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = WithExactRelro(parsed.File!, slot, sizeof(ulong));
        var patchedBytes = file.Bytes.ToArray();
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(slot),
            sizeof(ulong),
            out var slotOffset));
        BinaryPrimitives.WriteUInt64LittleEndian(
            patchedBytes.AsSpan(checked((int)slotOffset.Value)),
            selectedEnd - 4);
        file = WithBytes(file, patchedBytes);
        var relocation = new RelaRelocation(
            slot,
            (1UL << 32) | ElfConstants.RArm64Abs64,
            -4,
            0x7000,
            IsPlt: false);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            new[] { SectionRow(relocation, SectionSymbol("selected-end", selectedEnd, symbolIndex: 1)) },
            out var index));
        Assert.True(index!.TryGetUniqueForRange(file, slot, sizeof(ulong), out var owner));
        Assert.NotNull(owner);
        Assert.False(owner!.IsDynamic);
        Assert.Equal(selectedEnd, owner.SectionSymbol!.Value);
        Assert.True(TlsStructuralAdapter.HasNoRelocationWriteOverlap(
            file,
            slot,
            sizeof(ulong),
            index.DynamicRelocations,
            index.DynamicNonPltCount,
            index.DynamicPltCount));

        Assert.True(HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer(
            file,
            index!,
            slot,
            out var target));
        Assert.Equal(selectedEnd - 4, target);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SectionAbsolute64PointerRouteRejectsUnappliedRawValueMismatch()
    {
        const ulong slot = 0x2D0;
        const ulong selectedEnd = 0x1610;
        var parsed = ElfParser.Parse(ElfFixture.TlsLocalDynamicFunctionPie());
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = WithExactRelro(parsed.File!, slot, sizeof(ulong));
        var relocation = new RelaRelocation(
            slot,
            (1UL << 32) | ElfConstants.RArm64Abs64,
            -4,
            0x7000,
            IsPlt: false);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            new[] { SectionRow(relocation, SectionSymbol("selected-end", selectedEnd, symbolIndex: 1)) },
            out var index));
        Assert.NotNull(index);

        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(slot),
            sizeof(ulong),
            out var offset));
        var raw = BinaryPrimitives.ReadUInt64LittleEndian(
            file.Bytes.Span.Slice(checked((int)offset.Value), sizeof(ulong)));
        Assert.NotEqual(selectedEnd - 4, raw);

        Assert.False(HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer(
            file,
            index!,
            slot,
            out _));
    }

    [Theory]
    [InlineData(ElfConstants.RArm64Prel64)]
    [InlineData(ElfConstants.RArm64Relative)]
    [Trait("Category", "Protect")]
    public void HostContextPointerRouteRejectsUnsupportedSectionPointerRelocations(uint relocationType)
    {
        const ulong slot = 0x2D0;
        var parsed = ElfParser.Parse(ElfFixture.TlsLocalDynamicFunctionPie());
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = WithExactRelro(parsed.File!, slot, sizeof(ulong));
        var relocation = new RelaRelocation(
            slot,
            (1UL << 32) | relocationType,
            0x1600,
            0x7000,
            IsPlt: false);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            new[] { SectionRow(relocation, SectionSymbol("owner", 0x1600, symbolIndex: 1)) },
            out var index));
        Assert.True(index!.TryGetUniqueForRange(file, slot, sizeof(ulong), out var owner));
        Assert.NotNull(owner);
        Assert.False(owner!.IsDynamic);
        Assert.Equal(0x1600UL, owner.SectionSymbol!.Value);
        Assert.True(TlsStructuralAdapter.HasNoRelocationWriteOverlap(
            file,
            slot,
            sizeof(ulong),
            index.DynamicRelocations,
            index.DynamicNonPltCount,
            index.DynamicPltCount));

        Assert.False(HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer(
            file,
            index!,
            slot,
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RepeatedHostContextRawPointerReadsReuseTheBoundedDynamicSnapshot()
    {
        const ulong slot = 0x2D0;
        var parsed = ElfParser.Parse(ElfFixture.TlsLocalDynamicFunctionPie());
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = WithExactRelro(parsed.File!, slot, sizeof(ulong));
        var dynamicRows = new CountingReadOnlyList<RelaRelocation>(file.RelaRelocations);
        var instrumented = new ElfFile(
            file.Bytes,
            file.Header,
            file.ProgramHeaders,
            file.SectionHeaders,
            file.LoadMap,
            file.Notes,
            file.DynamicMetadata,
            file.SymbolVersions,
            file.DynamicEntries,
            dynamicRows,
            file.SectionRelocations,
            file.RelrWords,
            file.AndroidPackedRelocations,
            file.DynamicSymbols,
            file.FunctionSymbols,
            file.TlsMetadata);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            instrumented.RelaRelocations,
            instrumented.SectionRelocations,
            out var index));
        Assert.Equal(1, dynamicRows.Enumerations);

        for (var lookup = 0; lookup < 8; lookup++)
        {
            Assert.True(HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer(
                instrumented,
                index!,
                slot,
                out _));
        }

        Assert.Equal(1, dynamicRows.Enumerations);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void NoOpRelocationDoesNotClaimAHostContextPointerRange()
    {
        const ulong slot = 0x2D0;
        var parsed = ElfParser.Parse(ElfFixture.TlsLocalDynamicFunctionPie());
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var noOp = new RelaRelocation(slot, ElfConstants.RArm64None, 0, 0, false);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            new[] { noOp },
            Array.Empty<ElfSectionRelocation>(),
            out var index));

        Assert.True(index!.TryGetUniqueForRange(parsed.File!, slot, sizeof(ulong), out var owner));
        Assert.Null(owner);
        Assert.False(index.HasAnyInRange(parsed.File!, slot, sizeof(ulong)));
        // The synthetic one-row index does not match the fixture's dynamic
        // table metadata, so full resolution remains fail-closed.
        Assert.False(index.TryResolve(parsed.File!, slot, rawTarget: 0x1234, out var target));
        Assert.Equal(0x1234UL, target);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RangeLookupUsesDynamicSymbolSizeForCopyRelocations()
    {
        const ulong slot = 0x2D0;
        var parsed = ElfParser.Parse(ElfFixture.TlsLocalDynamicFunctionPie());
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var parsedFile = parsed.File!;
        Assert.True(parsedFile.DynamicSymbols.Count > 1);
        var symbols = parsedFile.DynamicSymbols.ToArray();
        symbols[1] = symbols[1] with { Size = 16 };
        var file = WithDynamicSymbols(parsedFile, symbols);
        var copyWriter = new RelaRelocation(
            slot - sizeof(ulong),
            (1UL << 32) | ElfConstants.RArm64Copy,
            0,
            0,
            IsPlt: false);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            new[] { copyWriter },
            Array.Empty<ElfSectionRelocation>(),
            out var index));

        Assert.False(index!.TryGetUniqueForRange(file, slot, sizeof(ulong), out _));

        var unknownWriter = copyWriter with
        {
            Offset = slot,
            Info = (1UL << 32) | 0xFFFFUL,
        };
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            new[] { unknownWriter },
            Array.Empty<ElfSectionRelocation>(),
            out var unknownIndex));
        Assert.False(unknownIndex!.TryGetUniqueForRange(file, slot, sizeof(ulong), out _));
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

    private static ElfFile WithPltGotAddress(ElfFile file, ulong address)
    {
        var entries = file.DynamicEntries.ToList();
        var index = entries.FindIndex(entry => entry.Tag == ElfConstants.DtPltGot);
        Assert.True(index >= 0);
        entries[index] = new DynamicEntry(ElfConstants.DtPltGot, address);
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

    private static ElfFile WithExactRelro(ElfFile file, ulong address, ulong size)
    {
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(address),
            size,
            out var offset));
        var headers = file.ProgramHeaders
            .Append(new ProgramHeader(
                ElfConstants.PtGnuRelro,
                ElfConstants.PfR,
                offset.Value,
                address,
                address,
                size,
                size,
                sizeof(ulong)))
            .ToArray();
        return WithProgramHeaders(file, headers);
    }

    private static ElfFile WithReadOnlySlotMapping(ElfFile file, ulong address)
    {
        Assert.DoesNotContain(file.ProgramHeaders, header => header.Type == ElfConstants.PtLoad
            && address >= header.VirtualAddress
            && address - header.VirtualAddress < header.MemorySize);
        var readOnlyLoad = new ProgramHeader(
            ElfConstants.PtLoad,
            ElfConstants.PfR,
            0,
            address,
            address,
            sizeof(ulong),
            sizeof(ulong),
            sizeof(ulong));
        return WithProgramHeaders(file, file.ProgramHeaders.Append(readOnlyLoad).ToArray());
    }

    private static ElfFile WithProgramHeaders(ElfFile file, IReadOnlyList<ProgramHeader> headers) => new(
        file.Bytes,
        file.Header with { ProgramHeaderCount = checked((ushort)headers.Count) },
        headers,
        file.SectionHeaders,
        LoadMap.Create(headers),
        file.Notes,
        file.DynamicMetadata,
        file.SymbolVersions,
        file.DynamicEntries,
        file.RelaRelocations,
        file.SectionRelocations,
        file.RelrWords,
        file.AndroidPackedRelocations,
        file.DynamicSymbols,
        file.FunctionSymbols,
        file.TlsMetadata);

    private static ElfFile WithBytes(ElfFile file, byte[] bytes) => new(
        bytes,
        file.Header,
        file.ProgramHeaders,
        file.SectionHeaders,
        file.LoadMap,
        file.Notes,
        file.DynamicMetadata,
        file.SymbolVersions,
        file.DynamicEntries,
        file.RelaRelocations,
        file.SectionRelocations,
        file.RelrWords,
        file.AndroidPackedRelocations,
        file.DynamicSymbols,
        file.FunctionSymbols,
        file.TlsMetadata);

    private static ElfFile WithDynamicSymbols(ElfFile file, IReadOnlyList<DynamicSymbol> symbols) => new(
        file.Bytes,
        file.Header,
        file.ProgramHeaders,
        file.SectionHeaders,
        file.LoadMap,
        file.Notes,
        file.DynamicMetadata,
        file.SymbolVersions,
        file.DynamicEntries,
        file.RelaRelocations,
        file.SectionRelocations,
        file.RelrWords,
        file.AndroidPackedRelocations,
        symbols,
        file.FunctionSymbols,
        file.TlsMetadata);

    private static ElfSectionSymbolIdentity SectionSymbol(string name, ulong value, uint symbolIndex = 0) => new(
        symbolIndex,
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

    private sealed class CountingReadOnlyList<T>(IReadOnlyList<T> rows) : IReadOnlyList<T>
    {
        public int Enumerations { get; private set; }

        public int Count => rows.Count;

        public T this[int index] => rows[index];

        public IEnumerator<T> GetEnumerator()
        {
            Enumerations++;
            return rows.GetEnumerator();
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
