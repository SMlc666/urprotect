using System.Buffers.Binary;
using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.StructuralElf;
using UrProtect.Core.Tests.Structural;

namespace UrProtect.Core.Tests.Application;

public sealed class IndirectCallFunctionOwnerEvidenceProviderTests
{
    private static readonly ulong[] WeakGotRelrProtectedSlot = { 0x3000UL };

    private static readonly string[] SystemstackStubFunctionNames =
    {
        "runtime.systemstack_switch",
        "selected",
        "other",
    };

    private static readonly uint[] SystemstackStubFunctionOffsets = { 0, 32, 40 };

    private static readonly string[] SystemstackStubAliasFunctionNames =
    {
        "runtime.systemstack_switch_alias",
        "selected",
        "other",
    };

    private static readonly string[] MorestackGuardFunctionNames =
    {
        "runtime.morestack",
        "selected",
        "other",
    };

    private static readonly string[] MorestackGuardAliasFunctionNames =
    {
        "runtime.morestack_alias",
        "selected",
        "other",
    };

    private static readonly uint[] MorestackGuardFunctionOffsets = { 0, 128, 136 };

    private static readonly string[] GoReflectCallFrameFunctionNames =
    {
        "runtime.call65536",
        "selected",
        "other",
    };

    private static readonly string[] GoReflectCallFrameAliasFunctionNames =
    {
        "runtime.call65537",
        "selected",
        "other",
    };

    private static readonly uint[] GoReflectCallFrameFunctionOffsets = { 0, 56, 64 };

    private static readonly string[] GoAbortFunctionNames =
    {
        "runtime.abort",
        "selected",
        "other",
    };

    private static readonly string[] GoAbortAliasFunctionNames =
    {
        "runtime.abort_alias",
        "selected",
        "other",
    };

    private static readonly uint[] GoAbortFunctionOffsets = { 0, 16, 24 };

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryAcceptsBoundedCanonicalPltRoutes()
    {
        var file = CreateLargeGoPclntabElf(instructionCount: 65_552, includeCanonicalPlt: true);
        var selected = Assert.Single(file.FunctionSymbols);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        var proved = provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence);
        if (!proved)
        {
            ((IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider).TryGetClosedEntryFailure(
                file,
                selected,
                selected.Value,
                checked(selected.Value + selected.Size),
                out var failure);
            Assert.Fail(failure?.Disposition ?? "No source-bound closed-entry failure was retained.");
        }

        Assert.True(proved);
        Assert.NotNull(evidence);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)), evidence!.SourceSha256);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryRejectsDirectTransferIntoPltMidStub()
    {
        var file = CreateLargeGoPclntabElf(instructionCount: 65_552, includeCanonicalPlt: true);
        var selected = Assert.Single(file.FunctionSymbols);
        var goTable = GoPclntabFunctionTable.TryParse(file, 64 * 1024 * 1024, 2_000_000);
        Assert.NotNull(goTable);
        var sibling = goTable!.Functions.First(function => function.FunctionAddress != selected.Value);
        var plt = file.SectionHeaders[^1];
        var midStubBranch = checked(plt.Address + 44);
        var branch = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Branch26,
            sibling.FunctionAddress,
            midStubBranch));
        Assert.True(branch.IsSuccess, branch.Diagnostic);
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(sibling.FunctionAddress), sizeof(uint), out var sourceOffset));
        var changedBytes = file.Bytes.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(
            changedBytes.AsSpan(checked((int)sourceOffset.Value)),
            branch.Encoding);
        var changedFile = new ElfFile(
            changedBytes,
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
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(changedFile));

        Assert.False(provider.TryProveClosedFunctionEntry(
            changedFile,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoWeakGotHookRecognizesCanonicalRegisterCopyAlias()
    {
        var decoded = new AsmStoneAdapter().Decode(0xaa0103f0, 0x402fc4);
        Assert.True(decoded.IsSuccess);
        Assert.True(HostContextClosedEntryInventory.TryGetRegisterCopySource(
            decoded.Instruction!,
            destinationRegister: 16,
            out var sourceRegister));
        Assert.Equal(1, sourceRegister);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoDebuggerTrapInRecognizedRuntimeFunctionLeavesInventoryOpen()
    {
        var (file, selected) = CreateGoDebuggerTrapElf();
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
        Assert.True(((IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider).TryGetClosedEntryFailure(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var failure));
        Assert.Contains("go-exception", failure!.Disposition, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoRt0AbortTrapDispositionRequiresExactOwnerAndWordSequence()
    {
        Assert.True(HostContextClosedEntryInventory.TryClassifyGoRuntimeAbortTrapWords(
            "runtime.rt0_go",
            functionAddress: 0x1000,
            functionSize: 0x20,
            trapAddress: 0x1018,
            zeroRegisterMove: 0xD2800000,
            nullPointerStore: 0xF9000000,
            undefinedWord: 0xBEA71700,
            undefinedInstruction: 0x00000000,
            out var disposition));
        Assert.Equal("go-runtime-rt0-abort-trap-suffix", disposition);

        Assert.False(HostContextClosedEntryInventory.TryClassifyGoRuntimeAbortTrapWords(
            "runtime.startTheWorld",
            0x1000,
            0x20,
            0x1018,
            0xD2800000,
            0xF9000000,
            0xBEA71700,
            0x00000000,
            out _));
        Assert.False(HostContextClosedEntryInventory.TryClassifyGoRuntimeAbortTrapWords(
            "runtime.rt0_go",
            0x1000,
            0x24,
            0x1018,
            0xD2800001,
            0xF9000000,
            0xBEA71700,
            0x00000000,
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryAcceptsExactSystemstackSwitchTerminalUndefinedStub()
    {
        var file = CreateGoPclntabElfWithSystemstackSwitchStub();
        var selected = Assert.Single(file.FunctionSymbols);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        var proved = provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence);
        if (!proved)
        {
            ((IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider).TryGetClosedEntryFailure(
                file,
                selected,
                selected.Value,
                checked(selected.Value + selected.Size),
                out var failure);
            Assert.Fail(failure?.Disposition ?? "No source-bound closed-entry failure was retained.");
        }

        Assert.True(proved);
        Assert.NotNull(evidence);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)), evidence!.SourceSha256);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryRejectsSystemstackStubNearMissesAndSuffixIngress()
    {
        foreach (var file in new[]
        {
            CreateGoPclntabElfWithSystemstackSwitchStub(mutateBody: true),
            CreateGoPclntabElfWithSystemstackSwitchStub(mutateOwner: true),
            CreateGoPclntabElfWithSystemstackSwitchStub(branchIntoTerminalSuffix: true),
        })
        {
            var selected = Assert.Single(file.FunctionSymbols);
            var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

            Assert.False(provider.TryProveClosedFunctionEntry(
                file,
                selected,
                selected.Value,
                checked(selected.Value + selected.Size),
                out var evidence));
            Assert.Null(evidence);
        }
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryAcceptsExactMorestackUndefinedReturnGuard()
    {
        var file = CreateGoPclntabElfWithMorestackUndefinedReturnGuard();
        var selected = Assert.Single(file.FunctionSymbols);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        var proved = provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence);
        if (!proved)
        {
            ((IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider).TryGetClosedEntryFailure(
                file,
                selected,
                selected.Value,
                checked(selected.Value + selected.Size),
                out var failure);
            Assert.Fail(failure?.Disposition ?? "No source-bound closed-entry failure was retained.");
        }

        Assert.True(proved);
        Assert.NotNull(evidence);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)), evidence!.SourceSha256);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryRejectsMorestackGuardNearMissesAndSuffixIngress()
    {
        foreach (var file in new[]
        {
            CreateGoPclntabElfWithMorestackUndefinedReturnGuard(mutateTail: true),
            CreateGoPclntabElfWithMorestackUndefinedReturnGuard(mutateOwner: true),
            CreateGoPclntabElfWithMorestackUndefinedReturnGuard(removeCall: true),
            CreateGoPclntabElfWithMorestackUndefinedReturnGuard(branchIntoTerminalSuffix: true),
            CreateGoPclntabElfWithMorestackUndefinedReturnGuard(addressX30IntoTerminalSuffix: true),
        })
        {
            var selected = Assert.Single(file.FunctionSymbols);
            var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

            Assert.False(provider.TryProveClosedFunctionEntry(
                file,
                selected,
                selected.Value,
                checked(selected.Value + selected.Size),
                out var evidence));
            Assert.Null(evidence);
        }
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryAcceptsExactReflectCallFrameSizeTailTable()
    {
        var file = CreateGoPclntabElfWithReflectCallFrameSizeTailTable();
        var selected = Assert.Single(file.FunctionSymbols);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        var proved = provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence);
        if (!proved)
        {
            ((IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider).TryGetClosedEntryFailure(
                file,
                selected,
                selected.Value,
                checked(selected.Value + selected.Size),
                out var failure);
            Assert.Fail(failure?.Disposition ?? "No source-bound closed-entry failure was retained.");
        }

        Assert.True(proved);
        Assert.NotNull(evidence);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)), evidence!.SourceSha256);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryRejectsReflectCallFrameTableNearMissesAndIngress()
    {
        foreach (var file in new[]
        {
            CreateGoPclntabElfWithReflectCallFrameSizeTailTable(mutateFrameOffset: true),
            CreateGoPclntabElfWithReflectCallFrameSizeTailTable(mutateOwner: true),
            CreateGoPclntabElfWithReflectCallFrameSizeTailTable(removeSelfBranch: true),
            CreateGoPclntabElfWithReflectCallFrameSizeTailTable(branchIntoTable: true),
        })
        {
            var selected = Assert.Single(file.FunctionSymbols);
            var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

            Assert.False(provider.TryProveClosedFunctionEntry(
                file,
                selected,
                selected.Value,
                checked(selected.Value + selected.Size),
                out var evidence));
            Assert.Null(evidence);
        }
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryAcceptsExactAbortNullDerefUndefinedTail()
    {
        var file = CreateGoPclntabElfWithAbortNullDerefUndefinedTail();
        var selected = Assert.Single(file.FunctionSymbols);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        var proved = provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence);
        if (!proved)
        {
            ((IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider).TryGetClosedEntryFailure(
                file,
                selected,
                selected.Value,
                checked(selected.Value + selected.Size),
                out var failure);
            Assert.Fail(failure?.Disposition ?? "No source-bound closed-entry failure was retained.");
        }

        Assert.True(proved);
        Assert.NotNull(evidence);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)), evidence!.SourceSha256);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryRejectsAbortGuardNearMissesAndSuffixIngress()
    {
        foreach (var file in new[]
        {
            CreateGoPclntabElfWithAbortNullDerefUndefinedTail(mutateBody: true),
            CreateGoPclntabElfWithAbortNullDerefUndefinedTail(mutateOwner: true),
            CreateGoPclntabElfWithAbortNullDerefUndefinedTail(branchIntoTerminalSuffix: true),
        })
        {
            var selected = Assert.Single(file.FunctionSymbols);
            var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

            Assert.False(provider.TryProveClosedFunctionEntry(
                file,
                selected,
                selected.Value,
                checked(selected.Value + selected.Size),
                out var evidence));
            Assert.Null(evidence);
        }
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoWeakGotInventoryBindsUniqueWeakGlobDatSlotToDynamicSymbol()
    {
        var file = CreateGoWeakGotRelocationElf(includeOverlappingWriter: false);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocations));

        Assert.True(HostContextClosedEntryInventory.TryCreateWeakGotRouteInventory(
            file,
            relocations!,
            out var inventory));

        Assert.True(inventory.TryGetSymbol(0x3000, out var symbolName));
        Assert.Equal("dynsym:1", symbolName);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoWeakGotInventoryRejectsOverlappingDynamicWriter()
    {
        var file = CreateGoWeakGotRelocationElf(includeOverlappingWriter: true);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocations));

        Assert.False(HostContextClosedEntryInventory.TryCreateWeakGotRouteInventory(
            file,
            relocations!,
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoWeakGotInventoryRejectsSameNameDefinedDynamicExport()
    {
        var baseFile = CreateGoWeakGotRelocationElf(includeOverlappingWriter: false);
        var symbols = new[]
        {
            default(DynamicSymbol),
            new DynamicSymbol(Name: 1, Info: 0x22, Other: 0, SectionIndex: 0, Value: 0, Size: 0),
            new DynamicSymbol(Name: 1, Info: 0x12, Other: 0, SectionIndex: 1, Value: 0x1200, Size: 8),
        };
        var collision = new ElfFile(
            baseFile.Bytes,
            baseFile.Header,
            baseFile.ProgramHeaders,
            baseFile.SectionHeaders,
            baseFile.LoadMap,
            baseFile.Notes,
            baseFile.DynamicMetadata with { StringTable = Encoding.ASCII.GetBytes("\0weak_hook\0") },
            baseFile.SymbolVersions,
            baseFile.DynamicEntries,
            baseFile.RelaRelocations,
            baseFile.SectionRelocations,
            baseFile.RelrWords,
            baseFile.AndroidPackedRelocations,
            symbols,
            baseFile.FunctionSymbols,
            baseFile.TlsMetadata);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            collision.RelaRelocations,
            collision.SectionRelocations,
            out var relocations));

        Assert.False(HostContextClosedEntryInventory.TryCreateWeakGotRouteInventory(
            collision,
            relocations!,
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoWeakGotInventoryRejectsSameNameDefinedStaticExport()
    {
        var baseFile = CreateGoWeakGotRelocationElf(includeOverlappingWriter: false);
        var source = baseFile.Bytes.ToArray();
        const ulong staticSymbolTableOffset = 0x3A0;
        const ulong staticStringTableOffset = 0x3D0;
        var staticStrings = Encoding.ASCII.GetBytes("\0weak_hook\0");
        staticStrings.CopyTo(source.AsSpan(checked((int)staticStringTableOffset)));

        // The second SHT_SYMTAB row is a defined, globally visible object
        // with the same name as the undefined weak-function GLOB_DAT import.
        var definitionOffset = checked((int)staticSymbolTableOffset + (int)ElfConstants.SymbolEntrySize64);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(definitionOffset), 1);
        source[definitionOffset + 4] = 0x11; // STB_GLOBAL | STT_OBJECT
        source[definitionOffset + 5] = 0; // STV_DEFAULT
        BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(definitionOffset + 6), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(definitionOffset + 8), 0x3000);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(definitionOffset + 16), sizeof(ulong));

        var sections = baseFile.SectionHeaders
            .Append(new SectionHeader(
                0,
                ElfConstants.ShtStrTab,
                0,
                0,
                staticStringTableOffset,
                (ulong)staticStrings.Length,
                0,
                0,
                1,
                0))
            .Append(new SectionHeader(
                0,
                ElfConstants.ShtSymTab,
                0,
                0,
                staticSymbolTableOffset,
                2 * ElfConstants.SymbolEntrySize64,
                checked((uint)baseFile.SectionHeaders.Count),
                1,
                sizeof(ulong),
                ElfConstants.SymbolEntrySize64))
            .ToArray();
        var collision = new ElfFile(
            source,
            baseFile.Header with { SectionHeaderCount = checked((ushort)sections.Length) },
            baseFile.ProgramHeaders,
            sections,
            baseFile.LoadMap,
            baseFile.Notes,
            baseFile.DynamicMetadata,
            baseFile.SymbolVersions,
            baseFile.DynamicEntries,
            baseFile.RelaRelocations,
            baseFile.SectionRelocations,
            baseFile.RelrWords,
            baseFile.AndroidPackedRelocations,
            baseFile.DynamicSymbols,
            baseFile.FunctionSymbols,
            baseFile.TlsMetadata);

        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            collision.RelaRelocations,
            collision.SectionRelocations,
            out var relocations));
        Assert.False(HostContextClosedEntryInventory.TryCreateWeakGotRouteInventory(
            collision,
            relocations!,
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoWeakGotInventoryRejectsRelrWriterOverProtectedSlot()
    {
        var file = CreateGoWeakGotRelocationElf(includeOverlappingWriter: false);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocations));

        Assert.False(HostContextClosedEntryInventory.TryCreateWeakGotRouteInventory(
            file,
            relocations!,
            WeakGotRelrProtectedSlot,
            out _));
    }

    [Theory]
    [InlineData(false, true, true)]
    [InlineData(true, false, true)]
    [InlineData(true, true, false)]
    public void GoWeakGotInventoryRejectsSlotWithoutExactLoaderRelro(
        bool includeRelro,
        bool includeInterpreter,
        bool exactRelro)
    {
        var file = CreateGoWeakGotRelocationElf(
            includeOverlappingWriter: false,
            includeRelro: includeRelro,
            includeInterpreter: includeInterpreter,
            exactRelro: exactRelro);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocations));

        Assert.False(HostContextClosedEntryInventory.TryCreateWeakGotRouteInventory(
            file,
            relocations!,
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryAcceptsPclntabBoundedFunctionEntryOffsetTailTable()
    {
        var file = CreateGoPclntabElfWithTailOffsetTable(includeInteriorTarget: false);
        var selected = Assert.Single(file.FunctionSymbols);
        var parsedTable = GoPclntabFunctionTable.TryParse(file, 64 * 1024 * 1024, 2_000_000);
        Assert.NotNull(parsedTable);
        Assert.True(parsedTable!.TryResolve(selected.Value, out var parsedOwner));
        Assert.Equal(selected.Size, parsedOwner!.FunctionSize);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.True(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.NotNull(evidence);
        Assert.Equal(selected.Value, evidence!.FunctionStart);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryAcceptsPclntabBoundedTextOffsetTailTableWithoutTerminator()
    {
        var file = CreateGoPclntabElfWithTailOffsetTable(
            includeInteriorTarget: false,
            includeTerminator: false);
        var selected = Assert.Single(file.FunctionSymbols);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.True(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.NotNull(evidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryRejectsTailTableTargetIntoSelectedInterior()
    {
        var file = CreateGoPclntabElfWithTailOffsetTable(includeInteriorTarget: true);
        var selected = Assert.Single(file.FunctionSymbols);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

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
    public void RelativeFunctionPointerOwnerRejectsMultipleRelroHeaders()
    {
        var source = ElfFixture.RelativeGotAddressReferencePie(
            relativeAddend: 0x1200,
            relroCovered: true);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = WithAdditionalDisjointRelroHeader(parsed.File!);
        var relocation = Assert.Single(file.RelaRelocations);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryResolveRelativeFunctionPointerOwner(
            file,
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

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryStreamsPastLegacyWholeImageGraphCap()
    {
        const int instructionCount = 65_552;
        var file = CreateLargeGoPclntabElf(instructionCount);
        var selected = Assert.Single(file.FunctionSymbols);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.True(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.NotNull(evidence);
        Assert.Equal(selected.Value, evidence!.FunctionStart);
        Assert.Equal(checked(selected.Value + selected.Size), evidence.FunctionEnd);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)), evidence.SourceSha256);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoAsyncPreemptionStartupThunkCannotCloseSavedProgramCounterRoute()
    {
        var (file, selected) = CreateGoAsyncPreemptionStartupThunkElf();
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [Trait("Category", "Protect")]
    public void GoAsyncPreemptionStartupThunkRejectsReturningOrMisboundRt0Go(
        bool allowRt0GoReturn,
        bool mutateRt0GoTarget)
    {
        var (file, selected) = CreateGoAsyncPreemptionStartupThunkElf(
            allowRt0GoReturn,
            mutateRt0GoTarget);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoAsyncPreemptSavedProgramCounterCannotSupplyAnUninventoriedEntry()
    {
        var original = CreateGoPclntabElf();
        var source = original.Bytes.ToArray();
        WriteUInt32(source, 0x200, 0xD61F0360); // BR X27: async-preemption restores a saved PC.
        WriteUInt32(source, 0x204, 0xD65F03C0);
        WriteUInt32(source, 0x208, 0xD65F03C0);
        WriteUInt32(source, 0x20C, 0xD65F03C0);
        var selected = new ElfFunctionSymbol(
            "fn1",
            ElfSymbolTableKind.Static,
            1,
            Binding: 0,
            Other: 0,
            SectionIndex: 3,
            Value: 0x1208,
            Size: 8);
        var file = new ElfFile(
            source,
            original.Header,
            original.ProgramHeaders,
            original.SectionHeaders,
            LoadMap.Create(original.ProgramHeaders),
            original.Notes,
            original.DynamicMetadata,
            original.SymbolVersions,
            original.DynamicEntries,
            original.RelaRelocations,
            original.SectionRelocations,
            original.RelrWords,
            original.AndroidPackedRelocations,
            original.DynamicSymbols,
            new[] { selected },
            original.TlsMetadata);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Theory]
    [InlineData("gogo", 6)]
    [InlineData("runtime.systemstack", 3)]
    [InlineData("runtime.cgoSigtramp", 13)]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryRejectsUnboundedRuntimeIndirectTransfers(
        string ownerName,
        int register)
    {
        var (file, selected) = CreateGoUnboundedRuntimeIndirectTransferElf(ownerName, register);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Theory]
    [InlineData("valid")]
    [InlineData("wrong-owner")]
    [InlineData("wrong-funcval-base")]
    [InlineData("wrong-branch-register")]
    [Trait("Category", "Protect")]
    public void GoSystemstackFunctionValueTransfersRemainUnbounded(string scenario)
    {
        var (file, selected) = CreateGoSystemstackFunctionValueTransferElf(scenario);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        var proved = provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence);

        Assert.False(proved);
        Assert.Null(evidence);
    }

    [Theory]
    [InlineData("valid")]
    [InlineData("wrong-owner")]
    [InlineData("wrong-restore")]
    [InlineData("nonwritable-slot")]
    [Trait("Category", "Protect")]
    public void GoCgoSigtrampCallbackTransfersRemainUnbounded(string scenario)
    {
        var (file, selected) = CreateGoCgoSigtrampExternalCallbackElf(scenario);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        var proved = provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence);

        Assert.False(proved);
        Assert.Null(evidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoGogoSavedPcCannotCloseRuntimeResumeRoute()
    {
        var (file, selected) = CreateGoGogoSavedPcStartupThunkElf();
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void FunctionOwnerClosedEntryInventoryAcceptsBoundedExecutableAboveLegacyByteLimit()
    {
        const uint legacyExecutableByteLimitPlusOneWord = (1024 * 1024) + sizeof(uint);
        var (file, selected) = CreateLargeGenericFunctionOwnerElf(legacyExecutableByteLimitPlusOneWord);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.True(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.NotNull(evidence);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)), evidence!.SourceSha256);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void FunctionOwnerClosedEntryInventoryAcceptsSmallGenericExactEntryControl()
    {
        var (file, selected) = CreateLargeGenericFunctionOwnerElf(16);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.True(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.NotNull(evidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void FunctionOwnerClosedEntryInventoryIgnoresNonCodeBytesOutsideExecutableSections()
    {
        var (file, selected) = CreateGenericFunctionOwnerElfWithExecutablePreamble();
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        var proved = provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence);
        if (!proved)
        {
            ((IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider).TryGetClosedEntryFailure(
                file,
                selected,
                selected.Value,
                checked(selected.Value + selected.Size),
                out var failure);
            Assert.Fail(failure?.Disposition ?? "No source-bound closed-entry failure was retained.");
        }

        Assert.True(proved);
        Assert.NotNull(evidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GenericFunctionOwnerClosedEntryInventoryRejectsFdeBackedIndirectCallWithUnknownTarget()
    {
        var (control, controlSelected) = CreateGenericFunctionOwnerElfWithFdeBackedIndirectCall(includeIndirectCall: false);
        var controlProvider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(control));
        Assert.True(controlProvider.TryProveClosedFunctionEntry(
            control,
            controlSelected,
            controlSelected.Value,
            checked(controlSelected.Value + controlSelected.Size),
            out var controlEvidence));
        Assert.NotNull(controlEvidence);

        var (file, selected) = CreateGenericFunctionOwnerElfWithFdeBackedIndirectCall(includeIndirectCall: true);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
        Assert.True(((UrProtect.Core.Aarch64Semantics.IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider).TryGetClosedEntryFailure(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var rejection));
        Assert.NotNull(rejection);
        Assert.Equal(selected.Value, rejection!.FunctionStart);
        Assert.Equal(checked(selected.Value + selected.Size), rejection.FunctionEnd);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)), rejection.SourceSha256);
        Assert.Equal("function-owner-unbounded-computed-transfer:1210:blr", rejection.Disposition);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GenericFunctionOwnerClosedEntryInventoryAcceptsExactWeakGlobDatHookRoute()
    {
        var (file, selected) = CreateGenericFunctionOwnerElfWithWeakGotHook();
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.True(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.NotNull(evidence);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)), evidence!.SourceSha256);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GenericFunctionOwnerClosedEntryInventoryRejectsWeakGotWithMultipleRelroHeaders()
    {
        var (file, selected) = CreateGenericFunctionOwnerElfWithWeakGotHook();
        var headers = file.ProgramHeaders
            .Select(header => header.Type == ElfConstants.PtLoad
                    && header.VirtualAddress == 0x3000
                ? header with { FileSize = 16, MemorySize = 16 }
                : header)
            .Append(new ProgramHeader(
                ElfConstants.PtGnuRelro,
                ElfConstants.PfR,
                0x308,
                0x3008,
                0x3008,
                sizeof(ulong),
                sizeof(ulong),
                sizeof(ulong)))
            .ToArray();
        var multipleRelro = BuildGoElf(
            file.Bytes.ToArray(),
            file,
            headers,
            file.SectionHeaders.ToArray(),
            file.DynamicEntries.ToArray(),
            file.RelaRelocations.ToArray(),
            file.DynamicSymbols.ToArray(),
            file.FunctionSymbols.ToArray());
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(multipleRelro));

        Assert.False(provider.TryProveClosedFunctionEntry(
            multipleRelro,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Theory]
    [InlineData(false, true, true)]
    [InlineData(true, false, true)]
    [InlineData(true, true, false)]
    public void GenericFunctionOwnerClosedEntryInventoryRejectsWeakGotHookWithoutExactLoaderRelro(
        bool includeRelro,
        bool includeInterpreter,
        bool exactRelro)
    {
        var (file, selected) = CreateGenericFunctionOwnerElfWithWeakGotHook(
            includeRelro: includeRelro,
            includeInterpreter: includeInterpreter,
            exactRelro: exactRelro);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
        Assert.True(((UrProtect.Core.Aarch64Semantics.IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider)
            .TryGetClosedEntryFailure(
                file,
                selected,
                selected.Value,
                checked(selected.Value + selected.Size),
                out var rejection));
        Assert.Equal("function-owner-weak-got-route-preflight", rejection!.Disposition);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GenericFunctionOwnerClosedEntryInventoryRejectsOverlappingWeakGotWriter()
    {
        var (file, selected) = CreateGenericFunctionOwnerElfWithWeakGotHook(includeOverlappingWriter: true);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
        Assert.True(((UrProtect.Core.Aarch64Semantics.IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider)
            .TryGetClosedEntryFailure(
                file,
                selected,
                selected.Value,
                checked(selected.Value + selected.Size),
                out var rejection));
        Assert.Equal("function-owner-weak-got-route-preflight", rejection!.Disposition);
    }

    [Theory]
    [InlineData("sp-xzr-alias")]
    [InlineData("authenticated-branch")]
    [Trait("Category", "Protect")]
    public void GenericFunctionOwnerClosedEntryInventoryRejectsWeakGotAliases(string mutation)
    {
        var (file, selected) = CreateGenericFunctionOwnerElfWithWeakGotHook(mutation: mutation);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Theory]
    [InlineData("branch-to-weak-got-interior")]
    [InlineData("function-root-at-weak-got-branch")]
    [Trait("Category", "Protect")]
    public void GenericWeakGotRouteRejectsIngressThatBypassesItsGuardSequence(string mutation)
    {
        var (file, selected) = CreateGenericFunctionOwnerElfWithWeakGotHook(mutation: mutation);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Theory]
    [InlineData("plt0-entry")]
    [InlineData("plt0-branch")]
    [InlineData("stub-entry")]
    [InlineData("stub-branch")]
    [InlineData("dynamic-notype")]
    [InlineData("dynamic-zero-size-func")]
    [Trait("Category", "Protect")]
    public void GenericFunctionOwnerClosedEntryInventoryRejectsPltEntryRoots(string rootKind)
    {
        var original = CreateLargeGoPclntabElf(instructionCount: 16, includeCanonicalPlt: true);
        var source = original.Bytes.ToArray();
        source[0x80] = 0; // Force the generic producer path while retaining the canonical PLT bytes.
        var selected = Assert.Single(original.FunctionSymbols);
        var pltRow = (section: original.SectionHeaders[^1], index: original.SectionHeaders.Count - 1);
        var plt = pltRow.section;
        var rootAddress = rootKind switch
        {
            "plt0-entry" => plt.Address,
            "plt0-branch" => checked(plt.Address + 16),
            "stub-entry" => checked(plt.Address + 32),
            "stub-branch" => checked(plt.Address + 44),
            "dynamic-notype" or "dynamic-zero-size-func" => checked(plt.Address + 32),
            _ => throw new ArgumentOutOfRangeException(nameof(rootKind)),
        };
        var pltCall = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Call26,
            0x1200,
            checked(plt.Address + 32)));
        Assert.True(pltCall.IsSuccess, pltCall.Diagnostic);
        WriteUInt32(source, 0x200, pltCall.Encoding);
        var symbols = new[]
        {
            selected,
            new ElfFunctionSymbol(
                $"root-{rootKind}",
                ElfSymbolTableKind.Static,
                2,
                Binding: 0,
                Other: 0,
                SectionIndex: checked((ushort)pltRow.index),
                Value: rootAddress,
                Size: sizeof(uint)),
        };
        var dynamicSymbols = original.DynamicSymbols.ToArray();
        var rootedFunctionSymbols = symbols;
        if (rootKind is "dynamic-notype" or "dynamic-zero-size-func")
        {
            dynamicSymbols = dynamicSymbols.Append(new DynamicSymbol(
                Name: 0,
                Info: rootKind == "dynamic-notype" ? (byte)0x10 : (byte)0x12,
                Other: 0,
                SectionIndex: checked((ushort)pltRow.index),
                Value: rootAddress,
                Size: 0)).ToArray();
            rootedFunctionSymbols = new[] { selected };
        }

        var baselineFile = BuildGoElf(
            source,
            original,
            original.ProgramHeaders.ToArray(),
            original.SectionHeaders.ToArray(),
            original.DynamicEntries.ToArray(),
            original.RelaRelocations.ToArray(),
            original.DynamicSymbols.ToArray(),
            new[] { selected });
        var baselineProvider = new IndirectCallFunctionOwnerEvidenceProvider(
            new UnwindFdeOwnerEvidenceProvider(baselineFile));
        Assert.True(baselineProvider.TryProveClosedFunctionEntry(
            baselineFile,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var baselineEvidence));
        Assert.NotNull(baselineEvidence);

        var rootedFile = BuildGoElf(
            source,
            original,
            original.ProgramHeaders.ToArray(),
            original.SectionHeaders.ToArray(),
            original.DynamicEntries.ToArray(),
            original.RelaRelocations.ToArray(),
            dynamicSymbols,
            rootedFunctionSymbols,
            original.DynamicMetadata);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(
            new UnwindFdeOwnerEvidenceProvider(rootedFile));

        Assert.False(provider.TryProveClosedFunctionEntry(
            rootedFile,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void LinkRegisterInventoryRejectsFallthroughIntoForbiddenEntryRange()
    {
        var original = CreateGenericFunctionOwnerElfWithWeakGotHook().File;
        var source = original.Bytes.ToArray();
        WriteUInt32(source, 0x200, 0xD503201F); // Root: NOP, then fall through to the forbidden entry.
        WriteUInt32(source, 0x204, 0xD61F0220); // BR X17 at the forbidden entry.
        WriteUInt32(source, 0x208, 0xD65F03C0); // RET
        var file = BuildGoElf(
            source,
            original,
            original.ProgramHeaders.ToArray(),
            original.SectionHeaders.ToArray(),
            original.DynamicEntries.ToArray(),
            original.RelaRelocations.ToArray(),
            original.DynamicSymbols.ToArray(),
            Array.Empty<ElfFunctionSymbol>());
        var selected = new ElfFunctionSymbol(
            "selected",
            ElfSymbolTableKind.Static,
            1,
            Binding: 0,
            Other: 0,
            SectionIndex: 3,
            Value: 0x1208,
            Size: sizeof(uint));
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocationIndex));
        var decoder = new AsmStoneAdapter();
        var instructionRows = new List<(ulong Address, Aarch64Instruction Instruction)>();
        foreach (var (address, word) in new[]
        {
            (0x1200UL, 0xD503201Fu),
            (0x1204UL, 0xD61F0220u),
            (0x1208UL, 0xD65F03C0u),
        })
        {
            var decoded = decoder.Decode(word, address);
            Assert.True(decoded.IsSuccess, decoded.Diagnostic);
            instructionRows.Add((address, decoded.Instruction!));
        }

        Assert.False(HostContextLinkRegisterRouteInventory.IsClosed(
            file,
            file.SectionHeaders.Select(static _ => string.Empty).ToArray(),
            selected,
            instructionRows,
            relocationIndex!,
            out _,
            entryRootForbiddenRanges: new[] { (Start: 0x1204UL, End: 0x1208UL) }));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void LinkRegisterInventoryRejectsExternalExitWithLinkRegisterInUndecodedExecutableGap()
    {
        var original = CreateGenericFunctionOwnerElfWithWeakGotHook().File;
        var gapFile = WithExecutableLoadGap(original, out var gapAddress);
        var source = gapFile.Bytes.ToArray();
        WriteUInt32(source, 0x200, EncodeAdr(30, 0x1200, gapAddress)); // Root: X30 points at PF_X bytes absent from the route inventory.
        WriteUInt32(source, 0x204, 0x14000003); // B to the external tail transfer at 0x1210.
        WriteUInt32(source, 0x208, EncodeAdr(30, 0x1208, 0x5000)); // Selected entry: safe external LR.
        WriteUInt32(source, 0x20C, 0xD65F03C0); // RET
        WriteUInt32(source, 0x210, 0xD61F0200); // BR X16: external tail exit.
        var root = new ElfFunctionSymbol("root", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1200, 8);
        var selected = new ElfFunctionSymbol("selected", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1208, 8);
        var file = BuildGoElf(
            source,
            gapFile,
            gapFile.ProgramHeaders.ToArray(),
            gapFile.SectionHeaders.ToArray(),
            gapFile.DynamicEntries.ToArray(),
            gapFile.RelaRelocations.ToArray(),
            gapFile.DynamicSymbols.ToArray(),
            new[] { root, selected },
            gapFile.DynamicMetadata);
        var decoder = new AsmStoneAdapter();
        var instructionRows = new List<(ulong Address, Aarch64Instruction Instruction)>();
        foreach (var address in new[] { 0x1200UL, 0x1204UL, 0x1208UL, 0x120CUL, 0x1210UL })
        {
            var decoded = decoder.Decode(
                BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(checked((int)(0x200 + address - 0x1200)), sizeof(uint))),
                address);
            Assert.True(decoded.IsSuccess, decoded.Diagnostic);
            instructionRows.Add((address, decoded.Instruction!));
        }

        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocationIndex));
        Assert.False(HostContextLinkRegisterRouteInventory.IsClosed(
            file,
            file.SectionHeaders.Select(static _ => string.Empty).ToArray(),
            selected,
            instructionRows,
            relocationIndex!,
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void LinkRegisterInventoryDoesNotMergeUndecodedExecutableAddressIntoSafeExit()
    {
        var original = CreateGenericFunctionOwnerElfWithWeakGotHook().File;
        var gapFile = WithExecutableLoadGap(original, out var gapAddress);
        var source = gapFile.Bytes.ToArray();
        WriteUInt32(source, 0x200, 0xB4000040); // CBZ X0, join at 0x1208.
        WriteUInt32(source, 0x204, EncodeAdr(30, 0x1204, gapAddress)); // One path gives X30 an undecoded PF_X address.
        WriteUInt32(source, 0x208, 0xD65F03C0); // The paths merge at the selected RET.
        var root = new ElfFunctionSymbol("root", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1200, 8);
        var selected = new ElfFunctionSymbol("selected", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1208, 4);
        var file = BuildGoElf(
            source,
            gapFile,
            gapFile.ProgramHeaders.ToArray(),
            gapFile.SectionHeaders.ToArray(),
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<DynamicSymbol>(),
            new[] { root, selected },
            gapFile.DynamicMetadata);
        var decoder = new AsmStoneAdapter();
        var instructionRows = new List<(ulong Address, Aarch64Instruction Instruction)>();
        foreach (var (address, word) in new[]
        {
            (0x1200UL, 0xB4000040u),
            (0x1204UL, EncodeAdr(30, 0x1204, gapAddress)),
            (0x1208UL, 0xD65F03C0u),
        })
        {
            var decoded = decoder.Decode(word, address);
            Assert.True(decoded.IsSuccess, decoded.Diagnostic);
            instructionRows.Add((address, decoded.Instruction!));
        }

        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocationIndex));
        Assert.False(HostContextLinkRegisterRouteInventory.IsClosed(
            file,
            file.SectionHeaders.Select(static _ => string.Empty).ToArray(),
            selected,
            instructionRows,
            relocationIndex!,
            out _));
    }

    [Theory]
    [InlineData(Aarch64InstructionEncodingFamily.Branch26, 0x2080UL)]
    [InlineData(Aarch64InstructionEncodingFamily.Branch26, 0x6000UL)]
    [InlineData(Aarch64InstructionEncodingFamily.ConditionalBranch19, 0x2080UL)]
    [InlineData(Aarch64InstructionEncodingFamily.ConditionalBranch19, 0x6000UL)]
    [InlineData(Aarch64InstructionEncodingFamily.Call26, 0x2080UL)]
    [InlineData(Aarch64InstructionEncodingFamily.Call26, 0x6000UL)]
    [Trait("Category", "Protect")]
    public void LinkRegisterInventoryRejectsDirectTransfersWithoutDecodedTargets(
        Aarch64InstructionEncodingFamily family,
        ulong target)
    {
        var original = CreateGoPclntabElf();
        var branch = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            family,
            0x1200,
            target));
        Assert.True(branch.IsSuccess, branch.Diagnostic);
        var decodedBranch = new AsmStoneAdapter().Decode(branch.Encoding, 0x1200);
        var decodedReturn = new AsmStoneAdapter().Decode(0xD65F03C0u, 0x1204);
        Assert.True(decodedBranch.IsSuccess, decodedBranch.Diagnostic);
        Assert.True(decodedReturn.IsSuccess, decodedReturn.Diagnostic);
        var selected = new ElfFunctionSymbol(
            "selected",
            ElfSymbolTableKind.Static,
            1,
            0,
            0,
            3,
            0x1210,
            sizeof(uint));
        var instructions = new[]
        {
            (0x1200UL, decodedBranch.Instruction!),
            (0x1204UL, decodedReturn.Instruction!),
        };

        Assert.False(TryCloseLinkRegisterInventory(original, selected, instructions, out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void LinkRegisterInventoryRejectsSelectedCallToUnmodeledTargetAfterSavedReturnRestore()
    {
        var original = CreateGoPclntabElf();
        var branch = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Call26,
            0x1204,
            0x2080));
        Assert.True(branch.IsSuccess, branch.Diagnostic);
        var decoder = new AsmStoneAdapter();
        var save = decoder.Decode(0xA9BF7BFDu, 0x1200); // STP X29, X30, [SP, #-16]!
        var call = decoder.Decode(branch.Encoding, 0x1204);
        var restore = decoder.Decode(0xA8C17BFDu, 0x1208); // LDP X29, X30, [SP], #16.
        var ret = decoder.Decode(0xD65F03C0u, 0x120C);
        Assert.True(save.IsSuccess, save.Diagnostic);
        Assert.True(call.IsSuccess, call.Diagnostic);
        Assert.True(restore.IsSuccess, restore.Diagnostic);
        Assert.True(ret.IsSuccess, ret.Diagnostic);
        Assert.Equal(Aarch64MemoryEffect.Read, restore.Instruction!.MemoryEffect);
        var selected = new ElfFunctionSymbol(
            "selected",
            ElfSymbolTableKind.Static,
            1,
            0,
            0,
            3,
            0x1200,
            4 * sizeof(uint));

        Assert.False(TryCloseLinkRegisterInventory(original, selected, new[]
        {
            (0x1200UL, save.Instruction!),
            (0x1204UL, call.Instruction!),
            (0x1208UL, restore.Instruction),
            (0x120CUL, ret.Instruction!),
        }, out _));
    }

    [Theory]
    [InlineData(false, Aarch64InstructionEncodingFamily.Branch26, "data")]
    [InlineData(false, Aarch64InstructionEncodingFamily.Branch26, "unmapped")]
    [InlineData(false, Aarch64InstructionEncodingFamily.ConditionalBranch19, "data")]
    [InlineData(false, Aarch64InstructionEncodingFamily.ConditionalBranch19, "unmapped")]
    [InlineData(false, Aarch64InstructionEncodingFamily.Call26, "data")]
    [InlineData(false, Aarch64InstructionEncodingFamily.Call26, "unmapped")]
    [InlineData(true, Aarch64InstructionEncodingFamily.Branch26, "data")]
    [InlineData(true, Aarch64InstructionEncodingFamily.Branch26, "unmapped")]
    [InlineData(true, Aarch64InstructionEncodingFamily.ConditionalBranch19, "data")]
    [InlineData(true, Aarch64InstructionEncodingFamily.ConditionalBranch19, "unmapped")]
    [InlineData(true, Aarch64InstructionEncodingFamily.Call26, "data")]
    [InlineData(true, Aarch64InstructionEncodingFamily.Call26, "unmapped")]
    [Trait("Category", "Protect")]
    public void FunctionOwnerProducerRejectsDirectTransfersOutsideDecodedExecutableCode(
        bool useGoInventory,
        Aarch64InstructionEncodingFamily family,
        string targetKind)
    {
        var original = CreateLargeGoPclntabElf(instructionCount: 16);
        var source = original.Bytes.ToArray();
        if (!useGoInventory)
        {
            source[0x80] = 0; // Force the Generic producer while preserving the ELF mappings.
        }

        var selected = Assert.Single(original.FunctionSymbols);
        var target = targetKind switch
        {
            "data" => Assert.Single(original.ProgramHeaders, header =>
                header.Type == ElfConstants.PtLoad
                && (header.Flags & ElfConstants.PfX) == 0
                && header.FileSize >= sizeof(uint)).VirtualAddress,
            "unmapped" => 0x6000UL,
            _ => throw new ArgumentOutOfRangeException(nameof(targetKind)),
        };
        if (targetKind == "data")
        {
            Assert.Contains(original.ProgramHeaders, header => header.Type == ElfConstants.PtLoad
                && (header.Flags & ElfConstants.PfX) == 0
                && target >= header.VirtualAddress
                && target - header.VirtualAddress < header.FileSize);
        }
        else
        {
            Assert.DoesNotContain(original.ProgramHeaders, header => header.Type == ElfConstants.PtLoad
                && target >= header.VirtualAddress
                && target - header.VirtualAddress < header.MemorySize);
        }

        var branch = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            family,
            0x1200,
            target));
        Assert.True(branch.IsSuccess, branch.Diagnostic);
        Assert.True(original.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(0x1200),
            sizeof(uint),
            out var sourceOffset));
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(checked((int)sourceOffset.Value)),
            branch.Encoding);
        var file = BuildGoElf(
            source,
            original,
            original.ProgramHeaders.ToArray(),
            original.SectionHeaders.ToArray(),
            original.DynamicEntries.ToArray(),
            original.RelaRelocations.ToArray(),
            original.DynamicSymbols.ToArray(),
            original.FunctionSymbols.ToArray());
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void LinkRegisterInventoryUsesPreUpdateAddressForPostIndexedLdr()
    {
        const ulong pointerSlot = 0x2D0;
        const ulong selectedStart = 0x1610;
        var parsed = ElfParser.Parse(ElfFixture.TlsLocalDynamicFunctionPie());
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var original = WithExactRelroRange(parsed.File!, pointerSlot, 2 * sizeof(ulong));
        var source = original.Bytes.ToArray();
        Assert.True(original.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(pointerSlot),
            2 * sizeof(ulong),
            out var slotOffset));
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)slotOffset.Value)),
            0x6000);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)slotOffset.Value + sizeof(ulong))),
            selectedStart + 1);
        var file = new ElfFile(
            source,
            original.Header,
            original.ProgramHeaders,
            original.SectionHeaders,
            original.LoadMap,
            original.Notes,
            original.DynamicMetadata,
            original.SymbolVersions,
            original.DynamicEntries,
            original.RelaRelocations,
            original.SectionRelocations,
            original.RelrWords,
            original.AndroidPackedRelocations,
            original.DynamicSymbols,
            original.FunctionSymbols,
            original.TlsMetadata);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocationIndex));
        Assert.True(HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer(
            file,
            relocationIndex!,
            pointerSlot,
            out var baseTarget));
        Assert.Equal(0x6000UL, baseTarget);
        Assert.True(HostContextLinkRegisterRouteInventory.TryReadRelocatedPointer(
            file,
            relocationIndex!,
            pointerSlot + sizeof(ulong),
            out var postUpdateTarget));
        Assert.Equal(selectedStart + 1, postUpdateTarget);
        var adr = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            0x1600,
            pointerSlot,
            DestinationRegister: 8));
        Assert.True(adr.IsSuccess, adr.Diagnostic);
        var decoder = new AsmStoneAdapter();
        var adrInstruction = decoder.Decode(adr.Encoding, 0x1600);
        var postIndexedLoad = decoder.Decode(0xF8408509u, 0x1604); // LDR X9, [X8], #8.
        var moveToLinkRegister = decoder.Decode(0x9100013Eu, 0x1608); // ADD X30, X9, #0.
        var ret = decoder.Decode(0xD65F03C0u, 0x160C);
        Assert.True(adrInstruction.IsSuccess, adrInstruction.Diagnostic);
        Assert.True(postIndexedLoad.IsSuccess, postIndexedLoad.Diagnostic);
        Assert.True(moveToLinkRegister.IsSuccess, moveToLinkRegister.Diagnostic);
        Assert.True(ret.IsSuccess, ret.Diagnostic);
        var memory = Assert.Single(postIndexedLoad.Instruction!.Operands,
            operand => operand.Kind == Aarch64OperandKind.Memory && !operand.IsImplicit).Memory;
        Assert.Equal("PostIndexed", memory!.AddressingMode);
        Assert.True(memory.WritesBack);
        var selected = new ElfFunctionSymbol(
            "selected",
            ElfSymbolTableKind.Static,
            1,
            0,
            0,
            3,
            selectedStart,
            sizeof(uint));

        var closed = TryCloseLinkRegisterInventory(file, selected, new[]
        {
            (0x1600UL, adrInstruction.Instruction!),
            (0x1604UL, postIndexedLoad.Instruction),
            (0x1608UL, moveToLinkRegister.Instruction!),
            (0x160CUL, ret.Instruction!),
        }, out var failureReason);
        Assert.True(closed, failureReason);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void LinkRegisterInventoryDropsAddressFactsAfterWRegisterAdd()
    {
        var original = CreateGoPclntabElf();
        const ulong externalAddress = 0x6000;
        var adr = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            0x1200,
            externalAddress,
            DestinationRegister: 8));
        Assert.True(adr.IsSuccess, adr.Diagnostic);
        var decoder = new AsmStoneAdapter();
        var adrInstruction = decoder.Decode(adr.Encoding, 0x1200);
        var narrowWrite = decoder.Decode(0x11000108u, 0x1204); // ADD W8, W8, #0.
        var moveToLinkRegister = decoder.Decode(0x9100011Eu, 0x1208); // ADD X30, X8, #0.
        var ret = decoder.Decode(0xD65F03C0u, 0x120C);
        Assert.True(adrInstruction.IsSuccess, adrInstruction.Diagnostic);
        Assert.True(narrowWrite.IsSuccess, narrowWrite.Diagnostic);
        Assert.True(moveToLinkRegister.IsSuccess, moveToLinkRegister.Diagnostic);
        Assert.True(ret.IsSuccess, ret.Diagnostic);
        Assert.Equal("ADD", narrowWrite.Instruction!.Mnemonic, ignoreCase: true);
        var selected = new ElfFunctionSymbol(
            "selected",
            ElfSymbolTableKind.Static,
            1,
            0,
            0,
            3,
            0x1210,
            sizeof(uint));

        Assert.False(TryCloseLinkRegisterInventory(original, selected, new[]
        {
            (0x1200UL, adrInstruction.Instruction!),
            (0x1204UL, narrowWrite.Instruction),
            (0x1208UL, moveToLinkRegister.Instruction!),
            (0x120CUL, ret.Instruction!),
        }, out _));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Trait("Category", "Protect")]
    public void LinkRegisterInventoryAppliesAddAndSubtractImmediateWhenSpIsBasedOnTrackedRegister(
        bool subtract)
    {
        var (original, _) = CreateLargeGenericFunctionOwnerElf(textSize: 0x200);
        var source = original.Bytes.ToArray();
        const ulong selectedStart = 0x1300;
        var adr = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            0x120C,
            selectedStart + sizeof(uint),
            DestinationRegister: 0));
        Assert.True(adr.IsSuccess, adr.Diagnostic);

        var selected = new ElfFunctionSymbol(
            "selected",
            ElfSymbolTableKind.Dynamic,
            1,
            1,
            0,
            3,
            selectedStart,
            2 * sizeof(uint));
        var words = new (ulong Address, uint Word)[]
        {
            (0x1200, 0xD10083FF), // SUB SP, SP, #32
            (0x1204, 0x910003F3), // ADD X19, SP, #0
            (0x1208, 0xA9007BFD), // STP X29, X30, [SP]
            (0x120C, adr.Encoding), // ADR X0, selected+4
            (0x1210, subtract ? 0xF90003E0u : 0xF9000BE0u), // STR X0, [SP] or [SP, #16]
            (0x1214, subtract ? 0xD100227Fu : 0x9100227Fu), // SUB or ADD SP, X19, #8
            (0x1218, 0xF94007FE), // LDR X30, [SP, #8]
            (0x121C, 0xD65F03C0), // RET X30
            (selectedStart, 0xD503201F), // NOP
            (selectedStart + sizeof(uint), 0xD65F03C0), // RET X30
        };
        foreach (var (address, word) in words)
        {
            Assert.True(original.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(address),
                sizeof(uint),
                out var offset));
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(checked((int)offset.Value)),
                word);
        }

        var file = BuildGoElf(
            source,
            original,
            original.ProgramHeaders.ToArray(),
            original.SectionHeaders.ToArray(),
            original.DynamicEntries.ToArray(),
            original.RelaRelocations.ToArray(),
            original.DynamicSymbols.ToArray(),
            new[] { selected });
        var decoder = new AsmStoneAdapter();
        var instructions = words.Select(row =>
        {
            var decoded = decoder.Decode(row.Word, row.Address);
            Assert.True(decoded.IsSuccess, decoded.Diagnostic);
            return (row.Address, decoded.Instruction!);
        }).ToArray();

        Assert.False(TryCloseLinkRegisterInventory(file, selected, instructions, out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void LinkRegisterInventoryRejectsReturnIntoWeakGotMidSequence()
    {
        var original = CreateGenericFunctionOwnerElfWithWeakGotHook().File;
        var source = original.Bytes.ToArray();
        WriteUInt32(source, 0x200, EncodeAdr(30, 0x1200, 0x1220)); // X30 points at the hook's BR X16.
        WriteUInt32(source, 0x204, 0xD65F03C0); // RET into the unguarded middle of the hook.
        var file = BuildGoElf(
            source,
            original,
            original.ProgramHeaders.ToArray(),
            original.SectionHeaders.ToArray(),
            original.DynamicEntries.ToArray(),
            original.RelaRelocations.ToArray(),
            original.DynamicSymbols.ToArray(),
            original.FunctionSymbols.ToArray(),
            original.DynamicMetadata);
        var decoder = new AsmStoneAdapter();
        var instructionRows = new List<(ulong Address, Aarch64Instruction Instruction)>();
        for (var address = 0x1200UL; address <= 0x1224; address += sizeof(uint))
        {
            Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(address), sizeof(uint), out var offset));
            var word = BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(checked((int)offset.Value), sizeof(uint)));
            var decoded = decoder.Decode(word, address);
            Assert.True(decoded.IsSuccess, decoded.Diagnostic);
            instructionRows.Add((address, decoded.Instruction!));
        }

        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocationIndex));
        Assert.False(HostContextLinkRegisterRouteInventory.IsClosed(
            file,
            file.SectionHeaders.Select(static _ => string.Empty).ToArray(),
            file.FunctionSymbols.Single(symbol => symbol.Name == "selected"),
            instructionRows,
            relocationIndex!,
            out _,
            noInteriorEntryRanges: new[] { (Start: 0x1210UL, End: 0x1224UL) }));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryAcceptsExactGuardedReadOnlyX27Table()
    {
        var (file, selected) = CreateGoX27DispatchTableElf();
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        var proved = provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence);
        if (!proved)
        {
            ((IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider).TryGetClosedEntryFailure(
                file,
                selected,
                selected.Value,
                checked(selected.Value + selected.Size),
                out var failure);
            Assert.Fail(failure?.Disposition ?? "No source-bound closed-entry failure was retained.");
        }

        Assert.True(proved);
        Assert.NotNull(evidence);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)), evidence!.SourceSha256);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryRejectsExecutableLoadTailAndRootGap()
    {
        var file = CreateLargeGoPclntabElf(instructionCount: 65_552, includeCanonicalPlt: true);
        var selected = Assert.Single(file.FunctionSymbols);
        var baselineProvider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));
        Assert.True(baselineProvider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var baselineEvidence));
        Assert.NotNull(baselineEvidence);

        var text = file.SectionHeaders[3];
        var executableIndex = Assert.Single(file.ProgramHeaders.Select((header, index) => (header, index)), row =>
            row.header.Type == ElfConstants.PtLoad
            && (row.header.Flags & ElfConstants.PfX) != 0
            && row.header.VirtualAddress <= text.Address
            && text.Address - row.header.VirtualAddress <= row.header.FileSize
            && text.Size <= row.header.FileSize - (text.Address - row.header.VirtualAddress)).index;
        var headers = file.ProgramHeaders.ToArray();
        var executable = headers[executableIndex];
        headers[executableIndex] = executable with { MemorySize = executable.FileSize + 8 };
        var tailFile = new ElfFile(
            file.Bytes,
            file.Header,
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
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(tailFile));

        Assert.False(provider.TryProveClosedFunctionEntry(
            tailFile,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var tailEvidence));
        Assert.Null(tailEvidence);

        var rootInTail = new ElfFunctionSymbol(
            "root-in-executable-tail",
            ElfSymbolTableKind.Static,
            2,
            Binding: 0,
            Other: 0,
            SectionIndex: selected.SectionIndex,
            Value: checked(text.Address + text.Size + sizeof(uint)),
            Size: sizeof(uint));
        var symbolsWithTailRoot = tailFile.FunctionSymbols.Append(rootInTail).ToArray();
        var rootFile = new ElfFile(
            tailFile.Bytes,
            tailFile.Header,
            tailFile.ProgramHeaders,
            tailFile.SectionHeaders,
            tailFile.LoadMap,
            tailFile.Notes,
            tailFile.DynamicMetadata,
            tailFile.SymbolVersions,
            tailFile.DynamicEntries,
            tailFile.RelaRelocations,
            tailFile.SectionRelocations,
            tailFile.RelrWords,
            tailFile.AndroidPackedRelocations,
            tailFile.DynamicSymbols,
            symbolsWithTailRoot,
            tailFile.TlsMetadata);
        var rootProvider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(rootFile));

        Assert.False(rootProvider.TryProveClosedFunctionEntry(
            rootFile,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var rootEvidence));
        Assert.Null(rootEvidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoJumpTableCannotTargetExecutableLoadGap()
    {
        var (baseFile, selected) = CreateGoX27DispatchTableElf();
        var file = WithExecutableLoadGap(baseFile, out var gapAddress);
        var source = file.Bytes.ToArray();
        for (var index = 0; index < 13; index++)
        {
            WriteUInt64(source, 0x300 + (index * sizeof(ulong)), gapAddress);
        }

        file = BuildGoElf(
            source,
            file,
            file.ProgramHeaders.ToArray(),
            file.SectionHeaders.ToArray(),
            file.DynamicEntries.ToArray(),
            file.RelaRelocations.ToArray(),
            file.DynamicSymbols.ToArray(),
            file.FunctionSymbols.ToArray());
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Theory]
    [InlineData("branch")]
    [InlineData("entry")]
    [InlineData("symbol")]
    [Trait("Category", "Protect")]
    public void GoImageWideRootsAndDirectTransfersCannotEnterExecutableLoadGap(string route)
    {
        var original = CreateGoPclntabElf();
        var source = original.Bytes.ToArray();
        WriteUInt32(source, 0x200, 0xD503201F); // fn0: NOP
        WriteUInt32(source, 0x204, 0xD65F03C0); // fn0: RET
        WriteUInt32(source, 0x208, 0xD503201F); // selected fn1: NOP
        WriteUInt32(source, 0x20C, 0xD65F03C0); // selected fn1: RET
        var populated = BuildGoElf(
            source,
            original,
            original.ProgramHeaders.ToArray(),
            original.SectionHeaders.ToArray(),
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<DynamicSymbol>(),
            Array.Empty<ElfFunctionSymbol>());
        var file = WithExecutableLoadGap(populated, out var gapAddress);
        source = file.Bytes.ToArray();
        var header = file.Header;
        var symbols = Array.Empty<ElfFunctionSymbol>();
        if (route == "branch")
        {
            var displacement = checked((int)((gapAddress - 0x1200) / sizeof(uint)));
            WriteUInt32(source, 0x200, 0x14000000u | checked((uint)displacement));
        }
        else if (route == "entry")
        {
            header = header with { Entry = gapAddress };
        }
        else
        {
            symbols = new[]
            {
                new ElfFunctionSymbol("gap-root", ElfSymbolTableKind.Static, 1, 0, 0, 3, gapAddress, sizeof(uint)),
            };
        }

        var selected = new ElfFunctionSymbol("fn1", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1208, 8);
        file = new ElfFile(
            source,
            header,
            file.ProgramHeaders,
            file.SectionHeaders,
            LoadMap.Create(file.ProgramHeaders),
            file.Notes,
            file.DynamicMetadata,
            file.SymbolVersions,
            file.DynamicEntries,
            file.RelaRelocations,
            file.SectionRelocations,
            file.RelrWords,
            file.AndroidPackedRelocations,
            file.DynamicSymbols,
            symbols.Append(selected).ToArray(),
            file.TlsMetadata);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RawPointerInUnsectionedExecutableLoadGapInvalidatesGoInventory()
    {
        var original = CreateGoPclntabElf();
        var source = original.Bytes.ToArray();
        WriteUInt32(source, 0x200, 0xD503201F);
        WriteUInt32(source, 0x204, 0xD65F03C0);
        WriteUInt32(source, 0x208, 0xD503201F);
        WriteUInt32(source, 0x20C, 0xD65F03C0);
        var populated = BuildGoElf(
            source,
            original,
            original.ProgramHeaders.ToArray(),
            original.SectionHeaders.ToArray(),
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<DynamicSymbol>(),
            Array.Empty<ElfFunctionSymbol>());
        var gapFile = WithExecutableLoadGap(populated, out _, pointerValue: 0x120C);
        var selected = new ElfFunctionSymbol("fn1", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1208, 8);
        var file = BuildGoElf(
            gapFile.Bytes.ToArray(),
            gapFile,
            gapFile.ProgramHeaders.ToArray(),
            gapFile.SectionHeaders.ToArray(),
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<DynamicSymbol>(),
            new[] { selected });
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryAcceptsExactGuardedReadOnlyTenEntryX27Table()
    {
        var (file, selected) = CreateGoX27DispatchTableElf(tenEntryVariant: true);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.True(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.NotNull(evidence);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)), evidence!.SourceSha256);
    }

    [Theory]
    [InlineData("flag-preserving-cmp-guard")]
    [InlineData("constant-index")]
    [InlineData("chained-cfg-dominating-bhi")]
    [InlineData("nonnegative-loop-signed-ge")]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryAcceptsGeneralGuardedReadOnlyX27DispatchForms(string variant)
    {
        var (file, selected) = CreateGoGeneralX27DispatchElf(variant);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.True(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.NotNull(evidence);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)), evidence!.SourceSha256);
    }

    [Theory]
    [InlineData("flag-preserving-cmp-guard", "unguarded-x27")]
    [InlineData("flag-preserving-cmp-guard", "32bit-cmp-with-64bit-load")]
    [InlineData("flag-preserving-cmp-guard", "clobbered-index-between-bhi-and-adrp")]
    [InlineData("flag-preserving-cmp-guard", "movz-lsl48-overflow")]
    [InlineData("flag-preserving-cmp-guard", "x30-guard-midsequence")]
    [InlineData("flag-preserving-cmp-guard", "plt-stub-target")]
    [InlineData("flag-preserving-cmp-guard", "fde-guard-ingress")]
    [InlineData("flag-preserving-cmp-guard", "dynsym-guard-ingress")]
    [InlineData("flag-preserving-cmp-guard", "writable-table")]
    [InlineData("flag-preserving-cmp-guard", "relocated-table")]
    [InlineData("flag-preserving-cmp-guard", "interior-target")]
    [InlineData("flag-preserving-cmp-guard", "branch-into-guarded-sequence")]
    [InlineData("flag-preserving-cmp-guard", "signed-ge-without-nonnegative-proof")]
    [InlineData("constant-index", "constant-index-shifted-movz")]
    [InlineData("call-clobbered-x19", "none")]
    [InlineData("call-clobbered-x30", "none")]
    [InlineData("intra-function-call-target-clobbers-index", "none")]
    [InlineData("cfg-table-with-sibling-constant-route", "none")]
    [InlineData("sp-subtraction", "none")]
    [InlineData("overlapping-wide-store", "none")]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryRejectsUnsafeIndexedX27DispatchVariants(
        string variant,
        string mutation)
    {
        var (file, selected) = CreateGoGeneralX27DispatchElf(variant, mutation);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
        if (mutation is "plt-stub-target" or "fde-guard-ingress" or "dynsym-guard-ingress")
        {
            Assert.True(((IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider)
                .TryGetClosedEntryFailure(
                    file,
                    selected,
                    selected.Value,
                    checked(selected.Value + selected.Size),
                    out var failure));
            if (mutation == "plt-stub-target")
            {
                Assert.Contains("go-unbounded-computed-transfer", failure!.Disposition, StringComparison.Ordinal);
            }
            else
            {
                Assert.Equal("go-protected-range-ingress", failure!.Disposition);
            }
        }

        if (variant == "cfg-table-with-sibling-constant-route")
        {
            Assert.True(((IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider)
                .TryGetClosedEntryFailure(
                    file,
                    selected,
                    selected.Value,
                    checked(selected.Value + selected.Size),
                    out var failure));
            Assert.Contains("cfg-index-out-of-range:122C:x2", failure!.Disposition, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Theory]
    [InlineData("valid")]
    [InlineData("wrong-owner")]
    [InlineData("interior-target")]
    [InlineData("branch-between-adrp-and-add")]
    [Trait("Category", "Protect")]
    public void GoReflectcallFixedX27TransferRemainsUnbounded(string scenario)
    {
        var (file, selected) = CreateGoReflectcallX27DispatchElf(scenario);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        var proved = provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence);

        Assert.False(proved);
        Assert.Null(evidence);
    }

    [Theory]
    [InlineData("valid")]
    [InlineData("returning-rt0")]
    [InlineData("missing-brk")]
    [InlineData("wrong-owner")]
    [InlineData("branch-into-epilogue")]
    [Trait("Category", "Protect")]
    public void GoDebugCallV2ResumeTransferRemainsUnbounded(string scenario)
    {
        var (file, selected) = CreateGoDebugCallV2ResumeElf(scenario);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        var proved = provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence);

        Assert.False(proved);
        Assert.Null(evidence);
    }

    [Theory]
    [InlineData("valid-split-and-literal-multi-zero")]
    [InlineData("unreferenced-tail-word")]
    [InlineData("selected-interior-offset-word")]
    [InlineData("branch-into-literal-pool")]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryValidatesLiteralPoolTailsAfterSelfLoop(string scenario)
    {
        var (file, selected) = CreateGoLiteralPoolTailElf(scenario);
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        var proved = provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence);

        Assert.Equal(scenario == "valid-split-and-literal-multi-zero", proved);
        if (scenario == "valid-split-and-literal-multi-zero")
        {
            Assert.NotNull(evidence);
        }
        else
        {
            Assert.Null(evidence);
        }
    }

    [Theory]
    [InlineData("valid-eh-frame-cgo-blr")]
    [InlineData("unowned-outside-blr")]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryRejectsExternalBlrWithoutDestinationProof(string scenario)
    {
        var (file, selected) = CreateGoWithEhFrameCgoBlrElf(includeEhFrameFde: scenario == "valid-eh-frame-cgo-blr");
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        var proved = provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence);

        Assert.False(proved);
        Assert.Null(evidence);
        Assert.True(((IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider).TryGetClosedEntryFailure(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var failure));
        Assert.Contains("go-unbounded-computed-transfer", failure!.Disposition, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoFunctionOwnerClosedEntryInventoryChecksSiblingX30ReturnsImageWide()
    {
        var original = CreateGoPclntabElf();
        var selected = new ElfFunctionSymbol(
            "fn1",
            ElfSymbolTableKind.Static,
            1,
            Binding: 0,
            Other: 0,
            SectionIndex: 3,
            Value: 0x1208,
            Size: 8);

        var benignSource = CreateSiblingReturnSource(original, linkRegisterWord: 0xD503201F);
        var benignFile = BuildGoElf(
            benignSource,
            original,
            original.ProgramHeaders.ToArray(),
            original.SectionHeaders.ToArray(),
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<DynamicSymbol>(),
            new[] { selected });
        var benignProvider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(benignFile));
        Assert.True(benignProvider.TryProveClosedFunctionEntry(
            benignFile,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var benignEvidence));
        Assert.NotNull(benignEvidence);

        var file = BuildGoElf(
            CreateSiblingReturnSource(original, linkRegisterWord: 0x1000007E),
            original,
            original.ProgramHeaders.ToArray(),
            original.SectionHeaders.ToArray(),
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<DynamicSymbol>(),
            new[] { selected });
        var provider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));

        Assert.False(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var evidence));
        Assert.Null(evidence);
        Assert.True(((IAarch64IndirectCallFunctionOwnerEvidenceProvider)provider).TryGetClosedEntryFailure(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out var failure));
        Assert.Contains("link-register", failure!.Disposition, StringComparison.Ordinal);
    }

    private static byte[] CreateSiblingReturnSource(ElfFile original, uint linkRegisterWord)
    {
        var source = original.Bytes.ToArray();
        WriteUInt32(source, 0x200, linkRegisterWord); // ADR X30, selected+4, or NOP for the control.
        WriteUInt32(source, 0x204, 0xD65F03C0); // sibling RET
        WriteUInt32(source, 0x208, 0xD503201F); // selected: NOP
        WriteUInt32(source, 0x20C, 0xD65F03C0); // selected: RET
        return source;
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

    private static ElfFile WithExactRelroRange(ElfFile file, ulong address, ulong size)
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
        return BuildGoElf(
            file.Bytes.ToArray(),
            file,
            headers,
            file.SectionHeaders.ToArray(),
            file.DynamicEntries.ToArray(),
            file.RelaRelocations.ToArray(),
            file.DynamicSymbols.ToArray(),
            file.FunctionSymbols.ToArray());
    }

    private static ElfFile WithAdditionalDisjointRelroHeader(ElfFile file)
    {
        var headers = file.ProgramHeaders
            .Append(new ProgramHeader(
                ElfConstants.PtGnuRelro,
                ElfConstants.PfR,
                0,
                0x7000,
                0x7000,
                sizeof(ulong),
                sizeof(ulong),
                sizeof(ulong)))
            .ToArray();
        return new ElfFile(
            file.Bytes,
            file.Header with { ProgramHeaderCount = checked((ushort)headers.Length) },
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
    }

    private static bool TryCloseLinkRegisterInventory(
        ElfFile file,
        ElfFunctionSymbol selected,
        IReadOnlyList<(ulong Address, Aarch64Instruction Instruction)> instructions,
        out string? failureReason)
    {
        if (!BoundedRelocationOffsetIndex.TryCreate(
                file.RelaRelocations,
                file.SectionRelocations,
                out var relocationIndex)
            || relocationIndex is null)
        {
            failureReason = "relocation-index";
            return false;
        }

        return HostContextLinkRegisterRouteInventory.IsClosed(
            file,
            file.SectionHeaders.Select(static _ => string.Empty).ToArray(),
            selected,
            instructions,
            relocationIndex,
            out failureReason);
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

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateLargeGenericFunctionOwnerElf(uint textSize)
    {
        var original = CreateGoPclntabElf();
        var source = new byte[checked(0x200 + (int)textSize)];
        original.Bytes.Span.CopyTo(source);
        source[0x80] = 0;
        for (var offset = 0; offset < textSize; offset += sizeof(uint))
        {
            WriteUInt32(source, 0x200 + offset, 0xD503201F);
        }

        WriteUInt32(source, 0x200, 0x14000002); // _start: B selected exact entry.
        WriteUInt32(source, 0x204, 0x14000001); // prelude: B selected exact entry.
        WriteUInt32(source, 0x200 + checked((int)textSize) - sizeof(uint), 0xD65F03C0); // RET X30.

        var programHeaders = original.ProgramHeaders
            .Select(header => header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0
                ? header with { FileSize = textSize, MemorySize = textSize }
                : header)
            .ToArray();
        var pclnAddress = checked(AlignPage(0x1200UL + textSize) + 0x1000UL);
        programHeaders[0] = programHeaders[0] with
        {
            VirtualAddress = pclnAddress,
            PhysicalAddress = pclnAddress,
        };
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with { Address = pclnAddress };
        sections[3] = sections[3] with { Size = textSize };
        var prelude = new ElfFunctionSymbol("prelude", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1204, 4);
        var selected = new ElfFunctionSymbol("selected", ElfSymbolTableKind.Dynamic, 1, 1, 0, 3, 0x1208, 8);
        return (BuildGoElf(
            source,
            original,
            programHeaders,
            sections,
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<DynamicSymbol>(),
            new[] { prelude, selected }), selected);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGenericFunctionOwnerElfWithExecutablePreamble()
    {
        var original = CreateGoPclntabElf();
        const uint textSize = 16;
        const int textOffset = 0x1200;
        var source = new byte[textOffset + textSize];
        original.Bytes.Span.CopyTo(source);
        source[0x80] = 0;
        for (var offset = 0; offset < textSize; offset += sizeof(uint))
        {
            WriteUInt32(source, textOffset + offset, 0xD503201F);
        }

        WriteUInt32(source, textOffset, 0x14000002);
        WriteUInt32(source, textOffset + sizeof(uint), 0x14000001);
        WriteUInt32(source, textOffset + checked((int)textSize) - sizeof(uint), 0xD65F03C0);

        var executableLoad = new ProgramHeader(
            ElfConstants.PtLoad,
            ElfConstants.PfR | ElfConstants.PfX,
            0,
            0,
            0,
            (ulong)source.Length,
            (ulong)source.Length,
            0x1000);
        var sections = original.SectionHeaders.ToArray();
        sections[3] = sections[3] with
        {
            Address = textOffset,
            Offset = textOffset,
            Size = textSize,
        };
        var selected = new ElfFunctionSymbol("selected", ElfSymbolTableKind.Dynamic, 1, 1, 0, 3, 0x1208, 8);
        var prelude = new ElfFunctionSymbol("prelude", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1204, 4);
        return (BuildGoElf(
            source,
            original,
            new[] { executableLoad },
            sections,
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<DynamicSymbol>(),
            new[] { prelude, selected }), selected);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGenericFunctionOwnerElfWithFdeBackedIndirectCall(
        bool includeIndirectCall)
    {
        var original = CreateGoPclntabElf();
        const uint textSize = 24;
        const int ehOffset = 0x300;
        const ulong ehAddress = 0x2300;
        var source = new byte[ehOffset + 68];
        original.Bytes.Span.CopyTo(source);
        source[0x80] = 0; // Force the generic producer path.
        WriteUInt32(source, 0x200, 0x14000002); // _start: B selected exact entry.
        WriteUInt32(source, 0x204, 0xD65F03C0); // RET
        WriteUInt32(source, 0x208, 0xD503201F); // selected: NOP
        WriteUInt32(source, 0x20C, 0xD65F03C0); // RET
        WriteUInt32(source, 0x210, includeIndirectCall ? 0xD63F0020u : 0xD503201Fu); // unrelated caller: BLR X1 or NOP
        WriteUInt32(source, 0x214, 0xD65F03C0); // RET

        WriteUInt32(source, ehOffset, 16);
        WriteUInt32(source, ehOffset + 4, 0);
        source[ehOffset + 8] = 1;
        source[ehOffset + 9] = (byte)'z';
        source[ehOffset + 10] = (byte)'R';
        source[ehOffset + 11] = 0;
        source[ehOffset + 12] = 1;
        source[ehOffset + 13] = 0x78;
        source[ehOffset + 14] = 0x1E;
        source[ehOffset + 15] = 1;
        source[ehOffset + 16] = 0x1B;
        source[ehOffset + 17] = 0x0C;
        source[ehOffset + 18] = 0x1F;
        source[ehOffset + 19] = 0;
        WriteUInt32(source, ehOffset + 20, 16);
        WriteUInt32(source, ehOffset + 24, 24);
        WriteUInt32(source, ehOffset + 28, unchecked((uint)(int)(0x1208 - (ehAddress + 28))));
        WriteUInt32(source, ehOffset + 32, 8);
        WriteUInt32(source, ehOffset + 36, 0);
        WriteUInt32(source, ehOffset + 40, 16);
        WriteUInt32(source, ehOffset + 44, 44);
        WriteUInt32(source, ehOffset + 48, unchecked((uint)(int)(0x1210 - (ehAddress + 48))));
        WriteUInt32(source, ehOffset + 52, 8);
        WriteUInt32(source, ehOffset + 56, 0);
        WriteUInt32(source, ehOffset + 60, 0);
        WriteUInt32(source, ehOffset + 64, 0);

        var sectionNames = Encoding.ASCII.GetBytes("\0.gopclntab\0.text\0.eh_frame\0");
        sectionNames.CopyTo(source.AsSpan(0x40));
        var headers = original.ProgramHeaders
            .Select(header => header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0
                ? header with { FileSize = textSize, MemorySize = textSize }
                : header)
            .Append(new ProgramHeader(
                ElfConstants.PtLoad,
                ElfConstants.PfR,
                ehOffset,
                ehAddress,
                0,
                68,
                68,
                8))
            .ToArray();
        var sections = original.SectionHeaders
            .Select((section, index) => index == 1
                ? section with { Size = (ulong)sectionNames.Length }
                : index == 3
                    ? section with { Size = textSize }
                    : section)
            .Append(new SectionHeader(18, ElfConstants.ShtProgbits, ElfConstants.ShfAlloc, ehAddress, ehOffset, 68, 0, 0, 8, 0))
            .ToArray();
        var selected = new ElfFunctionSymbol("selected", ElfSymbolTableKind.Dynamic, 1, 1, 0, 3, 0x1208, 8);
        var prelude = new ElfFunctionSymbol("prelude", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1204, 4);
        return (BuildGoElf(
            source,
            original,
            headers.ToArray(),
            sections,
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<DynamicSymbol>(),
            new[] { prelude, selected }), selected);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGenericFunctionOwnerElfWithWeakGotHook(
        bool includeOverlappingWriter = false,
        bool includeRelro = true,
        bool includeInterpreter = true,
        bool exactRelro = true,
        string mutation = "none")
    {
        var original = CreateGoPclntabElf();
        const uint textSize = 40;
        const int relocationOffset = 0x310;
        const int dynamicOffset = 0x350;
        const int interpreterOffset = 0x390;
        const int interpreterSize = 8;
        var relocationCount = includeOverlappingWriter ? 2 : 1;
        var relocationSize = checked((ulong)relocationCount * ElfConstants.RelaEntrySize64);
        var source = new byte[interpreterOffset + interpreterSize];
        original.Bytes.Span.CopyTo(source);
        Encoding.ASCII.GetBytes("/lib/ld\0").CopyTo(source, interpreterOffset);
        source[0x80] = 0; // Force the generic producer path.
        WriteUInt32(source, 0x200, 0x14000002); // _start: B selected exact entry.
        WriteUInt32(source, 0x204, mutation == "branch-to-weak-got-interior"
            ? 0x14000007u // prelude: B directly to the weak-hook BR X16.
            : 0x14000001u); // prelude: B selected exact entry.
        WriteUInt32(source, 0x208, 0xD503201F); // selected: NOP
        WriteUInt32(source, 0x20C, 0xD65F03C0); // RET
        WriteUInt32(source, 0x210, mutation == "sp-xzr-alias"
            ? (EncodeAdrpX16(2) & ~31u) | 31u // ADRP XZR, page(0x3000)
            : 0xD0000001); // ADRP X1, page(0x3000)
        WriteUInt32(source, 0x214, mutation == "sp-xzr-alias"
            ? 0xF94003E1 // LDR X1, [SP]
            : 0xF9400021); // LDR X1, [X1]
        WriteUInt32(source, 0x218, 0xB4000061); // CBZ X1, 0x1224 (null fallback)
        WriteUInt32(source, 0x21C, 0xAA0103F0); // MOV X16, X1
        WriteUInt32(source, 0x220, mutation == "authenticated-branch"
            ? 0xD71F0A11 // BRAA X16, X17
            : 0xD61F0200); // BR X16
        WriteUInt32(source, 0x224, 0xD65F03C0); // RET on null hook
        WriteUInt64(source, relocationOffset, 0x3000);
        WriteUInt64(source, relocationOffset + 8, (1UL << 32) | ElfConstants.RArm64GlobDat);
        WriteUInt64(source, relocationOffset + 16, 0);
        if (includeOverlappingWriter)
        {
            WriteUInt64(source, relocationOffset + 24, 0x3004);
            WriteUInt64(source, relocationOffset + 32, ElfConstants.RArm64Relative);
            WriteUInt64(source, relocationOffset + 40, 0x1234);
        }
        WriteUInt64(source, dynamicOffset, ElfConstants.DtRela);
        WriteUInt64(source, dynamicOffset + 8, 0x3010);
        WriteUInt64(source, dynamicOffset + 16, ElfConstants.DtRelaSz);
        WriteUInt64(source, dynamicOffset + 24, relocationSize);
        WriteUInt64(source, dynamicOffset + 32, ElfConstants.DtRelaEnt);
        WriteUInt64(source, dynamicOffset + 40, ElfConstants.RelaEntrySize64);
        WriteUInt64(source, dynamicOffset + 48, ElfConstants.DtNull);
        WriteUInt64(source, dynamicOffset + 56, 0);

        var headers = original.ProgramHeaders
            .Select(header => header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0
                ? header with { FileSize = textSize, MemorySize = textSize }
                : header)
            .Append(new ProgramHeader(
                ElfConstants.PtLoad,
                ElfConstants.PfR | ElfConstants.PfW,
                0x300,
                0x3000,
                0,
                includeOverlappingWriter ? 16UL : 8UL,
                includeOverlappingWriter ? 16UL : 8UL,
                1))
            .Append(new ProgramHeader(ElfConstants.PtLoad, ElfConstants.PfR, relocationOffset, 0x3010, 0, relocationSize, relocationSize, 1))
            .Append(new ProgramHeader(ElfConstants.PtDynamic, ElfConstants.PfR, dynamicOffset, 0x3050, 0, 64, 64, 8))
            .ToList();
        if (includeInterpreter)
        {
            headers.Add(new ProgramHeader(
                ElfConstants.PtInterp,
                ElfConstants.PfR,
                interpreterOffset,
                interpreterOffset,
                0,
                interpreterSize,
                interpreterSize,
                1));
        }

        if (includeRelro)
        {
            headers.Add(new ProgramHeader(
                ElfConstants.PtGnuRelro,
                ElfConstants.PfR,
                0x300,
                0x3000,
                0,
                exactRelro ? 8UL : 4UL,
                exactRelro ? 8UL : 4UL,
                1));
        }

        var sections = original.SectionHeaders.ToArray();
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol("selected", ElfSymbolTableKind.Dynamic, 1, 1, 0, 3, 0x1208, 8);
        var prelude = new ElfFunctionSymbol("prelude", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1204, 4);
        var hook = new ElfFunctionSymbol(
            "weak_hook",
            ElfSymbolTableKind.Static,
            1,
            0,
            0,
            3,
            mutation == "function-root-at-weak-got-branch" ? 0x1220UL : 0x1210UL,
            mutation == "function-root-at-weak-got-branch" ? 4UL : 24UL);
        var weakGotFile = BuildGoElf(
            source,
            original,
            headers.ToArray(),
            sections,
            new[]
            {
                new DynamicEntry(ElfConstants.DtRela, 0x3010),
                new DynamicEntry(ElfConstants.DtRelaSz, relocationSize),
                new DynamicEntry(ElfConstants.DtRelaEnt, ElfConstants.RelaEntrySize64),
                new DynamicEntry(ElfConstants.DtNull, 0),
            },
            includeOverlappingWriter
                ? new[]
            {
                new RelaRelocation(0x3000, (1UL << 32) | ElfConstants.RArm64GlobDat, 0, 0, IsPlt: false),
                new RelaRelocation(0x3004, ElfConstants.RArm64Relative, 0x1234, 0, IsPlt: false),
            }
                : new[]
            {
                new RelaRelocation(0x3000, (1UL << 32) | ElfConstants.RArm64GlobDat, 0, 0, IsPlt: false),
            },
            new[]
            {
                default(DynamicSymbol),
                new DynamicSymbol(Name: 1, Info: 0x22, Other: 0, SectionIndex: 0, Value: 0, Size: 0),
            },
            new[] { prelude, selected, hook },
            dynamicMetadata: original.DynamicMetadata with
            {
                StringTable = Encoding.ASCII.GetBytes("\0weak_hook\0"),
            });
        return (weakGotFile, selected);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGoAsyncPreemptionStartupThunkElf(
        bool allowRt0GoReturn = false,
        bool mutateRt0GoTarget = false)
    {
        var original = CreateGoPclntabElf();
        var names = new[] { "_start", "main", "runtime.rt0_go", "runtime.asyncPreempt", "other" };
        var offsets = new uint[] { 0, 8, 40, 44, 60 };
        const uint textSize = 64;
        var pcln = CreateGoPclntabBytes(names, offsets, textSize);
        var source = new byte[0x200 + textSize];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        var instructions = new uint[]
        {
            0x14000002, // _start: B main
            0x17FFFFFF, // unreachable startup padding
            0x90000002, // main: ADRP X2, page(runtime.rt0_go)
            0x9108A042, // ADD X2, X2, #0x228
            0xD63F0040, // BLR X2
            0xD2800000, // MOV X0, #0
            0xD2800BC8, // MOV X8, #94 (exit)
            0xD4000001, // SVC #0
            0x17FFFFFD, // loop over the exit syscall
            0x00000000, // unreachable padding
            allowRt0GoReturn ? 0xD65F03C0u : 0x14000000u, // runtime.rt0_go
            0xD61F0360, // runtime.asyncPreempt: BR X27 (saved interrupted PC)
            0x14000000,
            0xFFFFFE10,
            0xFFFFFFFF,
            0xD65F03C0,
        };
        if (mutateRt0GoTarget)
        {
            instructions[3] = 0x9108E042; // ADD X2, X2, #0x238
        }

        for (var index = 0; index < instructions.Length; index++)
        {
            WriteUInt32(source, 0x200 + (index * sizeof(uint)), instructions[index]);
        }

        var programHeaders = original.ProgramHeaders.ToArray();
        programHeaders[0] = programHeaders[0] with
        {
            FileSize = (ulong)pcln.Length,
            MemorySize = (ulong)pcln.Length,
        };
        programHeaders[1] = programHeaders[1] with
        {
            FileSize = textSize,
            MemorySize = textSize,
        };
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol(
            "main",
            ElfSymbolTableKind.Dynamic,
            1,
            Binding: 1,
            Other: 0,
            SectionIndex: 3,
            Value: 0x1208,
            Size: 32);
        var file = new ElfFile(
            source,
            original.Header with
            {
                ProgramHeaderCount = checked((ushort)programHeaders.Length),
                SectionHeaderCount = checked((ushort)sections.Length),
            },
            programHeaders,
            sections,
            LoadMap.Create(programHeaders),
            original.Notes,
            original.DynamicMetadata,
            original.SymbolVersions,
            original.DynamicEntries,
            original.RelaRelocations,
            original.SectionRelocations,
            original.RelrWords,
            original.AndroidPackedRelocations,
            original.DynamicSymbols,
            new[] { selected },
            original.TlsMetadata);
        return (file, selected);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGoUnboundedRuntimeIndirectTransferElf(
        string ownerName,
        int register)
    {
        var original = CreateGoPclntabElf();
        var names = new[] { ownerName, "selected", "other" };
        const uint textSize = 24;
        var pcln = CreateGoPclntabBytes(names, new uint[] { 0, 8, 16 }, textSize);
        var source = new byte[0x200 + textSize];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        var instructions = new uint[]
        {
            0xD61F0000u | checked((uint)register << 5), // Computed transfer from the named runtime owner.
            0xD65F03C0,
            0xD65F03C0, // selected: RET
            0xD65F03C0,
            0xD65F03C0, // other: RET
            0xD65F03C0,
        };
        for (var index = 0; index < instructions.Length; index++)
        {
            WriteUInt32(source, 0x200 + (index * sizeof(uint)), instructions[index]);
        }

        var programHeaders = original.ProgramHeaders
            .Select(header => header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0
                ? header with { FileSize = textSize, MemorySize = textSize }
                : header.Type == ElfConstants.PtLoad
                    ? header with { FileSize = (ulong)pcln.Length, MemorySize = (ulong)pcln.Length }
                    : header)
            .ToArray();
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol("selected", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1208, 8);
        return (BuildGoElf(
            source,
            original,
            programHeaders,
            sections,
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<DynamicSymbol>(),
            new[] { selected }), selected);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGoSystemstackFunctionValueTransferElf(string scenario)
    {
        var original = CreateGoPclntabElf();
        var ownerName = scenario == "wrong-owner" ? "runtime.other" : "runtime.systemstack";
        var instructions = new uint[]
        {
            0xF94003E3, // LDR X3, [SP]: incoming funcval
            0xAA0303FA, // MOV X26, X3: retain funcval context
            scenario == "wrong-funcval-base" ? 0xF9400363u : 0xF9400343u, // LDR X3, [X26]
            scenario == "wrong-branch-register" ? 0xD61F0080u : 0xD61F0060u, // BR X3
            0xD65F03C0, // selected: RET
            0xD65F03C0,
            0xD65F03C0, // other: RET
            0xD65F03C0,
        };
        const uint textSize = 32;
        var pcln = CreateGoPclntabBytes(
            new[] { ownerName, "selected", "other" },
            new uint[] { 0, 16, 24 },
            textSize);
        var source = new byte[0x200 + textSize];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        for (var index = 0; index < instructions.Length; index++)
        {
            WriteUInt32(source, 0x200 + (index * sizeof(uint)), instructions[index]);
        }

        var programHeaders = original.ProgramHeaders
            .Select(header => header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0
                ? header with { FileSize = textSize, MemorySize = textSize }
                : header.Type == ElfConstants.PtLoad
                    ? header with { FileSize = (ulong)pcln.Length, MemorySize = (ulong)pcln.Length }
                    : header)
            .ToArray();
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol("selected", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1210, 8);
        return (BuildGoElf(
            source,
            original,
            programHeaders,
            sections,
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<DynamicSymbol>(),
            new[] { selected }), selected);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGoCgoSigtrampExternalCallbackElf(string scenario)
    {
        var original = CreateGoPclntabElf();
        var ownerName = scenario == "wrong-owner" ? "runtime.other" : "runtime.cgoSigtramp";
        const int dataOffset = 0x300;
        const ulong dataAddress = 0x2300;
        const int ownerOffset = 4;
        const uint textSize = 64;
        var names = new[] { "_start", ownerName, "selected", "other" };
        var offsets = new uint[] { 0, ownerOffset, 48, 56 };
        var pcln = CreateGoPclntabBytes(names, offsets, textSize);
        var source = new byte[dataOffset + sizeof(ulong)];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        var instructions = new uint[]
        {
            0xD65F03C0, // _start: RET
            0xD503201F, // cgoSigtramp prefix
            0xD503201F,
            0xD503201F,
            0xB000001B, // ADRP X27, page(0x2300)
            0x910C037B, // ADD X27, X27, #0x300
            0xF940036D, // LDR X13, [X27]
            scenario == "wrong-restore" ? 0xD503201Fu : 0xAA0A03FEu,
            0xAA0B03FB,
            0xAA0C03FC,
            0xD61F01A0, // BR X13: callback boundary
            0xD65F03C0,
            0xD65F03C0, // selected: RET
            0xD65F03C0,
            0xD65F03C0, // other: RET
            0xD65F03C0,
        };
        for (var index = 0; index < instructions.Length; index++)
        {
            WriteUInt32(source, 0x200 + (index * sizeof(uint)), instructions[index]);
        }

        var programHeaders = original.ProgramHeaders
            .Select(header => header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0
                ? header with { FileSize = textSize, MemorySize = textSize }
                : header.Type == ElfConstants.PtLoad
                    ? header with { FileSize = (ulong)pcln.Length, MemorySize = (ulong)pcln.Length }
                    : header)
            .Append(new ProgramHeader(
                ElfConstants.PtLoad,
                scenario == "nonwritable-slot" ? ElfConstants.PfR : ElfConstants.PfR | ElfConstants.PfW,
                dataOffset,
                dataAddress,
                0,
                sizeof(ulong),
                sizeof(ulong),
                0x1000))
            .ToArray();
        var dataFlags = scenario == "nonwritable-slot"
            ? ElfConstants.ShfAlloc
            : ElfConstants.ShfAlloc | ElfConstants.ShfWrite;
        var sections = original.SectionHeaders
            .Append(new SectionHeader(0, ElfConstants.ShtProgbits, dataFlags, dataAddress, dataOffset, sizeof(ulong), 0, 0, sizeof(ulong), 0))
            .ToArray();
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol("selected", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1230, 8);
        return (BuildGoElf(
            source,
            original,
            programHeaders,
            sections,
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<DynamicSymbol>(),
            new[] { selected }), selected);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGoGogoSavedPcStartupThunkElf()
    {
        var original = CreateGoPclntabElf();
        const uint textSize = 84;
        var names = new[] { "_start", "main", "runtime.rt0_go", "runtime.gogo", "gogo", "other" };
        var offsets = new uint[] { 0, 8, 40, 44, 60, 76 };
        var pcln = CreateGoPclntabBytes(names, offsets, textSize);
        var source = new byte[0x200 + textSize];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        var instructions = new uint[]
        {
            0x14000002, // _start: B main
            0x17FFFFFF,
            0x90000002, // main: ADRP X2, page(runtime.rt0_go)
            0x9108A042, // ADD X2, X2, #0x228
            0xD63F0040, // BLR X2
            0xD2800000,
            0xD2800BC8,
            0xD4000001,
            0x17FFFFFD,
            0x00000000,
            0x14000000, // runtime.rt0_go: no-return self loop
            0xF94007E5, // runtime.gogo: load buf+8(FP), X5
            0xF94008A6, // load gobuf.g into X6
            0xF94000C4, // load non-nil guard from *g
            0x14000001, // B gogo
            0xD503201F,
            0xD503201F,
            0xF94004A6, // gogo: load gobuf.pc from [X5, #8]
            0xD61F00C0, // BR X6
            0xD65F03C0, // other: RET
            0xD65F03C0,
        };
        for (var index = 0; index < instructions.Length; index++)
        {
            WriteUInt32(source, 0x200 + (index * sizeof(uint)), instructions[index]);
        }

        var programHeaders = original.ProgramHeaders
            .Select(header => header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0
                ? header with { FileSize = textSize, MemorySize = textSize }
                : header.Type == ElfConstants.PtLoad
                    ? header with { FileSize = (ulong)pcln.Length, MemorySize = (ulong)pcln.Length }
                    : header)
            .ToArray();
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol("main", ElfSymbolTableKind.Dynamic, 1, 1, 0, 3, 0x1208, 32);
        return (BuildGoElf(
            source,
            original,
            programHeaders,
            sections,
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<DynamicSymbol>(),
            new[] { selected }), selected);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGoX27DispatchTableElf(bool tenEntryVariant = false)
    {
        var original = CreateGoPclntabElf();
        var names = tenEntryVariant
            ? new[] { "dispatch10", "selected", "other0", "other1" }
            : new[] { "dispatch13", "selected", "other0", "other1" };
        var offsets = tenEntryVariant
            ? new uint[] { 0, 56, 64, 68 }
            : new uint[] { 0, 40, 48, 52 };
        var textSize = tenEntryVariant ? 72u : 56u;
        var tableCount = tenEntryVariant ? 10 : 13;
        const int tableOffset = 0x300;
        const ulong tableAddress = 0x2300;
        var pcln = CreateGoPclntabBytes(names, offsets, textSize);
        var source = new byte[tableOffset + (tableCount * sizeof(ulong))];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        var instructions = tenEntryVariant
            ? new uint[]
            {
                0x39405C06, // LDRB W6, [X0, #23]
                0x924010C6, // AND X6, X6, #31
                0xD10044C6, // SUB X6, X6, #17
                0xF10024DF, // CMP X6, #9
                0x54000188, // B.HI fallback when the unsigned index exceeds 9
                0xF90047E0,
                0xF90053E4,
                0xF9004BE1,
                0xF90057E5,
                0x390267E3,
                0xB0000007, // ADRP X7, table page
                0x910C00E7, // ADD X7, X7, #0x300
                0xF86678FB, // LDR X27, [X7, X6, LSL #3]
                0xD61F0360, // BR X27
                0xD65F03C0, // selected entry
                0xD65F03C0,
                0xD65F03C0, // other0 entry
                0xD65F03C0, // other1 entry
            }
            : new uint[]
            {
                0x39405C03, // LDRB W3, [X0, #23]
                0x92401063, // AND X3, X3, #31
                0xD1003463, // SUB X3, X3, #13
                0xF100307F, // CMP X3, #12
                0x54000108, // B.HI fallback when the unsigned index exceeds 12
                0xF90043E1, // STR X1, [SP, #128]
                0xB0000004, // ADRP X4, table page
                0x910C0084, // ADD X4, X4, #0x300
                0xF863789B, // LDR X27, [X4, X3, LSL #3]
                0xD61F0360, // BR X27
                0xD65F03C0, // selected entry
                0xD65F03C0,
                0xD65F03C0, // other0 entry
                0xD65F03C0, // other1 entry
            };
        for (var index = 0; index < instructions.Length; index++)
        {
            WriteUInt32(source, 0x200 + (index * sizeof(uint)), instructions[index]);
        }

        for (var index = 0; index < tableCount; index++)
        {
            WriteUInt64(source, tableOffset + (index * sizeof(ulong)), tenEntryVariant ? 0x1240UL : 0x1230UL);
        }

        var programHeaders = original.ProgramHeaders
            .Select(header => header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0
                ? header with { FileSize = textSize, MemorySize = textSize }
                : header.Type == ElfConstants.PtLoad
                    ? header with { FileSize = (ulong)pcln.Length, MemorySize = (ulong)pcln.Length }
                    : header)
            .Append(new ProgramHeader(
                ElfConstants.PtLoad,
                ElfConstants.PfR,
                tableOffset,
                tableAddress,
                0,
                checked((ulong)(tableCount * sizeof(ulong))),
                checked((ulong)(tableCount * sizeof(ulong))),
                0x1000))
            .ToArray();
        var originalSections = original.SectionHeaders;
        var sections = originalSections
            .Append(new SectionHeader(
                18,
                ElfConstants.ShtProgbits,
                ElfConstants.ShfAlloc,
                tableAddress,
                tableOffset,
                checked((ulong)(tableCount * sizeof(ulong))),
                0,
                0,
                sizeof(ulong),
                0))
            .ToArray();
        var namesString = Encoding.ASCII.GetBytes("\0.gopclntab\0.text\0.rodata\0");
        namesString.CopyTo(source.AsSpan(0x40));
        sections[1] = sections[1] with { Size = (ulong)namesString.Length };
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol(
            "selected",
            ElfSymbolTableKind.Static,
            1,
            Binding: 0,
            Other: 0,
            SectionIndex: 3,
            Value: tenEntryVariant ? 0x1238UL : 0x1228UL,
            Size: 8);
        var file = new ElfFile(
            source,
            original.Header with
            {
                ProgramHeaderCount = checked((ushort)programHeaders.Length),
                SectionHeaderCount = checked((ushort)sections.Length),
            },
            programHeaders,
            sections,
            LoadMap.Create(programHeaders),
            original.Notes,
            original.DynamicMetadata,
            original.SymbolVersions,
            original.DynamicEntries,
            original.RelaRelocations,
            original.SectionRelocations,
            original.RelrWords,
            original.AndroidPackedRelocations,
            original.DynamicSymbols,
            new[] { selected },
            original.TlsMetadata);
        return (file, selected);
    }

    private static ElfFile CreateGoPclntabElfWithSystemstackSwitchStub(
        bool mutateBody = false,
        bool mutateOwner = false,
        bool branchIntoTerminalSuffix = false)
    {
        var original = CreateGoPclntabElf();
        var pcln = CreateGoPclntabBytes(
            mutateOwner ? SystemstackStubAliasFunctionNames : SystemstackStubFunctionNames,
            SystemstackStubFunctionOffsets,
            finalPcOffset: 44);
        const int textSize = 44;
        var source = new byte[0x200 + textSize];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        var instructions = new uint[]
        {
            0xF81F0FFE,
            0xF81F83FD,
            0xD10023FD,
            0xBEA71700,
            0xD63F03C0,
            0xA97FFBFD,
            0x910043FF,
            0xD65F03C0,
            0xD65F03C0,
            0xD65F03C0,
            0xD65F03C0,
        };
        if (mutateBody)
        {
            instructions[4] = 0xD63F03E0;
        }

        if (branchIntoTerminalSuffix)
        {
            instructions[^1] = 0x17FFFFFB;
        }

        for (var index = 0; index < instructions.Length; index++)
        {
            WriteUInt32(source, 0x200 + (index * sizeof(uint)), instructions[index]);
        }

        var programHeaders = original.ProgramHeaders.ToArray();
        programHeaders[0] = programHeaders[0] with
        {
            FileSize = (ulong)pcln.Length,
            MemorySize = (ulong)pcln.Length,
        };
        programHeaders[1] = programHeaders[1] with
        {
            FileSize = textSize,
            MemorySize = textSize,
        };
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol(
            "selected",
            ElfSymbolTableKind.Static,
            1,
            Binding: 0,
            Other: 0,
            SectionIndex: 3,
            Value: 0x1220,
            Size: 8);

        return new ElfFile(
            source,
            original.Header with
            {
                ProgramHeaderCount = checked((ushort)programHeaders.Length),
                SectionHeaderCount = checked((ushort)sections.Length),
            },
            programHeaders,
            sections,
            LoadMap.Create(programHeaders),
            original.Notes,
            original.DynamicMetadata,
            original.SymbolVersions,
            original.DynamicEntries,
            original.RelaRelocations,
            original.SectionRelocations,
            original.RelrWords,
            original.AndroidPackedRelocations,
            original.DynamicSymbols,
            new[] { selected },
            original.TlsMetadata);
    }

    private static ElfFile CreateGoPclntabElfWithMorestackUndefinedReturnGuard(
        bool mutateTail = false,
        bool mutateOwner = false,
        bool removeCall = false,
        bool branchIntoTerminalSuffix = false,
        bool addressX30IntoTerminalSuffix = false)
    {
        var original = CreateGoPclntabElf();
        var pcln = CreateGoPclntabBytes(
            mutateOwner ? MorestackGuardAliasFunctionNames : MorestackGuardFunctionNames,
            MorestackGuardFunctionOffsets,
            finalPcOffset: addressX30IntoTerminalSuffix ? 144U : 140U);
        var textSize = addressX30IntoTerminalSuffix ? 144 : 140;
        var source = new byte[0x200 + textSize];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        var instructions = Enumerable.Repeat(0xD503201Fu, textSize / sizeof(uint)).ToArray();
        instructions[27] = removeCall ? 0xD503201F : 0x94000007;
        instructions[28] = 0xBEA71700;
        instructions[29] = 0;
        instructions[30] = 0;
        instructions[31] = mutateTail ? 0xD503201F : 0;
        instructions[32] = 0xD65F03C0;
        instructions[33] = 0xD65F03C0;
        if (addressX30IntoTerminalSuffix)
        {
            instructions[34] = EncodeAdr(30, 0x1288, 0x1270);
            instructions[35] = 0xD65F03C0;
        }
        else
        {
            instructions[34] = branchIntoTerminalSuffix ? 0x17FFFFFA : 0xD65F03C0;
        }
        for (var index = 0; index < instructions.Length; index++)
        {
            WriteUInt32(source, 0x200 + (index * sizeof(uint)), instructions[index]);
        }

        var programHeaders = original.ProgramHeaders.ToArray();
        programHeaders[0] = programHeaders[0] with
        {
            FileSize = (ulong)pcln.Length,
            MemorySize = (ulong)pcln.Length,
        };
        programHeaders[1] = programHeaders[1] with
        {
            FileSize = (ulong)textSize,
            MemorySize = (ulong)textSize,
        };
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = (ulong)textSize };
        var selected = new ElfFunctionSymbol(
            "selected",
            ElfSymbolTableKind.Static,
            1,
            Binding: 0,
            Other: 0,
            SectionIndex: 3,
            Value: 0x1280,
            Size: 8);

        return new ElfFile(
            source,
            original.Header with
            {
                ProgramHeaderCount = checked((ushort)programHeaders.Length),
                SectionHeaderCount = checked((ushort)sections.Length),
            },
            programHeaders,
            sections,
            LoadMap.Create(programHeaders),
            original.Notes,
            original.DynamicMetadata,
            original.SymbolVersions,
            original.DynamicEntries,
            original.RelaRelocations,
            original.SectionRelocations,
            original.RelrWords,
            original.AndroidPackedRelocations,
            original.DynamicSymbols,
            new[] { selected },
            original.TlsMetadata);
    }

    private static ElfFile CreateGoPclntabElfWithReflectCallFrameSizeTailTable(
        bool mutateFrameOffset = false,
        bool mutateOwner = false,
        bool removeSelfBranch = false,
        bool branchIntoTable = false)
    {
        var original = CreateGoPclntabElf();
        var pcln = CreateGoPclntabBytes(
            mutateOwner ? GoReflectCallFrameAliasFunctionNames : GoReflectCallFrameFunctionNames,
            GoReflectCallFrameFunctionOffsets,
            finalPcOffset: 68);
        const int textSize = 68;
        const uint maximumFrameBytes = 65_536;
        var source = new byte[0x200 + textSize];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        var instructions = Enumerable.Repeat(0xD503201Fu, textSize / sizeof(uint)).ToArray();
        instructions[4] = removeSelfBranch ? 0xD503201F : 0x14000000;
        instructions[5] = mutateFrameOffset ? maximumFrameBytes + 0x29 : maximumFrameBytes + 0x28;
        instructions[6] = maximumFrameBytes + 0x30;
        instructions[7] = maximumFrameBytes + 0x40;
        instructions[8] = maximumFrameBytes + 0x20;
        instructions[9] = maximumFrameBytes + 0x18;
        instructions[10] = maximumFrameBytes + 0x34;
        instructions[11] = 0;
        instructions[12] = 0;
        instructions[13] = 0;
        instructions[14] = 0xD65F03C0;
        instructions[15] = 0xD65F03C0;
        instructions[16] = branchIntoTable ? 0x17FFFFF5 : 0xD65F03C0;
        for (var index = 0; index < instructions.Length; index++)
        {
            WriteUInt32(source, 0x200 + (index * sizeof(uint)), instructions[index]);
        }

        var programHeaders = original.ProgramHeaders.ToArray();
        programHeaders[0] = programHeaders[0] with
        {
            FileSize = (ulong)pcln.Length,
            MemorySize = (ulong)pcln.Length,
        };
        programHeaders[1] = programHeaders[1] with
        {
            FileSize = textSize,
            MemorySize = textSize,
        };
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol(
            "selected",
            ElfSymbolTableKind.Static,
            1,
            Binding: 0,
            Other: 0,
            SectionIndex: 3,
            Value: 0x1238,
            Size: 8);

        return new ElfFile(
            source,
            original.Header with
            {
                ProgramHeaderCount = checked((ushort)programHeaders.Length),
                SectionHeaderCount = checked((ushort)sections.Length),
            },
            programHeaders,
            sections,
            LoadMap.Create(programHeaders),
            original.Notes,
            original.DynamicMetadata,
            original.SymbolVersions,
            original.DynamicEntries,
            original.RelaRelocations,
            original.SectionRelocations,
            original.RelrWords,
            original.AndroidPackedRelocations,
            original.DynamicSymbols,
            new[] { selected },
            original.TlsMetadata);
    }

    private static ElfFile CreateGoPclntabElfWithAbortNullDerefUndefinedTail(
        bool mutateBody = false,
        bool mutateOwner = false,
        bool branchIntoTerminalSuffix = false)
    {
        var original = CreateGoPclntabElf();
        var pcln = CreateGoPclntabBytes(
            mutateOwner ? GoAbortAliasFunctionNames : GoAbortFunctionNames,
            GoAbortFunctionOffsets,
            finalPcOffset: 28);
        const int textSize = 28;
        var source = new byte[0x200 + textSize];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        var instructions = new uint[]
        {
            0xD2800000,
            mutateBody ? 0xF9400020u : 0xF9400000u,
            0xBEA71700,
            0,
            0xD65F03C0,
            0xD65F03C0,
            branchIntoTerminalSuffix ? 0x17FFFFFCu : 0xD65F03C0u,
        };
        for (var index = 0; index < instructions.Length; index++)
        {
            WriteUInt32(source, 0x200 + (index * sizeof(uint)), instructions[index]);
        }

        var programHeaders = original.ProgramHeaders.ToArray();
        programHeaders[0] = programHeaders[0] with
        {
            FileSize = (ulong)pcln.Length,
            MemorySize = (ulong)pcln.Length,
        };
        programHeaders[1] = programHeaders[1] with
        {
            FileSize = textSize,
            MemorySize = textSize,
        };
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol(
            "selected",
            ElfSymbolTableKind.Static,
            1,
            Binding: 0,
            Other: 0,
            SectionIndex: 3,
            Value: 0x1210,
            Size: 8);

        return new ElfFile(
            source,
            original.Header with
            {
                ProgramHeaderCount = checked((ushort)programHeaders.Length),
                SectionHeaderCount = checked((ushort)sections.Length),
            },
            programHeaders,
            sections,
            LoadMap.Create(programHeaders),
            original.Notes,
            original.DynamicMetadata,
            original.SymbolVersions,
            original.DynamicEntries,
            original.RelaRelocations,
            original.SectionRelocations,
            original.RelrWords,
            original.AndroidPackedRelocations,
            original.DynamicSymbols,
            new[] { selected },
            original.TlsMetadata);
    }

    private static ElfFile CreateGoWeakGotRelocationElf(
        bool includeOverlappingWriter,
        bool includeRelro = true,
        bool includeInterpreter = true,
        bool exactRelro = true)
    {
        var original = CreateGoPclntabElf();
        var bytes = new byte[0x400];
        original.Bytes.Span.CopyTo(bytes);
        if (includeInterpreter)
        {
            Encoding.ASCII.GetBytes("/lib/ld\0").CopyTo(bytes, 0x380);
        }

        var headers = original.ProgramHeaders
            .Append(new ProgramHeader(
                ElfConstants.PtLoad,
                ElfConstants.PfR | ElfConstants.PfW,
                0x300,
                0x3000,
                0x3000,
                0x100,
                0x100,
                1))
            .ToList();
        if (includeInterpreter)
        {
            headers.Add(new ProgramHeader(
                ElfConstants.PtInterp,
                ElfConstants.PfR,
                0x380,
                0x380,
                0,
                8,
                8,
                1));
        }

        if (includeRelro)
        {
            headers.Add(new ProgramHeader(
                ElfConstants.PtGnuRelro,
                ElfConstants.PfR,
                0x300,
                0x3000,
                0,
                exactRelro ? 8UL : 4UL,
                exactRelro ? 8UL : 4UL,
                1));
        }
        var relocations = new List<RelaRelocation>
        {
            new(
                0x3000,
                (1UL << 32) | ElfConstants.RArm64GlobDat,
                0,
                0x3200,
                IsPlt: false),
        };
        if (includeOverlappingWriter)
        {
            relocations.Add(new RelaRelocation(
                0x3004,
                ElfConstants.RArm64Abs64,
                0,
                0x3218,
                IsPlt: false));
        }

        return new ElfFile(
            bytes,
            original.Header with { ProgramHeaderCount = checked((ushort)headers.Count) },
            headers.ToArray(),
            original.SectionHeaders,
            LoadMap.Create(headers),
            original.Notes,
            original.DynamicMetadata with { StringTable = Encoding.ASCII.GetBytes("\0weak_hook\0") },
            original.SymbolVersions,
            original.DynamicEntries,
            relocations,
            original.SectionRelocations,
            original.RelrWords,
            original.AndroidPackedRelocations,
            new[]
            {
                default(DynamicSymbol),
                new DynamicSymbol(Name: 1, Info: 0x22, Other: 0, SectionIndex: 0, Value: 0, Size: 0),
            },
            original.FunctionSymbols,
            original.TlsMetadata);
    }

    private static ElfFile CreateGoPclntabElfWithTailOffsetTable(
        bool includeInteriorTarget,
        bool includeTerminator = true)
    {
        var original = CreateGoPclntabElf();
        const uint selectedTextOffset = 0x10190;
        const uint nonselectedInteriorTextOffset = selectedTextOffset - 0x2C;
        const uint textSize = selectedTextOffset + 8;
        var bytes = new byte[checked(0x200 + (int)textSize)];
        original.Bytes.Span.CopyTo(bytes);
        WriteUInt32(bytes, 0x80 + 96 + 8, selectedTextOffset);
        WriteUInt32(bytes, 0x80 + 96 + 16, textSize);
        WriteUInt32(bytes, 0x80 + 132, selectedTextOffset);
        var textOffset = 0x200;
        for (var offset = 0; offset < textSize; offset += 2 * sizeof(uint))
        {
            WriteUInt32(bytes, textOffset + offset, 0xD503201F);
            WriteUInt32(bytes, textOffset + offset + sizeof(uint), 0xD65F03C0);
        }

        const uint tableStartOffset = selectedTextOffset - 0x28;
        WriteUInt32(bytes, textOffset + checked((int)tableStartOffset) - sizeof(uint), 0x14000000);
        for (var offset = tableStartOffset; offset < selectedTextOffset; offset += sizeof(uint))
        {
            var value = includeTerminator && offset + sizeof(uint) == selectedTextOffset
                ? 0u
                : includeInteriorTarget && offset == tableStartOffset
                    ? selectedTextOffset + sizeof(uint)
                    : nonselectedInteriorTextOffset;
            WriteUInt32(bytes, textOffset + checked((int)offset), value);
        }

        var headers = original.ProgramHeaders.ToArray();
        var pclnAddress = checked(AlignPage(0x1200UL + textSize) + 0x1000UL);
        headers[0] = headers[0] with
        {
            VirtualAddress = pclnAddress,
            PhysicalAddress = pclnAddress,
        };
        headers[1] = headers[1] with { FileSize = textSize, MemorySize = textSize };
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with { Address = pclnAddress };
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol(
            "fn1",
            ElfSymbolTableKind.Static,
            1,
            Binding: 0,
            Other: 0,
            SectionIndex: 3,
            Value: 0x1200UL + selectedTextOffset,
            Size: 8);
        return new ElfFile(
            bytes,
            original.Header with { ProgramHeaderCount = checked((ushort)headers.Length) },
            headers,
            sections,
            LoadMap.Create(headers),
            original.Notes,
            original.DynamicMetadata,
            original.SymbolVersions,
            original.DynamicEntries,
            original.RelaRelocations,
            original.SectionRelocations,
            original.RelrWords,
            original.AndroidPackedRelocations,
            original.DynamicSymbols,
            new[] { selected },
            original.TlsMetadata);
    }

    private static ElfFile CreateLargeGoPclntabElf(int instructionCount, bool includeCanonicalPlt = false)
    {
        Assert.True(instructionCount >= 16);
        Assert.Equal(0, instructionCount % 2);
        var original = CreateGoPclntabElf();
        var textSize = checked((ulong)instructionCount * sizeof(uint));
        var functionCount = instructionCount / 2;
        var pcln = CreateGoPclntabBytes(functionCount, checked((uint)instructionCount * sizeof(uint)));
        const ulong pclnAddress = 0x50000;
        const ulong pclnOffset = 0x80;
        var textOffset = checked((ulong)((pclnOffset + (ulong)pcln.Length + 0xFFF) & ~0xFFFUL));
        const ulong pltSize = 32 + 16;
        var pltAddress = AlignPage(checked(0x1200UL + textSize));
        var pltOffset = AlignPage(checked(textOffset + textSize));
        var pltGotAddress = checked(pltAddress + 0x1000);
        var pltGotOffset = checked(pltOffset + 0x1000);
        var jmpRelAddress = checked(pltGotAddress + 0x100);
        var jmpRelOffset = checked(pltGotOffset + 0x100);
        var sourceLength = includeCanonicalPlt
            ? checked(jmpRelOffset + ElfConstants.RelaEntrySize64)
            : checked(textOffset + textSize);
        var source = new byte[checked((int)sourceLength)];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(checked((int)pclnOffset)));
        var textEnd = checked((int)(textOffset + textSize));
        for (var offset = checked((int)textOffset); offset < textEnd; offset += sizeof(uint) * 2)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(offset), 0xD503201Fu);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(offset + sizeof(uint)), 0xD65F03C0u);
        }

        var headers = original.ProgramHeaders.ToArray();
        headers[0] = headers[0] with
        {
            VirtualAddress = pclnAddress,
            PhysicalAddress = pclnAddress,
            FileSize = (ulong)pcln.Length,
            MemorySize = (ulong)pcln.Length,
        };
        headers[1] = headers[1] with
        {
            Offset = textOffset,
            FileSize = textSize,
            MemorySize = textSize,
        };
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with
        {
            Address = pclnAddress,
            Offset = pclnOffset,
            Size = (ulong)pcln.Length,
        };
        sections[3] = sections[3] with
        {
            Offset = textOffset,
            Size = textSize,
        };
        var dynamicEntries = original.DynamicEntries;
        var relocations = original.RelaRelocations;
        var dynamicSymbols = original.DynamicSymbols;
        if (includeCanonicalPlt)
        {
            const uint pltNameOffset = 18;
            Encoding.ASCII.GetBytes(".plt\0").CopyTo(source.AsSpan(0x40 + (int)pltNameOffset));
            var pltFileOffset = checked((int)pltOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(pltFileOffset), 0xa9bf7bf0);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(pltFileOffset + 4), EncodeAdrpX16(1));
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(pltFileOffset + 8), 0xf9400a11);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(pltFileOffset + 12), 0x91004210);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(pltFileOffset + 16), 0xd61f0220);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(pltFileOffset + 20), 0xd503201f);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(pltFileOffset + 24), 0xd503201f);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(pltFileOffset + 28), 0xd503201f);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(pltFileOffset + 32), EncodeAdrpX16(1));
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(pltFileOffset + 36), 0xf9400e11);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(pltFileOffset + 40), 0x91006210);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(pltFileOffset + 44), 0xd61f0220);
            var relaFileOffset = checked((int)jmpRelOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(relaFileOffset), pltGotAddress + (3 * sizeof(ulong)));
            BinaryPrimitives.WriteUInt64LittleEndian(
                source.AsSpan(relaFileOffset + sizeof(ulong)),
                (1UL << 32) | ElfConstants.RArm64JumpSlot);

            var expandedHeaders = new ProgramHeader[headers.Length + 3];
            headers.CopyTo(expandedHeaders, 0);
            expandedHeaders[^3] = new ProgramHeader(
                ElfConstants.PtLoad,
                ElfConstants.PfR | ElfConstants.PfX,
                pltOffset,
                pltAddress,
                pltAddress,
                pltSize,
                pltSize,
                0x1000);
            expandedHeaders[^2] = new ProgramHeader(
                ElfConstants.PtLoad,
                ElfConstants.PfR | ElfConstants.PfW,
                pltGotOffset,
                pltGotAddress,
                pltGotAddress,
                checked(0x100UL + ElfConstants.RelaEntrySize64),
                checked(0x100UL + ElfConstants.RelaEntrySize64),
                0x1000);
            expandedHeaders[^1] = new ProgramHeader(
                ElfConstants.PtDynamic,
                ElfConstants.PfR | ElfConstants.PfW,
                checked(pltGotOffset + 0x40),
                checked(pltGotAddress + 0x40),
                checked(pltGotAddress + 0x40),
                5 * 16,
                5 * 16,
                8);
            headers = expandedHeaders;

            var expandedSections = new SectionHeader[sections.Length + 1];
            sections.CopyTo(expandedSections, 0);
            expandedSections[1] = expandedSections[1] with { Size = 23 };
            expandedSections[^1] = new SectionHeader(
                pltNameOffset,
                ElfConstants.ShtProgbits,
                ElfConstants.ShfAlloc | ElfConstants.ShfExecInstr,
                pltAddress,
                pltOffset,
                pltSize,
                0,
                0,
                16,
                0);
            sections = expandedSections;
            dynamicEntries = new[]
            {
                new DynamicEntry(ElfConstants.DtPltGot, pltGotAddress),
                new DynamicEntry(ElfConstants.DtJmpRel, jmpRelAddress),
                new DynamicEntry(ElfConstants.DtPltRelSz, ElfConstants.RelaEntrySize64),
                new DynamicEntry(ElfConstants.DtPltRel, ElfConstants.DtRela),
                new DynamicEntry(ElfConstants.DtNull, 0),
            };
            relocations = new[]
            {
                new RelaRelocation(
                    pltGotAddress + (3 * sizeof(ulong)),
                    (1UL << 32) | ElfConstants.RArm64JumpSlot,
                    0,
                    jmpRelAddress,
                    IsPlt: true),
            };
            dynamicSymbols = new[]
            {
                default(DynamicSymbol),
                new DynamicSymbol(Name: 1, Info: 0x12, Other: 0, SectionIndex: 0, Value: 0, Size: 0),
            };
        }
        var selected = new ElfFunctionSymbol(
            "fn1",
            ElfSymbolTableKind.Static,
            1,
            Binding: 0,
            Other: 0,
            SectionIndex: 3,
            Value: 0x1208,
            Size: 8);

        return new ElfFile(
            source,
            original.Header with
            {
                ProgramHeaderCount = checked((ushort)headers.Length),
                SectionHeaderCount = checked((ushort)sections.Length),
            },
            headers,
            sections,
            LoadMap.Create(headers),
            original.Notes,
            original.DynamicMetadata with { StringTable = Encoding.ASCII.GetBytes("\0plt_hook\0") },
            original.SymbolVersions,
            dynamicEntries,
            relocations,
            original.SectionRelocations,
            original.RelrWords,
            original.AndroidPackedRelocations,
            dynamicSymbols,
            new[] { selected },
            original.TlsMetadata);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGoGeneralX27DispatchElf(
        string variant,
        string mutation = "none")
    {
        var original = CreateGoPclntabElf();
        var useSignedGe = variant == "nonnegative-loop-signed-ge" || mutation == "signed-ge-without-nonnegative-proof";
        var useConstant = variant == "constant-index"
            && mutation is "none" or "constant-index-shifted-movz";
        var useChained = variant == "chained-cfg-dominating-bhi" && mutation == "none";
        var useSiblingConstantRoute = variant == "cfg-table-with-sibling-constant-route";
        var names = new[] { "dispatch", "selected", "other0", "other1" };
        var instructions = new List<uint>();
        var tableCount = 3;
        const int tableOffset = 0x300;
        const ulong tableAddress = 0x2300;
        const int secondTableOffset = 0x340;

        if (variant == "intra-function-call-target-clobbers-index")
        {
            instructions.AddRange(new uint[]
            {
                0x94000000, // BL the intra-function helper at index 8.
                0xD2800004, // MOV X4, #0
                0xF100089F, // CMP X4, #2
                0x540000E8, // B.HI selected (patched after layout).
                0xB0000002, // ADRP X2, table page
                0x910C0042, // ADD X2, X2, #0x300
                0xF864785B, // LDR X27, [X2, X4, LSL #3]
                0xD61F0360, // BR X27
                0xD2800C84, // helper: MOV X4, #100
                0x17FFFFFB, // B back to ADRP index 4, bypassing the guard.
            });
        }
        else if (useSiblingConstantRoute)
        {
            tableCount = 2;
            instructions.AddRange(new uint[]
            {
                0xD2800002, // MOV X2, #0
                0x14000005, // B +5 to CMP at index 6
                0xD503201F,
                0xD503201F,
                0xD503201F,
                0xD503201F,
                0xF100085F, // CMP X2, #2
                0x5400000A, // B.GE selected (patched after layout).
                0xB0000003, // ADRP X3, first table page
                0x910C0063, // ADD X3, X3, #0x300
                0xF862787B, // LDR X27, [X3, X2, LSL #3]
                0xD61F0360, // BR X27: CFG-proven table, targets index 12.
                0xD2800C82, // sibling: MOV X2, #100
                0xD2800004, // MOV X4, #0
                0xB0000005, // ADRP X5, second table page
                0x910D00A5, // ADD X5, X5, #0x340
                0xF86478BB, // LDR X27, [X5, X4, LSL #3]
                0xD61F0360, // BR X27: constant-index sibling targets index 8.
            });
        }
        else if (variant == "call-clobbered-x19")
        {
            instructions.AddRange(new uint[]
            {
                0xD2800013, // MOV X19, #0
                0x94000000, // BL selected, patched after the selected entry is laid out.
                0xF1000A7F, // CMP X19, #2
                0x5400000A, // B.GE selected, patched after layout.
                0xB0000003, // ADRP X3, table page
                0x910C0063, // ADD X3, X3, #0x300
                0xF873787B, // LDR X27, [X3, X19, LSL #3]
                0xD61F0360, // BR X27
            });
        }
        else if (variant == "call-clobbered-x30")
        {
            instructions.AddRange(new uint[]
            {
                0xD280001E, // MOV X30, #0.
                0x94000000, // BL selected, patched after the selected entry is laid out.
                0xF1000BDF, // CMP X30, #2.
                0x5400000A, // B.GE selected, patched after layout.
                0xB0000003, // ADRP X3, table page.
                0x910C0063, // ADD X3, X3, #0x300.
                0xF87E787B, // LDR X27, [X3, X30, LSL #3].
                0xD61F0360, // BR X27.
            });
        }
        else if (variant is "sp-subtraction" or "overlapping-wide-store")
        {
            instructions.AddRange(new uint[]
            {
                0xD2800002, // MOV X2, #0
                0xF90027E2, // STR X2, [SP, #72]
                variant == "sp-subtraction" ? 0xD10043FFu : 0x3D8013E0u, // SUB SP, SP, #16 or STR Q0, [SP, #64]
                0x94000000, // BL selected, patched after the selected entry is laid out.
                0xF94027E2, // LDR X2, [SP, #72]
                0xF100085F, // CMP X2, #2
                0x5400000A, // B.GE selected, patched after layout.
                0xB0000003, // ADRP X3, table page
                0x910C0063, // ADD X3, X3, #0x300
                0xF862787B, // LDR X27, [X3, X2, LSL #3]
                0xD61F0360, // BR X27
            });
        }
        else if (useConstant)
        {
            foreach (var w in (ReadOnlySpan<uint>)
            [
                mutation == "constant-index-shifted-movz" ? 0xD2A00041u : 0xD2800041u, // MOVZ X1, #2, optionally LSL #16
                0xB0000002, // ADRP X2, table page
                0x910C0042, // ADD X2, X2, #0x300
                0xF861785B, // LDR X27, [X2, X1, LSL #3]
                0xD61F0360, // BR X27
            ])
            {
                instructions.Add(w);
            }
        }
        else if (useChained)
        {
            // Bounded X3 in dispatch block -> BR X27 (table1) -> second BR X27 (table2)
            foreach (var w in (ReadOnlySpan<uint>)
            [
                0xF100087F, // CMP X3, #2
                0x54000188, // B.HI +12 -> selected (+11*4 from 0x1204? wait: index 1 + 12 = index 13)
                0xB0000004, // ADRP X4, table1
                0x910C0084, // ADD X4, X4, #0x300
                0xF863789B, // LDR X27, [X4, X3, LSL #3]
                0xD61F0360, // BR X27
                0xB0000000, // ADRP X0, table2
                0x910D0000, // ADD X0, X0, #0x340
                0xF863781B, // LDR X27, [X0, X3, LSL #3]
                0xD61F0360, // BR X27
            ])
            {
                instructions.Add(w);
            }
        }
        else if (useSignedGe)
        {
            if (mutation == "signed-ge-without-nonnegative-proof")
            {
                // Live-in X2 passed directly to signed CMP X2, #2; B.GE fallback
                foreach (var w in (ReadOnlySpan<uint>)
                [
                    0xF100085F, // CMP X2, #2
                    0x540000EA, // B.GE fallback (+7 insns -> selected)
                    0xB0000003, // ADRP X3
                    0x910C0063, // ADD X3, X3, #0x300
                    0xF862787B, // LDR X27, [X3, X2, LSL #3]
                    0xD61F0360, // BR X27
                ])
                {
                    instructions.Add(w);
                }
            }
            else
            {
                // MOV X2, #0; B cmp -> loop: STR X2, [SP, #72]; BL selected; LDR X2, [SP, #72]; ADD X2, X2, #1 -> cmp: CMP X2, #2; B.GE fallback; ADRP/ADD/LDR/BR X27
                foreach (var w in (ReadOnlySpan<uint>)
                [
                    0xD2800002, // 0: MOV X2, #0
                    0x14000005, // 1: B +5 -> index 6 (CMP)
                    0xF90027E2, // 2: STR X2, [SP, #72]
                    0x94000009, // 3: BL +9 -> index 12 (selected)
                    0xF94027E2, // 4: LDR X2, [SP, #72]
                    0x91000442, // 5: ADD X2, X2, #1
                    0xF100085F, // 6: CMP X2, #2
                    0x540000AA, // 7: B.GE +5 -> index 12 (selected)
                    0xB0000003, // 8: ADRP X3
                    0x910C0063, // 9: ADD X3, X3, #0x300
                    0xF862787B, // 10: LDR X27, [X3, X2, LSL #3]
                    0xD61F0360, // 11: BR X27
                ])
                {
                    instructions.Add(w);
                }
            }
        }
        else
        {
            // Flag-preserving instruction (LDRB W5, [X0, #16]; TBZ W5, #0) between CMP and B.HI, plus STR between B.HI and ADRP
            var cmpWord = mutation == "32bit-cmp-with-64bit-load"
                ? 0x7100089Fu // CMP W4, #2
                : 0xF100089Fu; // CMP X4, #2
            var guardBranch = mutation == "unguarded-x27"
                ? 0xD503201Fu // NOP instead of B.HI
                : 0x54000128u; // B.HI +9 -> index 12 (selected)
            var intermediateWord = mutation == "clobbered-index-between-bhi-and-adrp"
                ? 0xAA0003E4u // MOV X4, X0 (clobbers X4!)
                : mutation == "movz-lsl48-overflow"
                    ? 0xD2F00004u // MOVZ X4, #0x8000, LSL #48 (outside the signed int range).
                : 0xF90043E1u; // STR X1, [SP, #128]
            foreach (var w in (ReadOnlySpan<uint>)
            [
                cmpWord,    // 0
                0x39404005, // 1: LDRB W5, [X0, #16] (flag-preserving)
                0x360000E5, // 2: TBZ W5, #0, +7 -> index 9 (selected)
                guardBranch,// 3: B.HI -> index 9 (selected) -> rel = 6 -> 0x540000C8!
                intermediateWord, // 4
                0xB0000002, // 5: ADRP X2
                0x910C0042, // 6: ADD X2, X2, #0x300
                0xF864785B, // 7: LDR X27, [X2, X4, LSL #3]
                0xD61F0360, // 8: BR X27
            ])
            {
                instructions.Add(w);
            }
            if (mutation != "unguarded-x27")
            {
                instructions[3] = 0x540000C8u; // index 3 + 6 = index 9 (selected)
            }
        }

        var selectedIdx = instructions.Count;
        instructions.Add(0xD65F03C0); // selected: RET
        instructions.Add(0xD65F03C0); // selected+4: RET
        var other0Idx = instructions.Count;
        instructions.Add(0xD65F03C0); // other0: RET
        var other1Idx = instructions.Count;
        if (mutation == "branch-into-guarded-sequence")
        {
            // B backward into ADRP (past CMP/B.HI at index 5)
            instructions.Add(0x14000000u | (unchecked((uint)(5 - instructions.Count)) & 0x3FFFFFFu));
        }
        else
        {
            instructions.Add(0xD65F03C0); // other1: RET
        }

        var selectedAddr = 0x1200UL + (ulong)(selectedIdx * sizeof(uint));
        var other0Addr = 0x1200UL + (ulong)(other0Idx * sizeof(uint));
        var other1Addr = 0x1200UL + (ulong)(other1Idx * sizeof(uint));
        if (mutation == "x30-guard-midsequence")
        {
            instructions[other1Idx] = EncodeAdr(30, other1Addr, 0x1200 + (5 * sizeof(uint)));
        }

        if (variant is "call-clobbered-x19" or "call-clobbered-x30")
        {
            instructions[1] = 0x94000000u | checked((uint)(selectedIdx - 1));
            instructions[3] = 0x5400000Au | checked((uint)((selectedIdx - 3) << 5));
        }

        if (variant == "intra-function-call-target-clobbers-index")
        {
            instructions[0] = 0x94000000u | 8u;
            instructions[3] = 0x54000008u | checked((uint)((selectedIdx - 3) << 5));
        }

        if (useSiblingConstantRoute)
        {
            instructions[7] = 0x5400000Au | checked((uint)((selectedIdx - 7) << 5));
        }

        if (variant is "sp-subtraction" or "overlapping-wide-store")
        {
            instructions[3] = 0x94000000u | checked((uint)(selectedIdx - 3));
            instructions[6] = 0x5400000Au | checked((uint)((selectedIdx - 6) << 5));
        }

        if (useChained)
        {
            // fix B.HI target at index 1 to selectedIdx
            instructions[1] = 0x54000008u | (checked((uint)((selectedIdx - 1) << 5)));
        }

        var textSize = checked((uint)(instructions.Count * sizeof(uint)));
        if (mutation == "plt-stub-target")
        {
            var pltStubStart = checked(AlignPage(0x1200UL + textSize) + 32);
            instructions[other0Idx] = 0x94000000u
                | checked((uint)((pltStubStart - other0Addr) / sizeof(uint)));
        }

        var offsets = new[] { 0u, (uint)(selectedIdx * 4), (uint)(other0Idx * 4), (uint)(other1Idx * 4) };
        var pcln = CreateGoPclntabBytes(names, offsets, textSize);
        var source = new byte[Math.Max(tableOffset + (tableCount * 8), secondTableOffset + (tableCount * 8)) + 16];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        for (var i = 0; i < instructions.Count; i++)
        {
            WriteUInt32(source, 0x200 + (i * 4), instructions[i]);
        }

        for (var i = 0; i < tableCount; i++)
        {
            var entryTarget = mutation == "interior-target" && i == 1
                ? selectedAddr + 4
                : mutation == "plt-stub-target" && i == 0
                    ? AlignPage(checked(0x1200UL + textSize)) + 32
                : useSiblingConstantRoute && i == 0
                    ? 0x1200UL + (12 * 4)
                    : useChained && i == 0
                        ? 0x1200UL + (6 * 4)
                        : selectedAddr;
            WriteUInt64(source, tableOffset + (i * 8), entryTarget);
            if (useChained)
            {
                WriteUInt64(source, secondTableOffset + (i * 8), selectedAddr);
            }

            if (useSiblingConstantRoute)
            {
                WriteUInt64(
                    source,
                    secondTableOffset + (i * 8),
                    i == 0 ? 0x1200UL + (8 * 4) : selectedAddr);
            }
        }

        var tableSpan = useChained || useSiblingConstantRoute
            ? (ulong)(secondTableOffset + (tableCount * 8) - tableOffset)
            : (ulong)(tableCount * 8);
        var programHeaders = original.ProgramHeaders
            .Select(header => header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0
                ? header with { FileSize = textSize, MemorySize = textSize }
                : header.Type == ElfConstants.PtLoad
                    ? header with { FileSize = (ulong)pcln.Length, MemorySize = (ulong)pcln.Length }
                    : header)
            .Append(new ProgramHeader(
                ElfConstants.PtLoad,
                mutation == "writable-table" ? (ElfConstants.PfR | ElfConstants.PfW) : ElfConstants.PfR,
                tableOffset,
                tableAddress,
                0,
                tableSpan,
                tableSpan,
                0x1000))
            .ToArray();
        var roFlags = mutation == "writable-table"
            ? (ElfConstants.ShfAlloc | ElfConstants.ShfWrite)
            : ElfConstants.ShfAlloc;
        var sections = original.SectionHeaders
            .Append(new SectionHeader(18, ElfConstants.ShtProgbits, roFlags, tableAddress, tableOffset, tableSpan, 0, 0, sizeof(ulong), 0))
            .ToArray();
        var namesString = Encoding.ASCII.GetBytes("\0.gopclntab\0.text\0.rodata\0");
        namesString.CopyTo(source.AsSpan(0x40));
        sections[1] = sections[1] with { Size = (ulong)namesString.Length };
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = textSize };
        var relocations = mutation == "relocated-table"
            ? new[] { new RelaRelocation(tableAddress, ElfConstants.RArm64Abs64, 0, tableOffset, IsPlt: false) }
            : Array.Empty<RelaRelocation>();
        var selected = new ElfFunctionSymbol("selected", ElfSymbolTableKind.Static, 1, 0, 0, 3, selectedAddr, 8);
        var file = BuildGoElf(
            source,
            original,
            programHeaders,
            sections,
            Array.Empty<DynamicEntry>(),
            relocations,
            Array.Empty<DynamicSymbol>(),
            new[] { selected });
        if (mutation == "plt-stub-target")
        {
            file = AddCanonicalGoPlt(file);
        }
        else if (mutation == "fde-guard-ingress")
        {
            file = AddEhFrameFde(file, 0x1214, sizeof(uint));
        }
        else if (mutation == "dynsym-guard-ingress")
        {
            file = BuildGoElf(
                file.Bytes.ToArray(),
                file,
                file.ProgramHeaders.ToArray(),
                file.SectionHeaders.ToArray(),
                file.DynamicEntries.ToArray(),
                file.RelaRelocations.ToArray(),
                file.DynamicSymbols.Append(new DynamicSymbol(
                    Name: 0,
                    Info: 0x10,
                    Other: 0,
                    SectionIndex: 3,
                    Value: 0x1214,
                    Size: 0)).ToArray(),
                file.FunctionSymbols.ToArray(),
                file.DynamicMetadata);
        }

        return (file, selected);
    }

    private static ElfFile AddCanonicalGoPlt(ElfFile original)
    {
        const ulong pltSize = 32 + 16;
        var text = original.SectionHeaders[3];
        var pltAddress = AlignPage(checked(text.Address + text.Size));
        var pltOffset = AlignPage(checked((ulong)original.Bytes.Length));
        var pltGotAddress = checked(pltAddress + 0x1000);
        var pltGotOffset = checked(pltOffset + 0x1000);
        var jmpRelAddress = checked(pltGotAddress + 0x100);
        var jmpRelOffset = checked(pltGotOffset + 0x100);
        var source = new byte[checked((int)(jmpRelOffset + ElfConstants.RelaEntrySize64))];
        original.Bytes.Span.CopyTo(source);

        var pltFileOffset = checked((int)pltOffset);
        WriteUInt32(source, pltFileOffset, 0xa9bf7bf0);
        WriteUInt32(source, pltFileOffset + 4, EncodeAdrpX16(1));
        WriteUInt32(source, pltFileOffset + 8, 0xf9400a11);
        WriteUInt32(source, pltFileOffset + 12, 0x91004210);
        WriteUInt32(source, pltFileOffset + 16, 0xd61f0220);
        WriteUInt32(source, pltFileOffset + 20, 0xd503201f);
        WriteUInt32(source, pltFileOffset + 24, 0xd503201f);
        WriteUInt32(source, pltFileOffset + 28, 0xd503201f);
        WriteUInt32(source, pltFileOffset + 32, EncodeAdrpX16(1));
        WriteUInt32(source, pltFileOffset + 36, 0xf9400e11);
        WriteUInt32(source, pltFileOffset + 40, 0x91006210);
        WriteUInt32(source, pltFileOffset + 44, 0xd61f0220);
        var relaOffset = checked((int)jmpRelOffset);
        WriteUInt64(source, relaOffset, checked(pltGotAddress + (3 * sizeof(ulong))));
        WriteUInt64(source, relaOffset + sizeof(ulong), (1UL << 32) | ElfConstants.RArm64JumpSlot);

        var stringTable = original.SectionHeaders[original.Header.SectionNameIndex];
        var pltNameOffset = checked((uint)stringTable.Size);
        var pltName = Encoding.ASCII.GetBytes(".plt\0");
        pltName.CopyTo(source.AsSpan(checked((int)(stringTable.Offset + stringTable.Size))));
        var sections = original.SectionHeaders
            .Select((section, index) => index == original.Header.SectionNameIndex
                ? section with { Size = checked(section.Size + (ulong)pltName.Length) }
                : section)
            .Append(new SectionHeader(
                pltNameOffset,
                ElfConstants.ShtProgbits,
                ElfConstants.ShfAlloc | ElfConstants.ShfExecInstr,
                pltAddress,
                pltOffset,
                pltSize,
                0,
                0,
                16,
                0))
            .ToArray();
        var headers = original.ProgramHeaders
            .Append(new ProgramHeader(
                ElfConstants.PtLoad,
                ElfConstants.PfR | ElfConstants.PfX,
                pltOffset,
                pltAddress,
                pltAddress,
                pltSize,
                pltSize,
                0x1000))
            .Append(new ProgramHeader(
                ElfConstants.PtLoad,
                ElfConstants.PfR | ElfConstants.PfW,
                pltGotOffset,
                pltGotAddress,
                pltGotAddress,
                0x100 + ElfConstants.RelaEntrySize64,
                0x100 + ElfConstants.RelaEntrySize64,
                0x1000))
            .Append(new ProgramHeader(
                ElfConstants.PtDynamic,
                ElfConstants.PfR | ElfConstants.PfW,
                checked(pltGotOffset + 0x40),
                checked(pltGotAddress + 0x40),
                checked(pltGotAddress + 0x40),
                5 * 16,
                5 * 16,
                8))
            .ToArray();
        var dynamicEntries = new[]
        {
            new DynamicEntry(ElfConstants.DtPltGot, pltGotAddress),
            new DynamicEntry(ElfConstants.DtJmpRel, jmpRelAddress),
            new DynamicEntry(ElfConstants.DtPltRelSz, ElfConstants.RelaEntrySize64),
            new DynamicEntry(ElfConstants.DtPltRel, ElfConstants.DtRela),
            new DynamicEntry(ElfConstants.DtNull, 0),
        };
        var relocations = new[]
        {
            new RelaRelocation(
                checked(pltGotAddress + (3 * sizeof(ulong))),
                (1UL << 32) | ElfConstants.RArm64JumpSlot,
                0,
                jmpRelAddress,
                IsPlt: true),
        };
        var symbols = new[]
        {
            default(DynamicSymbol),
            new DynamicSymbol(Name: 1, Info: 0x12, Other: 0, SectionIndex: 0, Value: 0, Size: 0),
        };
        return BuildGoElf(
            source,
            original,
            headers,
            sections,
            dynamicEntries,
            relocations,
            symbols,
            original.FunctionSymbols.ToArray(),
            original.DynamicMetadata with { StringTable = Encoding.ASCII.GetBytes("\0plt_hook\0") });
    }

    private static ElfFile AddEhFrameFde(ElfFile original, ulong functionStart, ulong functionSize)
    {
        const int ehFrameOffset = 0x400;
        const ulong ehFrameAddress = 0x2400;
        var frame = new byte[]
        {
            0x10, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x01,
            (byte)'z', (byte)'R', 0x00,
            0x01,
            0x78,
            0x1E,
            0x01, 0x1B,
            0x0C, 0x1F, 0x00,
            0x10, 0x00, 0x00, 0x00,
            0x18, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        };
        var initialLocationFieldAddress = checked(ehFrameAddress + 28);
        var displacement = checked((long)functionStart - (long)initialLocationFieldAddress);
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(28), checked((int)displacement));
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(32), checked((uint)functionSize));

        var source = new byte[Math.Max(original.Bytes.Length, ehFrameOffset + frame.Length)];
        original.Bytes.Span.CopyTo(source);
        frame.CopyTo(source.AsSpan(ehFrameOffset));
        var stringTable = original.SectionHeaders[original.Header.SectionNameIndex];
        var ehFrameNameOffset = checked((uint)stringTable.Size);
        var ehFrameName = Encoding.ASCII.GetBytes(".eh_frame\0");
        ehFrameName.CopyTo(source.AsSpan(checked((int)(stringTable.Offset + stringTable.Size))));
        var sections = original.SectionHeaders
            .Select((section, index) => index == original.Header.SectionNameIndex
                ? section with { Size = checked(section.Size + (ulong)ehFrameName.Length) }
                : section)
            .Append(new SectionHeader(
                ehFrameNameOffset,
                ElfConstants.ShtProgbits,
                ElfConstants.ShfAlloc,
                ehFrameAddress,
                ehFrameOffset,
                checked((ulong)frame.Length),
                0,
                0,
                8,
                0))
            .ToArray();
        var headers = original.ProgramHeaders
            .Append(new ProgramHeader(
                ElfConstants.PtLoad,
                ElfConstants.PfR,
                ehFrameOffset,
                ehFrameAddress,
                0,
                checked((ulong)frame.Length),
                checked((ulong)frame.Length),
                8))
            .ToArray();
        return BuildGoElf(
            source,
            original,
            headers,
            sections,
            original.DynamicEntries.ToArray(),
            original.RelaRelocations.ToArray(),
            original.DynamicSymbols.ToArray(),
            original.FunctionSymbols.ToArray(),
            original.DynamicMetadata);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGoReflectcallX27DispatchElf(string scenario)
    {
        var original = CreateGoPclntabElf();
        var ownerName = scenario == "wrong-owner" ? "other.func" : "runtime.reflectcall";
        var names = new[] { ownerName, "runtime.call65536", "selected", "other" };
        var offsets = new uint[] { 0, 12, 20, 28 };
        const uint textSize = 36;
        var pcln = CreateGoPclntabBytes(names, offsets, textSize);
        var source = new byte[0x200 + textSize];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        var targetAddImm = scenario == "interior-target" ? 0x210u : 0x20Cu; // 0x120C (call65536) vs 0x1210
        var instructions = new uint[]
        {
            0xB000001B, // 0x1200: ADRP X27, page(0x1200) -> Wait: delta 0! Use 0x9000001B
            0x9100037B | (targetAddImm << 10), // 0x1204: ADD X27, X27, #targetAddImm
            0xD61F0360, // 0x1208: BR X27
            0xD65F03C0, // 0x120C: runtime.call65536: RET
            0xD65F03C0, // 0x1210: interior padding RET
            0xD65F03C0, // 0x1214: selected: RET
            0xD65F03C0, // 0x1218: RET
            scenario == "branch-between-adrp-and-add" ? 0x17FFFFFAu : 0xD65F03C0u, // 0x121C: B 0x1204
            0xD65F03C0, // 0x1220: RET
        };
        instructions[0] = 0x9000001B; // ADRP X27, #0 (page 0x1000)
        for (var i = 0; i < instructions.Length; i++)
        {
            WriteUInt32(source, 0x200 + (i * 4), instructions[i]);
        }

        var headers = original.ProgramHeaders
            .Select(h => h.Type == ElfConstants.PtLoad && (h.Flags & ElfConstants.PfX) != 0
                ? h with { FileSize = textSize, MemorySize = textSize }
                : h.Type == ElfConstants.PtLoad
                    ? h with { FileSize = (ulong)pcln.Length, MemorySize = (ulong)pcln.Length }
                    : h)
            .ToArray();
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol("selected", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1214, 8);
        return (BuildGoElf(source, original, headers, sections, Array.Empty<DynamicEntry>(), Array.Empty<RelaRelocation>(), Array.Empty<DynamicSymbol>(), new[] { selected }), selected);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGoDebugCallV2ResumeElf(string scenario)
    {
        var original = CreateGoPclntabElf();
        var debugOwnerName = scenario == "wrong-owner" ? "runtime.otherDebug" : "runtime.debugCallV2";
        var names = new[] { "_start", "main", "runtime.rt0_go", debugOwnerName, "caller" };
        var offsets = new uint[] { 0, 4, 36, 40, 60 };
        const uint textSize = 68;
        var pcln = CreateGoPclntabBytes(names, offsets, textSize);
        var source = new byte[0x200 + textSize];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        var instructions = new uint[]
        {
            0x14000001, // 0x1200: _start: B 0x1204 (main)
            0x90000002, // 0x1204: main: ADRP X2, page(0x1000)
            0x91089042, // 0x1208: ADD X2, X2, #0x224 (runtime.rt0_go)
            0xD63F0040, // 0x120C: BLR X2
            0xD2800000, // 0x1210: MOV X0, #0
            0xD2800BC8, // 0x1214: MOV X8, #94
            0xD4000001, // 0x1218: SVC #0
            0x17FFFFFD, // 0x121C: B 0x1210
            0x00000000, // 0x1220: padding
            scenario == "returning-rt0" ? 0xD65F03C0u : 0x14000000u, // 0x1224: runtime.rt0_go
            scenario == "missing-brk" ? 0xD503201Fu : 0xD4200000u,   // 0x1228: BRK #0
            0xA97FEFFD, // 0x122C: LDP X29, X27, [SP, #-8]
            0x910483FF, // 0x1230: ADD SP, SP, #0x120
            0xF85F03FE, // 0x1234: LDUR X30, [SP, #-16]
            0xD61F0360, // 0x1238: BR X27
            scenario == "branch-into-epilogue" ? 0x17FFFFFDu : 0xD65F03C0u, // 0x123C: B 0x1230 (into ADD SP, past LDP!)
            0xD65F03C0, // 0x1240: RET
        };

        for (var i = 0; i < instructions.Length; i++)
        {
            WriteUInt32(source, 0x200 + (i * 4), instructions[i]);
        }

        var headers = original.ProgramHeaders
            .Select(h => h.Type == ElfConstants.PtLoad && (h.Flags & ElfConstants.PfX) != 0
                ? h with { FileSize = textSize, MemorySize = textSize }
                : h.Type == ElfConstants.PtLoad
                    ? h with { FileSize = (ulong)pcln.Length, MemorySize = (ulong)pcln.Length }
                    : h)
            .ToArray();
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol("main", ElfSymbolTableKind.Dynamic, 1, 1, 0, 3, 0x1204, 32);
        return (BuildGoElf(source, original, headers, sections, Array.Empty<DynamicEntry>(), Array.Empty<RelaRelocation>(), Array.Empty<DynamicSymbol>(), new[] { selected }), selected);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGoLiteralPoolTailElf(string scenario)
    {
        var original = CreateGoPclntabElf();
        const uint selectedOffset = 0x28;
        const uint textSize = 0x38;
        var names = new[] { "withPool", "selected", "other" };
        var offsets = new uint[] { 0, selectedOffset, 0x30 };
        var pcln = CreateGoPclntabBytes(names, offsets, textSize);
        var source = new byte[0x200 + textSize];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        var poolWord1 = scenario switch
        {
            "unreferenced-tail-word" => 0x00334455u,
            "selected-interior-offset-word" => selectedOffset + 4u,
            _ => 0x00210C00u,
        };
        var instructions = new uint[]
        {
            0x180000A8, // 0x1200: LDR W8, 0x1214 (+5 words = index 5 = poolOffset)
            0x914840BB, // 0x1204: ADD X27, X5, #0x210, LSL #12
            0xF9460366, // 0x1208: LDR X6, [X27, #3072] (0x210C00!)
            0xD65F03C0, // 0x120C: RET
            0x14000000, // 0x1210: B . (self-loop before literal pool)
            0x11223344, // 0x1214: literal pool word referenced by 0x1200 LDR W8
            poolWord1,  // 0x1218: split-immediate constant (or bad word)
            0x00000000, // 0x121C: alignment zero padding word 1
            0x00000000, // 0x1220: alignment zero padding word 2
            0x00000000, // 0x1224: alignment zero padding word 3
            0xD65F03C0, // 0x1228: selected: RET
            0xD65F03C0, // 0x122C: selected+4: RET
            scenario == "branch-into-literal-pool" ? 0x17FFFFFAu : 0xD65F03C0u, // 0x1230: B 0x1218 (into pool!)
            0xD65F03C0, // 0x1234: RET
        };
        for (var i = 0; i < instructions.Length; i++)
        {
            WriteUInt32(source, 0x200 + (i * 4), instructions[i]);
        }

        var headers = original.ProgramHeaders
            .Select(h => h.Type == ElfConstants.PtLoad && (h.Flags & ElfConstants.PfX) != 0
                ? h with { FileSize = textSize, MemorySize = textSize }
                : h.Type == ElfConstants.PtLoad
                    ? h with { FileSize = (ulong)pcln.Length, MemorySize = (ulong)pcln.Length }
                    : h)
            .ToArray();
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol("selected", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1200UL + selectedOffset, 8);
        return (BuildGoElf(source, original, headers, sections, Array.Empty<DynamicEntry>(), Array.Empty<RelaRelocation>(), Array.Empty<DynamicSymbol>(), new[] { selected }), selected);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGoWithEhFrameCgoBlrElf(bool includeEhFrameFde)
    {
        var original = CreateGoPclntabElf();
        // Text layout: 0x1200..0x1208 _start/stub (RET), 0x1208..0x1210 selected (covered by pclntab), 0x1210..0x1218 cgo helper with BLR X1 (outside pclntab, covered by eh_frame FDE!)
        var names = new[] { "_start", "selected" };
        var offsets = new uint[] { 0, 8 };
        var pcln = CreateGoPclntabBytes(names, offsets, finalPcOffset: 16);
        const uint textSize = 24;
        const int ehOffset = 0x300;
        const ulong ehAddress = 0x2300;
        var frame = includeEhFrameFde
            ? new byte[]
            {
                0x10, 0x00, 0x00, 0x00, // CIE length 16
                0x00, 0x00, 0x00, 0x00, // CIE id
                0x01,                   // version
                (byte)'z', (byte)'R', 0x00,
                0x01,                   // code align
                0x78,                   // data align -8
                0x1E,                   // ra = x30
                0x01, 0x1B,             // z aug: sdata4|pcrel
                0x0C, 0x1F, 0x00,       // def_cfa sp, 0
                0x10, 0x00, 0x00, 0x00, // FDE length 16
                0x18, 0x00, 0x00, 0x00, // CIE pointer -> 0x2300 (from 0x2318)
                0xF4, 0xEE, 0xFF, 0xFF, // initial_location = 0x231C + (-0x110C) = 0x1210
                0x08, 0x00, 0x00, 0x00, // range = 8 (0x1210..0x1218)
                0x00, 0x00, 0x00, 0x00, // FDE aug + pad
                0x00, 0x00, 0x00, 0x00, // terminator
            }
            : Array.Empty<byte>();
        var source = new byte[ehOffset + Math.Max(frame.Length, 4)];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        WriteUInt32(source, 0x200, 0x14000002); // _start: B 0x1208 (selected)
        WriteUInt32(source, 0x204, 0xD65F03C0); // RET
        WriteUInt32(source, 0x208, 0xD503201F); // selected: NOP
        WriteUInt32(source, 0x20C, 0xD65F03C0); // RET
        WriteUInt32(source, 0x210, 0xD63F0020); // cgo: BLR X1 (outside pclntab!)
        WriteUInt32(source, 0x214, 0xD65F03C0); // RET

        var headersList = original.ProgramHeaders
            .Select(h => h.Type == ElfConstants.PtLoad && (h.Flags & ElfConstants.PfX) != 0
                ? h with { FileSize = textSize, MemorySize = textSize }
                : h.Type == ElfConstants.PtLoad
                    ? h with { FileSize = (ulong)pcln.Length, MemorySize = (ulong)pcln.Length }
                    : h)
            .ToList();
        var sectionsList = original.SectionHeaders.ToList();
        var strBytes = Encoding.ASCII.GetBytes(includeEhFrameFde
            ? "\0.gopclntab\0.text\0.eh_frame\0"
            : "\0.gopclntab\0.text\0");
        strBytes.CopyTo(source.AsSpan(0x40));
        sectionsList[1] = sectionsList[1] with { Size = (ulong)strBytes.Length };
        sectionsList[2] = sectionsList[2] with { Size = (ulong)pcln.Length };
        sectionsList[3] = sectionsList[3] with { Size = textSize };
        if (includeEhFrameFde)
        {
            frame.CopyTo(source.AsSpan(ehOffset));
            headersList.Add(new ProgramHeader(ElfConstants.PtLoad, ElfConstants.PfR, ehOffset, ehAddress, 0, (ulong)frame.Length, (ulong)frame.Length, 8));
            sectionsList.Add(new SectionHeader(18, ElfConstants.ShtProgbits, ElfConstants.ShfAlloc, ehAddress, ehOffset, (ulong)frame.Length, 0, 0, 8, 0));
        }

        var selected = new ElfFunctionSymbol("selected", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1208, 8);
        return (BuildGoElf(
            source,
            original,
            headersList.ToArray(),
            sectionsList.ToArray(),
            Array.Empty<DynamicEntry>(),
            Array.Empty<RelaRelocation>(),
            Array.Empty<DynamicSymbol>(),
            new[] { selected }), selected);
    }

    private static ElfFile BuildGoElf(
        byte[] source,
        ElfFile original,
        ProgramHeader[] programHeaders,
        SectionHeader[] sections,
        DynamicEntry[] dynamicEntries,
        RelaRelocation[] relocations,
        DynamicSymbol[] dynamicSymbols,
        ElfFunctionSymbol[] functionSymbols,
        ElfDynamicMetadata? dynamicMetadata = null) =>
        new(
            source,
            original.Header with
            {
                ProgramHeaderCount = checked((ushort)programHeaders.Length),
                SectionHeaderCount = checked((ushort)sections.Length),
            },
            programHeaders,
            sections,
            LoadMap.Create(programHeaders),
            original.Notes,
            dynamicMetadata ?? original.DynamicMetadata,
            original.SymbolVersions,
            dynamicEntries,
            relocations,
            original.SectionRelocations,
            original.RelrWords,
            original.AndroidPackedRelocations,
            dynamicSymbols,
            functionSymbols,
            original.TlsMetadata);

    private static ElfFile WithExecutableLoadGap(
        ElfFile file,
        out ulong gapAddress,
        ulong? pointerValue = null)
    {
        var executableLoad = Assert.Single(file.ProgramHeaders.Select((header, index) => (header, index)), row =>
            row.header.Type == ElfConstants.PtLoad
            && (row.header.Flags & ElfConstants.PfX) != 0);
        var gapOffset = checked(executableLoad.header.Offset + executableLoad.header.FileSize);
        gapAddress = checked(executableLoad.header.VirtualAddress + executableLoad.header.FileSize);
        var source = file.Bytes.ToArray();
        if (gapOffset + 2 * sizeof(uint) > (ulong)source.Length)
        {
            Array.Resize(ref source, checked((int)(gapOffset + (2 * sizeof(uint)))));
        }

        if (pointerValue is { } target)
        {
            WriteUInt64(source, checked((int)gapOffset), target);
        }
        else
        {
            WriteUInt32(source, checked((int)gapOffset), 0xD503201F);
            WriteUInt32(source, checked((int)(gapOffset + sizeof(uint))), 0xD503201F);
        }

        var headers = file.ProgramHeaders.ToArray();
        headers[executableLoad.index] = executableLoad.header with
        {
            FileSize = executableLoad.header.FileSize + (2 * sizeof(uint)),
            MemorySize = executableLoad.header.MemorySize + (2 * sizeof(uint)),
        };
        return new ElfFile(
            source,
            file.Header with { ProgramHeaderCount = checked((ushort)headers.Length) },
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
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateGoDebuggerTrapElf()
    {
        var original = CreateGoPclntabElf();
        var names = new[] { "runtime.debugCall32", "selected" };
        var offsets = new uint[] { 0, 8 };
        const uint textSize = 16;
        var pcln = CreateGoPclntabBytes(names, offsets, textSize);
        var source = new byte[0x200 + textSize];
        original.Bytes.Span.CopyTo(source);
        pcln.CopyTo(source.AsSpan(0x80));
        WriteUInt32(source, 0x200, 0xD4200000); // BRK #0 in the named runtime function.
        WriteUInt32(source, 0x204, 0xD65F03C0); // RET
        WriteUInt32(source, 0x208, 0xD503201F); // selected: NOP
        WriteUInt32(source, 0x20C, 0xD65F03C0); // selected: RET
        var headers = original.ProgramHeaders
            .Select(header => header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0
                ? header with { FileSize = textSize, MemorySize = textSize }
                : header.Type == ElfConstants.PtLoad
                    ? header with { FileSize = (ulong)pcln.Length, MemorySize = (ulong)pcln.Length }
                    : header)
            .ToArray();
        var sections = original.SectionHeaders.ToArray();
        sections[2] = sections[2] with { Size = (ulong)pcln.Length };
        sections[3] = sections[3] with { Size = textSize };
        var selected = new ElfFunctionSymbol("selected", ElfSymbolTableKind.Static, 1, 0, 0, 3, 0x1208, 8);
        return (BuildGoElf(source, original, headers, sections, Array.Empty<DynamicEntry>(), Array.Empty<RelaRelocation>(), Array.Empty<DynamicSymbol>(), new[] { selected }), selected);
    }

    private static ulong AlignPage(ulong value) => checked((value + 0xFFFUL) & ~0xFFFUL);

    private static uint EncodeAdr(int destinationRegister, ulong instructionAddress, ulong targetAddress)
    {
        var displacement = checked((long)targetAddress - (long)instructionAddress);
        if (destinationRegister is < 0 or > 30
            || displacement is < -(1L << 20) or > (1L << 20) - 1)
        {
            throw new ArgumentOutOfRangeException(nameof(targetAddress));
        }

        var immediate = unchecked((uint)displacement) & 0x1FFFFFu;
        return 0x10000000u
            | ((immediate & 0x3u) << 29)
            | ((immediate >> 2) << 5)
            | checked((uint)destinationRegister);
    }

    private static uint EncodeAdrpX16(int pageDelta)
    {
        var immediate = checked((uint)pageDelta) & 0x1FFFFFu;
        return 0x90000010u | ((immediate & 0x3u) << 29) | ((immediate >> 2) << 5);
    }

    private static byte[] CreateGoPclntabBytes(int functionCount, uint finalPcOffset)
    {
        var functionNames = Enumerable.Range(0, functionCount)
            .Select(index => $"fn{index}")
            .ToArray();
        var functionOffsets = Enumerable.Range(0, functionCount)
            .Select(index => checked((uint)(index * 8)))
            .ToArray();
        return CreateGoPclntabBytes(functionNames, functionOffsets, finalPcOffset);
    }

    private static byte[] CreateGoPclntabBytes(
        IReadOnlyList<string> functionNames,
        IReadOnlyList<uint> functionOffsets,
        uint finalPcOffset)
    {
        Assert.Equal(functionNames.Count, functionOffsets.Count);
        var names = new StringBuilder();
        var nameOffsets = new uint[functionNames.Count];
        for (var index = 0; index < functionNames.Count; index++)
        {
            nameOffsets[index] = checked((uint)names.Length);
            names.Append(functionNames[index]).Append('\0');
        }

        var nameBytes = Encoding.UTF8.GetBytes(names.ToString());
        const int namesOffset = 72;
        var namesEnd = checked(namesOffset + nameBytes.Length);
        var cuOffset = Align4(namesEnd);
        var fileOffset = checked(cuOffset + sizeof(uint));
        var functionTableOffset = Align4(checked(fileOffset + sizeof(uint)));
        var functionCount = functionNames.Count;
        var functionTableLength = checked(((functionCount * 2) + 1) * sizeof(uint));
        var functionDataOffset = checked(functionTableOffset + functionTableLength);
        var pcln = new byte[checked(functionDataOffset + functionCount * 8)];
        WriteUInt32(pcln, 0, 0xFFFFFFF0);
        pcln[6] = sizeof(uint);
        pcln[7] = sizeof(ulong);
        WriteUInt64(pcln, 8, checked((ulong)functionCount));
        WriteUInt64(pcln, 16, 0);
        WriteUInt64(pcln, 24, 0x1200);
        WriteUInt64(pcln, 32, namesOffset);
        WriteUInt64(pcln, 40, checked((ulong)namesEnd));
        WriteUInt64(pcln, 48, checked((ulong)cuOffset));
        WriteUInt64(pcln, 56, checked((ulong)fileOffset));
        WriteUInt64(pcln, 64, checked((ulong)functionTableOffset));
        nameBytes.CopyTo(pcln.AsSpan(namesOffset));

        for (var index = 0; index < functionCount; index++)
        {
            var pcOffset = functionOffsets[index];
            var entryOffset = checked(functionTableOffset + (index * 2 * sizeof(uint)));
            WriteUInt32(pcln, entryOffset, pcOffset);
            WriteUInt32(pcln, entryOffset + sizeof(uint), checked((uint)(functionTableLength + (index * 8))));
            var dataOffset = checked(functionTableOffset + functionTableLength + (index * 8));
            WriteUInt32(pcln, dataOffset, pcOffset);
            WriteUInt32(pcln, dataOffset + sizeof(uint), nameOffsets[index]);
        }

        WriteUInt32(pcln, checked(functionTableOffset + (functionCount * 2 * sizeof(uint))), finalPcOffset);
        return pcln;
    }

    private static int Align4(int value) => checked((value + sizeof(uint) - 1) & ~(sizeof(uint) - 1));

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
