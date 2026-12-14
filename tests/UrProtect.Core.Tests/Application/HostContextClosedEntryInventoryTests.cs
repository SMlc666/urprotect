using System.Buffers.Binary;
using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.ArtifactProtocol;
using UrProtect.Core.StructuralElf;
using UrProtect.Core.UnwindMetadata;

namespace UrProtect.Core.Tests.Application;

public sealed class HostContextClosedEntryInventoryTests
{
    [Fact]
    [Trait("Category", "Protect")]
    public void SharedObjectZeroHeaderEntryDoesNotNeedAnInstructionAtAddressZero()
    {
        var source = File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/DynamicImports/liburp-glob-dat-indirect.so"));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        Assert.Equal(ElfFileKind.SharedObject, file.Kind);
        Assert.Equal(0UL, file.Header.Entry);
        var entry = Assert.Single(file.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == HostContextContract.EntrySymbol);

        var proofContext = HostContextProofContextFactory.TryCreate(
            file,
            ProtectedImageProfile.HostContextEntry,
            HostContextContract.EntrySymbol);
        Assert.NotNull(proofContext);
        Assert.NotNull(proofContext?.ClosedEntryEvidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ExactImportedFunctionOwnerSupportsClosedEntryCallEffects()
    {
        var source = File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/DynamicImports/liburp-glob-dat-indirect.so"));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var entry = Assert.Single(file.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == HostContextContract.EntrySymbol);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocationIndex));
        Assert.NotNull(relocationIndex);

        var evidence = HostContextClosedEntryInventory.TryCreateForFunctionOwner(
            file,
            entry,
            relocationIndex!,
            out _,
            out var failureReason);

        Assert.True(evidence is not null, failureReason);
    }

    [Theory]
    [InlineData("host-context", 0xD63F087Fu)] // BLRAAZ X3.
    [InlineData("host-context", 0xD63F0C7Fu)] // BLRABZ X3.
    [InlineData("glob-dat", 0xD63F093Fu)] // BLRAAZ X9.
    [InlineData("glob-dat", 0xD63F0D3Fu)] // BLRABZ X9.
    [Trait("Category", "Protect")]
    public void AuthenticatedIndirectCallsNeverCreateValidatedAapcsCallSites(
        string ownerKind,
        uint authenticatedCall)
    {
        byte[] source;
        if (ownerKind == "host-context")
        {
            source = MakeFixtureLoadSegmentsNonExecutableMetadata(File.ReadAllBytes(Path.Combine(
                AppContext.BaseDirectory,
                "Fixtures/HostContextCfi/host-context-cfi-fixture.so")));
        }
        else
        {
            source = File.ReadAllBytes(Path.Combine(
                AppContext.BaseDirectory,
                "Fixtures/DynamicImports/liburp-glob-dat-indirect.so"));
        }

        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var originalFile = parsed.File!;
        var originalEntry = Assert.Single(originalFile.FunctionSymbols, function =>
            function.IsDynamic && function.Name == HostContextContract.EntrySymbol);
        var callOffset = ownerKind == "host-context" ? 0x30UL : 0x18UL;
        var callAddress = checked(originalEntry.Value + callOffset);
        Assert.True(originalFile.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(callAddress),
            sizeof(uint),
            out var callFileOffset));
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(checked((int)callFileOffset.Value)),
            authenticatedCall);

        parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var entry = Assert.Single(file.FunctionSymbols, function =>
            function.Table == originalEntry.Table && function.TableIndex == originalEntry.TableIndex);
        var decoded = new AsmStoneAdapter().Decode(authenticatedCall, callAddress);
        Assert.True(decoded.IsSuccess, decoded.Diagnostic);
        Assert.Equal(Aarch64ControlFlowKind.IndirectBranch, decoded.Instruction!.ControlFlow);
        Assert.True(decoded.Instruction.IsIndirectCall);
        Assert.True(decoded.Instruction.Mnemonic.Equals("BLRAAZ", StringComparison.OrdinalIgnoreCase)
            || decoded.Instruction.Mnemonic.Equals("BLRABZ", StringComparison.OrdinalIgnoreCase));

        Aarch64HostContextProofContext? proofContext = null;
        IAarch64IndirectCallFunctionOwnerEvidenceProvider? ownerProvider = null;
        if (ownerKind == "host-context")
        {
            proofContext = HostContextProofContextFactory.TryCreate(
                file,
                ProtectedImageProfile.HostContextEntry,
                HostContextContract.EntrySymbol);
            Assert.NotNull(proofContext);
        }
        else
        {
            ownerProvider = new IndirectCallFunctionOwnerEvidenceProvider(
                new UnwindFdeOwnerEvidenceProvider(file));
        }

        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocationIndex));
        Assert.NotNull(relocationIndex);
        var instructionRows = DecodeFunction(file, entry);
        var proof = Aarch64IndirectCallProofAnalyzer.AnalyzeForClosedEntryCallEffects(
            file,
            instructionRows,
            entry,
            entry.Value,
            checked(entry.Value + entry.Size),
            proofContext,
            ownerProvider,
            relocationIndex!.DynamicRelocations,
            relocationIndex.SectionRelocations,
            relocationIndex.DynamicNonPltCount,
            relocationIndex.DynamicPltCount);

        Assert.DoesNotContain(callAddress, proof.ValidatedAapcsCallSites);
        Assert.Contains(callAddress, proof.Failures.Keys);
        if (proofContext is not null)
        {
            Assert.Null(proofContext.ClosedEntryEvidence);
        }
        else
        {
            var inventory = HostContextClosedEntryInventory.TryCreateForFunctionOwner(
                file,
                entry,
                relocationIndex,
                out _,
                out _,
                ownerProvider);
            Assert.Null(inventory);
        }
    }

    private static Aarch64FunctionInstruction[] DecodeFunction(ElfFile file, ElfFunctionSymbol function)
    {
        Assert.Equal(0UL, function.Size % sizeof(uint));
        var count = checked((int)(function.Size / sizeof(uint)));
        var instructions = new Aarch64FunctionInstruction[count];
        var decoder = new AsmStoneAdapter();
        for (var index = 0; index < count; index++)
        {
            var address = checked(function.Value + checked((ulong)index * sizeof(uint)));
            Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(address),
                sizeof(uint),
                out var offset));
            var word = BinaryPrimitives.ReadUInt32LittleEndian(
                file.Bytes.Span.Slice(checked((int)offset.Value), sizeof(uint)));
            var decoded = decoder.Decode(word, address);
            Assert.True(decoded.IsSuccess, decoded.Diagnostic);
            instructions[index] = new Aarch64FunctionInstruction(offset.Value, address, word, decoded);
        }

        return instructions;
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ExecutableZeroHeaderEntryStillRequiresADecodedInstruction()
    {
        var source = File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/DynamicImports/liburp-glob-dat-indirect.so"));
        BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(ElfHeaderOffsets.Type), ElfConstants.TypeExec);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        Assert.Equal(ElfFileKind.StaticExecutable, file.Kind);
        Assert.Equal(0UL, file.Header.Entry);
        var entry = Assert.Single(file.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == HostContextContract.EntrySymbol);

        Assert.Null(HostContextClosedEntryInventory.TryCreate(file, entry, out _));
    }

    internal static byte[] CreateFixtureWithExecutableDataSvc()
    {
        var source = MakeFixtureLoadSegmentsNonExecutableMetadata(File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/HostContextCfi/host-context-cfi-fixture.so")));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var comment = Assert.Single(file.SectionHeaders.Select((section, index) => (section, index)), row =>
            ReadSectionName(file, row.section) == ".comment");
        var unwindProgramHeader = Assert.Single(file.ProgramHeaders.Select((header, index) => (header, index)), row =>
            row.header.Type == ElfConstants.PtGnuEhFrame);
        var hiddenAddress = file.ProgramHeaders
            .Where(header => header.Type == ElfConstants.PtLoad)
            .Select(header => checked(header.VirtualAddress + header.MemorySize))
            .Max();
        hiddenAddress = checked((hiddenAddress + sizeof(uint) - 1) & ~(ulong)(sizeof(uint) - 1));
        var hiddenOffset = checked(((ulong)source.Length + sizeof(uint) - 1) & ~(ulong)(sizeof(uint) - 1));
        Array.Resize(ref source, checked((int)(hiddenOffset + sizeof(uint))));
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(checked((int)hiddenOffset)), 0xD4000001u);

        var commentHeader = checked((int)(file.Header.SectionHeaderOffset
            + ((ulong)comment.index * file.Header.SectionHeaderEntrySize)));
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(commentHeader + 8), ElfConstants.ShfAlloc);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(commentHeader + 16), hiddenAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(commentHeader + 24), hiddenOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(commentHeader + 32), sizeof(uint));
        WriteProgramHeader(source, file, unwindProgramHeader.index, ElfConstants.PtLoad,
            ElfConstants.PfR | ElfConstants.PfX, hiddenOffset, hiddenAddress,
            sizeof(uint), sizeof(uint), sizeof(uint));

        var verified = ElfParser.Parse(source);
        Assert.True(verified.IsSuccess, string.Join(Environment.NewLine, verified.Diagnostics));
        Assert.Equal(ElfConstants.ShfAlloc, verified.File!.SectionHeaders[comment.index].Flags);
        Assert.Contains(verified.File.ProgramHeaders, header => header.Type == ElfConstants.PtLoad
            && (header.Flags & ElfConstants.PfX) != 0
            && ContainsRange(header.VirtualAddress, header.FileSize, hiddenAddress, sizeof(uint)));
        return source;
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void CfiFixtureWithExactFdeAndNoLsdaProvidesClosedEntryEvidenceForItsHostCallback()
    {
        var source = MakeFixtureLoadSegmentsNonExecutableMetadata(File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/HostContextCfi/host-context-cfi-fixture.so")));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var function = Assert.Single(file.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == "urp_entry");
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(checked(function.Value + sizeof(uint))),
            sizeof(uint),
            out var framePointerSetupOffset));
        Assert.Equal(0xD503201Fu, BinaryPrimitives.ReadUInt32LittleEndian(
            source.AsSpan(checked((int)framePointerSetupOffset.Value), sizeof(uint))));
        var unwind = UnwindMetadataParser.Parse(file);
        Assert.True(unwind.IsSuccess, string.Join(Environment.NewLine, unwind.Diagnostics));
        var fde = Assert.Single(unwind.Model!.Fdes);
        Assert.Equal(function.Value, fde.InitialLocation);
        Assert.Equal(function.Size, fde.AddressRange);
        Assert.All(unwind.Model.Cies, cie => Assert.Equal("zR", cie.Augmentation));
        Assert.True(fde.AugmentationData.IsEmpty);

        var proofContext = HostContextProofContextFactory.TryCreate(
            file,
            ProtectedImageProfile.HostContextEntry,
            "urp_entry");
        Assert.NotNull(proofContext);
        Assert.NotNull(proofContext!.ClosedEntryEvidence);
        var unwindProvider = new UnwindFdeOwnerEvidenceProvider(file);
        var ownerProvider = new IndirectCallFunctionOwnerEvidenceProvider(unwindProvider);
        var analysis = new Aarch64FunctionAnalyzer(
                new AsmStoneAdapter(),
                unwindProvider,
                ownerProvider)
            .Analyze(file, function, proofContext);

        Assert.True(analysis.IsComplete, string.Join(Environment.NewLine, analysis.Diagnostics));
        var callback = Assert.Single(analysis.RuntimeIndirectCallResolutions);
        Assert.Equal(Aarch64RuntimeIndirectCallOwnerKind.HostContextCallback, callback.OwnerKind);
        Assert.Equal(HostContextContract.EmitDiagnosticCallbackOffset, callback.HostContextFieldOffset);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void HostContextCallbackCannotUseFunctionOwnerEvidenceWhenEntryInventoryIsMissing()
    {
        var source = MakeFixtureLoadSegmentsNonExecutableMetadata(File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/HostContextCfi/host-context-cfi-fixture.so")));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var function = Assert.Single(file.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == "urp_entry");
        var completeContext = HostContextProofContextFactory.TryCreate(
            file,
            ProtectedImageProfile.HostContextEntry,
            "urp_entry");
        Assert.NotNull(completeContext);
        Assert.NotNull(completeContext!.ClosedEntryEvidence);

        var ownerOnlyContext = new Aarch64HostContextProofContext(
            completeContext.EntryFunction,
            completeContext.SourceSha256,
            completeContext.AbiVersion,
            completeContext.MinimumContextSize,
            completeContext.ThreadLifetimeContextSize,
            completeContext.StructSizeOffset,
            completeContext.CapabilitiesOffset,
            completeContext.UserDataOffset,
            completeContext.EmitDiagnosticCallbackOffset,
            completeContext.CreateImageThreadCallbackOffset,
            completeContext.JoinImageThreadCallbackOffset,
            completeContext.ThreadLifetimeCapabilityMask,
            closedEntryEvidence: null,
            closedEntryFailureDiagnostic: null);
        var ownerProvider = new OwnerOnlyEvidenceProvider(file, function);
        var unwindProvider = new UnwindFdeOwnerEvidenceProvider(file);

        var analysis = new Aarch64FunctionAnalyzer(
                new AsmStoneAdapter(),
                unwindProvider,
                ownerProvider)
            .Analyze(file, function, ownerOnlyContext);

        Assert.False(analysis.IsComplete);
        Assert.Empty(analysis.RuntimeIndirectCallResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic =>
            diagnostic.Code == UrProtect.Core.Diagnostics.DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void HostContextFactoryLeavesMalformedFullInventoryUnavailable()
    {
        var source = MakeFixtureLoadSegmentsNonExecutableMetadata(File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/HostContextCfi/host-context-cfi-fixture.so")));
        var marker = Encoding.ASCII.GetBytes("zR\0");
        var markerOffset = source.AsSpan().IndexOf(marker);
        Assert.True(markerOffset >= 0);
        source[markerOffset + 1] = (byte)'L';

        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var function = Assert.Single(file.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == "urp_entry");
        var proofContext = HostContextProofContextFactory.TryCreate(
            file,
            ProtectedImageProfile.HostContextEntry,
            "urp_entry");

        Assert.NotNull(proofContext);
        Assert.Null(proofContext!.ClosedEntryEvidence);
        Assert.Equal(
            UrProtect.Core.Diagnostics.DiagnosticCode.UnwindMetadataMalformed,
            proofContext.ClosedEntryFailureDiagnostic?.Code);
    }

    private sealed class OwnerOnlyEvidenceProvider(
        ElfFile ownerFile,
        ElfFunctionSymbol ownerFunction) : IAarch64IndirectCallFunctionOwnerEvidenceProvider
    {
        public bool TryResolveFunctionOwner(
            ElfFile file,
            ulong targetAddress,
            out Aarch64IndirectCallFunctionOwnerEvidence? evidence)
        {
            evidence = null;
            return false;
        }

        public bool TryResolveRelativeFunctionPointerOwner(
            ElfFile file,
            ulong slotAddress,
            RelaRelocation relocation,
            out Aarch64RelativeFunctionPointerOwnerEvidence? evidence)
        {
            evidence = null;
            return false;
        }

        public bool TryProveClosedFunctionEntry(
            ElfFile file,
            ElfFunctionSymbol function,
            ulong start,
            ulong end,
            out Aarch64IndirectCallClosedEntryEvidence? evidence)
        {
            evidence = null;
            if (!ReferenceEquals(file, ownerFile)
                || function != ownerFunction
                || start != function.Value
                || end != function.Value + function.Size)
            {
                return false;
            }

            evidence = new Aarch64IndirectCallClosedEntryEvidence(
                start,
                end,
                Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)),
                "test-owner-only-not-host-context-inventory");
            return true;
        }
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RecursiveDirectCallToSelectedEntryInvalidatesClosedEntryInventory()
    {
        var source = MakeFixtureLoadSegmentsNonExecutableMetadata(File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/HostContextCfi/host-context-cfi-fixture.so")));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var entry = Assert.Single(file.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == "urp_entry");
        var baselineContext = HostContextProofContextFactory.TryCreate(
            file,
            ProtectedImageProfile.HostContextEntry,
            HostContextContract.EntrySymbol);
        Assert.NotNull(baselineContext?.ClosedEntryEvidence);
        var callAddress = checked(entry.Value + sizeof(uint));
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(callAddress), sizeof(uint), out var offset));
        var call = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Call26,
            callAddress,
            entry.Value));
        Assert.True(call.IsSuccess, call.Diagnostic);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(checked((int)offset.Value)), call.Encoding);

        var changed = ElfParser.Parse(source);
        Assert.True(changed.IsSuccess, string.Join(Environment.NewLine, changed.Diagnostics));

        var changedContext = HostContextProofContextFactory.TryCreate(
            changed.File!,
            ProtectedImageProfile.HostContextEntry,
            HostContextContract.EntrySymbol);
        Assert.Null(changedContext?.ClosedEntryEvidence);
    }

    internal static byte[] MakeFixtureLoadSegmentsNonExecutableMetadata(byte[] source)
    {
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var text = Assert.Single(file.SectionHeaders.Select((section, index) => (section, index)), row =>
            ReadSectionName(file, row.section) == ".text").section;
        var frameHeader = Assert.Single(file.SectionHeaders, section => ReadSectionName(file, section) == ".eh_frame_hdr");
        var frame = Assert.Single(file.SectionHeaders, section => ReadSectionName(file, section) == ".eh_frame");
        var executableLoad = Assert.Single(file.ProgramHeaders.Select((header, index) => (header, index)), row =>
            row.header.Type == ElfConstants.PtLoad
            && (row.header.Flags & ElfConstants.PfX) != 0
            && row.header.VirtualAddress <= text.Address
            && text.Address - row.header.VirtualAddress < row.header.FileSize);
        var stackIndex = Assert.Single(file.ProgramHeaders.Select((header, index) => (header, index)), row =>
            row.header.Type == ElfConstants.PtGnuStack).index;
        var relroIndex = Assert.Single(file.ProgramHeaders.Select((header, index) => (header, index)), row =>
            row.header.Type == ElfConstants.PtGnuRelro).index;
        var unwindStart = Math.Min(frameHeader.Address, frame.Address);
        var unwindEnd = Math.Max(checked(frameHeader.Address + frameHeader.Size), checked(frame.Address + frame.Size));
        Assert.Equal(unwindEnd - unwindStart, (ulong)(Math.Max(
            checked(frameHeader.Offset + frameHeader.Size),
            checked(frame.Offset + frame.Size)) - Math.Min(frameHeader.Offset, frame.Offset)));

        WriteProgramHeader(source, file, executableLoad.index, ElfConstants.PtLoad, ElfConstants.PfR,
            executableLoad.header.Offset, executableLoad.header.VirtualAddress, text.Offset - executableLoad.header.Offset,
            text.Address - executableLoad.header.VirtualAddress, executableLoad.header.Alignment);
        WriteProgramHeader(source, file, stackIndex, ElfConstants.PtLoad, ElfConstants.PfR | ElfConstants.PfX,
            text.Offset, text.Address, text.Size, text.Size, sizeof(uint));
        WriteProgramHeader(source, file, relroIndex, ElfConstants.PtLoad, ElfConstants.PfR,
            Math.Min(frameHeader.Offset, frame.Offset), unwindStart,
            unwindEnd - unwindStart, unwindEnd - unwindStart, sizeof(uint));

        var verified = ElfParser.Parse(source);
        Assert.True(verified.IsSuccess, string.Join(Environment.NewLine, verified.Diagnostics));
        return source;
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

    private static string ReadSectionName(ElfFile file, SectionHeader section)
    {
        var names = file.SectionHeaders[file.Header.SectionNameIndex];
        var stringTable = file.Bytes.Slice(checked((int)names.Offset), checked((int)names.Size));
        Assert.True(ElfParserUtilities.TryReadString(stringTable, section.Name, out var name));
        return name;
    }

    private static bool ContainsRange(ulong outerStart, ulong outerSize, ulong innerStart, ulong innerSize) =>
        innerStart >= outerStart
        && innerStart - outerStart <= outerSize
        && innerSize <= outerSize - (innerStart - outerStart);

    [Fact]
    [Trait("Category", "Protect")]
    public void CfiFixtureWithMalformedLandingPadAugmentationRetainsParserFailureAndRemainsFailClosed()
    {
        var source = MakeFixtureLoadSegmentsNonExecutableMetadata(File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/HostContextCfi/host-context-cfi-fixture.so")));
        var marker = Encoding.ASCII.GetBytes("zR\0");
        var markerOffset = source.AsSpan().IndexOf(marker);
        Assert.True(markerOffset >= 0, "The fixture must carry its expected zR CIE augmentation.");
        source[markerOffset + 1] = (byte)'L';
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var function = Assert.Single(file.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == "urp_entry");
        var proofContext = HostContextProofContextFactory.TryCreate(
            file,
            ProtectedImageProfile.HostContextEntry,
            "urp_entry");
        Assert.NotNull(proofContext);
        Assert.Null(proofContext!.ClosedEntryEvidence);
        Assert.Equal(
            UrProtect.Core.Diagnostics.DiagnosticCode.UnwindMetadataMalformed,
            proofContext.ClosedEntryFailureDiagnostic?.Code);

        var analysis = new Aarch64FunctionAnalyzer().Analyze(file, function, proofContext);

        Assert.False(analysis.IsComplete);
        Assert.Contains(analysis.Diagnostics, diagnostic =>
            diagnostic.Code == UrProtect.Core.Diagnostics.DiagnosticCode.UnwindMetadataMalformed);

        var temporaryRoot = Path.Combine(Path.GetTempPath(), $"urp-host-context-{Guid.NewGuid():N}");
        Directory.CreateDirectory(temporaryRoot);
        try
        {
            var sourcePath = Path.Combine(temporaryRoot, "input.elf");
            var artifactPath = Path.Combine(temporaryRoot, "protected-image.bin");
            var rolePath = Path.Combine(temporaryRoot, "protected-image.json");
            var manifestPath = Path.Combine(temporaryRoot, "SHA256SUMS");
            var stagePath = Path.Combine(temporaryRoot, "stage.json");
            File.WriteAllBytes(sourcePath, source);
            var command = ProtectedImageCommandWorkflow.Execute(new ProtectedImageCommandRequest(
                sourcePath,
                artifactPath,
                rolePath,
                manifestPath,
                stagePath,
                null,
                "host-context-entry-malformed-landing-pad",
                ProtectedImageProfile.HostContextEntry,
                "host-context-proof-test",
                null,
                "urprotect.rehydrator.v1",
                null,
                null,
                new[] { FunctionSelector.ByIdentity(function.Table, function.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening },
                Array.Empty<string>(),
                "test"));

            Assert.False(command.IsSuccess);
            Assert.False(command.Published);
            Assert.Null(command.Role);
            Assert.False(File.Exists(artifactPath));
            Assert.False(File.Exists(rolePath));
            Assert.Contains(command.Diagnostics, diagnostic =>
                diagnostic.Code == UrProtect.Core.Diagnostics.DiagnosticCode.UnwindMetadataMalformed);
        }
        finally
        {
            Directory.Delete(temporaryRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void MalformedEhFrameLengthRetainsTheParserDiagnosticAndPreventsPublication()
    {
        var source = MakeFixtureLoadSegmentsNonExecutableMetadata(File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/HostContextCfi/host-context-cfi-fixture.so")));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var stringTable = file.SectionHeaders[file.Header.SectionNameIndex];
        Assert.Equal(ElfConstants.ShtStrTab, stringTable.Type);
        var sectionNames = file.Bytes.Slice(checked((int)stringTable.Offset), checked((int)stringTable.Size));
        var ehFrame = Assert.Single(file.SectionHeaders, section =>
        {
            Assert.True(ElfParserUtilities.TryReadString(sectionNames, section.Name, out var name));
            return name == ".eh_frame";
        });

        // Match the hosted negative fixture: corrupt the initial .eh_frame
        // record length while leaving the ELF sections and HostContext entry intact.
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(checked((int)ehFrame.Offset)), 0xffff);
        var malformed = ElfParser.Parse(source);
        Assert.True(malformed.IsSuccess, string.Join(Environment.NewLine, malformed.Diagnostics));
        var malformedFile = malformed.File!;
        var entry = Assert.Single(malformedFile.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == "urp_entry");

        var temporaryRoot = Path.Combine(Path.GetTempPath(), $"urp-host-context-malformed-{Guid.NewGuid():N}");
        Directory.CreateDirectory(temporaryRoot);
        try
        {
            var sourcePath = Path.Combine(temporaryRoot, "input.elf");
            var artifactPath = Path.Combine(temporaryRoot, "protected-image.bin");
            var rolePath = Path.Combine(temporaryRoot, "protected-image.json");
            var manifestPath = Path.Combine(temporaryRoot, "SHA256SUMS");
            var stagePath = Path.Combine(temporaryRoot, "stage.json");
            File.WriteAllBytes(sourcePath, source);
            var command = ProtectedImageCommandWorkflow.Execute(new ProtectedImageCommandRequest(
                sourcePath,
                artifactPath,
                rolePath,
                manifestPath,
                stagePath,
                null,
                "host-context-malformed-eh-frame",
                ProtectedImageProfile.HostContextEntry,
                "host-context-cfi-negative-test",
                null,
                "urprotect.rehydrator.v1",
                null,
                null,
                new[] { FunctionSelector.ByIdentity(entry.Table, entry.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening },
                Array.Empty<string>(),
                "test"));

            Assert.False(command.IsSuccess);
            Assert.False(command.Published);
            Assert.Null(command.Role);
            Assert.False(File.Exists(artifactPath));
            Assert.False(File.Exists(rolePath));
            Assert.Contains(command.Diagnostics, diagnostic =>
                diagnostic.Code == UrProtect.Core.Diagnostics.DiagnosticCode.UnwindMetadataMalformed
                && diagnostic.Severity == UrProtect.Core.Diagnostics.DiagnosticSeverity.Error);
        }
        finally
        {
            Directory.Delete(temporaryRoot, recursive: true);
        }
    }
}
