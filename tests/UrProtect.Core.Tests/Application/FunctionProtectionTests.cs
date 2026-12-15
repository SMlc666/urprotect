using System.Buffers.Binary;
using System.Text.Json;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.ArtifactProtocol;
using UrProtect.Core.SemanticPlanning;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.ElfLayout;
using UrProtect.Core.StructuralElf;
using UrProtect.Core.Application.Protection;

namespace UrProtect.Core.Tests.Application;

public sealed partial class FunctionProtectionTests
{
    private const string VersionedFixturePath = "Fixtures/SymbolVersions/liburp-versioned.so";
    private const string JumpTableGuardReentryFixturePath = "Fixtures/JumpTableGuardReentry/no-return-fallthrough.so";

    private static readonly string[] RegisterPermutationPassNames = ["register-permutation"];
    private static readonly uint[] RelativePointerRegisterClobberSuffix =
        [0xAA0003E2, 0xD63F0040, 0xD65F03C0];
    private static readonly uint[] RelativePointerCallClobberSuffix =
        [0x97FFFFFE, 0xD63F0040, 0xD65F03C0];
    private static readonly uint[] RelativePointerMergeSuffix =
        [0xB4000040, 0xAA0103E2, 0xD63F0040, 0xD65F03C0];
    private static readonly uint[] RelativePointerSameOwnerMergeSuffix =
        [0xB4000040, 0xF9400142, 0xD63F0040, 0xD65F03C0];
    private static readonly uint[] RelativePointerCallCycleSuffix =
        [0xD63F03C0, 0xB5FFFFE0, 0xD65F03C0];
    private static readonly uint[] RelativePointerLinkRegisterTargetSuffix =
        [0xD63F03C0, 0xD65F03C0];
    private static readonly string[] DuplicateSelectorDisplayValues =
    [
        "name=urp_api_v2, table=symtab, index=21",
        "table=symtab, index=21",
    ];

    private static readonly string[] SkipRegisterResourcesImageArgs =
        ["protect-image", "--skip-insufficient-register-resources"];

    private static string? ProtectionOutcome(FunctionProtectionFunctionResult result) =>
        result.Outcome?.ToString();

    private static void AssertExternalTailTarget(
        ProtectionPlan plan,
        ulong targetAddress)
    {
        var region = Assert.Single(plan.Regions);
        var decoder = new AsmStoneAdapter();
        var preservesExternalTarget = false;
        for (var offset = 0; offset <= region.CodeBytes.Length - sizeof(uint); offset += sizeof(uint))
        {
            var encoding = BinaryPrimitives.ReadUInt32LittleEndian(
                region.CodeBytes.AsSpan(offset, sizeof(uint)));
            var decoded = decoder.Decode(encoding, checked((ulong)offset));
            if (decoded.IsSuccess
                && decoded.Instruction is
                {
                    ControlFlow: Aarch64ControlFlowKind.DirectBranch,
                    DirectTarget: { } branchTarget,
                }
                && branchTarget == targetAddress)
            {
                preservesExternalTarget = true;
                break;
            }
        }

        Assert.True(
            preservesExternalTarget,
            $"The emitted code does not contain a direct branch to external target 0x{targetAddress:X}.");
    }

    private static ElfFunctionSymbol HostContextEntryFunction(ElfFile file, ulong? size = null) =>
        Assert.Single(file.FunctionSymbols, function =>
            function.IsDynamic
            && function.Name == HostContextContract.EntrySymbol
            && (!size.HasValue || function.Size == size.Value));

    private static Aarch64HostContextProofContext CreateHostContextProofContext(ElfFile file) =>
        HostContextProofContextFactory.TryCreate(
            file,
            ProtectedImageProfile.HostContextEntry,
            HostContextContract.EntrySymbol)
        ?? throw new InvalidOperationException("The fixture does not establish a HostContext entry proof context.");

    [Fact]
    [Trait("Category", "Protect")]
    public void NameSelectionRejectsAmbiguousStaticAndDynamicIdentities()
    {
        var parse = ElfParser.Parse(ReadVersionedFixture());
        Assert.NotNull(parse.File);

        var result = FunctionSelectorResolver.Resolve(
            parse.File!,
            new[] { FunctionSelector.ByName("urp_api_v1") });

        Assert.False(result.IsSuccess);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(DiagnosticCode.FunctionSelectorAmbiguous, diagnostic.Code);
        Assert.Contains("dynsym[3]", diagnostic.Message, StringComparison.Ordinal);
        Assert.Contains("symtab[23]", diagnostic.Message, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ExplicitIdentityDisambiguationTransformsOnlyTheSelectedRange()
    {
        var source = WithProgramHeaderSlot(ReadVersionedFixture());
        var parse = ElfParser.Parse(source);
        Assert.NotNull(parse.File);
        var selected = Assert.Single(parse.File!.FunctionSymbols, function =>
            function.Table == ElfSymbolTableKind.Static && function.TableIndex == 23);
        var untouched = Assert.Single(parse.File.FunctionSymbols, function =>
            function.Table == ElfSymbolTableKind.Static && function.TableIndex == 21);

        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 23) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.OutputBytes);
        Assert.Contains(result.Functions, function =>
            function.Function.Table == ElfSymbolTableKind.Static
            && function.Function.TableIndex == 23
            && function.Transformed);

        Assert.True(parse.File.LoadMap.TryVirtualAddressToFileOffset(untouched.Value, untouched.Size, out var untouchedOffset));
        var output = result.OutputBytes!;
        Assert.Equal(
            source.AsSpan(checked((int)untouchedOffset), checked((int)untouched.Size)).ToArray(),
            output.AsSpan(checked((int)untouchedOffset), checked((int)untouched.Size)).ToArray());
        Assert.True(parse.File.LoadMap.TryVirtualAddressToFileOffset(selected.Value, selected.Size, out var selectedOffset));
        Assert.NotEqual(
            source.AsSpan(checked((int)selectedOffset), checked((int)selected.Size)).ToArray(),
            output.AsSpan(checked((int)selectedOffset), checked((int)selected.Size)).ToArray());
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ProtectionAnalysisDecodesOnlyTheExplicitlySelectedFunction()
    {
        var source = WithProgramHeaderSlot(ReadVersionedFixture());
        var parse = ElfParser.Parse(source);
        Assert.NotNull(parse.File);
        var selected = Assert.Single(parse.File!.FunctionSymbols, function =>
            function.Table == ElfSymbolTableKind.Static && function.TableIndex == 23);
        Assert.True(selected.TryGetEnd(out var selectedEnd));
        var observedAddresses = new List<ulong>();
        var fallback = new AsmStoneAdapter();
        var decoder = new AsmStoneAdapter((encoding, address) =>
        {
            observedAddresses.Add(address);
            return fallback.Decode(encoding, address);
        });

        var result = new FunctionProtectionService(decoder).Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 23) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotEmpty(observedAddresses);
        Assert.All(observedAddresses, address => Assert.InRange(address, selected.Value, selectedEnd - 1));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ExactSelectedIndirectBranchFlowsThroughFlatteningAndSemanticSnapshot()
    {
        var source = ElfFixture.ExactIndirectBranchFunctionPie();
        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));

        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.OutputBytes);
        Assert.Contains(
            result.Functions,
            function => function.Transformed && function.Function.Value == 0x1200);
        Assert.All(result.Functions, function => Assert.Null(ProtectionOutcome(function)));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeRelocationPointerBlrFailsClosedWithoutClosedEntryInventory()
    {
        var source = ElfFixture.RelativeGotFunctionPointerCallPie();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, symbol => symbol.Value == 0x1200);

        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(selected.Table, selected.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains("closed-entry inventory", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void WRegisterAddCannotRetainAnUntruncatedElfAddressForBlr()
    {
        var (file, selected) = CreateWRegisterTruncatingIndirectCallElf();
        var unwindProvider = new UnwindFdeOwnerEvidenceProvider(file);
        var ownerProvider = CreateTestClosedEntryEvidenceProvider(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            new IndirectCallFunctionOwnerEvidenceProvider(unwindProvider));
        var analysis = new Aarch64FunctionAnalyzer(new AsmStoneAdapter(), unwindProvider, ownerProvider)
            .Analyze(file, selected);

        Assert.False(analysis.IsComplete);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeFunctionPointerToFunctionInteriorIsNotAnExactBlrOwner()
    {
        var source = ElfFixture.RelativeGotFunctionPointerCallPie(relativeAddend: 0x1204);
        var analysis = AnalyzeRelativeFunctionPointerCall(source);

        Assert.False(analysis.IsComplete);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeFunctionPointerBlrRejectsSelfRecursionThatTheCfgDoesNotModel()
    {
        var source = ElfFixture.RelativeGotFunctionPointerCallPie(relativeAddend: 0x1200);
        var analysis = AnalyzeRelativeFunctionPointerCall(source);

        Assert.False(analysis.IsComplete);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains("recursive", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeFunctionPointerBlrRejectsAfterExplicitTargetRegisterClobber()
    {
        var source = ElfFixture.RelativeGotFunctionPointerCallPieWithSuffix(
            RelativePointerRegisterClobberSuffix); // MOV X2, X0; BLR X2; RET
        var analysis = AnalyzeRelativeFunctionPointerCall(source);

        Assert.False(analysis.IsComplete);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeFunctionPointerBlrRejectsAfterCallerSavedCallClobber()
    {
        var source = ElfFixture.RelativeGotFunctionPointerCallPieWithSuffix(
            RelativePointerCallClobberSuffix); // BL function entry; BLR X2; RET
        var analysis = AnalyzeRelativeFunctionPointerCall(source);

        Assert.False(analysis.IsComplete);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeFunctionPointerBlrRejectsAControlFlowMergeWithAnUnknownTarget()
    {
        var source = ElfFixture.RelativeGotFunctionPointerCallPieWithSuffix(
            RelativePointerMergeSuffix); // CBZ X0,+8; MOV X2,X1; BLR X2; RET
        var analysis = AnalyzeRelativeFunctionPointerCall(source);

        Assert.False(analysis.IsComplete);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeFunctionPointerBlrAcceptsAMergeOnlyWhenEveryArmLoadsTheSameExactOwner()
    {
        var source = ElfFixture.RelativeGotFunctionPointerCallPieWithSuffix(
            RelativePointerSameOwnerMergeSuffix); // prior LDR; CBZ X0,+8; LDR same slot; BLR X2; RET
        var proof = AnalyzeRelativeFunctionPointerProof(source);

        var resolution = Assert.Single(proof.Resolutions.Values);
        Assert.Equal(0x1210UL, resolution.SourceAddress);
        Assert.Equal(Aarch64RuntimeIndirectCallOwnerKind.InImageFunction, resolution.OwnerKind);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeFunctionPointerBlrRejectsCallCycleReentryAfterLinkRegisterAndTargetClobber()
    {
        var source = ElfFixture.RelativeGotFunctionPointerCallPieWithSuffix(
            RelativePointerCallCycleSuffix, // BLR X30; CBNZ X0,-4; RET
            targetRegister: 30);
        var proof = AnalyzeRelativeFunctionPointerProof(source);

        Assert.Empty(proof.Resolutions);
        Assert.Contains(proof.Failures, pair => pair.Key == 0x1208);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ExactRelativeFunctionPointerMayBeTheLinkRegisterCallTargetBeforeTheCall()
    {
        var source = ElfFixture.RelativeGotFunctionPointerCallPieWithSuffix(
            RelativePointerLinkRegisterTargetSuffix,
            targetRegister: 30);
        var proof = AnalyzeRelativeFunctionPointerProof(source);

        var resolution = Assert.Single(proof.Resolutions.Values);
        Assert.Equal(0x1208UL, resolution.SourceAddress);
        Assert.Equal(Aarch64RuntimeIndirectCallOwnerKind.InImageFunction, resolution.OwnerKind);
    }

    private static Aarch64FunctionAnalysis AnalyzeRelativeFunctionPointerCall(byte[] source)
    {
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var selected = Assert.Single(file.FunctionSymbols, symbol => symbol.Value == 0x1200);
        Assert.True(selected.TryGetEnd(out var functionEnd));
        var unwindProvider = new UnwindFdeOwnerEvidenceProvider(file);
        var ownerProvider = CreateTestClosedEntryEvidenceProvider(
            file,
            selected,
            selected.Value,
            functionEnd,
            new IndirectCallFunctionOwnerEvidenceProvider(unwindProvider));
        return new Aarch64FunctionAnalyzer(new AsmStoneAdapter(), unwindProvider, ownerProvider)
            .Analyze(file, selected);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateWRegisterTruncatingIndirectCallElf()
    {
        const ulong selectedStart = 0x1_0000_0200;
        const ulong targetStart = 0x1_0000_0220;
        const int codeFileOffset = 0x200;
        const int codeSize = 0x24;
        var bytes = new byte[codeFileOffset + codeSize];
        var adrp = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelPgHi21,
            Address: selectedStart,
            TargetOrImmediate: selectedStart & ~0xFFFUL,
            DestinationRegister: 2));
        if (!adrp.IsSuccess)
        {
            throw new InvalidOperationException(adrp.Diagnostic);
        }

        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(codeFileOffset), adrp.Encoding);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(codeFileOffset + 4), 0x11088042); // ADD W2, W2, #0x220
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(codeFileOffset + 8), 0xD63F0040); // BLR X2
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(codeFileOffset + 12), 0xD65F03C0); // RET
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x220), 0xD65F03C0); // owner RET

        var programHeaders = new[]
        {
            new ProgramHeader(
                ElfConstants.PtLoad,
                ElfConstants.PfR | ElfConstants.PfX,
                codeFileOffset,
                selectedStart,
                0,
                codeSize,
                codeSize,
                4),
        };
        var sectionHeaders = new[]
        {
            default,
            new SectionHeader(
                0,
                ElfConstants.ShtProgbits,
                ElfConstants.ShfAlloc | ElfConstants.ShfExecInstr,
                selectedStart,
                codeFileOffset,
                codeSize,
                0,
                0,
                sizeof(uint),
                0),
        };
        var selected = new ElfFunctionSymbol(
            "selected",
            ElfSymbolTableKind.Static,
            1,
            1,
            0,
            1,
            selectedStart,
            16);
        var target = new ElfFunctionSymbol(
            "owner",
            ElfSymbolTableKind.Static,
            2,
            1,
            0,
            1,
            targetStart,
            sizeof(uint));
        var file = new ElfFile(
            bytes,
            new ElfHeader(
                ElfConstants.TypeDyn,
                ElfConstants.MachineAarch64,
                ElfConstants.HeaderVersionCurrent,
                selectedStart,
                0,
                0,
                0,
                ElfConstants.HeaderSize64,
                ElfConstants.ProgramHeaderSize64,
                checked((ushort)programHeaders.Length),
                ElfConstants.SectionHeaderSize64,
                checked((ushort)sectionHeaders.Length),
                0),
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
            new[] { selected, target },
            ElfTlsMetadata.Empty);
        return (file, selected);
    }

    private static Aarch64IndirectCallProofResult AnalyzeRelativeFunctionPointerProof(byte[] source)
    {
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var selected = Assert.Single(file.FunctionSymbols, symbol => symbol.Value == 0x1200);
        Assert.True(selected.TryGetEnd(out var functionEnd));
        var decoder = new AsmStoneAdapter();
        var instructions = new List<Aarch64FunctionInstruction>(checked((int)(selected.Size / sizeof(uint))));
        for (ulong index = 0; index < selected.Size / sizeof(uint); index++)
        {
            var address = selected.Value + (index * sizeof(uint));
            Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(address), sizeof(uint), out var offset));
            var encoding = BinaryPrimitives.ReadUInt32LittleEndian(
                file.Bytes.Span.Slice(checked((int)offset.Value), sizeof(uint)));
            instructions.Add(new Aarch64FunctionInstruction(offset.Value, address, encoding, decoder.Decode(encoding, address)));
        }

        var unwindProvider = new UnwindFdeOwnerEvidenceProvider(file);
        var ownerProvider = CreateTestClosedEntryEvidenceProvider(
            file,
            selected,
            selected.Value,
            functionEnd,
            new IndirectCallFunctionOwnerEvidenceProvider(unwindProvider));
        return Aarch64IndirectCallProofAnalyzer.Analyze(
            file,
            instructions,
            selected,
            selected.Value,
            functionEnd,
            proofContext: null,
            functionOwnerEvidenceProvider: ownerProvider);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void AddressReferenceOnlyAdrpIsAnalyzedAndFlattensWhenItsPageIsFileBacked()
    {
        var source = ElfFixture.AddressReferenceOnlyFunctionPie();
        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);

        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);

        Assert.True(analysis.IsComplete, string.Join(Environment.NewLine, analysis.Diagnostics));
        Assert.Empty(analysis.RuntimeIndirectCallResolutions);
        Assert.Collection(
            analysis.AddressReferences.OrderBy(reference => reference.LoadProducerAddress),
            pageReference =>
            {
                Assert.Equal(0x1200UL, pageReference.PageProducerAddress);
                Assert.Equal(0x1200UL, pageReference.LoadProducerAddress);
                Assert.Equal(0UL, pageReference.PageAddress.Value);
                Assert.Equal(0UL, pageReference.TargetAddress.Value);
            },
            loadReference =>
            {
                Assert.Equal(0x1200UL, loadReference.PageProducerAddress);
                Assert.Equal(0x1204UL, loadReference.LoadProducerAddress);
                Assert.Equal(0UL, loadReference.PageAddress.Value);
                Assert.Equal(0UL, loadReference.TargetAddress.Value);
                Assert.Equal(8U, loadReference.AccessSize);
            });

        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(plan.IsSuccess, string.Join(Environment.NewLine, plan.Diagnostics));
        Assert.Contains(plan.Functions, function => function.Transformed && function.Function.Value == 0x1200);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void AddressReferenceOnlyAdrpDoesNotAuthorizeAnUnmappedPage()
    {
        var source = ElfFixture.AddressReferenceOnlyFunctionPie(targetAddress: 0x5000);
        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);

        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);

        Assert.True(analysis.IsComplete, string.Join(Environment.NewLine, analysis.Diagnostics));
        Assert.Empty(analysis.AddressReferences);

        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.False(plan.IsSuccess);
        Assert.Contains(plan.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.ProtectionUnsupportedInstruction);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Trait("Category", "Protect")]
    public void RelativeGotAddressReferenceRetainsExactDynamicOwner(bool bssTarget)
    {
        var source = ElfFixture.RelativeGotAddressReferencePie(bssTarget: bssTarget);
        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var parsedRelocation = Assert.Single(parse.File!.RelaRelocations);
        Assert.Equal(ElfConstants.RArm64Relative, parsedRelocation.Type);
        var selected = Assert.Single(parse.File.FunctionSymbols, function => function.Value == 0x1200);

        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);
        Assert.True(analysis.IsComplete, string.Join(Environment.NewLine, analysis.Diagnostics));
        var ownerReference = Assert.Single(
            analysis.AddressReferences,
            reference => reference.LoadProducerAddress == 0x1204);
        Assert.True(ownerReference.RelocationOwner.HasValue);
        var relocationOwner = ownerReference.RelocationOwner.Value;
        Assert.Equal(ElfConstants.RArm64Relative, relocationOwner.Type);
        Assert.Equal(0U, relocationOwner.SymbolIndex);
        Assert.False(relocationOwner.IsPlt);

        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var relocation = Assert.Single(
            result.Plan!.SemanticSnapshot!.Extensions.OfType<SemanticRelocationBindingExtension>());
        Assert.Equal(SemanticEntityId.RelocationSite("0x2000"), relocation.RelocationSite);
        Assert.Equal(Aarch64RelocationKind.Relative, relocation.Binding.Kind);
        Assert.Equal(ElfConstants.RArm64Relative, relocation.Binding.RelocationType);
        Assert.Equal(0UL, relocation.Binding.SymbolIndex);
        Assert.Equal(0x2100L, relocation.Binding.Addend);
        Assert.Equal(SemanticTargetResolution.Exact, relocation.Binding.Target.Resolution);
        Assert.Equal(new VirtualAddress(0x2100), relocation.Binding.Target.SourceAddress);
        Assert.True(result.Plan.SemanticSnapshot.AddressMap.TryGet(relocation.RelocationSite, out var site));
        Assert.Equal(new SemanticSourceRange(new FileOffset(0x1000), new VirtualAddress(0x2000), sizeof(ulong)), site.SourceRange);
        Assert.Equal(site.SourceRange, site.OutputRange);
        Assert.False(result.Plan.SemanticSnapshot.AddressMap.TryMapSourceAddress(
            new VirtualAddress(0x2000), out _));
        Assert.True(result.Plan.SemanticSnapshot.AddressMap.TryMapSourceAddress(
            new VirtualAddress(0x2000),
            SemanticEntityKind.RelocationTarget,
            out var mappedGotTarget));
        Assert.Equal(new VirtualAddress(0x2000), mappedGotTarget);

        var sourceDiagnostics = new DiagnosticBag();
        Assert.True(SemanticRelativeRelocationOwnerContract.ValidateSourceElf(
            parse.File,
            result.Plan.SemanticSnapshot,
            new UnwindFdeOwnerEvidenceProvider(parse.File),
            sourceDiagnostics), string.Join(Environment.NewLine, sourceDiagnostics.ToArray()));

        var changedSource = source.ToArray();
        BinaryPrimitives.WriteInt64LittleEndian(changedSource.AsSpan(0x800 + 16), 0x2200);
        var changedParse = ElfParser.Parse(changedSource);
        Assert.True(changedParse.IsSuccess, string.Join(Environment.NewLine, changedParse.Diagnostics));
        var changedDiagnostics = new DiagnosticBag();
        Assert.False(SemanticRelativeRelocationOwnerContract.ValidateSourceElf(
            changedParse.File!,
            result.Plan.SemanticSnapshot,
            new UnwindFdeOwnerEvidenceProvider(changedParse.File!),
            changedDiagnostics));
        Assert.Contains(
            changedDiagnostics.ToArray(),
            diagnostic => diagnostic.Code == DiagnosticCode.SemanticPlanMalformed);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeGotOwnerRejectsWriterThatStartsBeforeItsEightByteSlot()
    {
        var source = ElfFixture.RelativeGotAddressReferencePie();
        var baseline = ElfParser.Parse(source);
        Assert.True(baseline.IsSuccess, string.Join(Environment.NewLine, baseline.Diagnostics));
        var file = baseline.File!;
        var relocation = Assert.Single(file.RelaRelocations);
        var relaAddress = Assert.Single(file.DynamicEntries, entry => entry.Tag == ElfConstants.DtRela).Value;
        var relaSize = Assert.Single(file.DynamicEntries, entry => entry.Tag == ElfConstants.DtRelaSz).Value;
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(relaAddress),
            relaSize,
            out var relaFileOffset));
        var addedRelaOffset = checked((int)(relaFileOffset.Value + relaSize));
        var addedRelaAddress = relaAddress + relaSize;
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(addedRelaOffset), relocation.Offset - 4);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(addedRelaOffset + sizeof(ulong)), ElfConstants.RArm64Abs64);
        BinaryPrimitives.WriteInt64LittleEndian(source.AsSpan(addedRelaOffset + (2 * sizeof(ulong))), 0);
        WriteDynamicValue(source, file, ElfConstants.DtRelaSz, relaSize + ElfConstants.RelaEntrySize64);

        var relaSection = Assert.Single(file.SectionHeaders.Select((section, index) => (section, index)), row =>
            row.section.Type == ElfConstants.ShtRela && row.section.Address == relaAddress);
        var relaSectionOffset = checked((int)(file.Header.SectionHeaderOffset
            + ((ulong)relaSection.index * file.Header.SectionHeaderEntrySize)));
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(relaSectionOffset + 32),
            relaSize + ElfConstants.RelaEntrySize64);
        var relaLoad = Assert.Single(file.LoadMap.Segments, segment => segment.VirtualAddress == 0x1800);
        Assert.True(addedRelaAddress + ElfConstants.RelaEntrySize64
            <= relaLoad.VirtualAddress + relaLoad.FileSize);

        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var mutatedFile = parsed.File!;
        var selected = Assert.Single(mutatedFile.FunctionSymbols, function => function.Value == 0x1200);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(mutatedFile, selected);
        Assert.True(analysis.IsComplete, string.Join(Environment.NewLine, analysis.Diagnostics));
        var owner = Assert.Single(mutatedFile.RelaRelocations, candidate =>
            candidate.Type == ElfConstants.RArm64Relative);
        var reference = Assert.Single(analysis.AddressReferences, candidate => candidate.RelocationOwner == owner);

        Assert.False(SemanticRelativeRelocationOwnerContract.TryCreateSourceOwner(
            mutatedFile,
            reference,
            owner,
            out _,
            out _,
            out _));
    }

    private static void WriteDynamicValue(byte[] bytes, ElfFile file, ulong tag, ulong value)
    {
        var dynamicHeader = Assert.Single(file.ProgramHeaders, header => header.Type == ElfConstants.PtDynamic);
        var dynamicIndex = file.DynamicEntries.ToList().FindIndex(entry => entry.Tag == tag);
        Assert.True(dynamicIndex >= 0);
        var entryOffset = checked((int)dynamicHeader.Offset
            + (dynamicIndex * ElfConstants.DynamicEntrySize64)
            + sizeof(ulong));
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entryOffset), value);
    }

    [Theory]
    [InlineData(0x9000UL, false, true)]
    [InlineData(0x2100UL, true, true)]
    [InlineData(0x2100UL, false, false)]
    [Trait("Category", "Protect")]
    public void RelativeGotAddressReferenceWithoutUniqueWritableOwnerFailsClosed(
        ulong relativeAddend,
        bool duplicateRelocation,
        bool writableGotSection)
    {
        var source = ElfFixture.RelativeGotAddressReferencePie(
            relativeAddend,
            duplicateRelocation,
            writableGotSection);
        var parse = ElfParser.Parse(source);
        if (parse.IsSuccess)
        {
            var result = new FunctionProtectionService().Plan(
                source,
                new FunctionProtectionOptions(
                    new[] { FunctionSelector.ByAddress(0x1200) },
                    new[] { ProtectionPass.ControlFlowFlattening }));

            Assert.False(result.IsSuccess);
            Assert.Null(result.Plan);
            Assert.Contains(result.Diagnostics, diagnostic => diagnostic.IsError);
        }
        else
        {
            Assert.Contains(parse.Diagnostics, diagnostic => diagnostic.IsError);
        }
    }

    [Theory]
    [InlineData(0xB4000040u)]
    [InlineData(0x36000040u)]
    [Trait("Category", "Protect")]
    public void FlattensRegisterConditionalBranchesWithTypedSourceEncoding(uint branchEncoding)
    {
        var source = ElfFixture.ConditionalRegisterBranchFunctionPie(branchEncoding);
        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.OutputBytes);
        Assert.Contains(result.Functions, function => function.Transformed && function.Function.Value == 0x1200);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeJumpTableFlowsThroughBoundedResolutionAndSnapshot()
    {
        var source = ElfFixture.RelativeJumpTableFunctionPie();
        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(
            parse.File!.FunctionSymbols,
            function => function.Table == ElfSymbolTableKind.Static
                && function.Value == 0x1200);

        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, selected.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var table = Assert.Single(
            result.Plan!.SemanticSnapshot!.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(4, table.Entries.Count);
        Assert.Equal(4, table.EntrySize);
        Assert.True(table.IsSigned);
        Assert.Equal(0, table.LowerBound);
        Assert.Equal(3, table.UpperBound);
        Assert.Equal(SemanticJumpTableOwnership.Ambiguous, table.Ownership);
        Assert.Equal(SemanticJumpTableRewritePolicy.CopiedAndRetargeted, table.RewritePolicy);
        Assert.Equal(2, table.TableReferenceProducers.Count);
        Assert.False(table.OwnerInventoryComplete);
        Assert.NotEqual(table.TableRange.VirtualAddress, table.OutputRange!.Value.VirtualAddress);
        Assert.Equal(4, result.Plan.SemanticSnapshot.AddressMap.TableEntries.Count);
        Assert.Equal((ushort)6, SemanticPlanSnapshotCodec.Version);
        Assert.Equal("URP-SPS6", SemanticPlanSnapshotCodec.MagicText);

        var decoded = SemanticPlanSnapshotCodec.Decode(result.Plan.SemanticSnapshot.CanonicalBytes!);
        Assert.True(decoded.IsSuccess, string.Join(Environment.NewLine, decoded.Diagnostics));
        var roundTripped = Assert.Single(decoded.Snapshot!.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(table.TableReferenceProducers, roundTripped.TableReferenceProducers);
        Assert.Equal(table.OwnerReferences, roundTripped.OwnerReferences);
        Assert.Equal(table.OwnerInventoryComplete, roundTripped.OwnerInventoryComplete);
        Assert.Equal(table.Ownership, roundTripped.Ownership);
        Assert.Equal(table.RewritePolicy, roundTripped.RewritePolicy);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordScaledRelativeJumpTableFlowsThroughBoundedResolutionAndSnapshot()
    {
        var source = ElfFixture.RelativeJumpTableFunctionPie(useSignedHalfwordScaledTable: true);
        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(
            parse.File!.FunctionSymbols,
            function => function.Table == ElfSymbolTableKind.Static
                && function.Value == 0x1200);

        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, selected.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var table = Assert.Single(result.Plan!.SemanticSnapshot!.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(4, table.Entries.Count);
        Assert.Equal(2, table.EntrySize);
        Assert.True(table.IsSigned);
        Assert.Equal(4, table.Scale);
        Assert.Equal(0, table.LowerBound);
        Assert.Equal(3, table.UpperBound);
        Assert.Equal("relative-signed16-scaled4", table.Encoding);
        Assert.Equal(SemanticJumpTableOwnership.Ambiguous, table.Ownership);
        Assert.Equal(SemanticJumpTableRewritePolicy.CopiedAndRetargeted, table.RewritePolicy);
        Assert.Equal(2, table.TableReferenceProducers.Count);
        Assert.False(table.OwnerInventoryComplete);
        Assert.NotEqual(table.TableRange.VirtualAddress, table.OutputRange!.Value.VirtualAddress);

        var decoded = SemanticPlanSnapshotCodec.Decode(result.Plan.SemanticSnapshot.CanonicalBytes!);
        Assert.True(decoded.IsSuccess, string.Join(Environment.NewLine, decoded.Diagnostics));
        var roundTripped = Assert.Single(decoded.Snapshot!.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(2, roundTripped.EntrySize);
        Assert.Equal(4, roundTripped.Scale);
        Assert.Equal(table.Entries, roundTripped.Entries);
        Assert.Equal(table.TableReferenceProducers, roundTripped.TableReferenceProducers);
        Assert.Equal(SemanticJumpTableOwnership.Ambiguous, roundTripped.Ownership);
        Assert.False(roundTripped.OwnerInventoryComplete);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordTableResolvesNegativeDisplacementAndRoundTripsSnapshot()
    {
        var source = ElfFixture.RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            negativeSignedHalfwordDisplacement: true);
        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var table = Assert.Single(result.Plan!.SemanticSnapshot!.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.True(table.IsSigned);
        Assert.Equal(2, table.EntrySize);
        Assert.Equal(4, table.Scale);
        Assert.Equal(new VirtualAddress(0x1228), table.TargetBaseAddress);
        Assert.Equal(-2, table.Entries[0].EncodedValue);
        Assert.Equal(new VirtualAddress(0x1220), table.Entries[0].Target.SourceAddress);
        Assert.True(table.Entries[0].Target.SourceAddress!.Value.Value < table.TargetBaseAddress!.Value.Value);

        var decoded = SemanticPlanSnapshotCodec.Decode(result.Plan.SemanticSnapshot.CanonicalBytes!);
        Assert.True(decoded.IsSuccess, string.Join(Environment.NewLine, decoded.Diagnostics));
        var roundTripped = Assert.Single(decoded.Snapshot!.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(table.TargetBaseAddress, roundTripped.TargetBaseAddress);
        Assert.Equal(table.Entries, roundTripped.Entries);
        Assert.Equal(table.Targets, roundTripped.Targets);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordTableWithTakenInRangeGuardAndExplicitOutOfRangeBranchIsResolved()
    {
        var source = ElfFixture.RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true);
        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var table = Assert.Single(result.Plan!.SemanticSnapshot!.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(2, table.EntrySize);
        Assert.Equal(4, table.Scale);
        Assert.Equal(0x124CUL, table.TableRange.VirtualAddress.Value);
        Assert.Equal(SemanticJumpTableOwnership.Ambiguous, table.Ownership);
        Assert.False(table.OwnerInventoryComplete);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordTableRejectsOutOfRangeFallthroughIntoTheIndexedLoad()
    {
        var source = ElfFixture.RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true);
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(0x200 + (4 * sizeof(uint)), sizeof(uint)),
            0xD503201Fu); // NOP replaces the out-of-range branch, so OOR falls through to LDRH.

        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.False(result.IsSuccess);
        Assert.Null(result.Plan);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains(
                "out-of-range B.LS fallthrough reaches the indexed load",
                StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordGuardRejectsReentryAtConditionalAfterNzcvClobber()
    {
        var source = ElfFixture.RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true,
            reenterConditionalGuardAfterNzcvClobber: true);

        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.False(result.IsSuccess);
        Assert.Null(result.Plan);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains("conditional guard without re-executing its comparison", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordTableBaseProducerMustDominateTheIndexedLoad()
    {
        var source = ElfFixture.RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true,
            branchAroundTableBaseProducer: true);

        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.False(result.IsSuccess);
        Assert.Null(result.Plan);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains("ADRP/ADD table-base producer does not dominate", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordDispatchBackedgeMustRebuildClobberedTableBaseBeforePublication()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true,
            dispatchTargetBackedgeClobbersTableBase: true);
        File.WriteAllBytes(inputPath, source);

        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(
                inputPath,
                outputPath,
                null,
                new FunctionProtectionOptions(
                    new[] { FunctionSelector.ByAddress(0x1200) },
                    new[] { ProtectionPass.ControlFlowFlattening })));

        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains(
                "dispatch target can reach the indexed load without rebuilding the table-base producer",
                StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordDispatchTargetCannotReenterGuardAfterOverwritingCheckedIndex()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true,
            dispatchTargetReentersGuardAfterIndexClobber: true);
        Assert.Equal(0x54000049u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x204, sizeof(uint))));
        Assert.Equal(0x8B22A860u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x21C, sizeof(uint))));
        Assert.Equal(0xD61F0000u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x220, sizeof(uint))));
        Assert.Equal((short)-8, BinaryPrimitives.ReadInt16LittleEndian(source.AsSpan(0x250, sizeof(short))));
        Assert.Equal(0x1204UL, 0x1224UL - (8UL * 4));
        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByAddress(0x1200) },
            new[] { ProtectionPass.ControlFlowFlattening });

        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);

        Assert.False(analysis.IsComplete);
        Assert.Empty(analysis.JumpTableResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains(
                "resolved dispatch destination can reach the indexed load without a fresh bounds guard",
                StringComparison.Ordinal));

        File.WriteAllBytes(inputPath, source);

        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(
                inputPath,
                outputPath,
                null,
                options));

        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains(
                "resolved dispatch destination can reach the indexed load without a fresh bounds guard",
                StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordDispatchCallTargetMustPassFreshGuardBeforePublication()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true,
            dispatchTargetCallsIndexedLoad: true);
        Assert.Equal(0x97FFFFFCu, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x224, sizeof(uint))));
        Assert.Equal(0x1214UL, 0x1224UL - 0x10UL);
        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByAddress(0x1200) },
            new[] { ProtectionPass.ControlFlowFlattening });

        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);

        Assert.False(analysis.IsComplete);
        Assert.Empty(analysis.JumpTableResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains(
                "direct transfer enters the B.LS guarded interval without a fresh bounds guard",
                StringComparison.Ordinal));

        File.WriteAllBytes(inputPath, source);
        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(
                inputPath,
                outputPath,
                null,
                options));

        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains(
                "direct transfer enters the B.LS guarded interval without a fresh bounds guard",
                StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordJumpTableProvesNoReturnBlsFallthroughThroughPublication()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, JumpTableGuardReentryFixturePath));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        Assert.Contains(parsed.File!.RelaRelocations, relocation => relocation.Type == ElfConstants.RArm64Relative);
        Assert.Contains(parsed.File.RelaRelocations, relocation => relocation.Type == ElfConstants.RArm64GlobDat);
        var main = Assert.Single(parsed.File.FunctionSymbols, function => function.IsDynamic && function.Name == "main");
        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(main.Table, main.TableIndex, main.Name, main.Value) },
            new[] { ProtectionPass.ControlFlowFlattening });

        var plan = new FunctionProtectionService().Plan(source, options);

        Assert.True(plan.IsSuccess, string.Join(Environment.NewLine, plan.Diagnostics));
        Assert.Contains(plan.Functions, function => function.Function == main && function.Transformed);
        var table = Assert.Single(plan.Plan!.SemanticSnapshot!.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(0, table.LowerBound);
        Assert.Equal(1, table.UpperBound);
        Assert.Equal(2, table.Entries.Count);

        File.WriteAllBytes(inputPath, source);
        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(inputPath, outputPath, null, options));

        Assert.True(result.Protection.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.True(result.OutputPublished);
        Assert.NotNull(result.Protection.OutputBytes);
        Assert.True(File.Exists(outputPath));
        Assert.True(ElfParser.Parse(result.Protection.OutputBytes!).IsSuccess);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordDispatchReturnWithUnprovenTargetFailsClosedBeforePublication()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true,
            dispatchTargetReturnsToIndexedLoad: true);
        Assert.Equal(0x10FFFF85u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x224, sizeof(uint))));
        Assert.Equal(0xD65F00A0u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x228, sizeof(uint))));
        Assert.Equal(0x1214UL, 0x1224UL - 0x10UL);
        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByAddress(0x1200) },
            new[] { ProtectionPass.ControlFlowFlattening });

        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);
        var returnInstruction = Assert.Single(analysis.Instructions, instruction => instruction.Address == 0x1228);
        Assert.Equal(Aarch64ControlFlowKind.Return, returnInstruction.Decode.Instruction!.ControlFlow);
        Assert.Contains(returnInstruction.Decode.Instruction.Operands, operand =>
            operand.Kind == Aarch64OperandKind.Register
            && operand.Register is { Class: Aarch64RegisterClass.General, Index: 5, Width: 64 });

        Assert.False(analysis.IsComplete);
        Assert.Empty(analysis.JumpTableResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains(
                "resolved dispatch destination can reach the indexed load without a fresh bounds guard",
                StringComparison.Ordinal));

        File.WriteAllBytes(inputPath, source);
        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(
                inputPath,
                outputPath,
                null,
                options));

        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains(
                "resolved dispatch destination can reach the indexed load without a fresh bounds guard",
                StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordDispatchReturnX30AfterExplicitOverwriteFailsClosedBeforePublication()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true,
            dispatchTargetReturnsToIndexedLoadThroughLinkRegister: true);
        Assert.Equal(0x52800080u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x224, sizeof(uint))));
        Assert.Equal(0x10FFFF7Eu, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x228, sizeof(uint))));
        Assert.Equal(0xD65F03C0u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x22C, sizeof(uint))));
        Assert.Equal(0x1214UL, 0x1228UL - 0x14UL);

        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByAddress(0x1200) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);
        var returnInstruction = Assert.Single(analysis.Instructions, instruction => instruction.Address == 0x122C);
        Assert.Equal(Aarch64ControlFlowKind.Return, returnInstruction.Decode.Instruction!.ControlFlow);
        Assert.Contains(returnInstruction.Decode.Instruction.Operands, operand =>
            operand.Kind == Aarch64OperandKind.Register
            && operand.Register is { Class: Aarch64RegisterClass.General, Index: 30, Width: 64 });
        Assert.False(analysis.IsComplete);
        Assert.Empty(analysis.JumpTableResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);

        File.WriteAllBytes(inputPath, source);
        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(inputPath, outputPath, null, options));
        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordDispatchCallCannotTreatClobberedX30AsFunctionExit()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true,
            dispatchTargetCallsBeforeLinkRegisterReturn: true);
        Assert.Equal(0x94000009u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x224, sizeof(uint))));
        Assert.Equal(0xD65F03C0u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x248, sizeof(uint))));

        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByAddress(0x1200) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);
        Assert.False(analysis.IsComplete);
        Assert.Empty(analysis.JumpTableResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);

        File.WriteAllBytes(inputPath, source);
        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(inputPath, outputPath, null, options));
        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordDispatchWithClobberedX30CannotTreatExternalTailBranchAsExit()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableExternalBranchAfterLinkRegisterClobberPie();
        Assert.Equal(0x52800080u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x224, sizeof(uint))));
        Assert.Equal(0x10FFFF7Eu, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x228, sizeof(uint))));
        Assert.Equal(0x14000009u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x22C, sizeof(uint))));
        Assert.Equal(0xD65F03C0u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x250, sizeof(uint))));

        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByAddress(0x1200) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        Assert.Contains(parse.File!.FunctionSymbols, function =>
            function.Name == "tail_target"
            && function.Value == 0x1250
            && function.Size == sizeof(uint));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);
        var externalBranch = Assert.Single(analysis.Instructions, instruction => instruction.Address == 0x122C);
        Assert.Equal(Aarch64ControlFlowKind.DirectBranch, externalBranch.Decode.Instruction!.ControlFlow);
        Assert.Equal(0x1250UL, externalBranch.Decode.Instruction.DirectTarget);
        Assert.False(analysis.IsComplete);
        Assert.Empty(analysis.JumpTableResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);

        File.WriteAllBytes(inputPath, source);
        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(inputPath, outputPath, null, options));
        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordEntryPrefixReturnWithClobberedX30IsUnknownBeforeDispatch()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableEntryPrefixReturnsToIndexedLoadPie();
        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByAddress(0x1200) },
            new[] { ProtectionPass.ControlFlowFlattening });

        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);
        var entryBranch = Assert.Single(analysis.Instructions, instruction => instruction.Address == 0x1200);
        Assert.Equal(Aarch64ControlFlowKind.ConditionalBranch, entryBranch.Decode.Instruction!.ControlFlow);
        Assert.Equal(0x1250UL, entryBranch.Decode.Instruction.DirectTarget);
        var prefixAdr = Assert.Single(analysis.Instructions, instruction => instruction.Address == 0x1250);
        Assert.Equal("adr", prefixAdr.Decode.Instruction!.Mnemonic, ignoreCase: true);
        Assert.Equal(0x1218UL, prefixAdr.Decode.Instruction.DirectTarget);
        var prefixReturn = Assert.Single(analysis.Instructions, instruction => instruction.Address == 0x1254);
        Assert.Equal(Aarch64ControlFlowKind.Return, prefixReturn.Decode.Instruction!.ControlFlow);
        Assert.False(analysis.IsComplete);
        Assert.Empty(analysis.JumpTableResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);

        File.WriteAllBytes(inputPath, source);
        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(inputPath, outputPath, null, options));
        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordEntryPrefixExternalBranchWithClobberedX30IsUnknownBeforeDispatch()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableEntryPrefixBranchesToExternalTailPie();
        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByAddress(0x1200) },
            new[] { ProtectionPass.ControlFlowFlattening });

        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        Assert.Contains(parse.File!.FunctionSymbols, function =>
            function.Name == "tail_target"
            && function.Value == 0x1260
            && function.Size == sizeof(uint));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);
        var entryBranch = Assert.Single(analysis.Instructions, instruction => instruction.Address == 0x1200);
        Assert.Equal(0x1250UL, entryBranch.Decode.Instruction!.DirectTarget);
        var prefixAdr = Assert.Single(analysis.Instructions, instruction => instruction.Address == 0x1250);
        Assert.Equal(0x1218UL, prefixAdr.Decode.Instruction!.DirectTarget);
        var externalBranch = Assert.Single(analysis.Instructions, instruction => instruction.Address == 0x1254);
        Assert.Equal(Aarch64ControlFlowKind.DirectBranch, externalBranch.Decode.Instruction!.ControlFlow);
        Assert.Equal(0x1260UL, externalBranch.Decode.Instruction.DirectTarget);
        Assert.False(analysis.IsComplete);
        Assert.Empty(analysis.JumpTableResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);

        File.WriteAllBytes(inputPath, source);
        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(inputPath, outputPath, null, options));
        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordDispatchCallAtDecodedEndCannotAssumeExternalTailReturnIsTerminal()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableCallAtDecodedRangeEndToExternalTailPie();
        Assert.Equal(0x14000007u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x244, sizeof(uint))));
        Assert.Equal(0x97FFFFFEu, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x24C, sizeof(uint))));
        Assert.Equal(0xD65F03C0u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x260, sizeof(uint))));

        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByAddress(0x1200) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        Assert.Contains(parse.File!.FunctionSymbols, function =>
            function.Name == "tail_target"
            && function.Value == 0x1260
            && function.Size == sizeof(uint));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);
        var finalInstruction = Assert.Single(analysis.Instructions, instruction => instruction.Address == 0x124C);
        Assert.Equal(Aarch64ControlFlowKind.DirectCall, finalInstruction.Decode.Instruction!.ControlFlow);
        Assert.Equal(0x1244UL, finalInstruction.Decode.Instruction.DirectTarget);
        var calleeTailBranch = Assert.Single(analysis.Instructions, instruction => instruction.Address == 0x1244);
        Assert.Equal(Aarch64ControlFlowKind.DirectBranch, calleeTailBranch.Decode.Instruction!.ControlFlow);
        Assert.Equal(0x1260UL, calleeTailBranch.Decode.Instruction.DirectTarget);
        Assert.False(analysis.IsComplete);
        Assert.Empty(analysis.JumpTableResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);

        File.WriteAllBytes(inputPath, source);
        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(inputPath, outputPath, null, options));
        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordCallAtDecodedEndToLoopFailsClosedOnMissingContinuation()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableCallAtDecodedRangeEndToInFunctionLoopPie();
        Assert.Equal(0x14000000u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x244, sizeof(uint))));
        Assert.Equal(0x97FFFFFEu, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x24C, sizeof(uint))));

        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByAddress(0x1200) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);
        var loop = Assert.Single(analysis.Instructions, instruction => instruction.Address == 0x1244);
        Assert.Equal(Aarch64ControlFlowKind.DirectBranch, loop.Decode.Instruction!.ControlFlow);
        Assert.Equal(0x1244UL, loop.Decode.Instruction.DirectTarget);
        var finalCall = Assert.Single(analysis.Instructions, instruction => instruction.Address == 0x124C);
        Assert.Equal(Aarch64ControlFlowKind.DirectCall, finalCall.Decode.Instruction!.ControlFlow);
        Assert.Equal(0x1244UL, finalCall.Decode.Instruction.DirectTarget);
        Assert.False(analysis.IsComplete);
        Assert.Empty(analysis.JumpTableResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);

        File.WriteAllBytes(inputPath, source);
        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(inputPath, outputPath, null, options));
        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordDispatchNonControlFallthroughAtFunctionEndFailsClosedBeforePublication()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true,
            dispatchTargetFallsThroughFunctionEnd: true);
        Assert.Equal(0xD503201Fu, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x24C, sizeof(uint))));
        Assert.Equal((short)10, BinaryPrimitives.ReadInt16LittleEndian(source.AsSpan(0x256, sizeof(short))));

        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByAddress(0x1200) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);
        Assert.False(analysis.IsComplete);
        Assert.Empty(analysis.JumpTableResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);

        File.WriteAllBytes(inputPath, source);
        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(inputPath, outputPath, null, options));
        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SignedHalfwordDispatchConditionalFallthroughAtFunctionEndFailsClosedBeforePublication()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true,
            dispatchTargetConditionalFallsThroughFunctionEnd: true);

        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByAddress(0x1200) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var parse = ElfParser.Parse(source);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File, selected);
        var finalBranch = Assert.Single(analysis.Instructions, instruction => instruction.Address == 0x124C);
        Assert.Equal(Aarch64ControlFlowKind.ConditionalBranch, finalBranch.Decode.Instruction!.ControlFlow);
        Assert.Equal(0x1248UL, finalBranch.Decode.Instruction.DirectTarget);
        Assert.False(analysis.IsComplete);
        Assert.Empty(analysis.JumpTableResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);

        File.WriteAllBytes(inputPath, source);
        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(inputPath, outputPath, null, options));
        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeJumpTableWithCheckedIndexClobberedByTableBaseFailsClosedBeforePublication()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableFunctionPie(clobberCheckedIndexWithTableBase: true);
        File.WriteAllBytes(inputPath, source);

        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(
                inputPath,
                outputPath,
                null,
                new FunctionProtectionOptions(
                    new[] { FunctionSelector.ByAddress(0x1200) },
                    new[] { ProtectionPass.ControlFlowFlattening })));

        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        var diagnostic = Assert.Single(result.Diagnostics, candidate =>
            candidate.Code == DiagnosticCode.IndirectTargetUnresolved);
        Assert.Contains("aliases the table-base register", diagnostic.Message, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void FlatteningPreservesFallthroughLastInstructionAndMapsRewrittenDirectBranch()
    {
        // The selected relative jump table supplies case0/case1. Make case0's
        // RET a direct B to case1's RET, splitting case1 after its ordinary
        // MOV. A plain block-final MOV must not be silently discarded while
        // its successor becomes a dispatcher state transition.
        var source = ElfFixture.RelativeJumpTableFunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(0x200 + (9 * sizeof(uint)), sizeof(uint)),
            0x14000002u); // B +8 from VA 0x1224 to 0x122C

        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var plan = Assert.IsType<ProtectionPlan>(result.Plan);
        var region = Assert.Single(plan.Regions);
        var map = Assert.IsType<SemanticPlanSnapshot>(plan.SemanticSnapshot)
            .AddressMap;
        Assert.NotNull(map);

        var ordinary = Assert.Single(map.Entries, entry =>
            entry.Identity.Kind == SemanticEntityKind.Instruction
            && entry.SourceAddress.Value == 0x1228);
        var branch = Assert.Single(map.Entries, entry =>
            entry.Identity.Kind == SemanticEntityKind.Instruction
            && entry.SourceAddress.Value == 0x1224);

        var ordinaryOffset = checked((int)(ordinary.OutputAddress.Value - 0x1200));
        var branchOffset = checked((int)(branch.OutputAddress.Value - 0x1200));
        Assert.InRange(ordinaryOffset, 0, region.CodeBytes.Length - sizeof(uint));
        Assert.InRange(branchOffset, 0, region.CodeBytes.Length - sizeof(uint));
        // The synthetic case1 instruction must really be present in the
        // output, not merely represented by an invented semantic binding.
        Assert.Equal(
            0x52800CE0u,
            BinaryPrimitives.ReadUInt32LittleEndian(
                region.CodeBytes.AsSpan(ordinaryOffset, sizeof(uint))));
        // The direct source branch is intentionally rewritten to a real
        // dispatcher state instruction rather than copied as an old PC-relative B.
        Assert.NotEqual(
            0x14000002u,
            BinaryPrimitives.ReadUInt32LittleEndian(
                region.CodeBytes.AsSpan(branchOffset, sizeof(uint))));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void JumpTableWhoseIndexIsClobberedThroughXRegisterFailsClosed()
    {
        // The bounds check proves W0 in [0,3], but ADRP/ADD now write X0
        // before LDRSW indexes the table using W0. W0 and X0 alias.
        // Without the cross-width clobber guard this source may be wrongly
        // promoted as a bounded jump table.
        var source = ElfFixture.RelativeJumpTableFunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(0x200 + 8, sizeof(uint)), 0x90000000u); // ADRP X0
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(0x200 + 12, sizeof(uint)), 0x91092000u); // ADD X0,X0,#0x248
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(0x200 + 16, sizeof(uint)), 0xB8A05802u); // LDRSW X2,[X0,W0,UXTW#2]

        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.False(result.IsSuccess);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains("aliases the table-base register", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("ldrsw-index-alias")]
    [InlineData("target-add-index-alias")]
    [InlineData("adr-overwrites-displacement")]
    [Trait("Category", "Protect")]
    public void RelativeJumpTableChecksArchitecturalRegisterAliasesAtTheirUsePoint(string mutation)
    {
        var source = ElfFixture.RelativeJumpTableFunctionPie();
        switch (mutation)
        {
            case "ldrsw-index-alias":
            {
                var offset = 0x200 + (4 * sizeof(uint));
                var encoding = BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(offset, sizeof(uint)));
                BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(offset, sizeof(uint)), encoding & ~0x1Fu);
                BinaryPrimitives.WriteUInt32LittleEndian(
                    source.AsSpan(0x200 + (6 * sizeof(uint)), sizeof(uint)),
                    0x8B000061u); // ADD X1, X3, X0 keeps the recognized chain while aliasing W0.
                break;
            }
            case "target-add-index-alias":
                BinaryPrimitives.WriteUInt32LittleEndian(
                    source.AsSpan(0x200 + (6 * sizeof(uint)), sizeof(uint)),
                    0x8B020060u); // ADD X0, X3, X2
                BinaryPrimitives.WriteUInt32LittleEndian(
                    source.AsSpan(0x200 + (7 * sizeof(uint)), sizeof(uint)),
                    0xD61F0000u); // BR X0
                break;
            case "adr-overwrites-displacement":
            {
                var offset = 0x200 + (5 * sizeof(uint));
                var encoding = BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(offset, sizeof(uint)));
                BinaryPrimitives.WriteUInt32LittleEndian(
                    source.AsSpan(offset, sizeof(uint)),
                    (encoding & ~0x1Fu) | 2u); // ADR X2 aliases the LDRSW destination.
                BinaryPrimitives.WriteUInt32LittleEndian(
                    source.AsSpan(0x200 + (6 * sizeof(uint)), sizeof(uint)),
                    0x8B020041u); // ADD X1, X2, X2 keeps the recognized chain.
                break;
            }
            default:
                throw new ArgumentOutOfRangeException(nameof(mutation));
        }

        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        if (mutation == "adr-overwrites-displacement")
        {
            Assert.False(result.IsSuccess);
            Assert.Null(result.Plan);
            Assert.Contains(result.Diagnostics, diagnostic =>
                diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
                && diagnostic.Message.Contains("overwrites the loaded signed displacement", StringComparison.Ordinal));
            return;
        }

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var table = Assert.Single(result.Plan!.SemanticSnapshot!.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(4, table.Entries.Count);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeJumpTableWithOutOfClosureEntryFailsClosed()
    {
        var source = ElfFixture.RelativeJumpTableFunctionPie(malformedTableEntry: true);
        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.False(result.IsSuccess);
        Assert.Null(result.Plan);
        Assert.Contains(
            result.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
                && diagnostic.Message == "A signed relative jump-table entry resolves outside the selected function closure.");
        Assert.Equal("PassUnsupported", ProtectionOutcome(Assert.Single(result.Functions)));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void DirectBranchOutsideSelectedFunctionIsClassifiedAsPassUnsupported()
    {
        var source = ElfFixture.ExactIndirectBranchFunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(0x200, sizeof(uint)), 0x14000040u);

        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.AddressUnmapped
            && diagnostic.Message.Contains("branch target outside its symbol range", StringComparison.Ordinal));
        Assert.Equal("PassUnsupported", ProtectionOutcome(Assert.Single(result.Functions)));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void DirectTailBranchToUniqueFunctionEntryIsFlattenedAsATerminalTransfer()
    {
        var source = ElfFixture.DirectTailTransferToSymbolPie();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));

        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByName("tail_selected") },
            new[] { ProtectionPass.ControlFlowFlattening });
        var planResult = new FunctionProtectionService().Plan(source, options);
        Assert.True(planResult.IsSuccess, string.Join(Environment.NewLine, planResult.Diagnostics));
        AssertExternalTailTarget(Assert.IsType<ProtectionPlan>(planResult.Plan), 0x1240);

        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            options);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.OutputBytes);
        Assert.Contains(result.Functions, function => function.Function.Name == "tail_selected" && function.Transformed);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RehydratedExternalTailBranchStillTargetsItsSourceOwnedFunction()
    {
        var source = ElfFixture.DirectTailTransferToSymbolPie();
        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByName("tail_selected") },
            new[] { ProtectionPass.ControlFlowFlattening });
        var plan = new FunctionProtectionService().Plan(source, options);
        Assert.True(plan.IsSuccess, string.Join(Environment.NewLine, plan.Diagnostics));
        Assert.Contains(Assert.IsType<ProtectionPlan>(plan.Plan).SemanticSnapshot!.Plan.Fixups,
            fixup => fixup.Kind == SemanticFixupKind.Branch26
                && fixup.SourceAddress.Value == 0x1200
                && fixup.Target.SourceAddress?.Value == 0x1240);

        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            options);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.OutputBytes);
        var parsed = ElfParser.Parse(result.OutputBytes!);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));

        var decoder = new AsmStoneAdapter();
        var externalBranches = parsed.File!.ProgramHeaders
            .Where(segment => segment.Type == ElfConstants.PtLoad
                && (segment.Flags & ElfConstants.PfX) != 0
                && segment.Offset >= (ulong)source.Length)
            .SelectMany(segment => Enumerable.Range(0, checked((int)(segment.FileSize / sizeof(uint))))
                .Select(index =>
                {
                    var fileOffset = checked((int)segment.Offset + index * sizeof(uint));
                    var address = checked(segment.VirtualAddress + (ulong)index * sizeof(uint));
                    var encoding = BinaryPrimitives.ReadUInt32LittleEndian(
                        result.OutputBytes!.AsSpan(fileOffset, sizeof(uint)));
                    return decoder.Decode(encoding, address).Instruction;
                }))
            .Where(instruction => instruction?.ControlFlow == Aarch64ControlFlowKind.DirectBranch
                && instruction.DirectTarget == 0x1240)
            .ToArray();

        Assert.Single(externalBranches);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void DirectTailBranchToUniqueFdeOwnedRangeIsFlattenedAsATerminalTransfer()
    {
        var source = ElfFixture.DirectTailTransferToFdeOwnedRangePie();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));

        var unwind = UrProtect.Core.UnwindMetadata.UnwindMetadataParser.Parse(parsed.File!);
        Assert.True(unwind.IsSuccess, string.Join(Environment.NewLine, unwind.Diagnostics));
        var fde = Assert.Single(unwind.Model!.Fdes, candidate => candidate.InitialLocation == 0x1400);
        Assert.Equal(0x20UL, fde.AddressRange);
        Assert.DoesNotContain(parsed.File!.FunctionSymbols, function => function.Value == 0x1400);

        var selectedFunction = Assert.Single(
            parsed.File.FunctionSymbols,
            function => function.Name == "selected");
        var architectureAnalysis = new Aarch64FunctionAnalyzer().Analyze(parsed.File, selectedFunction);
        Assert.False(architectureAnalysis.IsComplete);
        Assert.Contains(architectureAnalysis.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.AddressUnmapped);

        var options = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByName("selected") },
            new[] { ProtectionPass.ControlFlowFlattening });
        var planResult = new FunctionProtectionService().Plan(source, options);
        Assert.True(planResult.IsSuccess, string.Join(Environment.NewLine, planResult.Diagnostics));
        AssertExternalTailTarget(Assert.IsType<ProtectionPlan>(planResult.Plan), 0x1400);
        var ownerDiagnostics = new DiagnosticBag();
        Assert.True(SemanticRelativeRelocationOwnerContract.ValidateSourceElf(
            parsed.File,
            planResult.Plan.SemanticSnapshot!,
            new UnwindFdeOwnerEvidenceProvider(parsed.File),
            ownerDiagnostics), string.Join(Environment.NewLine, ownerDiagnostics.ToArray()));

        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            options);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.OutputBytes);
        Assert.Contains(result.Functions, function => function.Function.Name == "selected" && function.Transformed);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void DirectTailBranchWithConflictingFunctionExtentsRemainsUnsupported()
    {
        var source = ElfFixture.DirectTailTransferToAmbiguousSymbolPie();
        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tail_selected") },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.AddressUnmapped
            && diagnostic.Message.Contains("branch target outside its symbol range", StringComparison.Ordinal));
        Assert.Equal("PassUnsupported", ProtectionOutcome(Assert.Single(result.Functions)));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeJumpTableWithTargetOutsideExecutableLoadRangeFailsBeforePublication()
    {
        using var temporary = new TemporaryDirectory();
        var inputPath = temporary.Path("input.elf");
        var outputPath = temporary.Path("protected.elf");
        var source = ElfFixture.RelativeJumpTableFunctionPie(outOfExecutableLoadRangeTableEntry: true);
        File.WriteAllBytes(inputPath, source);

        var result = new FunctionProtectionWorkflow().Execute(
            new FunctionProtectionCommandRequest(
                inputPath,
                outputPath,
                null,
                new FunctionProtectionOptions(
                    new[] { FunctionSelector.ByAddress(0x1200) },
                    new[] { ProtectionPass.ControlFlowFlattening })));

        Assert.False(result.Protection.IsSuccess);
        Assert.False(result.OutputPublished);
        Assert.Null(result.Protection.OutputBytes);
        Assert.False(File.Exists(outputPath));
        var diagnostic = Assert.Single(result.Diagnostics, candidate =>
            candidate.Code == DiagnosticCode.IndirectTargetUnresolved);
        Assert.Equal(
            "A signed relative jump-table entry resolves outside an executable PT_LOAD range.",
            diagnostic.Message);
        Assert.Equal("ProvenUnsafe", ProtectionOutcome(Assert.Single(result.Protection.Functions)));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void IndirectCallRemainsFailClosedWithStableDiagnostic()
    {
        var source = ElfFixture.ExactIndirectBranchFunctionPie(useIndirectCall: true);
        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
        Assert.Contains(
            result.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
        Assert.Equal("CandidateNeedsValidation", ProtectionOutcome(Assert.Single(result.Functions)));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SelectedFunctionAnalysisDoesNotAssumeHostContextRootByDefault()
    {
        var source = ElfFixture.HostContextJoinCallbackIntactPie();
        var parse = ElfParser.Parse(source);
        Assert.NotNull(parse.File);
        var entry = HostContextEntryFunction(parse.File!, 22 * sizeof(uint));

        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File!, entry);

        Assert.Equal(Aarch64FunctionAnalysisStatus.IncompleteControlFlow, analysis.Status);
        Assert.Empty(analysis.RuntimeIndirectCallResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void HostContextEntryCallbackPublishesWithVerifiedClosedEntryInventory()
    {
        using var temporary = new TemporaryDirectory();
        var sourcePath = temporary.Path("input.elf");
        var artifactPath = temporary.Path("protected-image.bin");
        var rolePath = temporary.Path("protected-image.json");
        var manifestPath = temporary.Path("SHA256SUMS");
        var stagePath = temporary.Path("stage.json");
        var source = ElfFixture.HostContextJoinCallbackIntactPie();
        File.WriteAllBytes(sourcePath, source);
        var parse = ElfParser.Parse(source);
        Assert.NotNull(parse.File);
        var entry = HostContextEntryFunction(parse.File!, 22 * sizeof(uint));
        var proofContext = CreateHostContextProofContext(parse.File!);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parse.File!, entry, proofContext);

        var command = ProtectedImageCommandWorkflow.Execute(new ProtectedImageCommandRequest(
            sourcePath,
            artifactPath,
            rolePath,
            manifestPath,
            stagePath,
            null,
            "host-context-entry-proof",
            ProtectedImageProfile.HostContextEntry,
            "host-context-proof-test",
            null,
            "urprotect.rehydrator.v1",
            null,
            null,
            new[] { FunctionSelector.ByIdentity(entry.Table, entry.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening },
            Array.Empty<string>(),
            "test"));

        Assert.True(
            analysis.Status == Aarch64FunctionAnalysisStatus.Complete,
            string.Join(Environment.NewLine, analysis.Diagnostics));
        var callback = Assert.Single(analysis.RuntimeIndirectCallResolutions);
        Assert.Equal(Aarch64RuntimeIndirectCallOwnerKind.HostContextCallback, callback.OwnerKind);
        Assert.Equal(HostContextContract.JoinImageThreadCallbackOffset, callback.HostContextFieldOffset);
        Assert.True(command.IsSuccess, string.Join(Environment.NewLine, command.Diagnostics));
        Assert.True(command.Published);
        Assert.NotNull(command.Role);
        Assert.True(File.Exists(artifactPath));
        Assert.True(File.Exists(rolePath));
    }

    [Theory]
    [InlineData(0, true)] // B.EQ skips the call for null; fallthrough proves non-null.
    [InlineData(1, false)] // B.NE skips the call for non-null; fallthrough is unsafe.
    [Trait("Category", "Protect")]
    public void HostContextCallbackCompareBranchGuardUsesTheNonNullEdge(int conditionCode, bool expectedSuccess)
    {
        var source = ElfFixture.HostContextJoinCallbackCmpBranchPie(conditionCode);
        var parse = ElfParser.Parse(source);
        Assert.NotNull(parse.File);
        var entry = HostContextEntryFunction(parse.File!, 22 * sizeof(uint));

        var analysis = AnalyzeWithTestClosedEntryEvidence(
            parse.File!,
            entry,
            CreateHostContextProofContext(parse.File!));

        Assert.Equal(expectedSuccess, analysis.Status == Aarch64FunctionAnalysisStatus.Complete);
        if (expectedSuccess)
        {
            var callback = Assert.Single(analysis.RuntimeIndirectCallResolutions);
            Assert.Equal(Aarch64RuntimeIndirectCallOwnerKind.HostContextCallback, callback.OwnerKind);
            Assert.Equal(HostContextContract.JoinImageThreadCallbackOffset, callback.HostContextFieldOffset);
        }
        else
        {
            Assert.Empty(analysis.RuntimeIndirectCallResolutions);
            Assert.Contains(analysis.Diagnostics, diagnostic =>
                diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
                && diagnostic.Message.Contains("non-null", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void HostContextProfileDoesNotApplyEntryProofToNonEntrySymbolIdentity()
    {
        using var temporary = new TemporaryDirectory();
        var sourcePath = temporary.Path("input.elf");
        var artifactPath = temporary.Path("protected-image.bin");
        var rolePath = temporary.Path("protected-image.json");
        var manifestPath = temporary.Path("SHA256SUMS");
        var stagePath = temporary.Path("stage.json");
        var source = ElfFixture.HostContextJoinCallbackIntactPie();
        File.WriteAllBytes(sourcePath, source);
        var parse = ElfParser.Parse(source);
        Assert.NotNull(parse.File);
        var entry = HostContextEntryFunction(parse.File!);
        var nonEntry = Assert.Single(parse.File.FunctionSymbols, function =>
            !function.IsDynamic
            && function.Value == entry.Value
            && function.Size == entry.Size);
        var proofContext = CreateHostContextProofContext(parse.File!);

        var analysis = AnalyzeWithTestClosedEntryEvidence(parse.File!, nonEntry, proofContext);
        var command = ProtectedImageCommandWorkflow.Execute(new ProtectedImageCommandRequest(
            sourcePath,
            artifactPath,
            rolePath,
            manifestPath,
            stagePath,
            null,
            "host-context-non-entry-proof",
            ProtectedImageProfile.HostContextEntry,
            "host-context-proof-test",
            null,
            "urprotect.rehydrator.v1",
            null,
            null,
            new[] { FunctionSelector.ByIdentity(nonEntry.Table, nonEntry.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening },
            Array.Empty<string>(),
            "test"));

        Assert.Equal(Aarch64FunctionAnalysisStatus.IncompleteControlFlow, analysis.Status);
        Assert.Empty(analysis.RuntimeIndirectCallResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
        Assert.False(command.IsSuccess);
        Assert.False(command.Published);
        Assert.Null(command.Role);
        Assert.False(File.Exists(artifactPath));
        Assert.False(File.Exists(rolePath));
        Assert.Contains(command.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void HostContextProofContextCannotBeReusedForDifferentSourceBytes()
    {
        var original = ElfFixture.HostContextJoinCallbackIntactPie();
        var originalParse = ElfParser.Parse(original);
        Assert.NotNull(originalParse.File);
        var proofContext = CreateHostContextProofContext(originalParse.File!);
        var changedSource = original.ToArray();
        changedSource[^1] ^= 1;
        var changedParse = ElfParser.Parse(changedSource);
        Assert.NotNull(changedParse.File);
        var entry = HostContextEntryFunction(changedParse.File!);
        Assert.Equal(proofContext.EntryFunction, entry);

        var analysis = AnalyzeWithTestClosedEntryEvidence(changedParse.File!, entry, proofContext);

        Assert.Equal(Aarch64FunctionAnalysisStatus.IncompleteControlFlow, analysis.Status);
        Assert.Empty(analysis.RuntimeIndirectCallResolutions);
        Assert.Contains(analysis.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void StoreInvalidatesHostContextComparisonUsedForLaterSizeGuard()
    {
        var source = ElfFixture.HostContextSizeStoreAfterComparisonPie();
        var parse = ElfParser.Parse(source);
        Assert.NotNull(parse.File);
        var function = HostContextEntryFunction(parse.File!, 20 * sizeof(uint));

        var analysis = AnalyzeWithTestClosedEntryEvidence(
            parse.File,
            function,
            CreateHostContextProofContext(parse.File));
        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(function.Table, function.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.Equal(Aarch64FunctionAnalysisStatus.IncompleteControlFlow, analysis.Status);
        Assert.Contains(analysis.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains("lacks dominating table-size", StringComparison.Ordinal));
        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
    }

    [Theory]
    [InlineData(0xF83F813Fu)] // GNU as: SWP XZR, XZR, [X9] stores zero and discards the old value.
    [InlineData(0xF8EA813Fu)] // GNU as: SWPAL X10, XZR, [X9] stores X10 and discards the old value.
    [InlineData(0xF8FF812Au)] // GNU as: SWPAL XZR, X10, [X9] stores zero and returns the old value in X10.
    [Trait("Category", "Protect")]
    public void AtomicSwapOperandsAfterJoinGuardFailClosedBeforePublication(uint swapEncoding)
    {
        var source = ElfFixture.HostContextJoinCallbackAddressBearingMutationPie(swapEncoding);
        var parse = ElfParser.Parse(source);
        Assert.NotNull(parse.File);
        var function = HostContextEntryFunction(parse.File!, 22 * sizeof(uint));

        var analysis = AnalyzeWithTestClosedEntryEvidence(
            parse.File,
            function,
            CreateHostContextProofContext(parse.File));
        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(function.Table, function.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.Equal(Aarch64FunctionAnalysisStatus.IncompleteControlFlow, analysis.Status);
        var diagnostic = Assert.Single(analysis.Diagnostics, candidate =>
            candidate.Code == DiagnosticCode.IndirectTargetUnresolved);
        Assert.Equal((ulong?)0x1240, diagnostic.Offset);
        Assert.Contains("lacks dominating", diagnostic.Message, StringComparison.Ordinal);
        Assert.Empty(analysis.RuntimeIndirectCallResolutions);
        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ImplicitAddressBearingMemoryWriteFailsClosedBeforePublication()
    {
        const uint dcZvaX9 = 0xD50B7429u; // GNU as: DC ZVA, X9; backend provides no explicit Memory operand.
        var source = ElfFixture.HostContextJoinCallbackAddressBearingMutationPie(dcZvaX9);
        var parsed = ElfParser.Parse(source);
        Assert.NotNull(parsed.File);
        var function = HostContextEntryFunction(parsed.File!, 22 * sizeof(uint));

        var analysis = AnalyzeWithTestClosedEntryEvidence(
            parsed.File,
            function,
            CreateHostContextProofContext(parsed.File));
        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(function.Table, function.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.Equal(Aarch64FunctionAnalysisStatus.IncompleteControlFlow, analysis.Status);
        var diagnostic = Assert.Single(analysis.Diagnostics, candidate =>
            candidate.Code == DiagnosticCode.IndirectTargetUnresolved);
        Assert.Equal((ulong?)0x1240, diagnostic.Offset);
        Assert.Contains("lacks dominating", diagnostic.Message, StringComparison.Ordinal);
        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void UnclassifiedMemoryEffectFailsClosedBeforePublication()
    {
        var source = ElfFixture.HostContextJoinCallbackAddressBearingMutationPie(0xC89FFD3Fu);
        var backend = new AsmStoneAdapter();
        var decoder = new AsmStoneAdapter((encoding, address) =>
        {
            var decoded = backend.Decode(encoding, address);
            return address == 0x1238 && decoded.Instruction is { } instruction
                ? new Aarch64DecodeResult(
                    decoded.Status,
                    instruction with { MemoryEffect = Aarch64MemoryEffect.Unclassified },
                    decoded.Diagnostic)
                : decoded;
        });
        var parsed = ElfParser.Parse(source);
        Assert.NotNull(parsed.File);
        var function = HostContextEntryFunction(parsed.File!, 22 * sizeof(uint));

        var analysis = AnalyzeWithTestClosedEntryEvidence(
            parsed.File,
            function,
            CreateHostContextProofContext(parsed.File),
            decoder);
        var result = new ProtectionWorkflow(new FunctionProtectionService(decoder)).ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(function.Table, function.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.Equal(Aarch64FunctionAnalysisStatus.IncompleteControlFlow, analysis.Status);
        Assert.Contains(analysis.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Offset == 0x1240);
        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ReleaseStoreAfterJoinGuardFailsClosedBeforePublication()
    {
        var source = ElfFixture.HostContextJoinClearedByReleaseStorePie();
        var parse = ElfParser.Parse(source);
        Assert.NotNull(parse.File);
        var function = HostContextEntryFunction(parse.File!, 22 * sizeof(uint));

        var analysis = AnalyzeWithTestClosedEntryEvidence(
            parse.File,
            function,
            CreateHostContextProofContext(parse.File));
        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(function.Table, function.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.Equal(Aarch64FunctionAnalysisStatus.IncompleteControlFlow, analysis.Status);
        Assert.Contains(analysis.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Offset == 0x1240);
        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ProducerOverflowPropagatesAcrossControlFlowMerge()
    {
        var parse = ElfParser.Parse(ElfFixture.HostContextCallbackProducerMergePie());
        Assert.NotNull(parse.File);
        var function = HostContextEntryFunction(parse.File!);
        var proofContext = CreateHostContextProofContext(parse.File!);

        var analysis = AnalyzeWithTestClosedEntryEvidence(parse.File!, function, proofContext);

        Assert.Equal(Aarch64FunctionAnalysisStatus.IncompleteControlFlow, analysis.Status);
        Assert.Contains(analysis.Diagnostics, candidate =>
            candidate.Code == DiagnosticCode.IndirectTargetUnresolved
            && candidate.Message.Contains("64-producer", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void UnprovenThreadPointerStoreInvalidatesHostContextGuards()
    {
        var source = ElfFixture.HostContextCallbackWithUnrelatedTlsStorePie();
        var parse = ElfParser.Parse(source);
        Assert.NotNull(parse.File);
        var function = HostContextEntryFunction(parse.File!);

        var analysis = AnalyzeWithTestClosedEntryEvidence(
            parse.File,
            function,
            CreateHostContextProofContext(parse.File));
        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(function.Table, function.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.Equal(Aarch64FunctionAnalysisStatus.IncompleteControlFlow, analysis.Status);
        Assert.Contains(analysis.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
    }

    [Theory]
    [InlineData(62, true)]
    [InlineData(63, false)]
    [Trait("Category", "Protect")]
    public void ProducerChainLimitIsExactAndOverflowFailsClosed(int moveAliasCount, bool expectedSuccess)
    {
        var parse = ElfParser.Parse(ElfFixture.HostContextCallbackProducerChainPie(moveAliasCount));
        Assert.NotNull(parse.File);
        var function = HostContextEntryFunction(parse.File!);

        var analysis = AnalyzeWithTestClosedEntryEvidence(
            parse.File,
            function,
            CreateHostContextProofContext(parse.File));

        Assert.Equal(expectedSuccess, analysis.Status == Aarch64FunctionAnalysisStatus.Complete);
        if (expectedSuccess)
        {
            var call = Assert.Single(analysis.RuntimeIndirectCallResolutions);
            Assert.Equal(64, call.ProducerAddresses.Count);
        }
        else
        {
            var diagnostic = Assert.Single(analysis.Diagnostics, candidate =>
                candidate.Code == DiagnosticCode.IndirectTargetUnresolved);
            Assert.Contains("64-producer", diagnostic.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void UnknownCallInvalidatesX19HostContextProvenanceBeforeReloadedCallback()
    {
        var source = ElfFixture.HostContextCallbackAfterUnknownCallPie();
        var parse = ElfParser.Parse(source);
        Assert.NotNull(parse.File);
        var function = HostContextEntryFunction(parse.File!, 19 * sizeof(uint));

        var analysis = AnalyzeWithTestClosedEntryEvidence(
            parse.File,
            function,
            CreateHostContextProofContext(parse.File));
        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(function.Table, function.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.Equal(Aarch64FunctionAnalysisStatus.IncompleteControlFlow, analysis.Status);
        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
        var diagnostic = Assert.Single(
            analysis.Diagnostics,
            candidate => candidate.Code == DiagnosticCode.IndirectTargetUnresolved);
        Assert.Equal((ulong?)0x123C, diagnostic.Offset);
        Assert.Contains("target provenance is missing", diagnostic.Message, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void HostCallbackInvalidatesEscapedStackFactsBeyondItsOutputSlot()
    {
        const ulong functionSize = 34 * sizeof(uint);
        var parse = ElfParser.Parse(ElfFixture.HostContextCallbackWithEscapedStackArgumentPie());
        Assert.NotNull(parse.File);
        var function = HostContextEntryFunction(parse.File!, functionSize);

        var analysis = AnalyzeWithTestClosedEntryEvidence(
            parse.File,
            function,
            CreateHostContextProofContext(parse.File));

        Assert.Equal(Aarch64FunctionAnalysisStatus.IncompleteControlFlow, analysis.Status);
        var diagnostic = Assert.Single(
            analysis.Diagnostics,
            candidate => candidate.Code == DiagnosticCode.IndirectTargetUnresolved);
        Assert.Equal((ulong?)0x1278, diagnostic.Offset);
        Assert.Contains("target provenance is missing", diagnostic.Message, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void CombinedPassesUseTheRequiredFlattenThenPermutationOrder()
    {
        var order = ProtectionPassOrdering.Normalize(new[]
        {
            ProtectionPass.RegisterPermutation,
            ProtectionPass.ControlFlowFlattening,
            ProtectionPass.RegisterPermutation,
        });

        Assert.Equal(
            new[] { ProtectionPass.ControlFlowFlattening, ProtectionPass.RegisterPermutation },
            order);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void FailedSelectedTransformationIsAtomic()
    {
        var source = WithProgramHeaderSlot(ReadVersionedFixture());
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.Table == ElfSymbolTableKind.Static && function.TableIndex == 23);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parsed.File, selected);
        Assert.True(analysis.IsComplete, string.Join(Environment.NewLine, analysis.Diagnostics));

        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 23) },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
        Assert.Contains(
            result.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.FunctionResourceUnavailable);
        var failedFunction = Assert.Single(result.Functions);
        Assert.Equal("PassUnsupported", ProtectionOutcome(failedFunction));
        Assert.NotNull(failedFunction.ResourcePlan);
        Assert.False(failedFunction.ResourcePlan!.IsSufficient);
        Assert.Equal(
            "Register permutation requires both x9 and x10 to carry function values.",
            failedFunction.ResourcePlan.FailureReason);
        Assert.Equal(new[] { ProtectionPass.RegisterPermutation }, failedFunction.AttemptedPasses);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void MixedSelectionRemainsAtomicWithoutTheOptInPolicy()
    {
        var source = WithProgramHeaderSlot(
            ElfFixture.VersionedFixtureWithRegisterPermutationCapableV2(ReadVersionedFixture()));
        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[]
                {
                    FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 23),
                    FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 21),
                },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.FunctionResourceUnavailable);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void OptInSkipsOnlyThePostAnalysisRegisterResourceLimitation()
    {
        var source = WithProgramHeaderSlot(
            ElfFixture.VersionedFixtureWithRegisterPermutationCapableV2(ReadVersionedFixture()));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var skipped = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.Table == ElfSymbolTableKind.Static && function.TableIndex == 23);
        var transformed = Assert.Single(parsed.File.FunctionSymbols, function =>
            function.Table == ElfSymbolTableKind.Static && function.TableIndex == 21);

        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[]
                {
                    FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 23),
                    FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 21),
                },
                new[] { ProtectionPass.RegisterPermutation })
            {
                FallbackPolicy = FunctionProtectionFallbackPolicy.SkipInsufficientRegisterResources,
            });

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.OutputBytes);
        var skippedResult = Assert.Single(result.Functions, function => function.Function.TableIndex == 23);
        Assert.Equal(FunctionProtectionDisposition.RetainedOriginal, skippedResult.Disposition);
        Assert.Equal("PassUnsupported", ProtectionOutcome(skippedResult));
        Assert.False(skippedResult.Transformed);
        Assert.Equal(new[] { ProtectionPass.RegisterPermutation }, skippedResult.AttemptedPasses);
        Assert.Empty(skippedResult.AppliedPasses);
        Assert.Contains(skippedResult.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.FunctionResourceUnavailable);

        var transformedResult = Assert.Single(result.Functions, function => function.Function.TableIndex == 21);
        Assert.Equal(FunctionProtectionDisposition.Transformed, transformedResult.Disposition);
        Assert.True(transformedResult.Transformed);
        Assert.Equal(new[] { ProtectionPass.RegisterPermutation }, transformedResult.AttemptedPasses);
        Assert.Equal(new[] { ProtectionPass.RegisterPermutation }, transformedResult.AppliedPasses);

        Assert.True(parsed.File.LoadMap.TryVirtualAddressToFileOffset(skipped.Value, skipped.Size, out var skippedOffset));
        Assert.Equal(
            source.AsSpan(checked((int)skippedOffset), checked((int)skipped.Size)).ToArray(),
            result.OutputBytes!.AsSpan(checked((int)skippedOffset), checked((int)skipped.Size)).ToArray());
        Assert.True(parsed.File.LoadMap.TryVirtualAddressToFileOffset(transformed.Value, transformed.Size, out var transformedOffset));
        Assert.NotEqual(
            source.AsSpan(checked((int)transformedOffset), checked((int)transformed.Size)).ToArray(),
            result.OutputBytes.AsSpan(checked((int)transformedOffset), checked((int)transformed.Size)).ToArray());
    }

    [Fact]
    [Trait("Category", "ProtectedImage")]
    public void ProtectedImageStageCarriesPartialFunctionCoverageForTheCandidateProducer()
    {
        using var temporary = new TemporaryDirectory();
        var sourcePath = temporary.Path("input.elf");
        var artifactPath = temporary.Path("protected-image.bin");
        var rolePath = temporary.Path("protected-image.json");
        var manifestPath = temporary.Path("SHA256SUMS");
        var stagePath = temporary.Path("stage.json");
        var source = WithProgramHeaderSlot(
            ElfFixture.VersionedFixtureWithRegisterPermutationCapableV2(ReadVersionedFixture()));
        File.WriteAllBytes(sourcePath, source);

        var command = ProtectedImageCommandWorkflow.Execute(new ProtectedImageCommandRequest(
            sourcePath,
            artifactPath,
            rolePath,
            manifestPath,
            stagePath,
            null,
            "partial-register-resource-candidate",
            ProtectedImageProfile.OuterExecveat,
            "partial-producer-test",
            null,
            ProtectedImageAbiV1.DefaultRehydratorConsumerId,
            null,
            null,
            new[]
            {
                FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 23),
                FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 21),
            },
            new[] { ProtectionPass.RegisterPermutation },
            SkipRegisterResourcesImageArgs,
            "test")
        {
            FallbackPolicy = FunctionProtectionFallbackPolicy.SkipInsufficientRegisterResources,
        });

        Assert.True(command.IsSuccess, string.Join(Environment.NewLine, command.Diagnostics));
        Assert.True(command.Published);
        Assert.True(File.Exists(artifactPath));
        Assert.Equal(ProtectedImageStageRecord.CurrentSchemaVersion, command.Stage.SchemaVersion);
        Assert.Equal("partial", command.Stage.TransformationStatus);
        Assert.Equal("skip-insufficient-register-resources", command.Stage.FallbackPolicy);
        Assert.Equal("partial", command.Stage.Coverage.Status);
        Assert.Equal(2, command.Stage.Coverage.RequestedFunctionCount);
        Assert.Equal(1, command.Stage.Coverage.TransformedFunctionCount);
        Assert.Equal(1, command.Stage.Coverage.SkippedFunctionCount);
        var passCoverage = Assert.Single(command.Stage.Coverage.Passes);
        Assert.Equal("register-permutation", passCoverage.Pass);
        Assert.Equal(2, passCoverage.RequestedFunctionCount);
        Assert.Equal(2, passCoverage.AttemptedFunctionCount);
        Assert.Equal(1, passCoverage.AppliedFunctionCount);
        var skipped = Assert.Single(command.Stage.Functions, function => function.TableIndex == 23);
        Assert.Equal("RetainedOriginal", skipped.Disposition);
        Assert.Equal(RegisterPermutationPassNames, skipped.AttemptedPasses);
        Assert.Empty(skipped.AppliedPasses);
        Assert.Contains(skipped.Diagnostics, diagnostic => diagnostic.Code == "FunctionResourceUnavailable");
        using var serializedStage = JsonDocument.Parse(File.ReadAllText(stagePath));
        var serializedSkipped = Assert.Single(
            serializedStage.RootElement.GetProperty("functions").EnumerateArray(),
            function => function.GetProperty("tableIndex").GetUInt32() == 23);
        var resourcePlan = serializedSkipped.GetProperty("resourcePlan");
        Assert.False(resourcePlan.GetProperty("sufficient").GetBoolean());
        Assert.Equal(
            Assert.Single(skipped.Diagnostics).Message,
            resourcePlan.GetProperty("failureReason").GetString());
        var transformed = Assert.Single(command.Stage.Functions, function => function.TableIndex == 21);
        Assert.Equal("Transformed", transformed.Disposition);
        Assert.Equal(RegisterPermutationPassNames, transformed.AppliedPasses);

        var invalidRangeSource = ElfFixture.ExactIndirectBranchFunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            invalidRangeSource.AsSpan(ElfFixture.SecondProgramHeaderOffset + 32, sizeof(ulong)),
            sizeof(uint));
        BinaryPrimitives.WriteUInt64LittleEndian(
            invalidRangeSource.AsSpan(ElfFixture.SecondProgramHeaderOffset + 40, sizeof(ulong)),
            sizeof(uint));
        var invalidRangeResult = new ProtectionWorkflow().ExecuteFinal(
            invalidRangeSource,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.RegisterPermutation })
            {
                FallbackPolicy = FunctionProtectionFallbackPolicy.SkipInsufficientRegisterResources,
            });
        var invalidRangeFunction = Assert.Single(invalidRangeResult.Functions);
        Assert.Equal(FunctionProtectionOutcome.InvalidInput, invalidRangeFunction.Outcome);
        Assert.Null(invalidRangeFunction.ResourcePlan);
        Assert.Equal(DiagnosticCode.FunctionResourceUnavailable, Assert.Single(invalidRangeFunction.Diagnostics).Code);
        var relabeledRangeRecord = ProtectedImageStageFunctionRecord.From(invalidRangeFunction) with
        {
            Name = skipped.Name,
            Table = skipped.Table,
            TableIndex = skipped.TableIndex,
            Address = skipped.Address,
            Size = skipped.Size,
            AttemptedPasses = RegisterPermutationPassNames,
            Disposition = FunctionProtectionDisposition.RetainedOriginal.ToString(),
            Outcome = FunctionProtectionOutcome.PassUnsupported.ToString(),
            Diagnostics = invalidRangeFunction.Diagnostics
                .Select(ProtectedImageStageDiagnostic.From)
                .Select(diagnostic => diagnostic with { Offset = skipped.Address })
                .ToArray(),
        };
        var relabeledRangeStage = command.Stage with
        {
            Functions = command.Stage.Functions
                .Select(function => function.TableIndex == skipped.TableIndex ? relabeledRangeRecord : function)
                .ToArray(),
        };
        Assert.False(relabeledRangeStage.Validate(new DiagnosticBag()));

        var duplicateFunctionIdentityStage = command.Stage with
        {
            Functions = command.Stage.Functions
                .Select(function => function.TableIndex == skipped.TableIndex
                    ? function with { TableIndex = transformed.TableIndex }
                    : function)
                .ToArray(),
        };
        Assert.False(duplicateFunctionIdentityStage.Validate(new DiagnosticBag()));

        var skippedWithoutAttempt = command.Stage with
        {
            Functions = command.Stage.Functions
                .Select(function => function.TableIndex == skipped.TableIndex
                    ? function with { AttemptedPasses = Array.Empty<string>() }
                    : function)
                .ToArray(),
            Coverage = command.Stage.Coverage with
            {
                Passes = new[] { passCoverage with { AttemptedFunctionCount = 1 } },
            },
        };
        Assert.False(skippedWithoutAttempt.Validate(new DiagnosticBag()));

        var passedPartialMissingFunction = command.Stage with
        {
            Functions = new[] { transformed },
            Coverage = command.Stage.Coverage with
            {
                AttemptedFunctionCount = 1,
                SkippedFunctionCount = 0,
                Passes = new[] { passCoverage with { AttemptedFunctionCount = 1 } },
            },
        };
        Assert.False(passedPartialMissingFunction.Validate(new DiagnosticBag()));

        var retainedWithAppliedPass = command.Stage with
        {
            Functions = command.Stage.Functions
                .Select(function => function.TableIndex == 23
                    ? function with { AppliedPasses = RegisterPermutationPassNames }
                    : function)
                .ToArray(),
            Coverage = command.Stage.Coverage with
            {
                Passes = new[] { passCoverage with { AppliedFunctionCount = 2 } },
            },
        };
        var inconsistentDiagnostics = new DiagnosticBag();
        Assert.False(retainedWithAppliedPass.Validate(inconsistentDiagnostics));

        var skippedWithoutOptIn = command.Stage with { FallbackPolicy = "none" };
        var missingOptInDiagnostics = new DiagnosticBag();
        Assert.False(skippedWithoutOptIn.Validate(missingOptInDiagnostics));

        var missingPassCoverage = command.Stage with
        {
            Coverage = command.Stage.Coverage with { Passes = null! },
        };
        var missingCoverageDiagnostics = new DiagnosticBag();
        Assert.False(missingPassCoverage.Validate(missingCoverageDiagnostics));

        var decoded = ProtectedImageCodec.Decode(File.ReadAllBytes(artifactPath));
        Assert.True(decoded.IsSuccess, string.Join(Environment.NewLine, decoded.Diagnostics));
        var region = Assert.Single(decoded.Image!.Operations.OfType<ProtectedImageEmitRegion>());
        Assert.Equal(transformed.Address, region.SourceAddress.Value);
    }

    [Fact]
    [Trait("Category", "ProtectedImage")]
    public void ProtectedImageStageCountsDuplicateSelectorsAsOneResolvedFunction()
    {
        using var temporary = new TemporaryDirectory();
        var sourcePath = temporary.Path("input.elf");
        var artifactPath = temporary.Path("protected-image.bin");
        var rolePath = temporary.Path("protected-image.json");
        var manifestPath = temporary.Path("SHA256SUMS");
        var stagePath = temporary.Path("stage.json");
        var source = WithProgramHeaderSlot(
            ElfFixture.VersionedFixtureWithRegisterPermutationCapableV2(ReadVersionedFixture()));
        File.WriteAllBytes(sourcePath, source);

        var command = ProtectedImageCommandWorkflow.Execute(new ProtectedImageCommandRequest(
            sourcePath,
            artifactPath,
            rolePath,
            manifestPath,
            stagePath,
            null,
            "duplicate-selector-candidate",
            ProtectedImageProfile.OuterExecveat,
            "duplicate-selector-producer-test",
            null,
            ProtectedImageAbiV1.DefaultRehydratorConsumerId,
            null,
            null,
            new[]
            {
                FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 21, name: "urp_api_v2"),
                FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 21),
            },
            new[] { ProtectionPass.RegisterPermutation },
            Array.Empty<string>(),
            "test"));

        Assert.True(command.IsSuccess, string.Join(Environment.NewLine, command.Diagnostics));
        Assert.True(command.Published);
        Assert.Equal(2, command.Stage.Selectors.Count);
        Assert.Equal(DuplicateSelectorDisplayValues, command.Stage.Selectors);
        Assert.Equal(FunctionProtectionCoverageStatus.Complete, command.Stage.Coverage.Status);
        Assert.Equal(1, command.Stage.Coverage.RequestedFunctionCount);
        Assert.Equal(1, command.Stage.Coverage.AttemptedFunctionCount);
        Assert.Equal(1, command.Stage.Coverage.TransformedFunctionCount);
        Assert.Single(command.Stage.Functions);
        Assert.True(command.Stage.Validate(new DiagnosticBag()));

        var underreportedCoverage = command.Stage with
        {
            Selectors = new[]
            {
                "table=symtab, index=21",
                "table=symtab, index=23",
            },
        };
        Assert.Equal("passed", underreportedCoverage.Status);
        Assert.Equal("complete", underreportedCoverage.Coverage.Status);
        Assert.Equal(1, underreportedCoverage.Coverage.RequestedFunctionCount);
        Assert.Single(underreportedCoverage.Functions);
        Assert.Equal("Transformed", Assert.Single(underreportedCoverage.Functions).Disposition);
        Assert.False(underreportedCoverage.Validate(new DiagnosticBag()));
    }

    [Fact]
    [Trait("Category", "ProtectedImage")]
    public void ProtectedImageAllSkippedStageRetainsCoverageWithoutPublishingAnArtifact()
    {
        using var temporary = new TemporaryDirectory();
        var sourcePath = temporary.Path("input.elf");
        var artifactPath = temporary.Path("protected-image.bin");
        var rolePath = temporary.Path("protected-image.json");
        var manifestPath = temporary.Path("SHA256SUMS");
        var stagePath = temporary.Path("stage.json");
        File.WriteAllBytes(sourcePath, WithProgramHeaderSlot(ReadVersionedFixture()));

        var command = ProtectedImageCommandWorkflow.Execute(new ProtectedImageCommandRequest(
            sourcePath,
            artifactPath,
            rolePath,
            manifestPath,
            stagePath,
            null,
            "all-skipped-register-resource-candidate",
            ProtectedImageProfile.OuterExecveat,
            "all-skipped-producer-test",
            null,
            ProtectedImageAbiV1.DefaultRehydratorConsumerId,
            null,
            null,
            new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 23) },
            new[] { ProtectionPass.RegisterPermutation },
            SkipRegisterResourcesImageArgs,
            "test")
        {
            FallbackPolicy = FunctionProtectionFallbackPolicy.SkipInsufficientRegisterResources,
        });

        Assert.False(command.IsSuccess);
        Assert.False(command.Published);
        Assert.False(File.Exists(artifactPath));
        Assert.False(File.Exists(rolePath));
        Assert.Equal(ProtectedImageStageRecord.FailedStatus, command.Stage.Status);
        Assert.Equal("none", command.Stage.Coverage.Status);
        Assert.Equal(0, command.Stage.TransformedFunctionCount);
        Assert.Equal(1, command.Stage.Coverage.SkippedFunctionCount);
        Assert.Equal("RetainedOriginal", Assert.Single(command.Stage.Functions).Disposition);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void AllSkippedSelectionProducesNoSuccessfulProtectionArtifact()
    {
        var source = WithProgramHeaderSlot(ReadVersionedFixture());
        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 23) },
                new[] { ProtectionPass.RegisterPermutation })
            {
                FallbackPolicy = FunctionProtectionFallbackPolicy.SkipInsufficientRegisterResources,
            });

        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.ProtectionPassFailed);
        Assert.Equal(FunctionProtectionDisposition.RetainedOriginal, Assert.Single(result.Functions).Disposition);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void UnapprovedAnalysisDiagnosisStillAbortsWhenAnotherFunctionIsSkipped()
    {
        var source = WithProgramHeaderSlot(
            ElfFixture.VersionedFixtureWithUnresolvedCallV2(ReadVersionedFixture()));
        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[]
                {
                    FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 23),
                    FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 21),
                },
                new[] { ProtectionPass.RegisterPermutation })
            {
                FallbackPolicy = FunctionProtectionFallbackPolicy.SkipInsufficientRegisterResources,
            });

        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
        Assert.Contains(result.Functions, function =>
            function.Function.TableIndex == 23
            && function.Disposition == FunctionProtectionDisposition.RetainedOriginal);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SelectedFunctionOutsideExecutableLoadIsClassifiedAsInvalidInput()
    {
        var source = ElfFixture.ExactIndirectBranchFunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(ElfFixture.SecondProgramHeaderOffset + 32, sizeof(ulong)),
            sizeof(uint));
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(ElfFixture.SecondProgramHeaderOffset + 40, sizeof(ulong)),
            sizeof(uint));

        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByAddress(0x1200) },
                new[] { ProtectionPass.ControlFlowFlattening })
            {
                FallbackPolicy = FunctionProtectionFallbackPolicy.SkipInsufficientRegisterResources,
            });

        Assert.False(result.IsSuccess);
        Assert.Null(result.OutputBytes);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.FunctionResourceUnavailable
            && diagnostic.IsError);
        var invalidFunction = Assert.Single(result.Functions);
        Assert.Equal("InvalidInput", ProtectionOutcome(invalidFunction));
        Assert.Null(invalidFunction.ResourcePlan);
        Assert.Equal(FunctionProtectionDisposition.Failed, invalidFunction.Disposition);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void OccupiedProgramHeaderTableUsesSharedLayoutPlanner()
    {
        var source = ReadVersionedFixture();

        var result = new ProtectionWorkflow().ExecuteFinal(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 23) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.OutputBytes);
        Assert.NotNull(result.LayoutEvidence);
        Assert.Equal(ElfLayoutStrategy.RelocatedProgramHeaderTable, result.LayoutEvidence!.Strategy);
        var parsed = ElfParser.Parse(result.OutputBytes!);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        Assert.True(parsed.File!.Header.ProgramHeaderOffset >= (ulong)source.Length);
        Assert.True(parsed.File.Header.ProgramHeaderCount > ElfParser.Parse(source).File!.Header.ProgramHeaderCount);
    }

    private static byte[] ReadVersionedFixture() => File.ReadAllBytes(VersionedFixturePath);

    private static byte[] WithProgramHeaderSlot(byte[] source)
    {
        var result = source.ToArray();
        var noteHeaderOffset = ElfConstants.HeaderSize64 + (3 * ElfConstants.ProgramHeaderSize64);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(noteHeaderOffset), ElfConstants.PtNull);
        return result;
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("urprotect-protect-");

        public string RootPath => directory.FullName;

        public string Path(string fileName) => System.IO.Path.Combine(directory.FullName, fileName);

        public void Dispose() => directory.Delete(recursive: true);
    }
}
