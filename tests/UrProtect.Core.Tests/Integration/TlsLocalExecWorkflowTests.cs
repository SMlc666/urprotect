using System.Buffers.Binary;
using System.Reflection;
using System.Security.Cryptography;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.Application.Rehydration;
using UrProtect.Core.ElfLayout;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.Infrastructure.Rehydration;
using UrProtect.Core.SemanticPlanning;
using UrProtect.Core.StructuralElf;
using UrProtect.Core.Tests.Structural;

namespace UrProtect.Core.Tests.Integration;

public sealed class TlsLocalExecWorkflowTests
{
    private static readonly string ProducerBuild = new('a', 64);
    private static readonly string ConsumerBuild = new('b', 64);
    private static readonly int[] PairOrdinals = { 0, 1 };
    private static readonly uint[] LocalExecMovwRelocationTypes =
    {
        ElfConstants.RArm64TlsLeMovwTprelG1,
        ElfConstants.RArm64TlsLeMovwTprelG0Nc,
    };
    private static readonly uint[] LocalExecLdst32RelocationTypes =
    {
        ElfConstants.RArm64TlsLeAddTprelHi12,
        ElfConstants.RArm64TlsLeLdst32TprelLo12Nc,
    };

    private static readonly uint[] InitialExecMovwRelocationTypes =
    {
        ElfConstants.RArm64TlsIeMovwGottprelG1,
        ElfConstants.RArm64TlsIeMovwGottprelG0Nc,
    };

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void SelectedLocalExecFunctionFlowsThroughSnapshotSharedLayoutAndReparse()
    {
        var setup = CreateEmission();
        var planning = new FunctionProtectionService().Plan(setup.Source, setup.Request);

        Assert.True(planning.IsSuccess, string.Join(Environment.NewLine, planning.Diagnostics));
        var semanticSnapshot = Assert.IsType<SemanticPlanSnapshot>(planning.Plan!.SemanticSnapshot);
        var binding = Assert.IsType<SemanticTlsBindingExtension>(Assert.Single(
            semanticSnapshot.Extensions.OfType<SemanticTlsBindingExtension>())).Binding;
        Assert.Equal(TlsAccessModel.LocalExec, binding.AccessModel);
        Assert.Equal(TlsAddressExpressionKind.ThreadPointerRelative, binding.AddressExpression.Kind);
        Assert.Equal(4UL, binding.Module.Template!.ZeroFillSize);
        Assert.Equal(2, TlsSemanticFixupPlanner.Build(semanticSnapshot.Plan).Fixups.Count);

        var artifact = ProtectedImageCodec.Decode(
            setup.Emission.ArtifactBytes!,
            setup.SourceHash,
            setup.RequestHash);
        Assert.True(artifact.IsSuccess, string.Join(Environment.NewLine, artifact.Diagnostics));
        Assert.Single(artifact.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());

        var rehydration = GenericRehydrationEngine.Rehydrate(
            setup.Source,
            setup.Emission.ArtifactBytes!,
            setup.RehydrationOptions);

        Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));
        var sourceFile = Assert.IsType<ElfFile>(ElfParser.Parse(setup.Source).File);
        var outputFile = rehydration.NativeImage!.ParsedImage;
        var sourceTls = Assert.Single(sourceFile.TlsMetadata.Segments);
        var outputTls = Assert.Single(outputFile.TlsMetadata.Segments);
        Assert.Equal(sourceTls.FileSize, outputTls.FileSize);
        Assert.Equal(sourceTls.MemorySize, outputTls.MemorySize);
        Assert.Equal(sourceTls.ZeroFillSize, outputTls.ZeroFillSize);
        Assert.Equal(sourceTls.Alignment, outputTls.Alignment);
        Assert.Equal(sourceTls.InitializedTemplate.ToArray(), outputTls.InitializedTemplate.ToArray());
        Assert.Equal(sourceFile.TlsMetadata.StaticRelocations, outputFile.TlsMetadata.StaticRelocations);
        Assert.Equal(2, rehydration.NativeImage.LayoutEvidence!.TlsFixups.Count);

        foreach (var fixup in rehydration.NativeImage.LayoutEvidence.TlsFixups)
        {
            Assert.Equal(TlsAccessModel.LocalExec, fixup.Fixup.AccessModel);
            Assert.Equal(TlsAddressExpressionKind.ThreadPointerRelative, fixup.Fixup.AddressExpression.Kind);
            Assert.True(outputFile.LoadMap.TryVirtualAddressToFileOffset(
                fixup.OutputVirtualAddress,
                sizeof(uint),
                out var outputOffset));
            Assert.Equal(fixup.OutputFileOffset, outputOffset);
            Assert.Equal(fixup.OutputEncoding, BinaryPrimitives.ReadUInt32LittleEndian(
                rehydration.NativeImage.Bytes.AsSpan(checked((int)outputOffset.Value), sizeof(uint))));
        }
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void SelectedUrpEntryLocalExecFunctionFlowsThroughSnapshotAndRehydration()
    {
        var setup = CreateEmission(
            ElfFixture.TlsLocalExecFunctionPie("urp_entry"),
            unitId: "tls.local-exec.urp-entry",
            functionName: "urp_entry");
        var sourceFile = Assert.IsType<ElfFile>(ElfParser.Parse(setup.Source).File);
        Assert.Contains(sourceFile.FunctionSymbols, symbol => symbol.Name == "urp_entry");

        var planning = new FunctionProtectionService().Plan(setup.Source, setup.Request);
        Assert.True(planning.IsSuccess, string.Join(Environment.NewLine, planning.Diagnostics));
        var snapshot = Assert.IsType<SemanticPlanSnapshot>(planning.Plan!.SemanticSnapshot);
        var binding = Assert.IsType<SemanticTlsBindingExtension>(Assert.Single(
            snapshot.Extensions.OfType<SemanticTlsBindingExtension>())).Binding;
        Assert.Equal(TlsAccessModel.LocalExec, binding.AccessModel);

        var rehydration = GenericRehydrationEngine.Rehydrate(
            setup.Source,
            setup.Emission.ArtifactBytes!,
            setup.RehydrationOptions);
        Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));
        var outputFile = rehydration.NativeImage!.ParsedImage;
        Assert.Equal(sourceFile.TlsMetadata.StaticRelocations, outputFile.TlsMetadata.StaticRelocations);
        Assert.Equal(2, rehydration.NativeImage.LayoutEvidence!.TlsFixups.Count);
    }

    [Fact]
    [Trait("Category", "TlsLocalDynamic")]
    public void SelectedLocalDynamicFunctionFlowsThroughSnapshotSharedLayoutResolverAndModuleOwnerPreservation()
    {
        var setup = CreateEmission(
            ElfFixture.TlsLocalDynamicFunctionPie(),
            "tls.local-dynamic.fixture",
            "tls.local-dynamic.producer");
        var sourceFile = Assert.IsType<ElfFile>(ElfParser.Parse(setup.Source).File);
        var sourceOwner = Assert.Single(sourceFile.TlsMetadata.Dynamic.Relocations);
        Assert.Equal(ElfConstants.RArm64TlsDtpMod64, sourceOwner.Relocation.Type);
        Assert.Single(sourceFile.RelaRelocations, relocation =>
            relocation.IsPlt
            && relocation.Type == ElfConstants.RArm64JumpSlot
            && relocation.SymbolIndex == 1);

        var planning = new FunctionProtectionService().Plan(setup.Source, setup.Request);
        Assert.True(planning.IsSuccess, string.Join(Environment.NewLine, planning.Diagnostics));
        var snapshot = Assert.IsType<SemanticPlanSnapshot>(planning.Plan!.SemanticSnapshot);
        var binding = Assert.IsType<SemanticTlsBindingExtension>(Assert.Single(
            snapshot.Extensions.OfType<SemanticTlsBindingExtension>())).Binding;
        Assert.Equal(TlsAccessModel.LocalDynamic, binding.AccessModel);
        Assert.Equal(
            new[]
            {
                ElfConstants.RArm64TlsLdAdrPage21,
                ElfConstants.RArm64TlsLdAddLo12Nc,
                ElfConstants.RArm64TlsLdAddDtprelHi12,
                ElfConstants.RArm64TlsLdAddDtprelLo12Nc,
            },
            binding.RelocationSites.Select(site => site.Binding.RelocationType!.Value));
        Assert.Equal(0x1608UL, binding.ResolverCall!.SourceRange.VirtualAddress.Value);
        Assert.Equal(0x2A0UL, binding.ModuleOwner!.SourceRange.VirtualAddress.Value);
        Assert.Equal("__tls_get_addr", binding.ResolverCall.Relocation.SymbolName);
        Assert.Equal(5, TlsSemanticFixupPlanner.Build(snapshot.Plan).Fixups.Count);

        var artifact = ProtectedImageCodec.Decode(
            setup.Emission.ArtifactBytes!,
            setup.SourceHash,
            setup.RequestHash);
        Assert.True(artifact.IsSuccess, string.Join(Environment.NewLine, artifact.Diagnostics));
        Assert.Single(artifact.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());

        var rehydration = GenericRehydrationEngine.Rehydrate(
            setup.Source,
            setup.Emission.ArtifactBytes!,
            setup.RehydrationOptions);
        Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));
        var outputFile = rehydration.NativeImage!.ParsedImage;
        Assert.Equal(sourceFile.TlsMetadata.StaticRelocations, outputFile.TlsMetadata.StaticRelocations);
        Assert.Equal(sourceFile.TlsMetadata.Dynamic.Relocations, outputFile.TlsMetadata.Dynamic.Relocations);
        Assert.Equal(sourceFile.RelaRelocations, outputFile.RelaRelocations);

        var outputOwner = Assert.Single(outputFile.TlsMetadata.Dynamic.Relocations);
        Assert.True(outputFile.LoadMap.TryVirtualAddressToFileOffset(
            binding.ModuleOwner.SourceRange.VirtualAddress,
            sizeof(ulong),
            out var outputOwnerOffset));
        Assert.Equal(binding.ModuleOwner.SourceRange.FileOffset, outputOwnerOffset);
        Assert.Equal(
            setup.Source.AsSpan(checked((int)binding.ModuleOwner.SourceRange.FileOffset.Value), sizeof(ulong)).ToArray(),
            rehydration.NativeImage.Bytes.AsSpan(checked((int)outputOwnerOffset.Value), sizeof(ulong)).ToArray());
        Assert.Equal(sourceOwner.Relocation, outputOwner.Relocation);

        var evidence = rehydration.NativeImage.LayoutEvidence!;
        Assert.Equal(5, evidence.TlsFixups.Count);
        Assert.Contains(evidence.TlsFixups, fixup =>
            fixup.Fixup.Relocation.Kind == Aarch64RelocationKind.Call26
            && fixup.Fixup.PairOrdinal == -1
            && fixup.Fixup.ResolverCall is not null);
        Assert.All(evidence.TlsFixups, fixup =>
            Assert.Equal(TlsAccessModel.LocalDynamic, fixup.Fixup.AccessModel));
    }


    [Fact]
    [Trait("Category", "TlsLocalDynamic")]
    public void SelectedLocalDynamicNonNcDtprelLowFlowsThroughSnapshotAndSharedLayout()
    {
        var setup = CreateEmission(
            ElfFixture.TlsLocalDynamicFunctionPie(useNonNcDtprelLow: true),
            "tls.local-dynamic.non-nc.fixture",
            "tls.local-dynamic.non-nc.producer");

        var planning = new FunctionProtectionService().Plan(setup.Source, setup.Request);

        Assert.True(planning.IsSuccess, string.Join(Environment.NewLine, planning.Diagnostics));
        var snapshot = Assert.IsType<SemanticPlanSnapshot>(planning.Plan!.SemanticSnapshot);
        var binding = Assert.IsType<SemanticTlsBindingExtension>(
            Assert.Single(snapshot.Extensions.OfType<SemanticTlsBindingExtension>())).Binding;
        Assert.Equal(TlsAccessModel.LocalDynamic, binding.AccessModel);
        Assert.Equal(
            ElfConstants.RArm64TlsLdAddDtprelLo12,
            binding.RelocationSites[3].Binding.RelocationType);

        var rehydration = GenericRehydrationEngine.Rehydrate(
            setup.Source,
            setup.Emission.ArtifactBytes!,
            setup.RehydrationOptions);

        Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));
        Assert.Equal(
            Assert.IsType<ElfFile>(ElfParser.Parse(setup.Source).File).TlsMetadata.StaticRelocations,
            rehydration.NativeImage!.ParsedImage.TlsMetadata.StaticRelocations);
    }

    [Fact]
    [Trait("Category", "TlsDesc")]
    public void SelectedTlsDescFunctionFlowsThroughSnapshotAndProducer()
    {
        var source = ElfFixture.TlsDescriptorFunctionPie();
        var parsedFixture = ElfParser.Parse(source);
        Assert.True(parsedFixture.IsSuccess, string.Join(Environment.NewLine, parsedFixture.Diagnostics));
        var fixtureModule = TlsStructuralAdapter.CreateImageModule(parsedFixture.File!);
        Assert.True(fixtureModule.IsSuccess, string.Join(Environment.NewLine, fixtureModule.Diagnostics));
        var fixtureFact = parsedFixture.File!.TlsMetadata.StaticRelocations[0];
        var fixtureSymbol = Assert.IsType<TlsSymbolIdentity>(TlsStructuralAdapter.ProjectSymbol(fixtureFact.Symbol));
        var fixtureOwner = TlsStructuralAdapter.ProjectDescriptorOwner(
            parsedFixture.File!,
            fixtureModule.Value!,
            fixtureSymbol,
            fixtureFact.Relocation.Addend);
        Assert.True(fixtureOwner.IsSuccess, string.Join(Environment.NewLine, fixtureOwner.Diagnostics));
        var fixtureWords = Enumerable.Range(0, 8)
            .Select(index => BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(0x600 + (index * sizeof(uint)), sizeof(uint))))
            .ToArray();
        Assert.True(
            Aarch64TlsInstructionSemantics.IsSupportedTlsDescWordSequence(
                fixtureWords,
                fixtureOwner.Value!,
                0x1600),
            "The synthetic TLSDESC fixture words do not satisfy the exact sequence contract.");
        var setup = CreateEmission(
            source,
            "tls.tlsdesc.fixture",
            "tls.tlsdesc.producer",
            new[] { ProtectionPass.ControlFlowFlattening },
            functionName: "tlsdesc_entry");
        var sourceFile = Assert.IsType<ElfFile>(ElfParser.Parse(source).File);
        var sourceDescriptor = Assert.Single(sourceFile.TlsMetadata.Dynamic.Relocations);
        Assert.Equal(ElfConstants.RArm64TlsDesc, sourceDescriptor.Relocation.Type);
        Assert.True(sourceDescriptor.Relocation.IsPlt);

        var planning = new FunctionProtectionService().Plan(source, setup.Request);
        Assert.True(planning.IsSuccess, string.Join(Environment.NewLine, planning.Diagnostics));
        var snapshot = Assert.IsType<SemanticPlanSnapshot>(planning.Plan!.SemanticSnapshot);
        var binding = Assert.IsType<SemanticTlsBindingExtension>(Assert.Single(
            snapshot.Extensions.OfType<SemanticTlsBindingExtension>())).Binding;
        Assert.Equal(TlsAccessModel.TlsDesc, binding.AccessModel);
        Assert.Equal(TlsRelocationFamily.TlsDesc, binding.RelocationFamily);
        Assert.Equal(4, binding.RelocationSites.Count);
        Assert.NotNull(binding.DescriptorOwner);
        Assert.Equal(2UL * sizeof(ulong), binding.DescriptorOwner!.DescriptorRange.Size);
        Assert.Equal(4, TlsSemanticFixupPlanner.Build(snapshot.Plan).Fixups.Count);

        var artifact = ProtectedImageCodec.Decode(
            setup.Emission.ArtifactBytes!,
            setup.SourceHash,
            setup.RequestHash);
        Assert.True(artifact.IsSuccess, string.Join(Environment.NewLine, artifact.Diagnostics));
        Assert.Single(artifact.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
    }

    [Fact]
    [Trait("Category", "TlsDesc")]
    public void HostContextCallbackApplicabilitySkipsOnlyTheValidatedTlsDescBlr()
    {
        var source = ElfFixture.TlsDescriptorFunctionPie();
        var setup = CreateEmission(
            source,
            "tls.tlsdesc.callback-applicability",
            "tls.tlsdesc.callback-applicability.producer",
            new[] { ProtectionPass.ControlFlowFlattening },
            "tlsdesc_entry");
        var sourceFile = Assert.IsType<ElfFile>(ElfParser.Parse(source).File);
        var selected = Assert.Single(sourceFile.FunctionSymbols, symbol => symbol.Name == "tlsdesc_entry");
        var image = Assert.IsType<ProtectedImageDocument>(
            ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image);
        var snapshotOperation = Assert.Single(image.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var snapshotResult = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes);
        Assert.True(snapshotResult.IsSuccess, string.Join(Environment.NewLine, snapshotResult.Diagnostics));
        Assert.True(GenericRehydrationEngine.IsValidatedTlsDescCall(
            sourceFile,
            snapshotResult.Snapshot!,
            new VirtualAddress(checked(selected.Value + (3 * sizeof(uint))))),
            "The fixture must carry the exact source and snapshot-bound TLSDESC marker before callback applicability skips it.");

        Assert.True(HostContextCallbackOwnerValidator.TryContainsNonTlsDescIndirectCall(
            sourceFile,
            snapshotResult.Snapshot!,
            selected,
            out var containsUnvalidatedIndirectCall));
        Assert.False(containsUnvalidatedIndirectCall,
            "The exact marker-validated TLSDESC resolver call must not be treated as a HostContext callback.");

        var changedSource = source.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(changedSource.AsSpan(0x60C), 0xD63F0040u);
        var changedFile = Assert.IsType<ElfFile>(ElfParser.Parse(changedSource).File);
        var changedSelected = Assert.Single(changedFile.FunctionSymbols, symbol => symbol.Name == "tlsdesc_entry");
        Assert.False(GenericRehydrationEngine.IsValidatedTlsDescCall(
            changedFile,
            snapshotResult.Snapshot!,
            new VirtualAddress(checked(changedSelected.Value + (3 * sizeof(uint))))));
        Assert.True(HostContextCallbackOwnerValidator.TryContainsNonTlsDescIndirectCall(
            changedFile,
            snapshotResult.Snapshot!,
            changedSelected,
            out containsUnvalidatedIndirectCall));
        Assert.True(containsUnvalidatedIndirectCall,
            "A BLR whose source bytes no longer match the retained TLSDESC marker must not receive the bypass.");
    }

    [Fact]
    [Trait("Category", "TlsDesc")]
    public void TlsDescCompositeFunctionIdentityPassesCallOwnershipAndRetainsLayoutRejection()
    {
        var setup = CreateEmission(
            ElfFixture.TlsDescriptorFunctionPie(), "tls.desc.rehydrate", "tls.desc.producer",
            new[] { ProtectionPass.ControlFlowFlattening }, "tlsdesc_entry");
        var sourceFile = Assert.IsType<ElfFile>(ElfParser.Parse(setup.Source).File);
        var selected = Assert.Single(sourceFile.FunctionSymbols, symbol => symbol.Name == "tlsdesc_entry");
        var sourceAnalysis = new Aarch64FunctionAnalyzer().Analyze(sourceFile, selected);
        Assert.True(sourceAnalysis.IsComplete, string.Join(Environment.NewLine, sourceAnalysis.Diagnostics));
        Assert.NotEmpty(sourceAnalysis.AddressReferences);

        var artifact = ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image!;
        var snapshot = SemanticPlanSnapshotCodec.Decode(
            artifact.Operations.OfType<ProtectedImageSemanticPlanSnapshot>().Single().CanonicalBytes).Snapshot!;
        Assert.Contains(":0x", Assert.Single(snapshot.AddressMap.Functions).Identity.Value, StringComparison.Ordinal);
        var result = GenericRehydrationEngine.Rehydrate(
            setup.Source, setup.Emission.ArtifactBytes!, setup.RehydrationOptions);
        // This minimal synthetic source still fails the existing output-word layout
        // gate; source-call ownership must not mask or bypass that independent gate.
        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsLayoutMismatch);
        Assert.DoesNotContain(result.Diagnostics, diagnostic =>
            diagnostic.Code is DiagnosticCode.SemanticDynamicImportOwnerMismatch or DiagnosticCode.IndirectTargetUnresolved);
    }

    [Theory]
    [InlineData(0x530, 0u)] // erase the exact static TLSDESC_CALL relocation type
    [InlineData(0x320, ElfConstants.RArm64GlobDat)] // forge the dynamic descriptor owner
    [InlineData(0x60C, 0xD63F0040u)] // source BLR X2, not the descriptor resolver X1
    [InlineData(0x608, 0x91000400u)] // ADD X0,#1 breaks descriptor address formation
    [Trait("Category", "TlsDesc")]
    public void TlsDescRejectsRefreshedSourceMarkerOwnerAndProducerTampering(int offset, uint word)
    {
        var setup = CreateEmission(
            ElfFixture.TlsDescriptorFunctionPie(), "tls.desc.source-negative", "tls.desc.producer",
            new[] { ProtectionPass.ControlFlowFlattening }, "tlsdesc_entry");
        var source = setup.Source.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(offset), word);
        var hash = Sha256(source);
        var original = ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image!;
        var artifact = ProtectedImageCodec.Encode(original with { SourceSha256 = hash });
        Assert.True(artifact.IsSuccess, string.Join(Environment.NewLine, artifact.Diagnostics));
        var result = GenericRehydrationEngine.Rehydrate(
            source, artifact.ArtifactBytes!, setup.RehydrationOptions with { ExpectedSourceSha256 = hash });
        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Severity == DiagnosticSeverity.Error);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Trait("Category", "TlsDesc")]
    public void TlsDescRejectsMissingBindingOrForgedFunctionIdentityWithoutPublication(bool forgeIdentity)
    {
        var setup = CreateEmission(
            ElfFixture.TlsDescriptorFunctionPie(), "tls.desc.negative", "tls.desc.producer",
            new[] { ProtectionPass.ControlFlowFlattening }, "tlsdesc_entry");
        var image = ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image!;
        var original = SemanticPlanSnapshotCodec.Decode(
            image.Operations.OfType<ProtectedImageSemanticPlanSnapshot>().Single().CanonicalBytes).Snapshot!;
        var entries = original.AddressMap.Entries.Select(entry =>
            forgeIdentity && entry.Identity.Kind == SemanticEntityKind.Function
                ? new AddressMapEntry(
                    SemanticEntityId.Function("Dynamic:999:0x1600"), entry.SourceRange, entry.OutputRange)
                : entry);
        var plan = new SemanticRewritePlan(
            new AddressMap(entries), original.Instructions, original.Plan.Fixups,
            forgeIdentity ? original.Extensions
                : original.Extensions.Where(extension => extension is not SemanticTlsBindingExtension),
            original.Diagnostics);
        var snapshot = SemanticPlanSnapshotCodec.Create(plan);
        if (!snapshot.IsSuccess)
        {
            Assert.False(forgeIdentity);
            Assert.Contains(snapshot.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
            return;
        }
        var changed = image with
        {
            Operations = image.Operations.Select(operation => operation is ProtectedImageSemanticPlanSnapshot
                ? new ProtectedImageSemanticPlanSnapshot(snapshot.Snapshot!.CanonicalBytes, snapshot.PlanSha256!)
                : operation).ToArray(),
        };
        var artifact = ProtectedImageCodec.Encode(changed);
        if (!artifact.IsSuccess)
        {
            Assert.False(forgeIdentity);
            Assert.Contains(artifact.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
            return;
        }
        var result = GenericRehydrationEngine.Rehydrate(
            setup.Source, artifact.ArtifactBytes!, setup.RehydrationOptions);
        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code ==
            (forgeIdentity ? DiagnosticCode.IndirectTargetUnresolved : DiagnosticCode.TlsBindingUnresolved));
    }

    [Theory]
    [InlineData("ordinary", true)]
    [InlineData("gnu-style-ordinary", true)]
    [InlineData("descriptor-adjacent-wx", true)]
    [InlineData("gnu-style-descriptor-overlaps-stub-start", false)]
    [InlineData("descriptor-overlaps-stub-start", false)]
    [InlineData("descriptor-overlaps-stub-mid", false)]
    [InlineData("descriptor-overlaps-stub-tail", false)]
    [InlineData("descriptor-second-word-overlaps-stub", false)]
    [InlineData("descriptor-second-word-overlaps-resolver-got", false)]
    [InlineData("descriptor-overlaps-plt-got", false)]
    [InlineData("descriptor-second-word-overlaps-plt-got", false)]
    [InlineData("descriptor-overlaps-plt-got-header-word1", false)]
    [InlineData("descriptor-overlaps-plt-got-header-word2", false)]
    [InlineData("resolver-got-overlaps-stub", false)]
    [InlineData("plt-got-overlaps-stub", false)]
    [InlineData("resolver-got-overlaps-plt-got", false)]
    [InlineData("resolver-got-overlaps-plt-got-header-word1", false)]
    [InlineData("resolver-got-is-pltgot-got2", true)]
    [InlineData("resolver-got-is-pltgot-got2-bind-now", true)]
    [InlineData("resolver-got-is-pltgot-got2-bind-now-dt-bind-now", true)]
    [InlineData("resolver-got-is-pltgot-got2-bind-now-df-bind-now", true)]
    [InlineData("resolver-got-is-pltgot-got2-lazy-jump-slot", false)]
    [Trait("Category", "TlsDesc")]
    public void TlsDescResolverCannotOverlapDescriptorOrGotSlots(string mutation, bool accepted)
    {
        var (bytes, descriptorAddress, resolverGotAddress, pltGotAddress) = MutateTlsDescOverlapSource(mutation);
        var parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        Assert.True(TlsStructuralAdapter.IsExactTlsDescResolverStub(file, 0x1640UL, resolverGotAddress, pltGotAddress));
        var module = TlsStructuralAdapter.CreateImageModule(file);
        Assert.True(module.IsSuccess, string.Join(Environment.NewLine, module.Diagnostics));
        var fact = Assert.Single(file.TlsMetadata.StaticRelocations, item =>
            item.Relocation.Type == ElfConstants.RArm64TlsDescAdrPage21);
        var symbol = Assert.IsType<TlsSymbolIdentity>(TlsStructuralAdapter.ProjectSymbol(fact.Symbol));

        var projected = TlsStructuralAdapter.ProjectDescriptorOwner(
            file,
            module.Value!,
            symbol,
            fact.Relocation.Addend);
        Assert.Equal(accepted, projected.IsSuccess);
        if (!accepted)
        {
            Assert.Contains(projected.Diagnostics, diagnostic =>
                diagnostic.Code is DiagnosticCode.TlsMetadataMalformed or DiagnosticCode.TlsBindingUnresolved);
        }

        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByName("tlsdesc_entry") },
            new[] { ProtectionPass.ControlFlowFlattening });
        var planning = new FunctionProtectionService().Plan(bytes, request);
        Assert.Equal(accepted, planning.IsSuccess);
        if (!accepted)
        {
            Assert.Contains(planning.Diagnostics, diagnostic =>
                diagnostic.Code == DiagnosticCode.ProtectionUnsupportedInstruction);
        }

        var (exactSnapshot, snapshotResult, artifactResult, rehydrationOptions) = BuildTlsDescRehydrationInputs(
            bytes,
            file,
            module.Value!,
            symbol,
            descriptorAddress,
            resolverGotAddress,
            pltGotAddress);
        Assert.Equal(accepted, GenericRehydrationEngine.IsValidatedTlsDescCall(
            file,
            exactSnapshot,
            new VirtualAddress(0x160C)));

        if (accepted)
        {
            var emission = CreateEmission(
                bytes,
                "tls.desc.overlap-control",
                "tls.desc.overlap-control.producer",
                new[] { ProtectionPass.ControlFlowFlattening },
                "tlsdesc_entry");
            var rehydration = GenericRehydrationEngine.Rehydrate(
                emission.Source,
                emission.Emission.ArtifactBytes!,
                emission.RehydrationOptions);
            Assert.DoesNotContain(rehydration.Diagnostics, diagnostic => diagnostic.Code is
                DiagnosticCode.SemanticPlanMalformed
                or DiagnosticCode.IndirectTargetUnresolved
                or DiagnosticCode.TlsBindingUnresolved
                or DiagnosticCode.TlsMetadataMalformed);
        }
        else if (!snapshotResult.IsSuccess)
        {
            Assert.Contains(snapshotResult.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
        }
        else if (artifactResult.IsSuccess && artifactResult.ArtifactBytes is not null)
        {
            var rehydration = GenericRehydrationEngine.Rehydrate(
                bytes,
                artifactResult.ArtifactBytes,
                rehydrationOptions);
            Assert.False(rehydration.IsSuccess);
            Assert.Null(rehydration.NativeImage);
            Assert.DoesNotContain(rehydration.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsLayoutMismatch);
            Assert.Contains(rehydration.Diagnostics, diagnostic => diagnostic.Code is
                DiagnosticCode.SemanticPlanMalformed
                or DiagnosticCode.TlsBindingUnresolved
                or DiagnosticCode.TlsMetadataMalformed);
        }
    }

    [Fact]
    [Trait("Category", "TlsDesc")]
    public void TlsDescMaterializerRevalidatesOutputAgainstLazyGot2Writer()
    {
        var sourceBytes = MutateTlsDescOverlapSource("resolver-got-is-pltgot-got2").Bytes;
        var sourceParsed = ElfParser.Parse(sourceBytes);
        Assert.True(sourceParsed.IsSuccess, string.Join(Environment.NewLine, sourceParsed.Diagnostics));
        var sourceFile = sourceParsed.File!;
        var sourceModule = Assert.IsType<TlsModuleIdentity>(TlsStructuralAdapter.CreateImageModule(sourceFile).Value);
        var staticFact = Assert.Single(sourceFile.TlsMetadata.StaticRelocations, item =>
            item.Relocation.Type == ElfConstants.RArm64TlsDescAdrPage21);
        var symbol = Assert.IsType<TlsSymbolIdentity>(TlsStructuralAdapter.ProjectSymbol(staticFact.Symbol));
        var owner = Assert.IsType<TlsDescriptorOwnerBinding>(TlsStructuralAdapter.ProjectDescriptorOwner(
            sourceFile,
            sourceModule,
            symbol,
            staticFact.Relocation.Addend).Value);

        var outputBytes = MutateTlsDescOverlapSource("resolver-got-is-pltgot-got2-lazy-jump-slot").Bytes;
        var outputParsed = ElfParser.Parse(outputBytes);
        Assert.True(outputParsed.IsSuccess, string.Join(Environment.NewLine, outputParsed.Diagnostics));
        var validateOutput = typeof(ElfLayoutMaterializer).GetMethod(
            "ValidateTlsDescriptorOwnerPreserved",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.NotNull(validateOutput);
        var diagnostics = new DiagnosticBag();
        var preserved = Assert.IsType<bool>(validateOutput!.Invoke(
            null,
            new object[] { sourceFile, outputParsed.File!, outputBytes, owner, diagnostics }));

        Assert.False(preserved);
        Assert.Contains(diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsLayoutMismatch);
    }

    [Theory]
    [InlineData("ordinary", true)]
    [InlineData("gnu-style-ordinary", true)]
    [InlineData("unrelated-rela", false)]
    [InlineData("unrelated-relr", false)]
    [InlineData("stub-rela-start", false)]
    [InlineData("stub-rela-last-word", false)]
    [InlineData("gnu-style-stub-rela-last-word", false)]
    [InlineData("stub-rela-partial-before", false)]
    [InlineData("stub-rela-partial-end", false)]
    [InlineData("resolver-got-rela", false)]
    [InlineData("resolver-got-rela-partial", false)]
    [InlineData("plt-got-rela", false)]
    [InlineData("plt-got-rela-partial", false)]
    [InlineData("descriptor-rela-first-word", false)]
    [InlineData("descriptor-rela-second-word", false)]
    [InlineData("descriptor-rela-tls-second-word", false)]
    [InlineData("descriptor-rela-partial-end", false)]
    [InlineData("stub-relr-start", false)]
    [InlineData("stub-relr-tail", false)]
    [InlineData("resolver-got-relr", false)]
    [InlineData("plt-got-relr", false)]
    [InlineData("descriptor-relr-first-word", false)]
    [InlineData("descriptor-relr-second-word", false)]
    [InlineData("android-packed", false)]
    [InlineData("android-relr-stub", false)]
    [InlineData("android-relr-empty", false)]
    [InlineData("nonzero-addend", false)]
    [Trait("Category", "TlsDesc")]
    public void TlsDescRejectsCompetingWritersAndNonZeroAddend(string mutation, bool accepted)
    {
        var bytes = MutateTlsDescWriterSource(mutation);
        var parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        Assert.True(TlsStructuralAdapter.IsExactTlsDescResolverStub(file, 0x1640UL, 0x1020UL, 0x1030UL));
        var module = TlsStructuralAdapter.CreateImageModule(file);
        Assert.True(module.IsSuccess, string.Join(Environment.NewLine, module.Diagnostics));
        var fact = Assert.Single(file.TlsMetadata.StaticRelocations, item =>
            item.Relocation.Type == ElfConstants.RArm64TlsDescAdrPage21);
        var symbol = Assert.IsType<TlsSymbolIdentity>(TlsStructuralAdapter.ProjectSymbol(fact.Symbol));

        var projected = TlsStructuralAdapter.ProjectDescriptorOwner(
            file,
            module.Value!,
            symbol,
            fact.Relocation.Addend);
        Assert.Equal(accepted, projected.IsSuccess);
        if (!accepted)
        {
            Assert.Contains(projected.Diagnostics, diagnostic =>
                diagnostic.Code is DiagnosticCode.TlsMetadataMalformed or DiagnosticCode.TlsBindingUnresolved);
        }

        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByName("tlsdesc_entry") },
            new[] { ProtectionPass.ControlFlowFlattening });
        var planning = new FunctionProtectionService().Plan(bytes, request);
        Assert.Equal(accepted, planning.IsSuccess);
        if (!accepted)
        {
            Assert.Contains(planning.Diagnostics, diagnostic =>
                diagnostic.Code == DiagnosticCode.ProtectionUnsupportedInstruction);
        }

        var (exactSnapshot, snapshotResult, artifactResult, rehydrationOptions) = BuildTlsDescRehydrationInputs(
            bytes,
            file,
            module.Value!,
            symbol,
            0x1000UL,
            0x1020UL,
            0x1030UL);
        Assert.Equal(accepted, GenericRehydrationEngine.IsValidatedTlsDescCall(
            file,
            exactSnapshot,
            new VirtualAddress(0x160C)));

        if (accepted)
        {
            var emission = CreateEmission(
                bytes,
                "tls.desc.writer-control",
                "tls.desc.writer-control.producer",
                new[] { ProtectionPass.ControlFlowFlattening },
                "tlsdesc_entry");
            var rehydration = GenericRehydrationEngine.Rehydrate(
                emission.Source,
                emission.Emission.ArtifactBytes!,
                emission.RehydrationOptions);
            Assert.DoesNotContain(rehydration.Diagnostics, diagnostic => diagnostic.Code is
                DiagnosticCode.SemanticPlanMalformed
                or DiagnosticCode.IndirectTargetUnresolved
                or DiagnosticCode.TlsBindingUnresolved
                or DiagnosticCode.TlsMetadataMalformed);
        }
        else if (!snapshotResult.IsSuccess)
        {
            Assert.Contains(snapshotResult.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
        }
        else if (artifactResult.IsSuccess && artifactResult.ArtifactBytes is not null)
        {
            var rehydration = GenericRehydrationEngine.Rehydrate(
                bytes,
                artifactResult.ArtifactBytes,
                rehydrationOptions);
            Assert.False(rehydration.IsSuccess);
            Assert.Null(rehydration.NativeImage);
            Assert.DoesNotContain(rehydration.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsLayoutMismatch);
            Assert.Contains(rehydration.Diagnostics, diagnostic => diagnostic.Code is
                DiagnosticCode.SemanticPlanMalformed
                or DiagnosticCode.TlsBindingUnresolved
                or DiagnosticCode.TlsMetadataMalformed);
        }
    }

    [Theory]
    [InlineData("unrelated-single-relr", true, true)]
    [InlineData("duplicate-dt-relr", false, false)]
    [InlineData("duplicate-dt-relrsz", false, false)]
    [InlineData("duplicate-dt-relrsz-zero-first", false, false)]
    [InlineData("duplicate-dt-relrent", false, false)]
    [InlineData("duplicate-dt-android-relr", false, false)]
    [InlineData("duplicate-dt-android-relrsz", false, false)]
    [InlineData("duplicate-dt-android-relrent", false, false)]
    [InlineData("duplicate-dt-android-relrcount", false, false)]
    [InlineData("partial-relr-addr-only", false, false)]
    [InlineData("partial-relr-size-only", false, false)]
    [InlineData("partial-relr-ent-only", false, false)]
    [InlineData("partial-android-relr-addr-only", false, false)]
    [InlineData("partial-android-relr-size-only", false, false)]
    [InlineData("partial-android-relr-ent-only", false, false)]
    [InlineData("partial-android-relrcount-only", false, false)]
    [InlineData("mixed-relr-plus-partial-android-relr-addr", false, false)]
    [InlineData("mixed-relr-plus-partial-android-relr-size", false, false)]
    [InlineData("mixed-relr-plus-partial-android-relrcount", false, false)]
    [InlineData("mixed-relr-plus-empty-android-relr", false, true)]
    [InlineData("mixed-relr-plus-competing-android-relr", false, true)]
    [InlineData("mixed-relr-plus-unrelated-android-relr", false, true)]
    [InlineData("unrelated-android-relr", false, true)]
    [InlineData("mixed-android-relr-plus-partial-relr-addr", false, false)]
    [InlineData("mixed-android-relr-plus-empty-relr", false, true)]
    [InlineData("relr-empty", false, true)]
    [InlineData("duplicate-dt-rela", false, false)]
    [InlineData("partial-dt-rela-with-jmprel", false, false)]
    [InlineData("relacount-none-prefix", false, true)]
    [InlineData("duplicate-dt-relacount", false, true)]
    [InlineData("overlarge-dt-relacount", false, true)]
    [Trait("Category", "TlsDesc")]
    public void TlsDescRejectsDuplicateAndPartialRelrAndAndroidRelrMetadata(
        string mutation,
        bool accepted,
        bool expectParseSuccess)
    {
        var bytes = MutateTlsDescRelrMetadataSource(mutation);
        var parsed = ElfParser.Parse(bytes);
        Assert.Equal(expectParseSuccess, parsed.IsSuccess);
        if (!expectParseSuccess)
        {
            Assert.Contains(parsed.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.RelocationTableMalformed);
        }

        var file = parsed.File!;
        Assert.True(TlsStructuralAdapter.IsExactTlsDescResolverStub(file, 0x1640UL, 0x1020UL, 0x1030UL));
        var module = TlsStructuralAdapter.CreateImageModule(file);
        Assert.True(module.IsSuccess, string.Join(Environment.NewLine, module.Diagnostics));
        var fact = Assert.Single(file.TlsMetadata.StaticRelocations, item =>
            item.Relocation.Type == ElfConstants.RArm64TlsDescAdrPage21);
        var symbol = Assert.IsType<TlsSymbolIdentity>(TlsStructuralAdapter.ProjectSymbol(fact.Symbol));

        var projected = TlsStructuralAdapter.ProjectDescriptorOwner(
            file,
            module.Value!,
            symbol,
            fact.Relocation.Addend);
        Assert.Equal(accepted, projected.IsSuccess);

        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByName("tlsdesc_entry") },
            new[] { ProtectionPass.ControlFlowFlattening });
        var planning = new FunctionProtectionService().Plan(bytes, request);
        Assert.Equal(accepted, planning.IsSuccess);
        if (!accepted)
        {
            Assert.Null(planning.Plan);
            Assert.Contains(planning.Diagnostics, diagnostic => diagnostic.Code ==
                (expectParseSuccess ? DiagnosticCode.ProtectionUnsupportedInstruction : DiagnosticCode.RelocationTableMalformed));
        }

        var (exactSnapshot, _, artifactResult, rehydrationOptions) = BuildTlsDescRehydrationInputs(
            bytes,
            file,
            module.Value!,
            symbol,
            0x1000UL,
            0x1020UL,
            0x1030UL);
        Assert.Equal(accepted, GenericRehydrationEngine.IsValidatedTlsDescCall(
            file,
            exactSnapshot,
            new VirtualAddress(0x160C)));

        Assert.True(artifactResult.IsSuccess && artifactResult.ArtifactBytes is not null, string.Join(Environment.NewLine, artifactResult.Diagnostics));
        if (accepted)
        {
            var emission = CreateEmission(
                bytes,
                "tls.desc.relr-metadata-control",
                "tls.desc.relr-metadata-control.producer",
                new[] { ProtectionPass.ControlFlowFlattening },
                "tlsdesc_entry");
            var rehydration = GenericRehydrationEngine.Rehydrate(
                emission.Source,
                emission.Emission.ArtifactBytes!,
                emission.RehydrationOptions);
            Assert.DoesNotContain(rehydration.Diagnostics, diagnostic => diagnostic.Code is
                DiagnosticCode.SemanticPlanMalformed
                or DiagnosticCode.IndirectTargetUnresolved
                or DiagnosticCode.TlsBindingUnresolved
                or DiagnosticCode.TlsMetadataMalformed);
        }
        else
        {
            var rehydration = GenericRehydrationEngine.Rehydrate(
                bytes,
                artifactResult.ArtifactBytes!,
                rehydrationOptions);
            Assert.False(rehydration.IsSuccess);
            Assert.Null(rehydration.NativeImage);
            Assert.DoesNotContain(rehydration.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsLayoutMismatch);
            Assert.Contains(rehydration.Diagnostics, diagnostic => diagnostic.Code is
                DiagnosticCode.RelocationTableMalformed
                or DiagnosticCode.RehydrationMalformed
                or DiagnosticCode.SemanticPlanMalformed
                or DiagnosticCode.TlsBindingUnresolved
                or DiagnosticCode.TlsMetadataMalformed);
        }
    }

    [Fact]
    [Trait("Category", "TlsGeneralDynamic")]
    public void SelectedGeneralDynamicFunctionCarriesTypedOwnersThroughSnapshotAndRejectsMissingDtpRelOwner()
    {
        var source = ElfFixture.TlsGeneralDynamicFunctionPie();
        var parsedSource = ElfParser.Parse(source);
        Assert.True(parsedSource.IsSuccess, string.Join(Environment.NewLine, parsedSource.Diagnostics));
        Assert.True(TlsStructuralAdapter.IsExactResolverCall(
            parsedSource.File!,
            new SemanticSourceRange(new FileOffset(0x608), new VirtualAddress(0x1608), sizeof(uint))));
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByName("tls_fixture") },
            new[] { ProtectionPass.RegisterPermutation });
        var planning = new FunctionProtectionService().Plan(source, request);

        Assert.True(planning.IsSuccess, string.Join(Environment.NewLine, planning.Diagnostics));
        var snapshot = Assert.IsType<SemanticPlanSnapshot>(planning.Plan!.SemanticSnapshot);
        var binding = Assert.IsType<SemanticTlsBindingExtension>(Assert.Single(
            snapshot.Extensions.OfType<SemanticTlsBindingExtension>())).Binding;
        Assert.Equal(TlsAccessModel.GeneralDynamic, binding.AccessModel);
        Assert.Equal(ElfConstants.RArm64TlsDtpMod64, binding.ModuleOwner!.Relocation.RelocationType);
        Assert.Equal(ElfConstants.RArm64TlsDtpRel64, binding.DtpRelOwner!.Relocation.RelocationType);
        Assert.Equal(3, TlsSemanticFixupPlanner.Build(snapshot.Plan).Fixups.Count);

        var setup = CreateEmission(
            source,
            "tls.general-dynamic.fixture",
            "tls.general-dynamic.producer");
        var artifact = ProtectedImageCodec.Decode(
            setup.Emission.ArtifactBytes!,
            setup.SourceHash,
            setup.RequestHash);
        Assert.True(artifact.IsSuccess, string.Join(Environment.NewLine, artifact.Diagnostics));
        Assert.Single(artifact.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());

        var rehydration = GenericRehydrationEngine.Rehydrate(
            setup.Source,
            setup.Emission.ArtifactBytes!,
            setup.RehydrationOptions);
        Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));
        Assert.Equal(3, rehydration.NativeImage!.LayoutEvidence!.TlsFixups.Count);
        Assert.All(rehydration.NativeImage.LayoutEvidence.TlsFixups, fixup =>
            Assert.Equal(TlsAccessModel.GeneralDynamic, fixup.Fixup.AccessModel));

        var missingOwner = source.ToArray();
        BinaryPrimitives.WriteUInt64LittleEndian(
            missingOwner.AsSpan(0x320),
            (2UL << 32) | ElfConstants.RArm64Abs64);
        var rejected = new FunctionProtectionService().Plan(missingOwner, request);
        Assert.False(rejected.IsSuccess);
        Assert.Contains(rejected.Diagnostics, diagnostic => diagnostic.Code is
            DiagnosticCode.TlsBindingUnresolved
            or DiagnosticCode.TlsMetadataMalformed
            or DiagnosticCode.TlsSemanticsUnsupported);
    }
    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void SelectedInitialExecMovwPairFlowsThroughSnapshotSharedLayoutGotPreservationAndReparse()
    {
        var setup = CreateEmission(
            ElfFixture.TlsInitialExecMovwFunctionPie(),
            "tls.initial-exec.fixture",
            "tls.initial-exec.producer");
        var planning = new FunctionProtectionService().Plan(setup.Source, setup.Request);

        Assert.True(planning.IsSuccess, string.Join(Environment.NewLine, planning.Diagnostics));
        var snapshot = Assert.IsType<SemanticPlanSnapshot>(planning.Plan!.SemanticSnapshot);
        var binding = Assert.IsType<SemanticTlsBindingExtension>(Assert.Single(
            snapshot.Extensions.OfType<SemanticTlsBindingExtension>())).Binding;
        Assert.Equal(TlsAccessModel.InitialExec, binding.AccessModel);
        Assert.Equal(InitialExecMovwRelocationTypes, binding.RelocationSites.Select(site => site.Binding.RelocationType!.Value));
        Assert.NotNull(binding.GotEntry);
        Assert.Equal(ElfConstants.RArm64TlsTprel64, binding.GotEntry!.Relocation.RelocationType);
        Assert.Equal(2, TlsSemanticFixupPlanner.Build(snapshot.Plan).Fixups.Count);

        Assert.Single(ProtectedImageCodec.Decode(
            setup.Emission.ArtifactBytes!,
            setup.SourceHash,
            setup.RequestHash).Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var rehydration = GenericRehydrationEngine.Rehydrate(
            setup.Source,
            setup.Emission.ArtifactBytes!,
            setup.RehydrationOptions);

        Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));
        var sourceFile = Assert.IsType<ElfFile>(ElfParser.Parse(setup.Source).File);
        var outputFile = rehydration.NativeImage!.ParsedImage;
        Assert.Equal(sourceFile.TlsMetadata.StaticRelocations, outputFile.TlsMetadata.StaticRelocations);
        Assert.Equal(2, rehydration.NativeImage.LayoutEvidence!.TlsFixups.Count);
        Assert.All(rehydration.NativeImage.LayoutEvidence.TlsFixups, fixup =>
        {
            Assert.Equal(TlsAccessModel.InitialExec, fixup.Fixup.AccessModel);
            Assert.Equal(ElfConstants.RArm64TlsTprel64, fixup.Fixup.GotEntry!.Relocation.RelocationType);
        });

        Assert.True(outputFile.LoadMap.TryVirtualAddressToFileOffset(
            binding.GotEntry.SourceRange.VirtualAddress,
            sizeof(ulong),
            out var outputGotOffset));
        Assert.Equal(binding.GotEntry.SourceRange.FileOffset, outputGotOffset);
        Assert.Equal(
            setup.Source.AsSpan(checked((int)binding.GotEntry.SourceRange.FileOffset.Value), sizeof(ulong)).ToArray(),
            rehydration.NativeImage.Bytes.AsSpan(checked((int)outputGotOffset.Value), sizeof(ulong)).ToArray());
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void SelectedInitialExecLdGotPrel19FlowsThroughSnapshotSharedLayoutGotPreservationAndReparse()
    {
        var setup = CreateEmission(
            ElfFixture.TlsInitialExecLdGotPrel19FunctionPie(),
            "tls.initial-exec.ld-gottprel-prel19.fixture",
            "tls.initial-exec.ld-gottprel-prel19.producer");
        var planning = new FunctionProtectionService().Plan(setup.Source, setup.Request);

        Assert.True(planning.IsSuccess, string.Join(Environment.NewLine, planning.Diagnostics));
        var snapshot = Assert.IsType<SemanticPlanSnapshot>(planning.Plan!.SemanticSnapshot);
        var binding = Assert.IsType<SemanticTlsBindingExtension>(Assert.Single(
            snapshot.Extensions.OfType<SemanticTlsBindingExtension>())).Binding;
        Assert.Equal(TlsAccessModel.InitialExec, binding.AccessModel);
        Assert.Equal(
            new[] { ElfConstants.RArm64TlsIeLdGottprelPrel19 },
            binding.RelocationSites.Select(site => site.Binding.RelocationType!.Value));
        Assert.Equal(0, binding.RelocationSites[0].PairOrdinal);
        Assert.NotNull(binding.GotEntry);
        Assert.Equal(ElfConstants.RArm64TlsTprel64, binding.GotEntry!.Relocation.RelocationType);
        Assert.Single(TlsSemanticFixupPlanner.Build(snapshot.Plan).Fixups);

        var rehydration = GenericRehydrationEngine.Rehydrate(
            setup.Source,
            setup.Emission.ArtifactBytes!,
            setup.RehydrationOptions);
        Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));
        var outputFixup = Assert.Single(rehydration.NativeImage!.LayoutEvidence!.TlsFixups);
        Assert.Equal(ElfConstants.RArm64TlsIeLdGottprelPrel19, outputFixup.Fixup.Relocation.RelocationType);
        Assert.Equal(ElfConstants.RArm64TlsTprel64, outputFixup.Fixup.GotEntry!.Relocation.RelocationType);

        var sourceFile = Assert.IsType<ElfFile>(ElfParser.Parse(setup.Source).File);
        var outputFile = rehydration.NativeImage.ParsedImage;
        Assert.Equal(sourceFile.TlsMetadata.StaticRelocations, outputFile.TlsMetadata.StaticRelocations);
        Assert.Equal(sourceFile.TlsMetadata.Dynamic.Relocations, outputFile.TlsMetadata.Dynamic.Relocations);
        var sourceTls = Assert.Single(sourceFile.TlsMetadata.Segments);
        var outputTls = Assert.Single(outputFile.TlsMetadata.Segments);
        Assert.Equal(sourceTls.FileSize, outputTls.FileSize);
        Assert.Equal(sourceTls.MemorySize, outputTls.MemorySize);
        Assert.Equal(sourceTls.ZeroFillSize, outputTls.ZeroFillSize);
        Assert.Equal(sourceTls.Alignment, outputTls.Alignment);
        Assert.Equal(sourceTls.InitializedTemplate.ToArray(), outputTls.InitializedTemplate.ToArray());

        var outputEncoding = outputFixup.OutputEncoding;
        Assert.True(Aarch64TlsInstructionSemantics.TryEncodeInitialExecLdGotPrel19(
            BinaryPrimitives.ReadUInt32LittleEndian(setup.Source.AsSpan(0x200, sizeof(uint))),
            outputEncoding,
            outputFixup.OutputVirtualAddress.Value,
            binding.GotEntry.SourceRange.VirtualAddress.Value,
            binding.Addend,
            out var expectedEncoding));
        Assert.Equal(expectedEncoding, outputEncoding);
        Assert.True(outputFile.LoadMap.TryVirtualAddressToFileOffset(
            binding.GotEntry.SourceRange.VirtualAddress,
            sizeof(ulong),
            out var outputGotOffset));
        Assert.Equal(binding.GotEntry.SourceRange.FileOffset, outputGotOffset);
        Assert.Equal(
            setup.Source.AsSpan(checked((int)binding.GotEntry.SourceRange.FileOffset.Value), sizeof(ulong)).ToArray(),
            rehydration.NativeImage.Bytes.AsSpan(checked((int)outputGotOffset.Value), sizeof(ulong)).ToArray());
        Assert.Single(outputFile.TlsMetadata.StaticRelocations, fact =>
            fact.Relocation.Type == ElfConstants.RArm64TlsTprel64
            && fact.Relocation.Offset == binding.GotEntry.SourceRange.VirtualAddress.Value
            && fact.Relocation.Info == binding.GotEntry.Relocation.RawInfo
            && fact.Relocation.Addend == binding.GotEntry.Addend);
    }

    [Theory]
    [InlineData(0x58000008u)]
    [InlineData(0x18000009u)]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecLdGotPrel19WrongLiteralWidthOrRegister(uint encoding)
    {
        var source = ElfFixture.TlsInitialExecLdGotPrel19FunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(0x200), encoding);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code is
            DiagnosticCode.ProtectionUnsupportedInstruction
            or DiagnosticCode.TlsSequenceMalformed
            or DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Theory]
    [InlineData(0x58000029u, 0x1FFE0UL)]
    [InlineData(0x58000009u, 0x1FFE2UL)]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecLdGotPrel19NonRelocatableImmediateOrMisalignedOwner(
        uint sourceEncoding,
        ulong gotAddress)
    {
        Assert.False(Aarch64TlsInstructionSemantics.TryEncodeInitialExecLdGotPrel19(
            sourceEncoding,
            0x58000009u,
            0x1200,
            gotAddress,
            0,
            out _));
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecLdGotPrel19MissingGotOwner()
    {
        var source = ElfFixture.TlsInitialExecLdGotPrel19FunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(0x608), (1UL << 32) | ElfConstants.RArm64Abs64);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code is
            DiagnosticCode.TlsBindingUnresolved
            or DiagnosticCode.TlsMetadataMalformed
            or DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecLdGotPrel19WrongAddendIdentity()
    {
        var source = ElfFixture.TlsInitialExecLdGotPrel19FunctionPie();
        BinaryPrimitives.WriteInt64LittleEndian(source.AsSpan(0x628), 1);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code is
            DiagnosticCode.TlsSequenceMalformed
            or DiagnosticCode.TlsBindingUnresolved
            or DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecLdGotPrel19MismatchedSymbolIdentity()
    {
        var source = ElfFixture.TlsInitialExecLdGotPrel19FunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(0x618),
            (2UL << 32) | ElfConstants.RArm64TlsIeLdGottprelPrel19);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code is
            DiagnosticCode.TlsBindingUnresolved
            or DiagnosticCode.TlsMetadataMalformed
            or DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecLdGotPrel19OutsideSignedRangeAfterLayoutPlanning()
    {
        var source = ElfFixture.TlsInitialExecLdGotPrel19FunctionPie();
        const ulong distantCodeAddress = 0x501200;
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(ElfHeaderOffsets.Entry), distantCodeAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(ElfFixture.SecondProgramHeaderOffset + ElfProgramHeaderOffsets.VirtualAddress),
            distantCodeAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(0x300 + (4 * ElfConstants.SectionHeaderSize64) + 16),
            distantCodeAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(0x538), distantCodeAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(0x618), distantCodeAddress);

        var setup = CreateEmission(source, "tls.initial-exec.ld-gottprel-prel19.range", "tls.initial-exec.range.producer");
        var result = GenericRehydrationEngine.Rehydrate(
            setup.Source,
            setup.Emission.ArtifactBytes!,
            setup.RehydrationOptions);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsLayoutMismatch);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecLdGotPrel19WithAnExtraOutOfOrderPairRelocation()
    {
        var source = ElfFixture.TlsInitialExecLdGotPrel19FunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(0x300 + (5 * ElfConstants.SectionHeaderSize64) + 32),
            3 * ElfConstants.RelaEntrySize64);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(0x630), 0x1204);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(0x638),
            (1UL << 32) | ElfConstants.RArm64TlsIeAdrGottprelPage21);
        BinaryPrimitives.WriteInt64LittleEndian(source.AsSpan(0x640), 0);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code is
            DiagnosticCode.ProtectionUnsupportedInstruction
            or DiagnosticCode.TlsSequenceMalformed
            or DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecLdGotPrel19AddressMapConflictBeforeNativeImagePublication()
    {
        var setup = CreateEmission(
            ElfFixture.TlsInitialExecLdGotPrel19FunctionPie(),
            "tls.initial-exec.ld-gottprel-prel19.mapping",
            "tls.initial-exec.mapping.producer");
        var image = ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image!;
        var conflictingSourceAddress = new VirtualAddress(
            image.Operations.OfType<ProtectedImageEmitRegion>().Single().SourceAddress.Value + sizeof(uint));
        var conflictingOperations = image.Operations.Select(operation => operation switch
        {
            ProtectedImageEmitRegion region => region with { SourceAddress = conflictingSourceAddress },
            ProtectedImageEntryBranchFixup branch => branch with { SourceAddress = conflictingSourceAddress },
            _ => operation,
        }).ToArray();
        var encoded = ProtectedImageCodec.Encode(image with { Operations = conflictingOperations });
        Assert.True(encoded.IsSuccess, string.Join(Environment.NewLine, encoded.Diagnostics));

        var result = GenericRehydrationEngine.Rehydrate(
            setup.Source,
            encoded.ArtifactBytes!,
            setup.RehydrationOptions);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.IsError);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void TlsInitialExecLocalDynamicAndGeneralDynamicOwnersRejectPltGotHeaderOverlap()
    {
        var initialExecFile = ParseTlsOwnerFixture(ElfFixture.TlsInitialExecAdrLd64FunctionPie());
        var initialExecFact = Assert.Single(initialExecFile.TlsMetadata.StaticRelocations
            .Concat(initialExecFile.TlsMetadata.Dynamic.Relocations), fact =>
            fact.Relocation.Type == ElfConstants.RArm64TlsTprel64);
        var initialExecModule = Assert.IsType<TlsModuleIdentity>(
            TlsStructuralAdapter.CreateImageModule(initialExecFile).Value);
        var initialExecSymbol = Assert.IsType<TlsSymbolIdentity>(
            TlsStructuralAdapter.ProjectSymbol(initialExecFact.Symbol));
        Assert.True(TlsStructuralAdapter.ProjectGotEntry(
            initialExecFile,
            initialExecModule,
            initialExecSymbol,
            initialExecFact.Relocation.Addend).IsSuccess);
        foreach (var gotWord in new ulong[] { 0, 1, 2 })
        {
            var initialExecMutated = WithPltGotAddress(
                initialExecFile,
                initialExecFact.Relocation.Offset - (gotWord * sizeof(ulong)));
            Assert.False(TlsStructuralAdapter.ProjectGotEntry(
                initialExecMutated,
                initialExecModule,
                initialExecSymbol,
                initialExecFact.Relocation.Addend).IsSuccess);
        }
        Assert.False(TlsStructuralAdapter.ProjectGotEntry(
            WithRelocationAt(initialExecFile, initialExecFact.Relocation.Offset),
            initialExecModule,
            initialExecSymbol,
            initialExecFact.Relocation.Addend).IsSuccess);

        var localDynamicFile = ParseTlsOwnerFixture(ElfFixture.TlsLocalDynamicFunctionPie());
        var localDynamicModule = Assert.IsType<TlsModuleIdentity>(
            TlsStructuralAdapter.CreateImageModule(localDynamicFile).Value);
        var localDynamicFact = Assert.Single(localDynamicFile.TlsMetadata.Dynamic.Relocations, fact =>
            fact.Relocation.Type == ElfConstants.RArm64TlsDtpMod64);
        foreach (var gotWord in new ulong[] { 0, 1, 2 })
        {
            var localDynamicMutated = WithPltGotAddress(
                localDynamicFile,
                localDynamicFact.Relocation.Offset - (gotWord * sizeof(ulong)));
            Assert.False(TlsStructuralAdapter.ProjectModuleOwner(localDynamicMutated, localDynamicModule).IsSuccess);
        }
        Assert.False(TlsStructuralAdapter.ProjectModuleOwner(
            WithRelocationAt(localDynamicFile, localDynamicFact.Relocation.Offset),
            localDynamicModule).IsSuccess);

        var generalDynamicFile = ParseTlsOwnerFixture(ElfFixture.TlsGeneralDynamicFunctionPie());
        var generalDynamicModule = Assert.IsType<TlsModuleIdentity>(
            TlsStructuralAdapter.CreateImageModule(generalDynamicFile).Value);
        var generalDynamicDtpRelFact = Assert.Single(generalDynamicFile.TlsMetadata.Dynamic.Relocations, fact =>
            fact.Relocation.Type == ElfConstants.RArm64TlsDtpRel64);
        var generalDynamicSymbol = Assert.IsType<TlsSymbolIdentity>(
            TlsStructuralAdapter.ProjectSymbol(generalDynamicDtpRelFact.Symbol));
        var generalDynamicModuleFact = Assert.Single(generalDynamicFile.TlsMetadata.Dynamic.Relocations, fact =>
            fact.Relocation.Type == ElfConstants.RArm64TlsDtpMod64);
        foreach (var gotWord in new ulong[] { 0, 1, 2 })
        {
            var generalDynamicMutated = WithPltGotAddress(
                generalDynamicFile,
                generalDynamicModuleFact.Relocation.Offset - (gotWord * sizeof(ulong)));
            Assert.False(TlsStructuralAdapter.ProjectGeneralDynamicOwners(
                generalDynamicMutated,
                generalDynamicModule,
                generalDynamicSymbol,
                generalDynamicDtpRelFact.Relocation.Addend).IsSuccess);
        }
        Assert.False(TlsStructuralAdapter.ProjectGeneralDynamicOwners(
            WithRelocationAt(generalDynamicFile, generalDynamicModuleFact.Relocation.Offset),
            generalDynamicModule,
            generalDynamicSymbol,
            generalDynamicDtpRelFact.Relocation.Addend).IsSuccess);
    }

    [Theory]
    [InlineData("unaligned-virtual")]
    [InlineData("unaligned-file-offset")]
    [InlineData("plt-owner")]
    [InlineData("non-dynamic-fact")]
    [Trait("Category", "TlsLocalDynamic")]
    public void LocalDynamicModuleOwnerRejectsMisalignedOrPltOwners(string mutation)
    {
        var file = ParseTlsOwnerFixture(ElfFixture.TlsLocalDynamicFunctionPie());
        var module = Assert.IsType<TlsModuleIdentity>(TlsStructuralAdapter.CreateImageModule(file).Value);
        var fact = Assert.Single(file.TlsMetadata.Dynamic.Relocations, item =>
            item.Relocation.Type == ElfConstants.RArm64TlsDtpMod64);
        var mutated = mutation switch
        {
            "unaligned-virtual" => WithTlsOwnershipMutation(
                file,
                tlsFact => tlsFact.Relocation.Type == ElfConstants.RArm64TlsDtpMod64
                    ? tlsFact with { Relocation = tlsFact.Relocation with { Offset = tlsFact.Relocation.Offset - 4 } }
                    : tlsFact,
                relocation => relocation.Type == ElfConstants.RArm64TlsDtpMod64
                    ? relocation with { Offset = relocation.Offset - 4 }
                    : relocation),
            "unaligned-file-offset" => WithBiasedLoadMap(file, 4),
            "plt-owner" => MoveTlsOwnersIntoPlt(file, ElfConstants.RArm64TlsDtpMod64),
            "non-dynamic-fact" => WithTlsOwnershipMutation(file, tlsFact =>
                tlsFact.Relocation.Type == ElfConstants.RArm64TlsDtpMod64
                    ? tlsFact with { IsDynamic = false }
                    : tlsFact),
            _ => throw new ArgumentOutOfRangeException(nameof(mutation), mutation, null),
        };

        Assert.True(fact.WriteSize == sizeof(ulong));
        Assert.False(TlsStructuralAdapter.ProjectModuleOwner(mutated, module).IsSuccess);
    }

    [Theory]
    [InlineData("unaligned-virtual")]
    [InlineData("unaligned-file-offset")]
    [InlineData("plt-owner")]
    [InlineData("module-symbol-identity")]
    [InlineData("module-write-size")]
    [InlineData("dtprel-write-size")]
    [Trait("Category", "TlsGeneralDynamic")]
    public void GeneralDynamicOwnersRejectMisalignedPltOrMismatchedOwners(string mutation)
    {
        var file = ParseTlsOwnerFixture(ElfFixture.TlsGeneralDynamicFunctionPie());
        var module = Assert.IsType<TlsModuleIdentity>(TlsStructuralAdapter.CreateImageModule(file).Value);
        var moduleFact = Assert.Single(file.TlsMetadata.Dynamic.Relocations, item =>
            item.Relocation.Type == ElfConstants.RArm64TlsDtpMod64);
        var dtpRelFact = Assert.Single(file.TlsMetadata.Dynamic.Relocations, item =>
            item.Relocation.Type == ElfConstants.RArm64TlsDtpRel64);
        var symbol = Assert.IsType<TlsSymbolIdentity>(TlsStructuralAdapter.ProjectSymbol(dtpRelFact.Symbol));
        var mutated = mutation switch
        {
            "unaligned-virtual" => WithTlsOwnershipMutation(
                file,
                tlsFact => tlsFact.Relocation.Type is ElfConstants.RArm64TlsDtpMod64 or ElfConstants.RArm64TlsDtpRel64
                    ? tlsFact with { Relocation = tlsFact.Relocation with { Offset = tlsFact.Relocation.Offset - 4 } }
                    : tlsFact,
                relocation => relocation.Type is ElfConstants.RArm64TlsDtpMod64 or ElfConstants.RArm64TlsDtpRel64
                    ? relocation with { Offset = relocation.Offset - 4 }
                    : relocation),
            "unaligned-file-offset" => WithBiasedLoadMap(file, 4),
            "plt-owner" => MoveTlsOwnersIntoPlt(
                file,
                ElfConstants.RArm64TlsDtpMod64,
                ElfConstants.RArm64TlsDtpRel64),
            "module-symbol-identity" => WithTlsOwnershipMutation(file, tlsFact =>
                tlsFact.Relocation.Type == ElfConstants.RArm64TlsDtpMod64 && tlsFact.Symbol is { } relocationSymbol
                    ? tlsFact with { Symbol = relocationSymbol with { Binding = checked((byte)(relocationSymbol.Binding + 1)) } }
                    : tlsFact),
            "module-write-size" => WithTlsOwnershipMutation(file, tlsFact =>
                tlsFact.Relocation.Type == ElfConstants.RArm64TlsDtpMod64
                    ? tlsFact with { WriteSize = sizeof(uint) }
                    : tlsFact),
            "dtprel-write-size" => WithTlsOwnershipMutation(file, tlsFact =>
                tlsFact.Relocation.Type == ElfConstants.RArm64TlsDtpRel64
                    ? tlsFact with { WriteSize = sizeof(uint) }
                    : tlsFact),
            _ => throw new ArgumentOutOfRangeException(nameof(mutation), mutation, null),
        };

        Assert.False(TlsStructuralAdapter.ProjectGeneralDynamicOwners(
            mutated,
            module,
            symbol,
            dtpRelFact.Relocation.Addend).IsSuccess);
        Assert.NotEqual(moduleFact.Relocation.Offset, dtpRelFact.Relocation.Offset);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void InitialExecGotOwnerRejectsMisalignedFileOffset()
    {
        var file = ParseTlsOwnerFixture(ElfFixture.TlsInitialExecAdrLd64FunctionPie());
        var module = Assert.IsType<TlsModuleIdentity>(TlsStructuralAdapter.CreateImageModule(file).Value);
        var fact = Assert.Single(file.TlsMetadata.StaticRelocations.Concat(file.TlsMetadata.Dynamic.Relocations), item =>
            item.Relocation.Type == ElfConstants.RArm64TlsTprel64);
        var symbol = Assert.IsType<TlsSymbolIdentity>(TlsStructuralAdapter.ProjectSymbol(fact.Symbol));
        var mutated = WithBiasedLoadMap(file, 4);

        Assert.False(TlsStructuralAdapter.ProjectGotEntry(
            mutated,
            module,
            symbol,
            fact.Relocation.Addend).IsSuccess);
    }

    [Theory]
    [InlineData("unaligned-virtual")]
    [InlineData("plt-owner")]
    [InlineData("symbol-identity")]
    [InlineData("write-size")]
    [Trait("Category", "TlsInitialExec")]
    public void InitialExecGotOwnerRejectsMisalignedPltOrMismatchedOwners(string mutation)
    {
        var file = ParseTlsOwnerFixture(ElfFixture.TlsInitialExecAdrLd64FunctionPie());
        var module = Assert.IsType<TlsModuleIdentity>(TlsStructuralAdapter.CreateImageModule(file).Value);
        var fact = Assert.Single(file.TlsMetadata.StaticRelocations.Concat(file.TlsMetadata.Dynamic.Relocations), item =>
            item.Relocation.Type == ElfConstants.RArm64TlsTprel64);
        var symbol = Assert.IsType<TlsSymbolIdentity>(TlsStructuralAdapter.ProjectSymbol(fact.Symbol));
        var mutated = mutation switch
        {
            "unaligned-virtual" => WithTlsOwnershipFactsMutation(file, tlsFact =>
                tlsFact.Relocation.Type == ElfConstants.RArm64TlsTprel64
                    ? tlsFact with { Relocation = tlsFact.Relocation with { Offset = tlsFact.Relocation.Offset - 4 } }
                    : tlsFact),
            "plt-owner" => WithTlsOwnershipFactsMutation(file, tlsFact =>
                tlsFact.Relocation.Type == ElfConstants.RArm64TlsTprel64
                    ? tlsFact with { Relocation = tlsFact.Relocation with { IsPlt = true } }
                    : tlsFact),
            "symbol-identity" => WithTlsOwnershipFactsMutation(file, tlsFact =>
                tlsFact.Relocation.Type == ElfConstants.RArm64TlsTprel64 && tlsFact.Symbol is { } ownerSymbol
                    ? tlsFact with { Symbol = ownerSymbol with { Binding = checked((byte)(ownerSymbol.Binding + 1)) } }
                    : tlsFact),
            "write-size" => WithTlsOwnershipFactsMutation(file, tlsFact =>
                tlsFact.Relocation.Type == ElfConstants.RArm64TlsTprel64
                    ? tlsFact with { WriteSize = sizeof(uint) }
                    : tlsFact),
            _ => throw new ArgumentOutOfRangeException(nameof(mutation), mutation, null),
        };

        Assert.False(TlsStructuralAdapter.ProjectGotEntry(
            mutated,
            module,
            symbol,
            fact.Relocation.Addend).IsSuccess);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void InitialExecGotOwnerRejectsRelrWriter()
    {
        var file = ParseTlsOwnerFixture(ElfFixture.TlsInitialExecAdrLd64FunctionPie());
        var module = Assert.IsType<TlsModuleIdentity>(TlsStructuralAdapter.CreateImageModule(file).Value);
        var fact = Assert.Single(file.TlsMetadata.StaticRelocations.Concat(file.TlsMetadata.Dynamic.Relocations), item =>
            item.Relocation.Type == ElfConstants.RArm64TlsTprel64);
        var symbol = Assert.IsType<TlsSymbolIdentity>(TlsStructuralAdapter.ProjectSymbol(fact.Symbol));

        Assert.False(TlsStructuralAdapter.ProjectGotEntry(
            WithRelrWriter(file, fact.Relocation.Offset),
            module,
            symbol,
            fact.Relocation.Addend).IsSuccess);
    }

    [Fact]
    [Trait("Category", "TlsLocalDynamic")]
    public void LocalDynamicModuleOwnerRejectsRelrWriter()
    {
        var file = ParseTlsOwnerFixture(ElfFixture.TlsLocalDynamicFunctionPie());
        var module = Assert.IsType<TlsModuleIdentity>(TlsStructuralAdapter.CreateImageModule(file).Value);
        var fact = Assert.Single(file.TlsMetadata.Dynamic.Relocations, item =>
            item.Relocation.Type == ElfConstants.RArm64TlsDtpMod64);

        Assert.False(TlsStructuralAdapter.ProjectModuleOwner(
            WithRelrWriter(file, fact.Relocation.Offset),
            module).IsSuccess);
    }

    [Fact]
    [Trait("Category", "TlsGeneralDynamic")]
    public void GeneralDynamicOwnersRejectRelrWriter()
    {
        var file = ParseTlsOwnerFixture(ElfFixture.TlsGeneralDynamicFunctionPie());
        var module = Assert.IsType<TlsModuleIdentity>(TlsStructuralAdapter.CreateImageModule(file).Value);
        var moduleFact = Assert.Single(file.TlsMetadata.Dynamic.Relocations, item =>
            item.Relocation.Type == ElfConstants.RArm64TlsDtpMod64);
        var dtpRelFact = Assert.Single(file.TlsMetadata.Dynamic.Relocations, item =>
            item.Relocation.Type == ElfConstants.RArm64TlsDtpRel64);
        var symbol = Assert.IsType<TlsSymbolIdentity>(TlsStructuralAdapter.ProjectSymbol(dtpRelFact.Symbol));

        Assert.False(TlsStructuralAdapter.ProjectGeneralDynamicOwners(
            WithRelrWriter(file, moduleFact.Relocation.Offset),
            module,
            symbol,
            dtpRelFact.Relocation.Addend).IsSuccess);
    }

    [Theory]
    [InlineData("initial-exec")]
    [InlineData("local-dynamic")]
    [InlineData("general-dynamic")]
    [Trait("Category", "TlsOwnership")]
    public void TlsGotOwnerRoutesRejectSpanningCopyWriter(string route)
    {
        switch (route)
        {
            case "initial-exec":
            {
                var file = ParseTlsOwnerFixture(ElfFixture.TlsInitialExecAdrLd64FunctionPie());
                var module = Assert.IsType<TlsModuleIdentity>(TlsStructuralAdapter.CreateImageModule(file).Value);
                var fact = Assert.Single(file.TlsMetadata.StaticRelocations.Concat(file.TlsMetadata.Dynamic.Relocations), item =>
                    item.Relocation.Type == ElfConstants.RArm64TlsTprel64);
                var symbol = Assert.IsType<TlsSymbolIdentity>(TlsStructuralAdapter.ProjectSymbol(fact.Symbol));
                Assert.False(TlsStructuralAdapter.ProjectGotEntry(
                    WithSpanningCopyWriter(file, fact.Relocation.Offset),
                    module,
                    symbol,
                    fact.Relocation.Addend).IsSuccess);
                break;
            }
            case "local-dynamic":
            {
                var file = ParseTlsOwnerFixture(ElfFixture.TlsLocalDynamicFunctionPie());
                var module = Assert.IsType<TlsModuleIdentity>(TlsStructuralAdapter.CreateImageModule(file).Value);
                var fact = Assert.Single(file.TlsMetadata.Dynamic.Relocations, item =>
                    item.Relocation.Type == ElfConstants.RArm64TlsDtpMod64);
                Assert.False(TlsStructuralAdapter.ProjectModuleOwner(
                    WithSpanningCopyWriter(file, fact.Relocation.Offset),
                    module).IsSuccess);
                break;
            }
            case "general-dynamic":
            {
                var file = ParseTlsOwnerFixture(ElfFixture.TlsGeneralDynamicFunctionPie());
                var module = Assert.IsType<TlsModuleIdentity>(TlsStructuralAdapter.CreateImageModule(file).Value);
                var moduleFact = Assert.Single(file.TlsMetadata.Dynamic.Relocations, item =>
                    item.Relocation.Type == ElfConstants.RArm64TlsDtpMod64);
                var dtpRelFact = Assert.Single(file.TlsMetadata.Dynamic.Relocations, item =>
                    item.Relocation.Type == ElfConstants.RArm64TlsDtpRel64);
                var symbol = Assert.IsType<TlsSymbolIdentity>(TlsStructuralAdapter.ProjectSymbol(dtpRelFact.Symbol));
                Assert.False(TlsStructuralAdapter.ProjectGeneralDynamicOwners(
                    WithSpanningCopyWriter(file, moduleFact.Relocation.Offset),
                    module,
                    symbol,
                    dtpRelFact.Relocation.Addend).IsSuccess);
                break;
            }
            default:
                throw new ArgumentOutOfRangeException(nameof(route), route, null);
        }
    }

    [Theory]
    [InlineData("initial-exec")]
    [InlineData("local-dynamic")]
    [InlineData("general-dynamic")]
    [Trait("Category", "TlsLayout")]
    public void TlsGotOwnerMaterializersRejectOutputWriter(string route)
    {
        var diagnostics = new DiagnosticBag();
        ElfFile sourceFile;
        ElfFile outputFile;
        byte[] output;
        object[] arguments;
        string methodName;
        switch (route)
        {
            case "initial-exec":
            {
                sourceFile = ParseTlsOwnerFixture(ElfFixture.TlsInitialExecAdrLd64FunctionPie());
                var module = Assert.IsType<TlsModuleIdentity>(TlsStructuralAdapter.CreateImageModule(sourceFile).Value);
                var fact = Assert.Single(sourceFile.TlsMetadata.StaticRelocations.Concat(sourceFile.TlsMetadata.Dynamic.Relocations), item =>
                    item.Relocation.Type == ElfConstants.RArm64TlsTprel64);
                var symbol = Assert.IsType<TlsSymbolIdentity>(TlsStructuralAdapter.ProjectSymbol(fact.Symbol));
                var binding = Assert.IsType<TlsGotEntryBinding>(TlsStructuralAdapter.ProjectGotEntry(
                    sourceFile,
                    module,
                    symbol,
                    fact.Relocation.Addend).Value);
                outputFile = WithValidPltWriter(sourceFile, binding.SourceRange.VirtualAddress.Value);
                output = outputFile.Bytes.ToArray();
                methodName = "ValidateInitialExecGotEntryPreserved";
                arguments = new object[] { sourceFile, outputFile, output, binding, diagnostics };
                break;
            }
            case "local-dynamic":
            {
                sourceFile = ParseTlsOwnerFixture(ElfFixture.TlsLocalDynamicFunctionPie());
                var module = Assert.IsType<TlsModuleIdentity>(TlsStructuralAdapter.CreateImageModule(sourceFile).Value);
                var binding = Assert.IsType<TlsModuleOwnerBinding>(TlsStructuralAdapter.ProjectModuleOwner(
                    sourceFile,
                    module).Value);
                outputFile = WithValidPltWriter(sourceFile, binding.SourceRange.VirtualAddress.Value);
                output = outputFile.Bytes.ToArray();
                methodName = "ValidateLocalDynamicModuleOwnerPreserved";
                arguments = new object[] { sourceFile, outputFile, output, binding, diagnostics };
                break;
            }
            case "general-dynamic":
            {
                sourceFile = ParseTlsOwnerFixture(ElfFixture.TlsGeneralDynamicFunctionPie());
                var module = Assert.IsType<TlsModuleIdentity>(TlsStructuralAdapter.CreateImageModule(sourceFile).Value);
                var moduleFact = Assert.Single(sourceFile.TlsMetadata.Dynamic.Relocations, item =>
                    item.Relocation.Type == ElfConstants.RArm64TlsDtpMod64);
                var dtpRelFact = Assert.Single(sourceFile.TlsMetadata.Dynamic.Relocations, item =>
                    item.Relocation.Type == ElfConstants.RArm64TlsDtpRel64);
                var symbol = Assert.IsType<TlsSymbolIdentity>(TlsStructuralAdapter.ProjectSymbol(dtpRelFact.Symbol));
                var binding = Assert.IsType<TlsStructuralAdapter.TlsGeneralDynamicOwnerBinding>(TlsStructuralAdapter.ProjectGeneralDynamicOwners(
                    sourceFile,
                    module,
                    symbol,
                    dtpRelFact.Relocation.Addend).Value);
                outputFile = WithValidPltWriter(sourceFile, binding.ModuleOwner.SourceRange.VirtualAddress.Value);
                output = outputFile.Bytes.ToArray();
                methodName = "ValidateDynamicOwnerPreserved";
                arguments = new object[]
                {
                    sourceFile,
                    outputFile,
                    output,
                    binding.ModuleOwner.SourceRange,
                    binding.ModuleOwner.Relocation,
                    symbol,
                    diagnostics,
                };
                break;
            }
            default:
                throw new ArgumentOutOfRangeException(nameof(route), route, null);
        }

        var validateOutput = typeof(ElfLayoutMaterializer).GetMethod(
            methodName,
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.NotNull(validateOutput);
        var preserved = Assert.IsType<bool>(validateOutput!.Invoke(null, arguments));

        Assert.False(preserved);
        Assert.Contains(diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsLayoutMismatch);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void SelectedInitialExecAdrLd64PairFlowsThroughSnapshotSharedLayoutGotPreservationAndReparse()
    {
        var setup = CreateEmission(
            ElfFixture.TlsInitialExecAdrLd64FunctionPie(),
            "tls.initial-exec.adr-ld64.fixture",
            "tls.initial-exec.adr-ld64.producer");
        var planning = new FunctionProtectionService().Plan(setup.Source, setup.Request);

        Assert.True(planning.IsSuccess, string.Join(Environment.NewLine, planning.Diagnostics));
        var snapshot = Assert.IsType<SemanticPlanSnapshot>(planning.Plan!.SemanticSnapshot);
        var binding = Assert.IsType<SemanticTlsBindingExtension>(Assert.Single(
            snapshot.Extensions.OfType<SemanticTlsBindingExtension>())).Binding;
        Assert.Equal(TlsAccessModel.InitialExec, binding.AccessModel);
        Assert.Equal(
            new[]
            {
                ElfConstants.RArm64TlsIeAdrGottprelPage21,
                ElfConstants.RArm64TlsIeLd64GottprelLo12Nc,
            },
            binding.RelocationSites.Select(site => site.Binding.RelocationType!.Value));
        Assert.NotNull(binding.GotEntry);
        Assert.Equal(ElfConstants.RArm64TlsTprel64, binding.GotEntry!.Relocation.RelocationType);
        Assert.Equal(2, TlsSemanticFixupPlanner.Build(snapshot.Plan).Fixups.Count);

        var rehydration = GenericRehydrationEngine.Rehydrate(
            setup.Source,
            setup.Emission.ArtifactBytes!,
            setup.RehydrationOptions);
        Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));

        var sourceFile = Assert.IsType<ElfFile>(ElfParser.Parse(setup.Source).File);
        var outputFile = rehydration.NativeImage!.ParsedImage;
        Assert.Equal(sourceFile.TlsMetadata.StaticRelocations, outputFile.TlsMetadata.StaticRelocations);
        Assert.Equal(2, rehydration.NativeImage.LayoutEvidence!.TlsFixups.Count);
        Assert.All(rehydration.NativeImage.LayoutEvidence.TlsFixups, fixup =>
        {
            Assert.Equal(TlsAccessModel.InitialExec, fixup.Fixup.AccessModel);
            Assert.Equal(ElfConstants.RArm64TlsTprel64, fixup.Fixup.GotEntry!.Relocation.RelocationType);
        });

        var ordered = rehydration.NativeImage.LayoutEvidence.TlsFixups
            .OrderBy(fixup => fixup.Fixup.PairOrdinal)
            .ToArray();
        var sourceAdr = BinaryPrimitives.ReadUInt32LittleEndian(setup.Source.AsSpan(0x200, sizeof(uint)));
        var sourceLd = BinaryPrimitives.ReadUInt32LittleEndian(setup.Source.AsSpan(0x204, sizeof(uint)));
        var outputAdr = BinaryPrimitives.ReadUInt32LittleEndian(
            rehydration.NativeImage.Bytes.AsSpan(checked((int)ordered[0].OutputFileOffset.Value), sizeof(uint)));
        var outputLd = BinaryPrimitives.ReadUInt32LittleEndian(
            rehydration.NativeImage.Bytes.AsSpan(checked((int)ordered[1].OutputFileOffset.Value), sizeof(uint)));
        Assert.True(Aarch64TlsInstructionSemantics.TryEncodeInitialExecAdrLd64Pair(
            sourceAdr,
            sourceLd,
            outputAdr,
            outputLd,
            ordered[0].OutputVirtualAddress.Value,
            binding.GotEntry.SourceRange.VirtualAddress.Value,
            binding.Addend,
            out var expectedAdr,
            out var expectedLd));
        Assert.Equal(expectedAdr, outputAdr);
        Assert.Equal(expectedLd, outputLd);
        Assert.True(Aarch64TlsInstructionSemantics.TryGetInitialExecLd64GotRegisters(
            outputLd,
            out _,
            out _,
            out var gotLow12));
        Assert.Equal((binding.GotEntry.SourceRange.VirtualAddress.Value + (ulong)binding.Addend) & 0xFFF,
            (ulong)gotLow12);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void SelectedInitialExecAdrLd64RegisterOffsetAccessFlowsThroughSnapshotAndSharedLayout()
    {
        var setup = CreateEmission(
            ElfFixture.TlsInitialExecAdrLd64RegisterOffsetFunctionPie(),
            "tls.initial-exec.adr-ld64-register-offset.fixture",
            "tls.initial-exec.adr-ld64-register-offset.producer",
            new[] { ProtectionPass.ControlFlowFlattening });
        var planning = new FunctionProtectionService().Plan(setup.Source, setup.Request);

        Assert.True(planning.IsSuccess, string.Join(Environment.NewLine, planning.Diagnostics));
        var snapshot = Assert.IsType<SemanticPlanSnapshot>(planning.Plan!.SemanticSnapshot);
        var binding = Assert.IsType<SemanticTlsBindingExtension>(Assert.Single(
            snapshot.Extensions.OfType<SemanticTlsBindingExtension>())).Binding;
        Assert.Equal(TlsAccessModel.InitialExec, binding.AccessModel);
        Assert.Equal(1, binding.InstructionSequence.Instructions.Count(
            instruction => instruction.Role == TlsInstructionRole.TlsMemoryAccess));
        Assert.Equal(2, TlsSemanticFixupPlanner.Build(snapshot.Plan).Fixups.Count);

        var rehydration = GenericRehydrationEngine.Rehydrate(
            setup.Source,
            setup.Emission.ArtifactBytes!,
            setup.RehydrationOptions);

        Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));
        Assert.Equal(
            Assert.IsType<ElfFile>(ElfParser.Parse(setup.Source).File).TlsMetadata.StaticRelocations,
            rehydration.NativeImage!.ParsedImage.TlsMetadata.StaticRelocations);
        Assert.Equal(2, rehydration.NativeImage.LayoutEvidence!.TlsFixups.Count);
    }

    [Theory]
    [InlineData(0x204, 0xB9400129u)]
    [InlineData(0x204, 0xF9400529u)]
    [InlineData(0x204, 0xF940012Au)]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecAdrLd64WrongWidthScaleOffsetOrRegister(int fileOffset, uint encoding)
    {
        var source = ElfFixture.TlsInitialExecAdrLd64FunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(fileOffset), encoding);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(
            plan.Diagnostics,
            diagnostic => diagnostic.Code is
                DiagnosticCode.ProtectionUnsupportedInstruction
                or DiagnosticCode.TlsSequenceMalformed
                or DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecAdrLd64WhenTpReadClobbersGotValue()
    {
        var source = ElfFixture.TlsInitialExecAdrLd64FunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(0x208), 0xD53BD049); // MRS x9, TPIDR_EL0
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(0x20C), 0x8B090129); // ADD x9, x9, x9
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(
            plan.Diagnostics,
            diagnostic => diagnostic.Code is
                DiagnosticCode.ProtectionUnsupportedInstruction
                or DiagnosticCode.TlsSequenceMalformed
                or DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecAdrLd64PairOrderAndInterleaving()
    {
        var reversed = ElfFixture.TlsInitialExecAdrLd64FunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            reversed.AsSpan(0x620),
            (1UL << 32) | ElfConstants.RArm64TlsIeLd64GottprelLo12Nc);
        BinaryPrimitives.WriteUInt64LittleEndian(
            reversed.AsSpan(0x638),
            (1UL << 32) | ElfConstants.RArm64TlsIeAdrGottprelPage21);
        var reversedPlan = new FunctionProtectionService().Plan(
            reversed,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));
        Assert.False(reversedPlan.IsSuccess);
        Assert.Null(reversedPlan.Plan);

        var interleaved = ElfFixture.TlsInitialExecAdrLd64FunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(interleaved.AsSpan(0x204), 0xD53BD04A);
        BinaryPrimitives.WriteUInt32LittleEndian(interleaved.AsSpan(0x208), 0xF9400129);
        var interleavedPlan = new FunctionProtectionService().Plan(
            interleaved,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));
        Assert.False(interleavedPlan.IsSuccess);
        Assert.Null(interleavedPlan.Plan);
        Assert.Contains(
            interleavedPlan.Diagnostics,
            diagnostic => diagnostic.Code is DiagnosticCode.ProtectionUnsupportedInstruction
                or DiagnosticCode.TlsSequenceMalformed
                or DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecAdrLd64WrongPageRelocationOrPairIdentity()
    {
        var wrongPage = ElfFixture.TlsInitialExecAdrLd64FunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            wrongPage.AsSpan(0x620),
            (1UL << 32) | ElfConstants.RArm64TlsGdAdrPage21);
        var wrongPagePlan = new FunctionProtectionService().Plan(
            wrongPage,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));
        Assert.False(wrongPagePlan.IsSuccess);
        Assert.Null(wrongPagePlan.Plan);

        var mismatchedSymbol = ElfFixture.TlsInitialExecAdrLd64FunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            mismatchedSymbol.AsSpan(0x638),
            (2UL << 32) | ElfConstants.RArm64TlsIeLd64GottprelLo12Nc);
        var mismatchedSymbolPlan = new FunctionProtectionService().Plan(
            mismatchedSymbol,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));
        Assert.False(mismatchedSymbolPlan.IsSuccess);
        Assert.Null(mismatchedSymbolPlan.Plan);
        Assert.Contains(
            mismatchedSymbolPlan.Diagnostics,
            diagnostic => diagnostic.Code is DiagnosticCode.TlsBindingUnresolved
                or DiagnosticCode.TlsSequenceMalformed
                or DiagnosticCode.TlsSemanticsUnsupported);

        var mismatchedAddend = ElfFixture.TlsInitialExecAdrLd64FunctionPie(1);
        BinaryPrimitives.WriteInt64LittleEndian(mismatchedAddend.AsSpan(0x640), -1);
        var mismatchedAddendPlan = new FunctionProtectionService().Plan(
            mismatchedAddend,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));
        Assert.False(mismatchedAddendPlan.IsSuccess);
        Assert.Null(mismatchedAddendPlan.Plan);
        Assert.Contains(
            mismatchedAddendPlan.Diagnostics,
            diagnostic => diagnostic.Code is
                DiagnosticCode.ProtectionUnsupportedInstruction
                or DiagnosticCode.TlsSequenceMalformed
                or DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecAdrLd64MissingOverlappingOrNonWritableGotOwnership()
    {
        var missing = ElfFixture.TlsInitialExecAdrLd64FunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            missing.AsSpan(0x608),
            (1UL << 32) | ElfConstants.RArm64Abs64);
        var missingPlan = new FunctionProtectionService().Plan(
            missing,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));
        Assert.False(missingPlan.IsSuccess);
        Assert.Contains(
            missingPlan.Diagnostics,
            diagnostic => diagnostic.Code is DiagnosticCode.TlsBindingUnresolved
                or DiagnosticCode.TlsMetadataMalformed
                or DiagnosticCode.TlsSemanticsUnsupported);

        var overlapping = ElfFixture.TlsInitialExecAdrLd64FunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(overlapping.AsSpan(0x600), 0x1200);
        var overlappingPlan = new FunctionProtectionService().Plan(
            overlapping,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));
        Assert.False(overlappingPlan.IsSuccess);
        Assert.Contains(
            overlappingPlan.Diagnostics,
            diagnostic => diagnostic.Code is DiagnosticCode.TlsBindingUnresolved
                or DiagnosticCode.TlsMetadataMalformed
                or DiagnosticCode.TlsSemanticsUnsupported);

        var nonWritable = ElfFixture.TlsInitialExecAdrLd64FunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(
            nonWritable.AsSpan(ElfFixture.FirstProgramHeaderOffset + ElfProgramHeaderOffsets.Flags),
            ElfConstants.PfR);
        var nonWritablePlan = new FunctionProtectionService().Plan(
            nonWritable,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));
        Assert.False(nonWritablePlan.IsSuccess);
        Assert.Contains(
            nonWritablePlan.Diagnostics,
            diagnostic => diagnostic.Code is DiagnosticCode.TlsBindingUnresolved
                or DiagnosticCode.TlsMetadataMalformed
                or DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecAdrGotprelFormBeforePlanning()
    {
        var source = ElfFixture.TlsInitialExecMovwFunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(0x620),
            (1UL << 32) | ElfConstants.RArm64TlsIeAdrGottprelPage21);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Theory]
    [InlineData(ElfConstants.RArm64TlsIeMovwGottprelG0Nc, ElfConstants.RArm64TlsIeMovwGottprelG1)]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecWrongPairOrderBeforePlanning(uint firstType, uint secondType)
    {
        var source = ElfFixture.TlsInitialExecMovwFunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(0x620), (1UL << 32) | firstType);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(0x638), (1UL << 32) | secondType);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Theory]
    [InlineData(0x200, 0xD2A0000Au)]
    [InlineData(0x204, 0xF280000Au)]
    [InlineData(0x210, 0xF9400128u)]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecWrongMovwOpcodeShiftOrRegister(uint fileOffset, uint encoding)
    {
        var source = ElfFixture.TlsInitialExecMovwFunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(checked((int)fileOffset)), encoding);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Fact]
    [Trait("Category", "TlsInitialExec")]
    public void RejectsInitialExecMissingOrOverlappingGotOwnership()
    {
        var missing = ElfFixture.TlsInitialExecMovwFunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(missing.AsSpan(0x608), (1UL << 32) | ElfConstants.RArm64Abs64);
        var missingPlan = new FunctionProtectionService().Plan(
            missing,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));
        Assert.False(missingPlan.IsSuccess);
        Assert.Contains(missingPlan.Diagnostics, diagnostic => diagnostic.Code is DiagnosticCode.TlsBindingUnresolved or DiagnosticCode.TlsSemanticsUnsupported);

        var overlapping = ElfFixture.TlsInitialExecMovwFunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(overlapping.AsSpan(0x600), 0x1200);
        var overlappingPlan = new FunctionProtectionService().Plan(
            overlapping,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));
        Assert.False(overlappingPlan.IsSuccess);
        Assert.Contains(overlappingPlan.Diagnostics, diagnostic => diagnostic.Code is DiagnosticCode.TlsMetadataMalformed or DiagnosticCode.TlsBindingUnresolved);
    }

    [Theory]
    [InlineData(ElfConstants.RArm64TlsLeLdst32TprelLo12, ElfConstants.RArm64TlsLeLdst32TprelLo12Nc)]
    [Trait("Category", "TlsLocalExec")]
    public void UnsupportedLocalExecLoadStorePairsFailBeforeArtifactEmission(
        uint firstRelocationType,
        uint secondRelocationType)
    {
        var source = ElfFixture.TlsLocalExecFunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(0x608),
            (1UL << 32) | firstRelocationType);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(0x620),
            (1UL << 32) | secondRelocationType);
        var selectors = new[] { FunctionSelector.ByName("tls_fixture") };
        var passes = new[] { ProtectionPass.RegisterPermutation };
        var request = new FunctionProtectionOptions(selectors, passes);
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(selectors, passes);

        var emission = new ProtectedImageProducer().Emit(
            source,
            request,
            new ProtectedImageProducerOptions(
                "tls.local-exec.unsupported",
                ProtectedImageProfile.OuterExecveat,
                "tls.local-exec.producer",
                ProducerBuild,
                ProtectedImageAbiV1.DefaultRehydratorConsumerId,
                sourceHash,
                requestHash));

        Assert.False(emission.IsSuccess);
        Assert.Null(emission.ArtifactBytes);
        Assert.Contains(emission.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Theory]
    [InlineData(1L, false)]
    [InlineData(-1L, true)]
    [Trait("Category", "TlsLocalExec")]
    public void SelectedLocalExecMovwPairFlowsThroughCanonicalSnapshotSharedLayoutAndReparse(
        long addend,
        bool useMovn)
    {
        var setup = CreateEmission(ElfFixture.TlsLocalExecMovwFunctionPie(addend, useMovn));
        var planning = new FunctionProtectionService().Plan(setup.Source, setup.Request);

        Assert.True(planning.IsSuccess, string.Join(Environment.NewLine, planning.Diagnostics));
        var semanticSnapshot = Assert.IsType<SemanticPlanSnapshot>(planning.Plan!.SemanticSnapshot);
        var binding = Assert.IsType<SemanticTlsBindingExtension>(Assert.Single(
            semanticSnapshot.Extensions.OfType<SemanticTlsBindingExtension>())).Binding;
        Assert.Equal(TlsAccessModel.LocalExec, binding.AccessModel);
        Assert.Equal(TlsAddressExpressionKind.ThreadPointerRelative, binding.AddressExpression.Kind);
        Assert.Equal(addend, binding.Addend);
        Assert.Equal(LocalExecMovwRelocationTypes, binding.RelocationSites.Select(site => site.Binding.RelocationType!.Value));
        Assert.Equal(PairOrdinals, binding.RelocationSites.Select(site => site.PairOrdinal));
        Assert.All(binding.RelocationSites, site => Assert.Equal(addend, site.Binding.Addend));
        Assert.Equal(2, TlsSemanticFixupPlanner.Build(semanticSnapshot.Plan).Fixups.Count);

        var artifact = ProtectedImageCodec.Decode(
            setup.Emission.ArtifactBytes!,
            setup.SourceHash,
            setup.RequestHash);
        Assert.True(artifact.IsSuccess, string.Join(Environment.NewLine, artifact.Diagnostics));
        Assert.Single(artifact.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());

        var rehydration = GenericRehydrationEngine.Rehydrate(
            setup.Source,
            setup.Emission.ArtifactBytes!,
            setup.RehydrationOptions);

        Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));
        var sourceFile = Assert.IsType<ElfFile>(ElfParser.Parse(setup.Source).File);
        var outputFile = rehydration.NativeImage!.ParsedImage;
        var sourceTls = Assert.Single(sourceFile.TlsMetadata.Segments);
        var outputTls = Assert.Single(outputFile.TlsMetadata.Segments);
        Assert.Equal(sourceTls.InitializedTemplate.ToArray(), outputTls.InitializedTemplate.ToArray());
        Assert.Equal(sourceTls.ZeroFillSize, outputTls.ZeroFillSize);
        Assert.Equal(sourceTls.Alignment, outputTls.Alignment);
        Assert.Equal(sourceFile.TlsMetadata.StaticRelocations, outputFile.TlsMetadata.StaticRelocations);

        var fixups = rehydration.NativeImage.LayoutEvidence!.TlsFixups
            .OrderBy(fixup => fixup.Fixup.PairOrdinal)
            .ToArray();
        Assert.Equal(2, fixups.Length);
        Assert.Equal(PairOrdinals, fixups.Select(fixup => fixup.Fixup.PairOrdinal));
        Assert.Equal(addend, fixups[0].Fixup.Addend);
        Assert.Equal(addend, fixups[1].Fixup.Addend);
        const uint immediateMask = 0x001F_FFE0;
        const uint opcodeAndShiftMask = 0xFFE0_0000;
        var sourceFirst = BinaryPrimitives.ReadUInt32LittleEndian(setup.Source.AsSpan(0x200, sizeof(uint)));
        var sourceSecond = BinaryPrimitives.ReadUInt32LittleEndian(setup.Source.AsSpan(0x204, sizeof(uint)));
        var outputFirst = fixups[0].OutputEncoding;
        var outputSecond = fixups[1].OutputEncoding;
        Assert.Equal(sourceFirst & immediateMask, outputFirst & immediateMask);
        Assert.Equal(sourceSecond & immediateMask, outputSecond & immediateMask);
        Assert.Equal(sourceFirst & opcodeAndShiftMask, outputFirst & opcodeAndShiftMask);
        Assert.Equal(sourceSecond & opcodeAndShiftMask, outputSecond & opcodeAndShiftMask);
        Assert.Equal((byte)(outputFirst & 0x1F), (byte)(outputSecond & 0x1F));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Trait("Category", "TlsLocalExec")]
    public void SelectedLocalExecLdst32PairFlowsThroughCanonicalSnapshotSharedLayoutAndReparse(bool useStore)
    {
        var setup = CreateEmission(ElfFixture.TlsLocalExecLdst32FunctionPie(useStore));
        var planning = new FunctionProtectionService().Plan(setup.Source, setup.Request);

        Assert.True(planning.IsSuccess, string.Join(Environment.NewLine, planning.Diagnostics));
        var semanticSnapshot = Assert.IsType<SemanticPlanSnapshot>(planning.Plan!.SemanticSnapshot);
        var binding = Assert.IsType<SemanticTlsBindingExtension>(Assert.Single(
            semanticSnapshot.Extensions.OfType<SemanticTlsBindingExtension>())).Binding;
        Assert.Equal(TlsAccessModel.LocalExec, binding.AccessModel);
        Assert.Equal(TlsRelocationFamily.Tprel, binding.RelocationFamily);
        Assert.Equal(TlsAddressExpressionKind.ThreadPointerRelative, binding.AddressExpression.Kind);
        Assert.Equal(4UL, binding.Module.Template!.ZeroFillSize);
        Assert.Equal(
            LocalExecLdst32RelocationTypes,
            binding.RelocationSites.Select(site => site.Binding.RelocationType!.Value));
        Assert.Equal(PairOrdinals, binding.RelocationSites.Select(site => site.PairOrdinal));
        Assert.Equal(2, TlsSemanticFixupPlanner.Build(semanticSnapshot.Plan).Fixups.Count);

        var artifact = ProtectedImageCodec.Decode(
            setup.Emission.ArtifactBytes!,
            setup.SourceHash,
            setup.RequestHash);
        Assert.True(artifact.IsSuccess, string.Join(Environment.NewLine, artifact.Diagnostics));
        Assert.Single(artifact.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());

        var rehydration = GenericRehydrationEngine.Rehydrate(
            setup.Source,
            setup.Emission.ArtifactBytes!,
            setup.RehydrationOptions);

        Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));
        var sourceFile = Assert.IsType<ElfFile>(ElfParser.Parse(setup.Source).File);
        var outputFile = rehydration.NativeImage!.ParsedImage;
        var sourceTls = Assert.Single(sourceFile.TlsMetadata.Segments);
        var outputTls = Assert.Single(outputFile.TlsMetadata.Segments);
        Assert.Equal(sourceTls.InitializedTemplate.ToArray(), outputTls.InitializedTemplate.ToArray());
        Assert.Equal(sourceTls.ZeroFillSize, outputTls.ZeroFillSize);
        Assert.Equal(sourceTls.Alignment, outputTls.Alignment);
        Assert.Equal(sourceFile.TlsMetadata.StaticRelocations, outputFile.TlsMetadata.StaticRelocations);

        var fixups = rehydration.NativeImage.LayoutEvidence!.TlsFixups
            .OrderBy(fixup => fixup.Fixup.PairOrdinal)
            .ToArray();
        Assert.Equal(2, fixups.Length);
        Assert.Equal(PairOrdinals, fixups.Select(fixup => fixup.Fixup.PairOrdinal));
        Assert.Equal(
            LocalExecLdst32RelocationTypes,
            fixups.Select(fixup => fixup.Fixup.Relocation.RelocationType!.Value));

        var sourceAdd = BinaryPrimitives.ReadUInt32LittleEndian(setup.Source.AsSpan(0x204, sizeof(uint)));
        var sourceLdst = BinaryPrimitives.ReadUInt32LittleEndian(setup.Source.AsSpan(0x208, sizeof(uint)));
        var outputAdd = fixups[0].OutputEncoding;
        var outputLdst = fixups[1].OutputEncoding;
        const uint immediateMask = 0x003F_FC00;
        const uint ldstOpcodeMask = 0x3FC0_0000;
        Assert.Equal(sourceAdd & immediateMask, outputAdd & immediateMask);
        Assert.Equal(sourceLdst & immediateMask, outputLdst & immediateMask);
        Assert.Equal(1u, (sourceLdst >> 10) & 0xFFF);
        Assert.Equal(sourceLdst & ldstOpcodeMask, outputLdst & ldstOpcodeMask);
        Assert.Equal((byte)(outputAdd & 0x1F), (byte)((outputLdst >> 5) & 0x1F));
    }

    [Theory]
    [InlineData(0xF9400520u)] // LDR X0: width/scale eight, not LDST32.
    [InlineData(0x39400520u)] // LDRB W0: width/scale one, not LDST32.
    [InlineData(0xB8400520u)] // LDUR W0: unscaled opcode, not unsigned-immediate LDST32.
    [InlineData(0xB9400100u)] // LDR W0, [X8]: base register is not the ADD destination.
    [Trait("Category", "TlsLocalExec")]
    public void RejectsLocalExecLdst32WrongWidthScaleOrOpcode(uint encoding)
    {
        var source = ElfFixture.TlsLocalExecLdst32FunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(0x208), encoding);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsLocalExecLdst32WhenTheScaledLowImmediateDoesNotMatchTheTlsOffset()
    {
        var source = ElfFixture.TlsLocalExecLdst32FunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(0x208), 0xB9400120u);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsLocalExecLdst32CheckedWidthUntilItsOwnPairIsImplemented()
    {
        var source = ElfFixture.TlsLocalExecLdst32FunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(0x620),
            (1UL << 32) | ElfConstants.RArm64TlsLeLdst64TprelLo12Nc);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(0x208), 0xF9400520u);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsLocalExecLdst32UnalignedSymbolAndAddend()
    {
        var source = ElfFixture.TlsLocalExecLdst32FunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(0x520), 1);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsLocalExecLdst32PairOrderAndAddendMismatch()
    {
        var reversed = ElfFixture.TlsLocalExecLdst32FunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            reversed.AsSpan(0x608),
            (1UL << 32) | ElfConstants.RArm64TlsLeLdst32TprelLo12Nc);
        BinaryPrimitives.WriteUInt64LittleEndian(
            reversed.AsSpan(0x620),
            (1UL << 32) | ElfConstants.RArm64TlsLeAddTprelHi12);
        var reversedPlan = new FunctionProtectionService().Plan(
            reversed,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));
        Assert.False(reversedPlan.IsSuccess);
        Assert.Null(reversedPlan.Plan);
        Assert.Contains(reversedPlan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);

        var mismatchedAddend = ElfFixture.TlsLocalExecLdst32FunctionPie();
        BinaryPrimitives.WriteInt64LittleEndian(mismatchedAddend.AsSpan(0x628), 1);
        var addendPlan = new FunctionProtectionService().Plan(
            mismatchedAddend,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));
        Assert.False(addendPlan.IsSuccess);
        Assert.Null(addendPlan.Plan);
        Assert.Contains(addendPlan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Theory]
    [InlineData(0x208UL, 4UL)]
    [InlineData(0x208UL, 8UL)]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsLocalExecLdst32SourceToSnapshotMismatch(ulong relocationOffset, ulong addend)
    {
        var setup = CreateEmission(ElfFixture.TlsLocalExecLdst32FunctionPie());
        var changedSource = setup.Source.ToArray();
        var relocationEntry = relocationOffset == 0x208UL ? 1UL : 0UL;
        BinaryPrimitives.WriteInt64LittleEndian(
            changedSource.AsSpan(0x600 + checked((int)(relocationEntry * ElfConstants.RelaEntrySize64)) + 16),
            checked((long)addend));
        var changedHash = Sha256(changedSource);
        var image = ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image! with
        {
            SourceSha256 = changedHash,
        };
        var artifact = ProtectedImageCodec.Encode(image);
        Assert.True(artifact.IsSuccess, string.Join(Environment.NewLine, artifact.Diagnostics));

        var result = GenericRehydrationEngine.Rehydrate(
            changedSource,
            artifact.ArtifactBytes!,
            setup.RehydrationOptions with { ExpectedSourceSha256 = changedHash });

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
    }

    [Theory]
    [InlineData(ElfConstants.RArm64TlsLeMovwTprelG2, ElfConstants.RArm64TlsLeMovwTprelG0Nc)]
    [InlineData(ElfConstants.RArm64TlsLeMovwTprelG1Nc, ElfConstants.RArm64TlsLeMovwTprelG0Nc)]
    [InlineData(ElfConstants.RArm64TlsLeMovwTprelG1, ElfConstants.RArm64TlsLeMovwTprelG0)]
    [Trait("Category", "TlsLocalExec")]
    public void UnsupportedLocalExecMovwRelocationFormsFailClosed(
        uint firstRelocationType,
        uint secondRelocationType)
    {
        var source = ElfFixture.TlsLocalExecMovwFunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(0x608), (1UL << 32) | firstRelocationType);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(0x620), (1UL << 32) | secondRelocationType);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSemanticsUnsupported);
    }

    [Theory]
    [InlineData(0x200, 0xF2A00009u)]
    [InlineData(0x200, 0xD2800009u)]
    [InlineData(0x204, 0xD2800009u)]
    [InlineData(0x204, 0xF2A00009u)]
    [InlineData(0x204, 0xF280000Au)]
    [InlineData(0x208, 0xD53BD04Bu)]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsLocalExecMovwOpcodeShiftOrRegisterMismatch(int fileOffset, uint encoding)
    {
        var source = ElfFixture.TlsLocalExecMovwFunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(fileOffset), encoding);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsInterleavedLocalExecMovwRelocationPair()
    {
        var source = ElfFixture.TlsLocalExecMovwFunctionPie(interleavePair: true);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsLocalExecMovwPairWhenTpAndTprelRegistersAlias()
    {
        var source = ElfFixture.TlsLocalExecMovwFunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(0x208), 0xD53BD049u); // MRS x9, TPIDR_EL0
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(0x20C), 0x8B090129u); // ADD x9, x9, x9
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsLocalExecMovwPairWhenSecondRelocationLosesSymbolIdentity()
    {
        var source = ElfFixture.TlsLocalExecMovwFunctionPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(0x620),
            ElfConstants.RArm64TlsLeMovwTprelG0Nc);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsLocalExecMovwRelocationPairWithMismatchedAddends()
    {
        var source = ElfFixture.TlsLocalExecMovwFunctionPie(1);
        BinaryPrimitives.WriteInt64LittleEndian(source.AsSpan(0x600 + ElfConstants.RelaEntrySize64 + 16), -1);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsCanonicalLocalExecMovwSnapshotWithMismatchedPairDestination()
    {
        var setup = CreateEmission(ElfFixture.TlsLocalExecMovwFunctionPie());
        var artifact = ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image!;
        var snapshot = SemanticPlanSnapshotCodec.Decode(
            artifact.Operations.OfType<ProtectedImageSemanticPlanSnapshot>().Single().CanonicalBytes).Snapshot!;
        var original = snapshot.Extensions.OfType<SemanticTlsBindingExtension>().Single().Binding;
        var instructions = original.InstructionSequence.Instructions.ToArray();
        instructions[1] = instructions[1] with { Encoding = 0xF280000A };
        var invalidBinding = new TlsBinding(
            original.AccessModel,
            original.RelocationFamily,
            original.SourceIdentity,
            original.SourceRange,
            original.InstructionSequence with { Instructions = instructions },
            original.Module,
            original.Symbol,
            original.Addend,
            original.RelocationSites,
            original.AccessSize,
            original.AddressExpression,
            original.ProfileRequirements,
            original.RuntimeRequirements);
        var invalidPlan = new SemanticRewritePlan(
            snapshot.AddressMap,
            snapshot.Instructions,
            snapshot.Plan.Fixups,
            snapshot.Extensions
                .Where(extension => extension is not SemanticTlsBindingExtension)
                .Append(new SemanticTlsBindingExtension(invalidBinding)),
            snapshot.Diagnostics);

        var encoded = SemanticPlanSnapshotCodec.Create(invalidPlan);

        Assert.False(encoded.IsSuccess);
        Assert.Contains(encoded.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsLocalExecLdst32FixupWithMismatchBetweenSemanticAndRequestedOutputOffsets()
    {
        var setup = CreateEmission(ElfFixture.TlsLocalExecLdst32FunctionPie());
        var artifact = ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image!;
        var snapshot = SemanticPlanSnapshotCodec.Decode(
            artifact.Operations.OfType<ProtectedImageSemanticPlanSnapshot>().Single().CanonicalBytes).Snapshot!;
        var fixup = TlsSemanticFixupPlanner.Build(snapshot.Plan).Fixups[0];
        var regions = artifact.Operations.OfType<ProtectedImageEmitRegion>().ToArray();
        var regionRequests = regions.Select(region => new ElfLayoutRegionRequest(
            RegionIdentity(region.RegionId),
            RegionIdentity(region.RegionId),
            region.SourceAddress,
            region.SourceSize,
            region.CodeBytes)).ToArray();
        var branches = artifact.Operations.OfType<ProtectedImageEntryBranchFixup>()
            .Select(branch => new ElfLayoutBranchRequest(
                $"entry:{branch.SourceRegionId}:{branch.SourceOffset}",
                RegionIdentity(branch.SourceRegionId),
                RegionIdentity(branch.TargetRegionId),
                branch.SourceAddress,
                branch.SourceOffset,
                branch.TargetOffset))
            .ToArray();
        var parsed = ElfParser.Parse(setup.Source);
        Assert.NotNull(parsed.File);

        var planning = ElfLayoutPlanner.Plan(
            setup.Source,
            parsed.File!,
            regionRequests,
            branches,
            ElfLayoutOptions.Default,
            new[] { new ElfLayoutTlsFixupRequest(RegionIdentity(regions[0].RegionId), 0, fixup) });

        Assert.False(planning.IsSuccess);
        Assert.Null(planning.Plan);
        Assert.Contains(planning.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsLayoutMismatch);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsLocalExecMovwFixupWithMismatchBetweenSemanticAndRequestedOutputOffsets()
    {
        var setup = CreateEmission(ElfFixture.TlsLocalExecMovwFunctionPie());
        var artifact = ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image!;
        var snapshot = SemanticPlanSnapshotCodec.Decode(
            artifact.Operations.OfType<ProtectedImageSemanticPlanSnapshot>().Single().CanonicalBytes).Snapshot!;
        var fixup = TlsSemanticFixupPlanner.Build(snapshot.Plan).Fixups[0];
        var regions = artifact.Operations.OfType<ProtectedImageEmitRegion>().ToArray();
        var regionRequests = regions.Select(region => new ElfLayoutRegionRequest(
            RegionIdentity(region.RegionId),
            RegionIdentity(region.RegionId),
            region.SourceAddress,
            region.SourceSize,
            region.CodeBytes)).ToArray();
        var branches = artifact.Operations.OfType<ProtectedImageEntryBranchFixup>()
            .Select(branch => new ElfLayoutBranchRequest(
                $"entry:{branch.SourceRegionId}:{branch.SourceOffset}",
                RegionIdentity(branch.SourceRegionId),
                RegionIdentity(branch.TargetRegionId),
                branch.SourceAddress,
                branch.SourceOffset,
                branch.TargetOffset))
            .ToArray();
        var parsed = ElfParser.Parse(setup.Source);
        Assert.NotNull(parsed.File);

        var planning = ElfLayoutPlanner.Plan(
            setup.Source,
            parsed.File!,
            regionRequests,
            branches,
            ElfLayoutOptions.Default,
            new[] { new ElfLayoutTlsFixupRequest(RegionIdentity(regions[0].RegionId), 0, fixup) });

        Assert.False(planning.IsSuccess);
        Assert.Null(planning.Plan);
        Assert.Contains(planning.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsLayoutMismatch);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsIncompleteLocalExecAddPairAtSharedLayoutBoundary()
    {
        var setup = CreateEmission();
        var artifact = ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image!;
        var snapshot = SemanticPlanSnapshotCodec.Decode(
            artifact.Operations.OfType<ProtectedImageSemanticPlanSnapshot>().Single().CanonicalBytes).Snapshot!;
        var fixup = TlsSemanticFixupPlanner.Build(snapshot.Plan).Fixups
            .Single(item => item.Relocation.RelocationType == ElfConstants.RArm64TlsLeAddTprelHi12);
        var regions = artifact.Operations.OfType<ProtectedImageEmitRegion>().ToArray();
        var regionRequests = regions.Select(region => new ElfLayoutRegionRequest(
            RegionIdentity(region.RegionId),
            RegionIdentity(region.RegionId),
            region.SourceAddress,
            region.SourceSize,
            region.CodeBytes)).ToArray();
        var branches = artifact.Operations.OfType<ProtectedImageEntryBranchFixup>()
            .Select(branch => new ElfLayoutBranchRequest(
                $"entry:{branch.SourceRegionId}:{branch.SourceOffset}",
                RegionIdentity(branch.SourceRegionId),
                RegionIdentity(branch.TargetRegionId),
                branch.SourceAddress,
                branch.SourceOffset,
                branch.TargetOffset))
            .ToArray();
        var parsed = ElfParser.Parse(setup.Source);
        Assert.NotNull(parsed.File);
        var outputOffset = checked(
            fixup.RelocationOutputRange.FileOffset.Value
            - fixup.SequenceOutputRange.FileOffset.Value);

        var planning = ElfLayoutPlanner.Plan(
            setup.Source,
            parsed.File!,
            regionRequests,
            branches,
            ElfLayoutOptions.Default,
            new[] { new ElfLayoutTlsFixupRequest(
                RegionIdentity(regions[0].RegionId),
                outputOffset,
                fixup) });

        Assert.False(planning.IsSuccess);
        Assert.Null(planning.Plan);
        Assert.Contains(planning.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsLayoutMismatch);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsLocalExecMovwReferenceToUndefinedTlsSymbol()
    {
        var source = ElfFixture.TlsLocalExecMovwFunctionPie();
        BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(0x500 + ElfConstants.SymbolEntrySize64 + 6), 0);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsLocalExecRelocationPairWithMismatchedAddends()
    {
        var source = ElfFixture.TlsLocalExecFunctionPie();
        BinaryPrimitives.WriteInt64LittleEndian(source.AsSpan(0x600 + 16), 4);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsTprelAddRelocationAttachedToNonAddInstructionBeforePlanning()
    {
        var source = ElfFixture.TlsLocalExecFunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(0x204), 0xD503201F);
        var plan = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(plan.IsSuccess);
        Assert.Null(plan.Plan);
        Assert.Contains(plan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsTprelAddSequenceWithWrongWidthOrAddressRegisterOwnership()
    {
        var wrongWidth = ElfFixture.TlsLocalExecFunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(wrongWidth.AsSpan(0x204), 0x11400000u); // ADD w0, w0, #0, LSL #12
        var widthPlan = new FunctionProtectionService().Plan(
            wrongWidth,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(widthPlan.IsSuccess);
        Assert.Null(widthPlan.Plan);
        Assert.Contains(widthPlan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);

        var wrongAddressRegister = ElfFixture.TlsLocalExecFunctionPie();
        BinaryPrimitives.WriteUInt32LittleEndian(wrongAddressRegister.AsSpan(0x204), 0x91400001u); // ADD x1, x0, #0, LSL #12
        BinaryPrimitives.WriteUInt32LittleEndian(wrongAddressRegister.AsSpan(0x208), 0x91000021u); // ADD x1, x1, #0
        var addressPlan = new FunctionProtectionService().Plan(
            wrongAddressRegister,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByName("tls_fixture") },
                new[] { ProtectionPass.RegisterPermutation }));

        Assert.False(addressPlan.IsSuccess);
        Assert.Null(addressPlan.Plan);
        Assert.Contains(addressPlan.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsModelAndRelocationFamilyMismatchInTheCanonicalSnapshot()
    {
        var setup = CreateEmission();
        var artifact = ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image!;
        var snapshot = SemanticPlanSnapshotCodec.Decode(
            artifact.Operations.OfType<ProtectedImageSemanticPlanSnapshot>().Single().CanonicalBytes).Snapshot!;
        var original = snapshot.Extensions.OfType<SemanticTlsBindingExtension>().Single().Binding;
        var mismatchedBinding = new TlsBinding(
            TlsAccessModel.InitialExec,
            TlsRelocationFamily.GotTprel,
            original.SourceIdentity,
            original.SourceRange,
            original.InstructionSequence,
            original.Module,
            original.Symbol,
            original.Addend,
            original.RelocationSites,
            original.AccessSize,
            original.AddressExpression,
            original.ProfileRequirements,
            original.RuntimeRequirements);
        var mismatchedPlan = new SemanticRewritePlan(
            snapshot.AddressMap,
            snapshot.Instructions,
            snapshot.Plan.Fixups,
            snapshot.Extensions
                .Where(extension => extension is not SemanticTlsBindingExtension)
                .Append(new SemanticTlsBindingExtension(mismatchedBinding)),
            snapshot.Diagnostics);

        var encoded = SemanticPlanSnapshotCodec.Create(mismatchedPlan);

        Assert.False(encoded.IsSuccess);
        Assert.Contains(encoded.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsCanonicalLocalExecSnapshotWithMismatchedInstructionOpcode()
    {
        var setup = CreateEmission();
        var image = ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image!;
        var snapshot = SemanticPlanSnapshotCodec.Decode(
            image.Operations.OfType<ProtectedImageSemanticPlanSnapshot>().Single().CanonicalBytes).Snapshot!;
        var original = snapshot.Extensions.OfType<SemanticTlsBindingExtension>().Single().Binding;
        var instructions = original.InstructionSequence.Instructions.ToArray();
        instructions[1] = instructions[1] with { Encoding = 0xD503201F, Mnemonic = "nop" };
        var invalidBinding = new TlsBinding(
            original.AccessModel,
            original.RelocationFamily,
            original.SourceIdentity,
            original.SourceRange,
            original.InstructionSequence with { Instructions = instructions },
            original.Module,
            original.Symbol,
            original.Addend,
            original.RelocationSites,
            original.AccessSize,
            original.AddressExpression,
            original.ProfileRequirements,
            original.RuntimeRequirements);
        var invalidPlan = new SemanticRewritePlan(
            snapshot.AddressMap,
            snapshot.Instructions,
            snapshot.Plan.Fixups,
            snapshot.Extensions
                .Where(extension => extension is not SemanticTlsBindingExtension)
                .Append(new SemanticTlsBindingExtension(invalidBinding)),
            snapshot.Diagnostics);

        var encoded = SemanticPlanSnapshotCodec.Create(invalidPlan);

        Assert.False(encoded.IsSuccess);
        Assert.Contains(encoded.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsSequenceMalformed);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsMissingSnapshotBeforeMaterialization()
    {
        var setup = CreateEmission();
        var image = ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image!;
        var withoutSnapshot = image with
        {
            Operations = image.Operations
                .Where(operation => operation is not ProtectedImageSemanticPlanSnapshot)
                .ToArray(),
        };
        var encoded = ProtectedImageCodec.Encode(withoutSnapshot);
        Assert.True(encoded.IsSuccess, string.Join(Environment.NewLine, encoded.Diagnostics));

        var result = GenericRehydrationEngine.Rehydrate(
            setup.Source,
            encoded.ArtifactBytes!,
            setup.RehydrationOptions);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsRelocationSourceMismatchWithoutPublishingANativeImage()
    {
        var setup = CreateEmission();
        var changedSource = setup.Source.ToArray();
        BinaryPrimitives.WriteInt64LittleEndian(changedSource.AsSpan(0x600 + 16), 4);
        var changedHash = Sha256(changedSource);
        var image = ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image! with
        {
            SourceSha256 = changedHash,
        };
        var artifact = ProtectedImageCodec.Encode(image);
        Assert.True(artifact.IsSuccess, string.Join(Environment.NewLine, artifact.Diagnostics));
        var options = setup.RehydrationOptions with { ExpectedSourceSha256 = changedHash };

        var result = GenericRehydrationEngine.Rehydrate(changedSource, artifact.ArtifactBytes!, options);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
        var directory = Directory.CreateTempSubdirectory("urprotect-tls-local-exec-failure-");
        try
        {
            var publication = RehydrationPublisher.Publish(
                result,
                Path.Combine(directory.FullName, "native-image.bin"),
                Path.Combine(directory.FullName, "native-image.json"),
                Path.Combine(directory.FullName, "rehydration.json"));
            Assert.True(publication.Published, string.Join(Environment.NewLine, publication.Diagnostics));
            Assert.True(File.Exists(Path.Combine(directory.FullName, "rehydration.json")));
            Assert.False(File.Exists(Path.Combine(directory.FullName, "native-image.bin")));
            Assert.False(File.Exists(Path.Combine(directory.FullName, "native-image.json")));
            Assert.Empty(Directory.GetFiles(directory.FullName, "*.tmp", SearchOption.AllDirectories));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "TlsLocalExec")]
    public void RejectsOutOfRangeLocalExecFixupInTheSharedLayoutPlanner()
    {
        var setup = CreateEmission();
        var image = ProtectedImageCodec.Decode(setup.Emission.ArtifactBytes!).Image!;
        var snapshot = SemanticPlanSnapshotCodec.Decode(
            image.Operations.OfType<ProtectedImageSemanticPlanSnapshot>().Single().CanonicalBytes).Snapshot!;
        var fixup = TlsSemanticFixupPlanner.Build(snapshot.Plan).Fixups[0];
        var regions = image.Operations.OfType<ProtectedImageEmitRegion>().ToArray();
        var regionRequests = regions.Select(region => new ElfLayoutRegionRequest(
            RegionIdentity(region.RegionId),
            RegionIdentity(region.RegionId),
            region.SourceAddress,
            region.SourceSize,
            region.CodeBytes)).ToArray();
        var branches = image.Operations.OfType<ProtectedImageEntryBranchFixup>()
            .Select(branch => new ElfLayoutBranchRequest(
                $"entry:{branch.SourceRegionId}:{branch.SourceOffset}",
                RegionIdentity(branch.SourceRegionId),
                RegionIdentity(branch.TargetRegionId),
                branch.SourceAddress,
                branch.SourceOffset,
                branch.TargetOffset))
            .ToArray();
        var parsed = ElfParser.Parse(setup.Source);
        Assert.NotNull(parsed.File);
        var invalidTlsFixup = new ElfLayoutTlsFixupRequest(
            RegionIdentity(Assert.Single(regions).RegionId),
            ulong.MaxValue,
            fixup);

        var planning = ElfLayoutPlanner.Plan(
            setup.Source,
            parsed.File!,
            regionRequests,
            branches,
            ElfLayoutOptions.Default,
            new[] { invalidTlsFixup });

        Assert.False(planning.IsSuccess);
        Assert.Null(planning.Plan);
        Assert.Contains(planning.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsLayoutMismatch);
    }

    [Theory]
    [InlineData(0x1640UL, false)]
    [InlineData(0x1648UL, false)]
    [InlineData(0x1650UL, true)]
    [Trait("Category", "TlsLocalDynamic")]
    public void LocalDynamicResolverCannotOverwriteItsOwnStub(ulong slot, bool accepted)
    {
        var bytes = ElfFixture.TlsLocalDynamicFunctionPie();
        // Second PT_LOAD (offset 0x600, vaddr 0x1600, size 0x80) now permits both the stub execution and slot write.
        var secondLoadFlagsOffset = ElfConstants.HeaderSize64
            + ElfConstants.ProgramHeaderSize64
            + ElfProgramHeaderOffsets.Flags;
        bytes[secondLoadFlagsOffset] |= (byte)ElfConstants.PfW;

        const int pltRelaOffset = 0x318;
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(pltRelaOffset), slot);
        var pageOffset = checked((uint)(slot - 0x1000UL));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x640), 0x90000010u); // ADRP x16, page 0x1000
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x644), 0xF9400211u | ((pageOffset / 8u) << 10));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x648), 0x91000210u | (pageOffset << 10));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x64C), 0xD61F0220u); // BR x17

        var parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        Assert.True(TlsStructuralAdapter.IsExactAarch64PltStub(file, 0x1640, slot));

        var resolverRange = new SemanticSourceRange(
            new FileOffset(0x608),
            new VirtualAddress(0x1608),
            sizeof(uint));
        var projected = TlsStructuralAdapter.ProjectResolverCall(file, resolverRange);
        Assert.Equal(accepted, projected.IsSuccess);
        if (!accepted)
        {
            Assert.Contains(projected.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
        }

        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByName("tls_fixture") },
            new[] { ProtectionPass.RegisterPermutation });
        var planning = new FunctionProtectionService().Plan(bytes, request);
        Assert.Equal(accepted, planning.IsSuccess);
        if (!accepted)
        {
            Assert.Contains(planning.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.ProtectionUnsupportedInstruction);
        }

        if (accepted)
        {
            var setup = CreateEmission(
                bytes,
                "tls.local-dynamic.stub-control",
                "tls.local-dynamic.stub-control.producer");
            var rehydration = GenericRehydrationEngine.Rehydrate(
                setup.Source,
                setup.Emission.ArtifactBytes!,
                setup.RehydrationOptions);
            Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));
            Assert.NotNull(rehydration.NativeImage);
        }
        else
        {
            var baselineSetup = CreateEmission(
                ElfFixture.TlsLocalDynamicFunctionPie(),
                "tls.local-dynamic.stub-negative",
                "tls.local-dynamic.stub-negative.producer");
            var mutatedHash = Sha256(bytes);
            var originalImage = ProtectedImageCodec.Decode(
                baselineSetup.Emission.ArtifactBytes!,
                baselineSetup.SourceHash,
                baselineSetup.RequestHash).Image!;
            var mutatedArtifact = ProtectedImageCodec.Encode(originalImage with { SourceSha256 = mutatedHash });
            Assert.True(mutatedArtifact.IsSuccess, string.Join(Environment.NewLine, mutatedArtifact.Diagnostics));
            var rehydration = GenericRehydrationEngine.Rehydrate(
                bytes,
                mutatedArtifact.ArtifactBytes!,
                baselineSetup.RehydrationOptions with { ExpectedSourceSha256 = mutatedHash });
            Assert.False(rehydration.IsSuccess);
            Assert.Null(rehydration.NativeImage);
            Assert.Contains(rehydration.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
        }
    }

    [Theory]
    [InlineData("ordinary", true)]
    [InlineData("stub-rela-first-half", false)]
    [InlineData("stub-rela-second-half", false)]
    [InlineData("stub-rela-partial-before", false)]
    [InlineData("stub-rela-partial-end", false)]
    [InlineData("slot-rela-competing", false)]
    [InlineData("slot-rela-partial", false)]
    [InlineData("stub-relr", false)]
    [InlineData("stub-relr-second-half", false)]
    [InlineData("slot-relr", false)]
    [InlineData("android-packed", false)]
    [InlineData("nonzero-addend", false)]
    [Trait("Category", "TlsLocalDynamic")]
    public void LocalDynamicResolverRejectsCompetingWritersAndNonZeroAddend(string mutation, bool accepted)
    {
        var bytes = MutateLocalDynamicResolverSource(mutation);
        var parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        Assert.True(TlsStructuralAdapter.IsExactAarch64PltStub(file, 0x1640, 0x2A8));

        var resolverRange = new SemanticSourceRange(
            new FileOffset(0x608),
            new VirtualAddress(0x1608),
            sizeof(uint));
        var projected = TlsStructuralAdapter.ProjectResolverCall(file, resolverRange);
        Assert.Equal(accepted, projected.IsSuccess);
        if (!accepted)
        {
            Assert.Contains(projected.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
        }

        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByName("tls_fixture") },
            new[] { ProtectionPass.RegisterPermutation });
        var planning = new FunctionProtectionService().Plan(bytes, request);
        Assert.Equal(accepted, planning.IsSuccess);
        if (!accepted)
        {
            Assert.Contains(planning.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.ProtectionUnsupportedInstruction);
        }

        if (accepted)
        {
            var setup = CreateEmission(
                bytes,
                "tls.local-dynamic.ordinary-control",
                "tls.local-dynamic.ordinary-control.producer");
            var rehydration = GenericRehydrationEngine.Rehydrate(
                setup.Source,
                setup.Emission.ArtifactBytes!,
                setup.RehydrationOptions);
            Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));
            Assert.NotNull(rehydration.NativeImage);
        }
        else
        {
            var baselineSetup = CreateEmission(
                ElfFixture.TlsLocalDynamicFunctionPie(),
                "tls.local-dynamic.writer-negative",
                "tls.local-dynamic.writer-negative.producer");
            var mutatedHash = Sha256(bytes);
            var originalImage = ProtectedImageCodec.Decode(
                baselineSetup.Emission.ArtifactBytes!,
                baselineSetup.SourceHash,
                baselineSetup.RequestHash).Image!;
            var mutatedArtifact = ProtectedImageCodec.Encode(originalImage with { SourceSha256 = mutatedHash });
            Assert.True(mutatedArtifact.IsSuccess, string.Join(Environment.NewLine, mutatedArtifact.Diagnostics));
            var rehydration = GenericRehydrationEngine.Rehydrate(
                bytes,
                mutatedArtifact.ArtifactBytes!,
                baselineSetup.RehydrationOptions with { ExpectedSourceSha256 = mutatedHash });
            Assert.False(rehydration.IsSuccess);
            Assert.Null(rehydration.NativeImage);
            Assert.Contains(rehydration.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
        }
    }

    [Theory]
    [InlineData("unrelated-single-relr", true, true)]
    [InlineData("duplicate-dt-relr", false, false)]
    [InlineData("duplicate-dt-relrsz", false, false)]
    [InlineData("duplicate-dt-relrsz-zero-first", false, false)]
    [InlineData("duplicate-dt-relrent", false, false)]
    [InlineData("duplicate-dt-android-relr", false, false)]
    [InlineData("duplicate-dt-android-relrsz", false, false)]
    [InlineData("duplicate-dt-android-relrent", false, false)]
    [InlineData("duplicate-dt-android-relrcount", false, false)]
    [InlineData("partial-relr-addr-only", false, false)]
    [InlineData("partial-relr-size-only", false, false)]
    [InlineData("partial-relr-ent-only", false, false)]
    [InlineData("partial-android-relr-addr-only", false, false)]
    [InlineData("partial-android-relr-size-only", false, false)]
    [InlineData("partial-android-relr-ent-only", false, false)]
    [InlineData("partial-android-relrcount-only", false, false)]
    [InlineData("mixed-relr-plus-partial-android-relr-addr", false, false)]
    [InlineData("mixed-relr-plus-partial-android-relr-size", false, false)]
    [InlineData("mixed-relr-plus-partial-android-relrcount", false, false)]
    [InlineData("mixed-relr-plus-empty-android-relr", false, true)]
    [InlineData("mixed-relr-plus-competing-android-relr", false, true)]
    [InlineData("mixed-relr-plus-unrelated-android-relr", false, true)]
    [InlineData("unrelated-android-relr", false, true)]
    [InlineData("mixed-android-relr-plus-partial-relr-addr", false, false)]
    [InlineData("mixed-android-relr-plus-empty-relr", false, true)]
    [InlineData("relr-empty", false, true)]
    [InlineData("duplicate-dt-rela", false, false)]
    [InlineData("partial-dt-rela-with-jmprel", false, false)]
    [InlineData("relacount-none-prefix", false, true)]
    [InlineData("duplicate-dt-relacount", false, true)]
    [InlineData("overlarge-dt-relacount", false, true)]
    [Trait("Category", "TlsLocalDynamic")]
    public void LocalDynamicResolverRejectsDuplicateAndPartialRelrAndAndroidRelrMetadata(
        string mutation,
        bool accepted,
        bool expectParseSuccess)
    {
        var bytes = MutateLocalDynamicRelrMetadataSource(mutation);
        var parsed = ElfParser.Parse(bytes);
        Assert.Equal(expectParseSuccess, parsed.IsSuccess);
        if (!expectParseSuccess)
        {
            Assert.Contains(parsed.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.RelocationTableMalformed);
        }

        var file = parsed.File!;
        Assert.True(TlsStructuralAdapter.IsExactAarch64PltStub(file, 0x1640, 0x2A8));

        var resolverRange = new SemanticSourceRange(
            new FileOffset(0x608),
            new VirtualAddress(0x1608),
            sizeof(uint));
        var projected = TlsStructuralAdapter.ProjectResolverCall(file, resolverRange);
        Assert.Equal(accepted, projected.IsSuccess);

        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByName("tls_fixture") },
            new[] { ProtectionPass.RegisterPermutation });
        var planning = new FunctionProtectionService().Plan(bytes, request);
        Assert.Equal(accepted, planning.IsSuccess);
        if (!accepted)
        {
            Assert.Null(planning.Plan);
            Assert.Contains(planning.Diagnostics, diagnostic => diagnostic.Code ==
                (expectParseSuccess ? DiagnosticCode.ProtectionUnsupportedInstruction : DiagnosticCode.RelocationTableMalformed));
        }

        if (accepted)
        {
            var setup = CreateEmission(
                bytes,
                "tls.local-dynamic.relr-metadata-control",
                "tls.local-dynamic.relr-metadata-control.producer");
            var rehydration = GenericRehydrationEngine.Rehydrate(
                setup.Source,
                setup.Emission.ArtifactBytes!,
                setup.RehydrationOptions);
            Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));
            Assert.NotNull(rehydration.NativeImage);
        }
        else
        {
            var baselineSetup = CreateEmission(
                ElfFixture.TlsLocalDynamicFunctionPie(),
                "tls.local-dynamic.relr-metadata-negative",
                "tls.local-dynamic.relr-metadata-negative.producer");
            var mutatedHash = Sha256(bytes);
            var originalImage = ProtectedImageCodec.Decode(
                baselineSetup.Emission.ArtifactBytes!,
                baselineSetup.SourceHash,
                baselineSetup.RequestHash).Image!;
            var mutatedArtifact = ProtectedImageCodec.Encode(originalImage with { SourceSha256 = mutatedHash });
            Assert.True(mutatedArtifact.IsSuccess, string.Join(Environment.NewLine, mutatedArtifact.Diagnostics));
            var rehydration = GenericRehydrationEngine.Rehydrate(
                bytes,
                mutatedArtifact.ArtifactBytes!,
                baselineSetup.RehydrationOptions with { ExpectedSourceSha256 = mutatedHash });
            Assert.False(rehydration.IsSuccess);
            Assert.Null(rehydration.NativeImage);
            Assert.Contains(rehydration.Diagnostics, diagnostic => diagnostic.Code is
                DiagnosticCode.RelocationTableMalformed
                or DiagnosticCode.RehydrationMalformed
                or DiagnosticCode.TlsBindingUnresolved);
        }
    }

    private static byte[] MutateLocalDynamicResolverSource(string mutation)
    {
        var bytes = ElfFixture.TlsLocalDynamicFunctionPie();
        const int dynamicTableOffset = 0x180;
        const int existingRelaOffset = 0x300;
        const int expandedRelaOffset = 0x2B0;
        const int pltRelaOffset = 0x318;
        const int relocatedDynamicOffset = 0x3E0;
        const int extraTableOffset = 0x2E0;
        const int dynamicPhdrOffset = ElfConstants.HeaderSize64 + (2 * ElfConstants.ProgramHeaderSize64);

        switch (mutation)
        {
            case "ordinary":
                return bytes;
            case "stub-rela-first-half":
                AddCompetingRela(0x1640, ElfConstants.RArm64Relative);
                return bytes;
            case "stub-rela-second-half":
                AddCompetingRela(0x1648, ElfConstants.RArm64Relative);
                return bytes;
            case "stub-rela-partial-before":
                AddCompetingRela(0x163C, ElfConstants.RArm64Abs64);
                return bytes;
            case "stub-rela-partial-end":
                AddCompetingRela(0x164C, ElfConstants.RArm64Abs64);
                return bytes;
            case "slot-rela-competing":
                AddCompetingRela(0x2A8, ElfConstants.RArm64Relative);
                return bytes;
            case "slot-rela-partial":
                AddCompetingRela(0x2AC, ElfConstants.RArm64Abs64);
                return bytes;
            case "stub-relr":
                AddRelrSlot(0x1640);
                return bytes;
            case "stub-relr-second-half":
                AddRelrSlot(0x1648);
                return bytes;
            case "slot-relr":
                AddRelrSlot(0x2A8);
                return bytes;
            case "android-packed":
                AddAndroidPackedRelocations();
                return bytes;
            case "nonzero-addend":
                BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(pltRelaOffset + 16), 4);
                return bytes;
            default:
                throw new ArgumentOutOfRangeException(nameof(mutation), mutation, null);
        }

        void AddCompetingRela(ulong targetOffset, uint relocationType)
        {
            bytes.AsSpan(existingRelaOffset, ElfConstants.RelaEntrySize64)
                .CopyTo(bytes.AsSpan(expandedRelaOffset));
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(expandedRelaOffset + ElfConstants.RelaEntrySize64),
                targetOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(expandedRelaOffset + ElfConstants.RelaEntrySize64 + 8),
                relocationType);
            BinaryPrimitives.WriteInt64LittleEndian(
                bytes.AsSpan(expandedRelaOffset + ElfConstants.RelaEntrySize64 + 16),
                0);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicTableOffset + (5 * ElfConstants.DynamicEntrySize64) + 8),
                expandedRelaOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicTableOffset + (6 * ElfConstants.DynamicEntrySize64) + 8),
                2 * ElfConstants.RelaEntrySize64);
        }

        void AddRelrSlot(ulong slotAddress)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(extraTableOffset), slotAddress);
            AppendDynamicEntries(
                (ElfConstants.DtRelr, extraTableOffset),
                (ElfConstants.DtRelrSz, sizeof(ulong)),
                (ElfConstants.DtRelrEnt, sizeof(ulong)));
        }

        void AddAndroidPackedRelocations()
        {
            "APS2\0\0\0\0"u8.CopyTo(bytes.AsSpan(extraTableOffset));
            AppendDynamicEntries(
                (ElfConstants.DtAndroidRel, extraTableOffset),
                (ElfConstants.DtAndroidRelsz, sizeof(ulong)));
        }

        void AppendDynamicEntries(params (ulong Tag, ulong Value)[] added)
        {
            const int existingCountBeforeNull = 12;
            bytes.AsSpan(dynamicTableOffset, existingCountBeforeNull * ElfConstants.DynamicEntrySize64)
                .CopyTo(bytes.AsSpan(relocatedDynamicOffset));
            for (var index = 0; index < added.Length; index++)
            {
                var entryOffset = relocatedDynamicOffset
                    + ((existingCountBeforeNull + index) * ElfConstants.DynamicEntrySize64);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entryOffset), added[index].Tag);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entryOffset + 8), added[index].Value);
            }

            var nullOffset = relocatedDynamicOffset
                + ((existingCountBeforeNull + added.Length) * ElfConstants.DynamicEntrySize64);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(nullOffset), ElfConstants.DtNull);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(nullOffset + 8), 0);

            var totalSize = checked((ulong)((existingCountBeforeNull + added.Length + 1) * ElfConstants.DynamicEntrySize64));
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.FileOffset),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.VirtualAddress),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.PhysicalAddress),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.FileSize),
                totalSize);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.MemorySize),
                totalSize);
        }
    }

    private static (byte[] Bytes, ulong DescriptorAddress, ulong ResolverGotAddress, ulong PltGotAddress) MutateTlsDescOverlapSource(
        string mutation)
    {
        var bytes = ElfFixture.TlsDescriptorFunctionPie();
        // Second PT_LOAD (offset 0x600, vaddr 0x1600, size 0x80) covers both the resolver stub and adjacent addresses.
        var secondLoadFlagsOffset = ElfFixture.SecondProgramHeaderOffset + ElfProgramHeaderOffsets.Flags;
        const int dynamicTableOffset = 0x200;
        const int pltRelocationOffset = 0x318;
        const int tlsDescGotDynamicValueOffset = dynamicTableOffset + (9 * ElfConstants.DynamicEntrySize64) + 8;
        const int pltGotDynamicValueOffset = dynamicTableOffset + (10 * ElfConstants.DynamicEntrySize64) + 8;

        var descriptorAddress = 0x1000UL;
        var resolverGotAddress = 0x1020UL;
        var pltGotAddress = 0x1030UL;
        var gnuStyle = false;
        var useWxLoad = false;

        switch (mutation)
        {
            case "ordinary":
                break;
            case "gnu-style-ordinary":
                gnuStyle = true;
                break;
            case "descriptor-adjacent-wx":
                useWxLoad = true;
                descriptorAddress = 0x1660UL;
                break;
            case "gnu-style-descriptor-overlaps-stub-start":
                gnuStyle = true;
                useWxLoad = true;
                descriptorAddress = 0x1640UL;
                break;
            case "descriptor-overlaps-stub-start":
                useWxLoad = true;
                descriptorAddress = 0x1640UL;
                break;
            case "descriptor-overlaps-stub-mid":
                useWxLoad = true;
                descriptorAddress = 0x1648UL;
                break;
            case "descriptor-overlaps-stub-tail":
                useWxLoad = true;
                descriptorAddress = 0x1650UL;
                break;
            case "descriptor-second-word-overlaps-stub":
                useWxLoad = true;
                descriptorAddress = 0x1638UL;
                break;
            case "descriptor-second-word-overlaps-resolver-got":
                descriptorAddress = 0x1018UL;
                break;
            case "descriptor-overlaps-plt-got":
                descriptorAddress = 0x1030UL;
                break;
            case "descriptor-second-word-overlaps-plt-got":
                descriptorAddress = 0x1028UL;
                break;
            case "descriptor-overlaps-plt-got-header-word1":
                descriptorAddress = 0x1038UL;
                break;
            case "descriptor-overlaps-plt-got-header-word2":
                descriptorAddress = 0x1040UL;
                break;
            case "resolver-got-overlaps-stub":
                useWxLoad = true;
                resolverGotAddress = 0x1640UL;
                break;
            case "plt-got-overlaps-stub":
                useWxLoad = true;
                pltGotAddress = 0x1648UL;
                break;
            case "resolver-got-overlaps-plt-got":
                pltGotAddress = resolverGotAddress;
                break;
            case "resolver-got-overlaps-plt-got-header-word1":
                resolverGotAddress = 0x1038UL;
                break;
            case "resolver-got-is-pltgot-got2":
                resolverGotAddress = 0x1040UL;
                break;
            case "resolver-got-is-pltgot-got2-bind-now":
                resolverGotAddress = 0x1040UL;
                AddLazyJumpSlot();
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(
                    dynamicTableOffset + (11 * ElfConstants.DynamicEntrySize64) + sizeof(ulong)),
                    ElfConstants.Df1Pie | 1UL);
                break;
            case "resolver-got-is-pltgot-got2-bind-now-dt-bind-now":
                resolverGotAddress = 0x1040UL;
                AddLazyJumpSlot();
                BinaryPrimitives.WriteUInt64LittleEndian(
                    bytes.AsSpan(dynamicTableOffset + (11 * ElfConstants.DynamicEntrySize64)),
                    24UL);
                BinaryPrimitives.WriteUInt64LittleEndian(
                    bytes.AsSpan(dynamicTableOffset + (11 * ElfConstants.DynamicEntrySize64) + sizeof(ulong)),
                    0);
                break;
            case "resolver-got-is-pltgot-got2-bind-now-df-bind-now":
                resolverGotAddress = 0x1040UL;
                AddLazyJumpSlot();
                BinaryPrimitives.WriteUInt64LittleEndian(
                    bytes.AsSpan(dynamicTableOffset + (11 * ElfConstants.DynamicEntrySize64)),
                    ElfConstants.DtFlags);
                BinaryPrimitives.WriteUInt64LittleEndian(
                    bytes.AsSpan(dynamicTableOffset + (11 * ElfConstants.DynamicEntrySize64) + sizeof(ulong)),
                    8);
                break;
            case "resolver-got-is-pltgot-got2-lazy-jump-slot":
                resolverGotAddress = 0x1040UL;
                AddLazyJumpSlot();
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(mutation), mutation, null);
        }

        if (useWxLoad)
        {
            bytes[secondLoadFlagsOffset] |= (byte)ElfConstants.PfW;
        }

        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(pltRelocationOffset), descriptorAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(tlsDescGotDynamicValueOffset), resolverGotAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(pltGotDynamicValueOffset), pltGotAddress);

        var descriptorLow12 = checked((uint)(descriptorAddress & 0xFFFUL));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x604), 0xF9400001u | ((descriptorLow12 / 8u) << 10));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x608), 0x91000000u | (descriptorLow12 << 10));

        if (gnuStyle)
        {
            WriteGnuStyleTlsDescStub(bytes, resolverGotAddress);
        }
        else
        {
            var resolverGotLow12 = checked((uint)(resolverGotAddress & 0xFFFUL));
            var pltGotLow12 = checked((uint)(pltGotAddress & 0xFFFUL));
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x64C), 0xF9400042u | ((resolverGotLow12 / 8u) << 10));
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x650), 0x91000063u | (pltGotLow12 << 10));
        }

        return (bytes, descriptorAddress, resolverGotAddress, pltGotAddress);

        void AddLazyJumpSlot()
        {
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(pltRelocationOffset + ElfConstants.RelaEntrySize64),
                resolverGotAddress + sizeof(ulong));
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(pltRelocationOffset + ElfConstants.RelaEntrySize64 + sizeof(ulong)),
                (1UL << 32) | ElfConstants.RArm64JumpSlot);
            BinaryPrimitives.WriteInt64LittleEndian(
                bytes.AsSpan(pltRelocationOffset + ElfConstants.RelaEntrySize64 + (2 * sizeof(ulong))),
                0);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicTableOffset + (6 * ElfConstants.DynamicEntrySize64) + sizeof(ulong)),
                2 * ElfConstants.RelaEntrySize64);
        }
    }

    private static byte[] MutateTlsDescWriterSource(string mutation)
    {
        var bytes = ElfFixture.TlsDescriptorFunctionPie();
        const int dynamicTableOffset = 0x200;
        const int pltRelocationOffset = 0x318;
        const int relaTableOffset = 0x1080;
        const int extraTableOffset = 0x10C0;
        const int relocatedDynamicOffset = 0x1100;
        const int dynamicPhdrOffset = ElfFixture.DynamicProgramHeaderOffset;

        switch (mutation)
        {
            case "ordinary":
                return bytes;
            case "gnu-style-ordinary":
                WriteGnuStyleTlsDescStub(bytes, 0x1020UL);
                return bytes;
            case "unrelated-rela":
                AddCompetingRela(0x1040, ElfConstants.RArm64Relative);
                return bytes;
            case "unrelated-relr":
                AddRelrSlot(0x1040);
                return bytes;
            case "stub-rela-start":
                AddCompetingRela(0x1640, ElfConstants.RArm64Relative);
                return bytes;
            case "stub-rela-last-word":
                AddCompetingRela(0x1654, ElfConstants.RArm64Abs32);
                return bytes;
            case "gnu-style-stub-rela-last-word":
                WriteGnuStyleTlsDescStub(bytes, 0x1020UL);
                AddCompetingRela(0x1654, ElfConstants.RArm64Abs32);
                return bytes;
            case "stub-rela-partial-before":
                AddCompetingRela(0x163C, ElfConstants.RArm64Abs64);
                return bytes;
            case "stub-rela-partial-end":
                AddCompetingRela(0x1654, ElfConstants.RArm64Abs64);
                return bytes;
            case "resolver-got-rela":
                AddCompetingRela(0x1020, ElfConstants.RArm64Relative);
                return bytes;
            case "resolver-got-rela-partial":
                AddCompetingRela(0x1024, ElfConstants.RArm64Abs64);
                return bytes;
            case "plt-got-rela":
                AddCompetingRela(0x1030, ElfConstants.RArm64Relative);
                return bytes;
            case "plt-got-rela-partial":
                AddCompetingRela(0x102C, ElfConstants.RArm64Abs64);
                return bytes;
            case "descriptor-rela-first-word":
                AddCompetingRela(0x1000, ElfConstants.RArm64Relative);
                return bytes;
            case "descriptor-rela-second-word":
                AddCompetingRela(0x1008, ElfConstants.RArm64Relative);
                return bytes;
            case "descriptor-rela-tls-second-word":
                AddCompetingRela(0x1008, (1UL << 32) | ElfConstants.RArm64TlsTprel64);
                return bytes;
            case "descriptor-rela-partial-end":
                AddCompetingRela(0x100C, ElfConstants.RArm64Abs64);
                return bytes;
            case "stub-relr-start":
                AddRelrSlot(0x1640);
                return bytes;
            case "stub-relr-tail":
                AddRelrSlot(0x1650);
                return bytes;
            case "resolver-got-relr":
                AddRelrSlot(0x1020);
                return bytes;
            case "plt-got-relr":
                AddRelrSlot(0x1030);
                return bytes;
            case "descriptor-relr-first-word":
                AddRelrSlot(0x1000);
                return bytes;
            case "descriptor-relr-second-word":
                AddRelrSlot(0x1008);
                return bytes;
            case "android-packed":
                AddAndroidPackedRelocations();
                return bytes;
            case "android-relr-stub":
                AddAndroidRelrDynamicEntries(0x1640, sizeof(ulong));
                return bytes;
            case "android-relr-empty":
                AddAndroidRelrDynamicEntries(0x1040, 0);
                return bytes;
            case "nonzero-addend":
                BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(pltRelocationOffset + 16), 8);
                return bytes;
            default:
                throw new ArgumentOutOfRangeException(nameof(mutation), mutation, null);
        }

        void AddCompetingRela(ulong targetOffset, ulong relocationInfo)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(relaTableOffset), targetOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(relaTableOffset + 8), relocationInfo);
            BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(relaTableOffset + 16), 0);
            AppendDynamicEntries(
                (ElfConstants.DtRela, relaTableOffset),
                (ElfConstants.DtRelaSz, ElfConstants.RelaEntrySize64),
                (ElfConstants.DtRelaEnt, ElfConstants.RelaEntrySize64));
        }

        void AddRelrSlot(ulong slotAddress)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(extraTableOffset), slotAddress);
            AppendDynamicEntries(
                (ElfConstants.DtRelr, extraTableOffset),
                (ElfConstants.DtRelrSz, sizeof(ulong)),
                (ElfConstants.DtRelrEnt, sizeof(ulong)));
        }

        void AddAndroidPackedRelocations()
        {
            "APS2\0\0\0\0"u8.CopyTo(bytes.AsSpan(extraTableOffset));
            AppendDynamicEntries(
                (ElfConstants.DtAndroidRel, extraTableOffset),
                (ElfConstants.DtAndroidRelsz, sizeof(ulong)));
        }

        void AddAndroidRelrDynamicEntries(ulong slotAddress, ulong tableSize)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(extraTableOffset), slotAddress);
            AppendDynamicEntries(
                (ElfConstants.DtAndroidRelr, extraTableOffset),
                (ElfConstants.DtAndroidRelrsz, tableSize),
                (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
        }

        void AppendDynamicEntries(params (ulong Tag, ulong Value)[] added)
        {
            const int existingCountBeforeNull = 12;
            bytes.AsSpan(dynamicTableOffset, existingCountBeforeNull * ElfConstants.DynamicEntrySize64)
                .CopyTo(bytes.AsSpan(relocatedDynamicOffset));
            for (var index = 0; index < added.Length; index++)
            {
                var entryOffset = relocatedDynamicOffset
                    + ((existingCountBeforeNull + index) * ElfConstants.DynamicEntrySize64);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entryOffset), added[index].Tag);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entryOffset + 8), added[index].Value);
            }

            var nullOffset = relocatedDynamicOffset
                + ((existingCountBeforeNull + added.Length) * ElfConstants.DynamicEntrySize64);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(nullOffset), ElfConstants.DtNull);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(nullOffset + 8), 0);

            var totalSize = checked((ulong)((existingCountBeforeNull + added.Length + 1) * ElfConstants.DynamicEntrySize64));
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.FileOffset),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.VirtualAddress),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.PhysicalAddress),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.FileSize),
                totalSize);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.MemorySize),
                totalSize);
        }
    }

    private static void WriteGnuStyleTlsDescStub(byte[] bytes, ulong resolverGotAddress)
    {
        var low12 = checked((uint)(resolverGotAddress & 0xFFFUL));
        var stubWords = new uint[]
        {
            0xA9BF7BF0u, // STP x16, x30, [sp, #-16]!
            0x90000010u, // ADRP x16, page 0x1000.
            0xF9400211u | ((low12 / 8u) << 10), // LDR x17, [x16, #lo12(resolverGot)].
            0x91000210u | (low12 << 10), // ADD x16, x16, #lo12(resolverGot).
            0xD61F0220u, // BR x17.
            0xD503201Fu, // NOP.
        };
        for (var index = 0; index < stubWords.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                bytes.AsSpan(0x640 + (index * sizeof(uint))),
                stubWords[index]);
        }
    }

    private static (
        SemanticPlanSnapshot ExactSnapshot,
        SemanticPlanSnapshotResult SnapshotResult,
        ProtectedImageCodecResult ArtifactResult,
        RehydrationOptions Options) BuildTlsDescRehydrationInputs(
        byte[] bytes,
        ElfFile file,
        TlsModuleIdentity module,
        TlsSymbolIdentity symbol,
        ulong descriptorAddress,
        ulong resolverGotAddress,
        ulong pltGotAddress)
    {
        var baselineSetup = CreateEmission(
            ElfFixture.TlsDescriptorFunctionPie(),
            "tls.desc.rehydrate-owner",
            "tls.desc.rehydrate-owner.producer",
            new[] { ProtectionPass.ControlFlowFlattening },
            "tlsdesc_entry");
        var baselineImage = ProtectedImageCodec.Decode(
            baselineSetup.Emission.ArtifactBytes!,
            baselineSetup.SourceHash,
            baselineSetup.RequestHash).Image!;
        var baselineSnapshot = SemanticPlanSnapshotCodec.Decode(
            baselineImage.Operations.OfType<ProtectedImageSemanticPlanSnapshot>().Single().CanonicalBytes).Snapshot!;
        var baselineBinding = baselineSnapshot.Extensions
            .OfType<SemanticTlsBindingExtension>()
            .Single()
            .Binding;

        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(descriptorAddress),
            2 * sizeof(ulong),
            out var descriptorFileOffset));
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(0x1640UL),
            6 * sizeof(uint),
            out var resolverPltFileOffset));
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(resolverGotAddress),
            sizeof(ulong),
            out var resolverGotFileOffset));

        var descriptorFact = Assert.Single(file.TlsMetadata.Dynamic.Relocations, item =>
            item.Relocation.Type == ElfConstants.RArm64TlsDesc);
        var updatedOwner = new TlsDescriptorOwnerBinding(
            SemanticEntityId.RelocationSite($"tls-descriptor:{descriptorAddress:X}"),
            new SemanticSourceRange(descriptorFileOffset, new VirtualAddress(descriptorAddress), 2 * sizeof(ulong)),
            RelocationBinding.FromRelocation(
                descriptorFact.Relocation,
                SemanticTarget.RuntimeResolved($"tls-descriptor:{module.Identity}:{symbol.Name}"),
                symbol.Name),
            symbol,
            baselineBinding.Addend,
            new VirtualAddress(0x1640UL),
            new VirtualAddress(resolverGotAddress),
            new VirtualAddress(pltGotAddress),
            new SemanticSourceRange(resolverPltFileOffset, new VirtualAddress(0x1640UL), 6 * sizeof(uint)),
            new SemanticSourceRange(resolverGotFileOffset, new VirtualAddress(resolverGotAddress), sizeof(ulong)));

        var sourceStaticRelocations = file.TlsMetadata.StaticRelocations
            .Select(item => item.Relocation)
            .ToArray();
        var decoder = new AsmStoneAdapter();
        var projectedByAddress = new Dictionary<ulong, SemanticInstruction>();
        for (var index = 0; index < 8; index++)
        {
            var address = 0x1600UL + ((ulong)index * sizeof(uint));
            var offset = 0x600UL + ((ulong)index * sizeof(uint));
            var word = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(checked((int)offset), sizeof(uint)));
            var projected = Aarch64SemanticInstructionProjector.Project(
                new Aarch64FunctionInstruction(offset, address, word, decoder.Decode(word, address)),
                sourceStaticRelocations);
            Assert.True(projected.IsSuccess && projected.Instruction is not null, string.Join(Environment.NewLine, projected.Diagnostics));
            projectedByAddress[address] = projected.Instruction!;
        }

        var updatedInstructions = baselineSnapshot.Instructions
            .Select(instruction => projectedByAddress.TryGetValue(instruction.SourceVirtualAddress.Value, out var replacement)
                ? replacement
                : instruction)
            .ToArray();
        var updatedRecords = baselineBinding.InstructionSequence.Instructions
            .Select(record => record with
            {
                Encoding = projectedByAddress.TryGetValue(record.SourceRange.VirtualAddress.Value, out var replacement)
                    ? replacement.Encoding
                    : record.Encoding,
            })
            .ToArray();
        var symbolTarget = SemanticTarget.RuntimeResolved($"tls-symbol:{module.Identity}:{symbol.Name}");
        var updatedSites = baselineBinding.RelocationSites
            .Select(site => new TlsRelocationSite(
                site.Family,
                site.SourceRange,
                site.Binding with { Target = symbolTarget },
                site.PairOrdinal,
                site.IsGotOrDescriptorOwned))
            .ToArray();
        var updatedBinding = new TlsBinding(
            baselineBinding.AccessModel,
            baselineBinding.RelocationFamily,
            baselineBinding.SourceIdentity,
            baselineBinding.SourceRange,
            baselineBinding.InstructionSequence with { Instructions = updatedRecords },
            module,
            symbol,
            baselineBinding.Addend,
            updatedSites,
            baselineBinding.AccessSize,
            baselineBinding.AddressExpression with { Module = module },
            baselineBinding.ProfileRequirements,
            baselineBinding.RuntimeRequirements,
            descriptorOwner: updatedOwner);
        var updatedFixups = baselineSnapshot.Plan.Fixups
            .Select(fixup => fixup.Relocation is null
                ? fixup
                : SemanticFixup.FromRelocation(
                    fixup.SourceAddress,
                    fixup.SourceFileOffset,
                    projectedByAddress.TryGetValue(fixup.SourceAddress.Value, out var replacement)
                        ? replacement.Encoding
                        : fixup.OriginalEncoding,
                    fixup.Relocation with { Target = symbolTarget },
                    fixup.SourceRange))
            .ToArray();
        var updatedExtensions = baselineSnapshot.Extensions
            .Select(extension => extension is SemanticTlsBindingExtension
                ? new SemanticTlsBindingExtension(updatedBinding)
                : extension)
            .ToArray();
        var updatedPlan = new SemanticRewritePlan(
            baselineSnapshot.AddressMap,
            updatedInstructions,
            updatedFixups,
            updatedExtensions,
            baselineSnapshot.Diagnostics);
        var exactSnapshot = new SemanticPlanSnapshot(
            updatedPlan,
            baselineSnapshot.Fixups,
            Array.Empty<byte>(),
            new string('0', 64));

        var snapshotResult = SemanticPlanSnapshotCodec.Create(updatedPlan);
        var mutatedHash = Sha256(bytes);
        ProtectedImageCodecResult artifactResult;
        if (snapshotResult.IsSuccess && snapshotResult.Snapshot is not null)
        {
            var updatedOperations = baselineImage.Operations
                .Select(operation =>
                {
                    if (operation is ProtectedImageSemanticPlanSnapshot)
                    {
                        return (ProtectedImageOperation)new ProtectedImageSemanticPlanSnapshot(snapshotResult.Snapshot);
                    }

                    if (operation is ProtectedImageEmitRegion region)
                    {
                        var codeBytes = region.CodeBytes.ToArray();
                        // ControlFlowFlattening emits the two entry words first (8 bytes), followed by block 0 (0x1600..0x160C).
                        bytes.AsSpan(0x604, 2 * sizeof(uint)).CopyTo(codeBytes.AsSpan(8 + sizeof(uint)));
                        return region with { CodeBytes = codeBytes };
                    }

                    return operation;
                })
                .ToArray();
            artifactResult = ProtectedImageCodec.Encode(baselineImage with
            {
                SourceSha256 = mutatedHash,
                Operations = updatedOperations,
            });
        }
        else
        {
            artifactResult = ProtectedImageCodec.Encode(baselineImage with { SourceSha256 = mutatedHash });
        }

        return (
            exactSnapshot,
            snapshotResult,
            artifactResult,
            baselineSetup.RehydrationOptions with { ExpectedSourceSha256 = mutatedHash });
    }

    private static (byte[] Source, FunctionProtectionOptions Request, ProtectedImageEmissionResult Emission, string SourceHash, string RequestHash, RehydrationOptions RehydrationOptions) CreateEmission(
        byte[]? sourceOverride = null,
        string unitId = "tls.local-exec.fixture",
        string producerId = "tls.local-exec.producer",
        IReadOnlyList<ProtectionPass>? passesOverride = null,
        string functionName = "tls_fixture")
    {
        var source = sourceOverride ?? ElfFixture.TlsLocalExecFunctionPie();
        var selectors = new[] { FunctionSelector.ByName(functionName) };
        var passes = passesOverride ?? new[] { ProtectionPass.RegisterPermutation };
        var request = new FunctionProtectionOptions(selectors, passes);
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(selectors, passes);
        var emission = new ProtectedImageProducer().Emit(
            source,
            request,
            new ProtectedImageProducerOptions(
                unitId,
                ProtectedImageProfile.OuterExecveat,
                producerId,
                ProducerBuild,
                ProtectedImageAbiV1.DefaultRehydratorConsumerId,
                sourceHash,
                requestHash));
        Assert.True(emission.IsSuccess, string.Join(Environment.NewLine, emission.Diagnostics));
        return (
            source,
            request,
            emission,
            sourceHash,
            requestHash,
            new RehydrationOptions(
                sourceHash,
                requestHash,
                unitId,
                ProtectedImageProfile.OuterExecveat,
                producerId,
                ProducerBuild,
                ProtectedImageAbiV1.DefaultRehydratorConsumerId,
                ConsumerBuild));
    }

    private static ElfFile ParseTlsOwnerFixture(byte[] bytes)
    {
        var parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        return parsed.File!;
    }

    private static ElfFile WithPltGotAddress(ElfFile file, ulong pltGotAddress)
    {
        var entries = file.DynamicEntries.ToList();
        var pltGotIndices = entries.Select((entry, index) => (entry, index))
            .Where(row => row.entry.Tag == ElfConstants.DtPltGot)
            .Select(row => row.index)
            .ToArray();
        Assert.True(pltGotIndices.Length <= 1);
        if (pltGotIndices.Length == 1)
        {
            var index = pltGotIndices[0];
            entries[index] = new DynamicEntry(ElfConstants.DtPltGot, pltGotAddress);
        }
        else
        {
            entries.Insert(entries.Count - 1, new DynamicEntry(ElfConstants.DtPltGot, pltGotAddress));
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

    private static ElfFile WithRelrWriter(ElfFile file, ulong ownerAddress)
    {
        Assert.Empty(file.RelrWords);
        Assert.DoesNotContain(file.DynamicEntries, entry => entry.Tag is
            ElfConstants.DtRelr or ElfConstants.DtRelrSz or ElfConstants.DtRelrEnt);
        var table = file.ProgramHeaders
            .Where(header => header.Type == ElfConstants.PtLoad
                && (header.Flags & ElfConstants.PfW) != 0
                && header.FileSize >= sizeof(ulong))
            .Select(header =>
            {
                var fileOffset = header.Offset + header.FileSize - sizeof(ulong);
                var address = header.VirtualAddress + header.FileSize - sizeof(ulong);
                return (Address: address, FileOffset: fileOffset);
            })
            .First(candidate => candidate.Address % sizeof(ulong) == 0
                && candidate.FileOffset % sizeof(ulong) == 0
                && file.LoadMap.TryVirtualAddressToFileOffset(
                    new VirtualAddress(candidate.Address),
                    sizeof(ulong),
                    out var mappedOffset)
                && mappedOffset.Value == candidate.FileOffset);
        Assert.True(table.FileOffset <= int.MaxValue);

        var bytes = file.Bytes.ToArray();
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(checked((int)table.FileOffset), sizeof(ulong)),
            ownerAddress);
        var entries = file.DynamicEntries.ToList();
        var terminatorIndex = entries.FindIndex(entry => entry.IsTerminator);
        Assert.True(terminatorIndex >= 0);
        entries.InsertRange(terminatorIndex, new[]
        {
            new DynamicEntry(ElfConstants.DtRelr, table.Address),
            new DynamicEntry(ElfConstants.DtRelrSz, sizeof(ulong)),
            new DynamicEntry(ElfConstants.DtRelrEnt, sizeof(ulong)),
        });
        return new ElfFile(
            bytes,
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
            new[] { new RelrWord(ownerAddress, table.Address) },
            file.AndroidPackedRelocations,
            file.DynamicSymbols,
            file.FunctionSymbols,
            file.TlsMetadata);
    }

    private static ElfFile WithSpanningCopyWriter(ElfFile file, ulong ownerAddress)
    {
        var existingRows = file.RelaRelocations.Where(relocation => !relocation.IsPlt).ToArray();
        var tableSize = checked((ulong)(existingRows.Length + 1) * ElfConstants.RelaEntrySize64);
        var table = file.ProgramHeaders
            .Where(header => header.Type == ElfConstants.PtLoad
                && (header.Flags & ElfConstants.PfW) != 0
                && header.FileSize >= tableSize)
            .Select(header =>
            {
                var end = header.VirtualAddress + header.FileSize;
                var start = (end - tableSize) & ~(ulong)(sizeof(ulong) - 1);
                return (Address: start, Size: tableSize);
            })
            .First(candidate => file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(candidate.Address),
                candidate.Size,
                out _));
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(table.Address),
            table.Size,
            out var tableFileOffset));
        Assert.True(tableFileOffset.Value <= int.MaxValue);

        var rows = existingRows
            .Select((relocation, index) => relocation with
            {
                SourceAddress = table.Address + ((ulong)index * ElfConstants.RelaEntrySize64),
            })
            .ToList();
        var copySymbolIndex = checked((uint)file.DynamicSymbols.Count);
        var copyRelocation = new RelaRelocation(
            ownerAddress - 4,
            ((ulong)copySymbolIndex << 32) | ElfConstants.RArm64Copy,
            0,
            table.Address + ((ulong)rows.Count * ElfConstants.RelaEntrySize64),
            IsPlt: false);
        rows.Add(copyRelocation);
        var replacementBySource = existingRows
            .Select((relocation, index) => (relocation, replacement: rows[index]))
            .ToDictionary(row => row.relocation, row => row.replacement);
        var allRows = file.RelaRelocations
            .Select(relocation => replacementBySource.TryGetValue(relocation, out var replacement)
                ? replacement
                : relocation)
            .Append(copyRelocation)
            .ToArray();

        var bytes = file.Bytes.ToArray();
        for (var index = 0; index < rows.Count; index++)
        {
            var offset = checked((int)(tableFileOffset.Value
                + ((ulong)index * ElfConstants.RelaEntrySize64)));
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset), rows[index].Offset);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset + sizeof(ulong)), rows[index].Info);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset + (2 * sizeof(ulong))), unchecked((ulong)rows[index].Addend));
        }

        var dynamicSymbols = file.DynamicSymbols.Append(new DynamicSymbol(
            0,
            (byte)((1 << 4) | ElfConstants.SttObject),
            0,
            1,
            ownerAddress - 4,
            2 * sizeof(ulong))).ToArray();
        var entries = file.DynamicEntries.ToList();
        SetDynamicTag(entries, ElfConstants.DtRela, table.Address);
        SetDynamicTag(entries, ElfConstants.DtRelaSz, table.Size);
        SetDynamicTag(entries, ElfConstants.DtRelaEnt, ElfConstants.RelaEntrySize64);
        var updatedTlsDynamic = file.TlsMetadata.Dynamic with
        {
            Relocations = file.TlsMetadata.Dynamic.Relocations
                .Select(fact => replacementBySource.TryGetValue(fact.Relocation, out var replacement)
                    ? fact with { Relocation = replacement }
                    : fact)
                .ToArray(),
        };
        var tlsMetadata = file.TlsMetadata with { Dynamic = updatedTlsDynamic };
        return new ElfFile(
            bytes,
            file.Header,
            file.ProgramHeaders,
            file.SectionHeaders,
            file.LoadMap,
            file.Notes,
            file.DynamicMetadata,
            file.SymbolVersions,
            entries,
            allRows,
            file.SectionRelocations,
            file.RelrWords,
            file.AndroidPackedRelocations,
            dynamicSymbols,
            file.FunctionSymbols,
            tlsMetadata);
    }

    private static ElfFile WithValidPltWriter(ElfFile file, ulong ownerAddress)
    {
        var existingPltRows = file.RelaRelocations.Where(relocation => relocation.IsPlt).ToArray();
        var tableSize = checked((ulong)(existingPltRows.Length + 1) * ElfConstants.RelaEntrySize64);
        var table = file.ProgramHeaders
            .Where(header => header.Type == ElfConstants.PtLoad
                && (header.Flags & ElfConstants.PfW) != 0
                && header.FileSize >= tableSize)
            .Select(header =>
            {
                var end = header.VirtualAddress + header.FileSize;
                var start = (end - tableSize) & ~(ulong)(sizeof(ulong) - 1);
                return (Address: start, Size: tableSize);
            })
            .First(candidate => file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(candidate.Address),
                candidate.Size,
                out _));
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(table.Address),
            table.Size,
            out var tableFileOffset));
        Assert.True(tableFileOffset.Value <= int.MaxValue);

        var pltRows = existingPltRows
            .Select((relocation, index) => relocation with
            {
                SourceAddress = table.Address + ((ulong)index * ElfConstants.RelaEntrySize64),
            })
            .ToList();
        var writer = new RelaRelocation(
            ownerAddress,
            ElfConstants.RArm64JumpSlot,
            0,
            table.Address + ((ulong)pltRows.Count * ElfConstants.RelaEntrySize64),
            IsPlt: true);
        pltRows.Add(writer);
        var replacementBySource = existingPltRows
            .Select((relocation, index) => (relocation, replacement: pltRows[index]))
            .ToDictionary(row => row.relocation, row => row.replacement);
        var allRows = file.RelaRelocations
            .Select(relocation => replacementBySource.TryGetValue(relocation, out var replacement)
                ? replacement
                : relocation)
            .Append(writer)
            .ToArray();

        var bytes = file.Bytes.ToArray();
        for (var index = 0; index < pltRows.Count; index++)
        {
            var offset = checked((int)(tableFileOffset.Value
                + ((ulong)index * ElfConstants.RelaEntrySize64)));
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset), pltRows[index].Offset);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset + sizeof(ulong)), pltRows[index].Info);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset + (2 * sizeof(ulong))), unchecked((ulong)pltRows[index].Addend));
        }

        var entries = file.DynamicEntries.ToList();
        SetDynamicTag(entries, ElfConstants.DtJmpRel, table.Address);
        SetDynamicTag(entries, ElfConstants.DtPltRelSz, table.Size);
        SetDynamicTag(entries, ElfConstants.DtPltRel, ElfConstants.DtRela);
        var updatedTlsDynamic = file.TlsMetadata.Dynamic with
        {
            Relocations = file.TlsMetadata.Dynamic.Relocations
                .Select(fact => replacementBySource.TryGetValue(fact.Relocation, out var replacement)
                    ? fact with { Relocation = replacement }
                    : fact)
                .ToArray(),
        };
        var tlsMetadata = file.TlsMetadata with { Dynamic = updatedTlsDynamic };
        return new ElfFile(
            bytes,
            file.Header,
            file.ProgramHeaders,
            file.SectionHeaders,
            file.LoadMap,
            file.Notes,
            file.DynamicMetadata,
            file.SymbolVersions,
            entries,
            allRows,
            file.SectionRelocations,
            file.RelrWords,
            file.AndroidPackedRelocations,
            file.DynamicSymbols,
            file.FunctionSymbols,
            tlsMetadata);
    }

    private static void SetDynamicTag(List<DynamicEntry> entries, ulong tag, ulong value)
    {
        var indices = entries.Select((entry, index) => (entry, index))
            .Where(row => row.entry.Tag == tag)
            .Select(row => row.index)
            .ToArray();
        Assert.True(indices.Length <= 1);
        if (indices.Length == 1)
        {
            entries[indices[0]] = new DynamicEntry(tag, value);
            return;
        }

        var terminatorIndex = entries.FindIndex(entry => entry.IsTerminator);
        Assert.True(terminatorIndex >= 0);
        entries.Insert(terminatorIndex, new DynamicEntry(tag, value));
    }

    private static ElfFile WithTlsOwnershipFactsMutation(
        ElfFile file,
        Func<TlsRelocationFacts, TlsRelocationFacts> mutateFact)
    {
        var updatedDynamic = file.TlsMetadata.Dynamic with
        {
            Relocations = file.TlsMetadata.Dynamic.Relocations.Select(mutateFact).ToArray(),
        };
        var tlsMetadata = file.TlsMetadata with
        {
            Dynamic = updatedDynamic,
            StaticRelocations = file.TlsMetadata.StaticRelocations.Select(mutateFact).ToArray(),
        };
        return new ElfFile(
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
            file.DynamicSymbols,
            file.FunctionSymbols,
            tlsMetadata);
    }

    private static ElfFile WithRelocationAt(ElfFile file, ulong offset)
    {
        var competingWriter = new RelaRelocation(
            offset,
            (1UL << 32) | ElfConstants.RArm64JumpSlot,
            0,
            0,
            IsPlt: true);
        return new ElfFile(
            file.Bytes,
            file.Header,
            file.ProgramHeaders,
            file.SectionHeaders,
            file.LoadMap,
            file.Notes,
            file.DynamicMetadata,
            file.SymbolVersions,
            file.DynamicEntries,
            file.RelaRelocations.Append(competingWriter).ToArray(),
            file.SectionRelocations,
            file.RelrWords,
            file.AndroidPackedRelocations,
            file.DynamicSymbols,
            file.FunctionSymbols,
            file.TlsMetadata);
    }

    private static ElfFile WithTlsOwnershipMutation(
        ElfFile file,
        Func<TlsRelocationFacts, TlsRelocationFacts> mutateFact,
        Func<RelaRelocation, RelaRelocation>? mutateRelocation = null,
        IReadOnlyList<DynamicEntry>? dynamicEntries = null,
        IReadOnlyList<ProgramHeader>? programHeaders = null)
    {
        mutateRelocation ??= relocation => relocation;
        programHeaders ??= file.ProgramHeaders;
        var tlsDynamic = file.TlsMetadata.Dynamic with
        {
            Relocations = file.TlsMetadata.Dynamic.Relocations.Select(mutateFact).ToArray(),
        };
        var tlsMetadata = file.TlsMetadata with { Dynamic = tlsDynamic };
        return new ElfFile(
            file.Bytes,
            file.Header,
            programHeaders,
            file.SectionHeaders,
            ReferenceEquals(programHeaders, file.ProgramHeaders) ? file.LoadMap : LoadMap.Create(programHeaders),
            file.Notes,
            file.DynamicMetadata,
            file.SymbolVersions,
            dynamicEntries ?? file.DynamicEntries,
            file.RelaRelocations.Select(mutateRelocation).ToArray(),
            file.SectionRelocations,
            file.RelrWords,
            file.AndroidPackedRelocations,
            file.DynamicSymbols,
            file.FunctionSymbols,
            tlsMetadata);
    }

    private static ElfFile WithBiasedLoadMap(ElfFile file, ulong fileOffsetBias)
    {
        var programHeaders = file.ProgramHeaders
            .Select(header => header.Type == ElfConstants.PtLoad
                ? header with { Offset = checked(header.Offset + fileOffsetBias) }
                : header)
            .ToArray();
        return WithTlsOwnershipMutation(
            file,
            fact => fact,
            programHeaders: programHeaders);
    }

    private static ElfFile MoveTlsOwnersIntoPlt(ElfFile file, params uint[] ownerTypes)
    {
        var ownerTypeSet = ownerTypes.ToHashSet();
        var pltEntryCount = file.RelaRelocations.Count(relocation => relocation.IsPlt);
        var pltAddress = 0x480UL;
        var movedCount = 0;
        var replacements = new Dictionary<RelaRelocation, RelaRelocation>();
        foreach (var relocation in file.RelaRelocations)
        {
            if (!relocation.IsPlt && ownerTypeSet.Contains(relocation.Type))
            {
                replacements.Add(relocation, relocation with
                {
                    IsPlt = true,
                    SourceAddress = checked(pltAddress + ((ulong)(pltEntryCount + movedCount++) * ElfConstants.RelaEntrySize64)),
                });
            }
        }

        if (movedCount == 0)
        {
            throw new InvalidOperationException("The TLS fixture has no requested dynamic owners to move.");
        }

        var dynamicEntries = file.DynamicEntries.Select(entry => entry.Tag switch
        {
            ElfConstants.DtRelaSz => new DynamicEntry(
                entry.Tag,
                checked(entry.Value - ((ulong)movedCount * ElfConstants.RelaEntrySize64))),
            ElfConstants.DtJmpRel => new DynamicEntry(entry.Tag, pltAddress),
            ElfConstants.DtPltRelSz => new DynamicEntry(
                entry.Tag,
                checked(entry.Value + ((ulong)movedCount * ElfConstants.RelaEntrySize64))),
            _ => entry,
        }).ToArray();
        var dynamicRelocations = file.RelaRelocations
            .Select(relocation => replacements.TryGetValue(relocation, out var replacement)
                ? replacement
                : relocation)
            .ToArray();
        var tlsDynamicRelocations = file.TlsMetadata.Dynamic.Relocations
            .Select(fact => replacements.TryGetValue(fact.Relocation, out var replacement)
                ? fact with { Relocation = replacement }
                : fact)
            .ToArray();
        var tlsMetadata = file.TlsMetadata with
        {
            Dynamic = file.TlsMetadata.Dynamic with { Relocations = tlsDynamicRelocations },
        };
        return new ElfFile(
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
            file.SectionRelocations,
            file.RelrWords,
            file.AndroidPackedRelocations,
            file.DynamicSymbols,
            file.FunctionSymbols,
            tlsMetadata);
    }

    private static string RegionIdentity(uint regionId) => $"region:{regionId:D10}";

    private static string Sha256(ReadOnlySpan<byte> bytes) =>
        Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    private static byte[] MutateTlsDescRelrMetadataSource(string mutation)
    {
        var bytes = ElfFixture.TlsDescriptorFunctionPie();
        const int dynamicTableOffset = 0x200;
        const int relaTableOffset = 0x1080;
        const int secondRelaTableOffset = 0x1098;
        const int firstRelrTableOffset = 0x10C0;
        const int secondRelrTableOffset = 0x10D8;
        const int relocatedDynamicOffset = 0x1100;
        const int dynamicPhdrOffset = ElfFixture.DynamicProgramHeaderOffset;

        switch (mutation)
        {
            case "unrelated-single-relr":
                // DT_PLTGOT is 0x1030, so its three loader-owned words end at 0x1048.
                WriteRelrWord(firstRelrTableOffset, 0x1050);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-relr":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                WriteRelrWord(secondRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelr, secondRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-relrsz":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                WriteRelrWord(firstRelrTableOffset + sizeof(ulong), 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrSz, 2 * sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-relrsz-zero-first":
                WriteRelrWord(firstRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, 0),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-relrent":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, 2 * sizeof(ulong)));
                return bytes;
            case "duplicate-dt-android-relr":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                WriteRelrWord(secondRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableOffset),
                    (ElfConstants.DtAndroidRelr, secondRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-android-relrsz":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                WriteRelrWord(firstRelrTableOffset + sizeof(ulong), 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrsz, 2 * sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-android-relrent":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                AppendDynamicEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, 2 * sizeof(ulong)));
                return bytes;
            case "duplicate-dt-android-relrcount":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                AppendDynamicEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrCount, 1),
                    (ElfConstants.DtAndroidRelrCount, 2));
                return bytes;
            case "partial-relr-addr-only":
                WriteRelrWord(firstRelrTableOffset, 0x1640);
                AppendDynamicEntries((ElfConstants.DtRelr, firstRelrTableOffset));
                return bytes;
            case "partial-relr-size-only":
                AppendDynamicEntries((ElfConstants.DtRelrSz, sizeof(ulong)));
                return bytes;
            case "partial-relr-ent-only":
                AppendDynamicEntries((ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "partial-android-relr-addr-only":
                WriteRelrWord(firstRelrTableOffset, 0x1640);
                AppendDynamicEntries((ElfConstants.DtAndroidRelr, firstRelrTableOffset));
                return bytes;
            case "partial-android-relr-size-only":
                AppendDynamicEntries((ElfConstants.DtAndroidRelrsz, sizeof(ulong)));
                return bytes;
            case "partial-android-relr-ent-only":
                AppendDynamicEntries((ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "partial-android-relrcount-only":
                AppendDynamicEntries((ElfConstants.DtAndroidRelrCount, 1));
                return bytes;
            case "mixed-relr-plus-partial-android-relr-addr":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                WriteRelrWord(secondRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelr, secondRelrTableOffset));
                return bytes;
            case "mixed-relr-plus-partial-android-relr-size":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)));
                return bytes;
            case "mixed-relr-plus-partial-android-relrcount":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrCount, 1));
                return bytes;
            case "mixed-relr-plus-empty-android-relr":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                WriteRelrWord(secondRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelr, secondRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, 0),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "mixed-relr-plus-competing-android-relr":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                WriteRelrWord(secondRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelr, secondRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "mixed-relr-plus-unrelated-android-relr":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                WriteRelrWord(secondRelrTableOffset, 0x1048);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelr, secondRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "unrelated-android-relr":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                AppendDynamicEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "mixed-android-relr-plus-partial-relr-addr":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                WriteRelrWord(secondRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)),
                    (ElfConstants.DtRelr, secondRelrTableOffset));
                return bytes;
            case "mixed-android-relr-plus-empty-relr":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                WriteRelrWord(secondRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)),
                    (ElfConstants.DtRelr, secondRelrTableOffset),
                    (ElfConstants.DtRelrSz, 0),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "relr-empty":
                WriteRelrWord(firstRelrTableOffset, 0x1040);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, 0),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-rela":
                WriteRelaEntry(relaTableOffset, 0x1040, ElfConstants.RArm64Relative);
                WriteRelaEntry(secondRelaTableOffset, 0x1640, ElfConstants.RArm64Relative);
                AppendDynamicEntries(
                    (ElfConstants.DtRela, relaTableOffset),
                    (ElfConstants.DtRela, secondRelaTableOffset),
                    (ElfConstants.DtRelaSz, ElfConstants.RelaEntrySize64),
                    (ElfConstants.DtRelaEnt, ElfConstants.RelaEntrySize64));
                return bytes;
            case "partial-dt-rela-with-jmprel":
                WriteRelaEntry(relaTableOffset, 0x1640, ElfConstants.RArm64Relative);
                AppendDynamicEntries((ElfConstants.DtRela, relaTableOffset));
                return bytes;
            case "relacount-none-prefix":
                WriteRelaEntry(relaTableOffset, 0x1000, ElfConstants.RArm64None);
                AppendDynamicEntries(
                    (ElfConstants.DtRela, relaTableOffset),
                    (ElfConstants.DtRelaSz, ElfConstants.RelaEntrySize64),
                    (ElfConstants.DtRelaEnt, ElfConstants.RelaEntrySize64),
                    (ElfConstants.DtRelaCount, 1));
                return bytes;
            case "duplicate-dt-relacount":
                WriteRelaEntry(relaTableOffset, 0x1040, ElfConstants.RArm64Relative);
                AppendDynamicEntries(
                    (ElfConstants.DtRela, relaTableOffset),
                    (ElfConstants.DtRelaSz, ElfConstants.RelaEntrySize64),
                    (ElfConstants.DtRelaEnt, ElfConstants.RelaEntrySize64),
                    (ElfConstants.DtRelaCount, 1),
                    (ElfConstants.DtRelaCount, 1));
                return bytes;
            case "overlarge-dt-relacount":
                WriteRelaEntry(relaTableOffset, 0x1040, ElfConstants.RArm64Relative);
                AppendDynamicEntries(
                    (ElfConstants.DtRela, relaTableOffset),
                    (ElfConstants.DtRelaSz, ElfConstants.RelaEntrySize64),
                    (ElfConstants.DtRelaEnt, ElfConstants.RelaEntrySize64),
                    (ElfConstants.DtRelaCount, 2));
                return bytes;
            default:
                throw new ArgumentOutOfRangeException(nameof(mutation), mutation, null);
        }

        void WriteRelrWord(int offset, ulong value) =>
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset), value);

        void WriteRelaEntry(int offset, ulong targetOffset, ulong info)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset), targetOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset + 8), info);
            BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(offset + 16), 0);
        }

        void AppendDynamicEntries(params (ulong Tag, ulong Value)[] added)
        {
            const int existingCountBeforeNull = 12;
            bytes.AsSpan(dynamicTableOffset, existingCountBeforeNull * ElfConstants.DynamicEntrySize64)
                .CopyTo(bytes.AsSpan(relocatedDynamicOffset));
            for (var index = 0; index < added.Length; index++)
            {
                var entryOffset = relocatedDynamicOffset
                    + ((existingCountBeforeNull + index) * ElfConstants.DynamicEntrySize64);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entryOffset), added[index].Tag);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entryOffset + 8), added[index].Value);
            }

            var nullOffset = relocatedDynamicOffset
                + ((existingCountBeforeNull + added.Length) * ElfConstants.DynamicEntrySize64);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(nullOffset), ElfConstants.DtNull);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(nullOffset + 8), 0);

            var totalSize = checked((ulong)((existingCountBeforeNull + added.Length + 1) * ElfConstants.DynamicEntrySize64));
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.FileOffset),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.VirtualAddress),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.PhysicalAddress),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.FileSize),
                totalSize);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.MemorySize),
                totalSize);
        }
    }

    private static byte[] MutateLocalDynamicRelrMetadataSource(string mutation)
    {
        var bytes = ElfFixture.TlsLocalDynamicFunctionPie();
        const int dynamicTableOffset = 0x180;
        const int staticRelaOldOffset = 0x4E0;
        const int staticRelaNewOffset = 0x7A0;
        const int staticRelaSize = 4 * ElfConstants.RelaEntrySize64;
        const int staticRelaSectionHeaderOffset = 0x900 + (4 * ElfConstants.SectionHeaderSize64);
        const int expandedRelaOffset = 0x2B0;
        const int firstRelrTableOffset = 0x2C0;
        const int secondRelrTableOffset = 0x2E0;
        const int relocatedDynamicOffset = 0x3E0;
        const int dynamicPhdrOffset = ElfConstants.HeaderSize64 + (2 * ElfConstants.ProgramHeaderSize64);
        const ulong unrelatedSlot = 0x2B0;

        // Move static .rela.text out of 0x4E0..0x540 so relocated PT_DYNAMIC has room for 26 entries at 0x3E0..0x580.
        bytes.AsSpan(staticRelaOldOffset, staticRelaSize).CopyTo(bytes.AsSpan(staticRelaNewOffset));
        bytes.AsSpan(staticRelaOldOffset, staticRelaSize).Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(staticRelaSectionHeaderOffset + 16), staticRelaNewOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(staticRelaSectionHeaderOffset + 24), staticRelaNewOffset);

        switch (mutation)
        {
            case "unrelated-single-relr":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-relr":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                WriteRelrWord(secondRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelr, secondRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-relrsz":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                WriteRelrWord(firstRelrTableOffset + sizeof(ulong), 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrSz, 2 * sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-relrsz-zero-first":
                WriteRelrWord(firstRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, 0),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-relrent":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, 2 * sizeof(ulong)));
                return bytes;
            case "duplicate-dt-android-relr":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                WriteRelrWord(secondRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableOffset),
                    (ElfConstants.DtAndroidRelr, secondRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-android-relrsz":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                WriteRelrWord(firstRelrTableOffset + sizeof(ulong), 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrsz, 2 * sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-android-relrent":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                AppendDynamicEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, 2 * sizeof(ulong)));
                return bytes;
            case "duplicate-dt-android-relrcount":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                AppendDynamicEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrCount, 1),
                    (ElfConstants.DtAndroidRelrCount, 2));
                return bytes;
            case "partial-relr-addr-only":
                WriteRelrWord(firstRelrTableOffset, 0x1640);
                AppendDynamicEntries((ElfConstants.DtRelr, firstRelrTableOffset));
                return bytes;
            case "partial-relr-size-only":
                AppendDynamicEntries((ElfConstants.DtRelrSz, sizeof(ulong)));
                return bytes;
            case "partial-relr-ent-only":
                AppendDynamicEntries((ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "partial-android-relr-addr-only":
                WriteRelrWord(firstRelrTableOffset, 0x1640);
                AppendDynamicEntries((ElfConstants.DtAndroidRelr, firstRelrTableOffset));
                return bytes;
            case "partial-android-relr-size-only":
                AppendDynamicEntries((ElfConstants.DtAndroidRelrsz, sizeof(ulong)));
                return bytes;
            case "partial-android-relr-ent-only":
                AppendDynamicEntries((ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "partial-android-relrcount-only":
                AppendDynamicEntries((ElfConstants.DtAndroidRelrCount, 1));
                return bytes;
            case "mixed-relr-plus-partial-android-relr-addr":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                WriteRelrWord(secondRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelr, secondRelrTableOffset));
                return bytes;
            case "mixed-relr-plus-partial-android-relr-size":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)));
                return bytes;
            case "mixed-relr-plus-partial-android-relrcount":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrCount, 1));
                return bytes;
            case "mixed-relr-plus-empty-android-relr":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                WriteRelrWord(secondRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelr, secondRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, 0),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "mixed-relr-plus-competing-android-relr":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                WriteRelrWord(secondRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelr, secondRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "mixed-relr-plus-unrelated-android-relr":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                WriteRelrWord(secondRelrTableOffset, 0x2B8);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelr, secondRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "unrelated-android-relr":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                AppendDynamicEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "mixed-android-relr-plus-partial-relr-addr":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                WriteRelrWord(secondRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)),
                    (ElfConstants.DtRelr, secondRelrTableOffset));
                return bytes;
            case "mixed-android-relr-plus-empty-relr":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                WriteRelrWord(secondRelrTableOffset, 0x1640);
                AppendDynamicEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableOffset),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)),
                    (ElfConstants.DtRelr, secondRelrTableOffset),
                    (ElfConstants.DtRelrSz, 0),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "relr-empty":
                WriteRelrWord(firstRelrTableOffset, unrelatedSlot);
                AppendDynamicEntries(
                    (ElfConstants.DtRelr, firstRelrTableOffset),
                    (ElfConstants.DtRelrSz, 0),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-rela":
                bytes.AsSpan(0x300, ElfConstants.RelaEntrySize64).CopyTo(bytes.AsSpan(expandedRelaOffset));
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(expandedRelaOffset + ElfConstants.RelaEntrySize64), 0x1640);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(expandedRelaOffset + ElfConstants.RelaEntrySize64 + 8), ElfConstants.RArm64Relative);
                BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(expandedRelaOffset + ElfConstants.RelaEntrySize64 + 16), 0);
                AppendDynamicEntries((ElfConstants.DtRela, (ulong)expandedRelaOffset + ElfConstants.RelaEntrySize64));
                return bytes;
            case "relacount-none-prefix":
                AddRelacountNonePrefix();
                AppendDynamicEntries((ElfConstants.DtRelaCount, 2));
                return bytes;
            case "duplicate-dt-relacount":
                AppendDynamicEntries(
                    (ElfConstants.DtRelaCount, 1),
                    (ElfConstants.DtRelaCount, 1));
                return bytes;
            case "overlarge-dt-relacount":
                AppendDynamicEntries((ElfConstants.DtRelaCount, 2));
                return bytes;
            case "partial-dt-rela-with-jmprel":
                AppendDynamicEntriesWithoutTag(ElfConstants.DtRelaSz);
                return bytes;
            default:
                throw new ArgumentOutOfRangeException(nameof(mutation), mutation, null);
        }

        void WriteRelrWord(int offset, ulong value) =>
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset), value);

        void AddRelacountNonePrefix()
        {
            WriteRelaEntry(expandedRelaOffset, 0x1040, ElfConstants.RArm64Relative);
            var noneRowOffset = expandedRelaOffset + ElfConstants.RelaEntrySize64;
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(noneRowOffset), 0x2A8);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(noneRowOffset + 8), ElfConstants.RArm64None);
            BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(noneRowOffset + 16), 0);
            bytes.AsSpan(0x300, ElfConstants.RelaEntrySize64)
                .CopyTo(bytes.AsSpan(expandedRelaOffset + (2 * ElfConstants.RelaEntrySize64)));
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicTableOffset + (5 * ElfConstants.DynamicEntrySize64) + 8),
                expandedRelaOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicTableOffset + (6 * ElfConstants.DynamicEntrySize64) + 8),
                3 * ElfConstants.RelaEntrySize64);
        }

        void WriteRelaEntry(int offset, ulong targetOffset, ulong info)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset), targetOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset + 8), info);
            BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(offset + 16), 0);
        }

        void AppendDynamicEntries(params (ulong Tag, ulong Value)[] added)
        {
            const int existingCountBeforeNull = 12;
            bytes.AsSpan(dynamicTableOffset, existingCountBeforeNull * ElfConstants.DynamicEntrySize64)
                .CopyTo(bytes.AsSpan(relocatedDynamicOffset));
            for (var index = 0; index < added.Length; index++)
            {
                var entryOffset = relocatedDynamicOffset
                    + ((existingCountBeforeNull + index) * ElfConstants.DynamicEntrySize64);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entryOffset), added[index].Tag);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entryOffset + 8), added[index].Value);
            }

            var nullOffset = relocatedDynamicOffset
                + ((existingCountBeforeNull + added.Length) * ElfConstants.DynamicEntrySize64);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(nullOffset), ElfConstants.DtNull);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(nullOffset + 8), 0);

            var totalSize = checked((ulong)((existingCountBeforeNull + added.Length + 1) * ElfConstants.DynamicEntrySize64));
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.FileOffset),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.VirtualAddress),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.PhysicalAddress),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.FileSize),
                totalSize);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.MemorySize),
                totalSize);
        }

        void AppendDynamicEntriesWithoutTag(ulong removedTag)
        {
            const int existingCountBeforeNull = 12;
            var written = 0;
            for (var index = 0; index < existingCountBeforeNull; index++)
            {
                var sourceOffset = dynamicTableOffset + (index * ElfConstants.DynamicEntrySize64);
                var tag = BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(sourceOffset));
                if (tag == removedTag)
                {
                    continue;
                }

                var destinationOffset = relocatedDynamicOffset + (written * ElfConstants.DynamicEntrySize64);
                bytes.AsSpan(sourceOffset, ElfConstants.DynamicEntrySize64)
                    .CopyTo(bytes.AsSpan(destinationOffset));
                written++;
            }

            var nullOffset = relocatedDynamicOffset + (written * ElfConstants.DynamicEntrySize64);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(nullOffset), ElfConstants.DtNull);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(nullOffset + 8), 0);

            var totalSize = checked((ulong)((written + 1) * ElfConstants.DynamicEntrySize64));
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.FileOffset),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.VirtualAddress),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.PhysicalAddress),
                relocatedDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.FileSize),
                totalSize);
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(dynamicPhdrOffset + ElfProgramHeaderOffsets.MemorySize),
                totalSize);
        }
    }
}
