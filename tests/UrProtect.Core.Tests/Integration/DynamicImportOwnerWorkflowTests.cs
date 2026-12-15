using System.Buffers.Binary;
using System.Security.Cryptography;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.Application.Rehydration;
using UrProtect.Core.ArtifactProtocol;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.SemanticPlanning;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Tests.Integration;

public sealed class DynamicImportOwnerWorkflowTests
{
    private const string FixturePath = "Fixtures/DynamicImports/liburp-glob-dat-indirect.so";
    private const string UnitId = "dynamic-import.owner.glibc.host-context-entry";
    private const string ProducerId = "project-aarch64-glob-dat-import-fixture";
    private const string ConsumerId = "urprotect.rehydrator.v1";
    private static readonly string ProducerBuild = new('a', 64);
    private static readonly string ConsumerBuild = new('b', 64);

    [Fact]
    [Trait("Category", "Protection")]
    public void NonObjectGlobDatImportOwnerRejectsPltGotHeaderOverlap()
    {
        var source = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, FixturePath));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var owner = Assert.Single(file.RelaRelocations, relocation =>
            relocation.Type == ElfConstants.RArm64GlobDat && !relocation.IsPlt);
        var dynamicHeader = Assert.Single(file.ProgramHeaders, header => header.Type == ElfConstants.PtDynamic);
        var terminatorIndex = file.DynamicEntries.Count - 1;
        Assert.True(terminatorIndex >= 0 && file.DynamicEntries[terminatorIndex].IsTerminator);
        var tagFileOffset = checked((int)(dynamicHeader.Offset
            + ((ulong)terminatorIndex * ElfConstants.DynamicEntrySize64)));
        Assert.Equal(ElfConstants.DtNull,
            BinaryPrimitives.ReadUInt64LittleEndian(source.AsSpan(tagFileOffset)));

        var pltGot = owner.Offset - 2 * sizeof(ulong);
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(pltGot),
            3 * sizeof(ulong),
            out _));
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(tagFileOffset), ElfConstants.DtPltGot);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(tagFileOffset + sizeof(ulong)), pltGot);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(tagFileOffset + ElfConstants.DynamicEntrySize64),
            ElfConstants.DtNull);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(tagFileOffset + ElfConstants.DynamicEntrySize64 + sizeof(ulong)),
            0);
        var dynamicHeaderIndex = Array.FindIndex(file.ProgramHeaders.ToArray(), header => header == dynamicHeader);
        Assert.True(dynamicHeaderIndex >= 0);
        var headerOffset = checked((int)(file.Header.ProgramHeaderOffset
            + ((ulong)dynamicHeaderIndex * file.Header.ProgramHeaderEntrySize)));
        var expandedSize = checked((ulong)(file.DynamicEntries.Count + 1) * ElfConstants.DynamicEntrySize64);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(headerOffset + ElfProgramHeaderOffsets.FileSize),
            expandedSize);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(headerOffset + ElfProgramHeaderOffsets.MemorySize),
            expandedSize);

        var mutated = ElfParser.Parse(source);
        Assert.True(mutated.IsSuccess, string.Join(Environment.NewLine, mutated.Diagnostics));
        var mutatedFile = mutated.File!;
        var mutatedOwner = Assert.Single(mutatedFile.RelaRelocations, relocation =>
            relocation.Type == ElfConstants.RArm64GlobDat && !relocation.IsPlt);
        Assert.Equal(pltGot, Assert.Single(mutatedFile.DynamicEntries, entry => entry.Tag == ElfConstants.DtPltGot).Value);
        Assert.False(TlsStructuralAdapter.HasExclusiveRelocationWriteRange(
            mutatedFile,
            mutatedOwner,
            sizeof(ulong)));
        Assert.False(Aarch64IndirectCallProofAnalyzer.TryResolveImportOwner(
            mutatedFile,
            mutatedOwner,
            mutatedOwner.Offset,
            mutatedOwner.Offset & ~0xFFFUL,
            0x1000,
            0x1008,
            out _,
            out _));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void NonObjectGlobDatSourceRevalidationRejectsPltGotHeaderOverlap()
    {
        var scenario = CreateScenario();
        var image = ProtectedImageCodec.Decode(
            scenario.Artifact,
            scenario.SourceSha256,
            scenario.RequestSha256);
        Assert.True(image.IsSuccess, string.Join(Environment.NewLine, image.Diagnostics));
        var operation = Assert.Single(image.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var snapshot = SemanticPlanSnapshotCodec.Decode(operation.CanonicalBytes);
        Assert.True(snapshot.IsSuccess, string.Join(Environment.NewLine, snapshot.Diagnostics));

        var parsed = ElfParser.Parse(scenario.Source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var source = parsed.File!;
        var owner = Assert.Single(source.RelaRelocations, relocation =>
            relocation.Type == ElfConstants.RArm64GlobDat && !relocation.IsPlt);
        var pltGot = owner.Offset - (2 * sizeof(ulong));
        Assert.True(source.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(pltGot),
            3 * sizeof(ulong),
            out _));
        var mutated = WithPltGotAddress(source, pltGot);
        var diagnostics = new DiagnosticBag();

        Assert.False(SemanticDynamicImportCallContract.ValidateSourceElf(
            mutated,
            snapshot.Snapshot!,
            diagnostics));
        Assert.Contains(diagnostics.ToArray(), diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticDynamicImportOwnerMismatch
            && diagnostic.Message.Contains("PLTGOT", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void ValidatedObjectImportDoesNotMaskAnotherUnresolvedGotImportAtControlFlowEdge()
    {
        var validatedObjectSlot = 0x1000UL;
        var unresolvedFunctionSlot = 0x2000UL;
        var validatedSlots = new HashSet<ulong> { validatedObjectSlot };

        Assert.True(SemanticDynamicImportCallContract.AllPendingGotOwnersAreValidatedObjectImports(
            new[] { validatedObjectSlot },
            validatedSlots));
        Assert.False(SemanticDynamicImportCallContract.AllPendingGotOwnersAreValidatedObjectImports(
            new[] { validatedObjectSlot, unresolvedFunctionSlot },
            validatedSlots));
        Assert.False(SemanticDynamicImportCallContract.AllPendingGotOwnersAreValidatedObjectImports(
            new[] { unresolvedFunctionSlot },
            validatedSlots));
        Assert.False(SemanticDynamicImportCallContract.AllPendingGotOwnersAreValidatedObjectImports(
            Array.Empty<ulong>(),
            validatedSlots));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void ProjectBuiltGlobDatCallFlowsThroughSnapshotProtectedImageAndRehydration()
    {
        var scenario = CreateScenario();
        var decodedImage = ProtectedImageCodec.Decode(
            scenario.Artifact,
            scenario.SourceSha256,
            scenario.RequestSha256);
        Assert.True(decodedImage.IsSuccess, string.Join(Environment.NewLine, decodedImage.Diagnostics));
        Assert.Single(decodedImage.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());

        var snapshotOperation = Assert.Single(
            decodedImage.Image.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decodedSnapshot = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes);
        Assert.True(decodedSnapshot.IsSuccess, string.Join(Environment.NewLine, decodedSnapshot.Diagnostics));
        var owner = Assert.Single(decodedSnapshot.Snapshot!.Extensions.OfType<SemanticDynamicImportCallExtension>());
        Assert.Equal("getpid", owner.SymbolName);
        Assert.Equal((byte)0, owner.SymbolType);
        Assert.Equal((byte)1, owner.SymbolBinding);
        Assert.Equal((ushort)0, owner.SymbolSectionIndex);
        Assert.Null(owner.SymbolVersionIndexRaw);
        Assert.Equal(owner.RelocationOffset, owner.GotRange.VirtualAddress.Value);
        Assert.Equal(ElfConstants.RArm64GlobDat, (uint)(owner.RelocationInfo & uint.MaxValue));
        Assert.False(owner.RelocationIsPlt);
        Assert.Equal(owner.PageProducerAddress, owner.ProducerAddresses[0]);
        Assert.Equal(owner.LoadProducerAddress, owner.ProducerAddresses[^1]);
        Assert.Equal(3, owner.ProducerAddresses.Count);
        Assert.True(owner.ProducerAddresses[1].Value > owner.PageProducerAddress.Value);
        Assert.True(owner.ProducerAddresses[1].Value < owner.LoadProducerAddress.Value);
        Assert.Equal((byte)9, owner.TargetRegister.Index);
        var sourceElf = ElfParser.Parse(scenario.Source);
        Assert.True(sourceElf.IsSuccess, string.Join(Environment.NewLine, sourceElf.Diagnostics));
        var function = Assert.Single(sourceElf.File!.FunctionSymbols, symbol =>
            symbol.IsDynamic && string.Equals(symbol.Name, HostContextContract.EntrySymbol, StringComparison.Ordinal));
        Assert.Equal(new VirtualAddress(checked(function.Value + 24)), owner.CallAddress);
        var importedSymbol = sourceElf.File.DynamicSymbols[checked((int)owner.SymbolIndex)];
        Assert.Equal(owner.SymbolNameOffset, importedSymbol.Name);
        Assert.Equal(owner.SymbolInfo, importedSymbol.Info);
        Assert.Equal(owner.SymbolOther, importedSymbol.Other);
        Assert.Equal(owner.SymbolSectionIndex, importedSymbol.SectionIndex);
        Assert.Equal(owner.SymbolValue, importedSymbol.Value);
        Assert.Equal(owner.SymbolSize, importedSymbol.Size);
        var sourceRelocation = Assert.Single(sourceElf.File.RelaRelocations, relocation =>
            relocation.Offset == owner.RelocationOffset);
        Assert.Equal(owner.RelocationTableAddress.Value, sourceRelocation.SourceAddress);
        Assert.Equal(owner.RelocationInfo, sourceRelocation.Info);
        Assert.Equal(owner.RelocationAddend, sourceRelocation.Addend);
        Assert.False(sourceRelocation.IsPlt);
        Assert.True(sourceElf.File.LoadMap.TryVirtualAddressToFileOffset(
            owner.GotRange.VirtualAddress,
            owner.GotRange.Size,
            out var sourceGotFileOffset));
        Assert.Equal(owner.GotRange.FileOffset, sourceGotFileOffset);
        Assert.Single(decodedSnapshot.Snapshot.AddressMap.RelocationSites, entry =>
            entry.Identity == owner.RelocationSiteIdentity
            && entry.SourceRange == owner.GotRange);

        var rehydrated = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            scenario.Artifact,
            scenario.RehydrationOptions);
        Assert.True(rehydrated.IsSuccess, string.Join(Environment.NewLine, rehydrated.Diagnostics));
        Assert.NotNull(rehydrated.NativeImage);
        Assert.Equal(RehydrationRecord.PassedStatus, rehydrated.Record.Status);
        Assert.True(ElfParser.Parse(rehydrated.NativeImage!.Bytes).IsSuccess);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void StaticOwnershipCompletenessRejectsIncompleteAnalysisAndUsesOwnerEvidenceWithoutUnwindEvidence()
    {
        var scenario = CreateScenario();
        var decodedImage = ProtectedImageCodec.Decode(
            scenario.Artifact,
            scenario.SourceSha256,
            scenario.RequestSha256);
        Assert.True(decodedImage.IsSuccess, string.Join(Environment.NewLine, decodedImage.Diagnostics));
        var snapshotOperation = Assert.Single(decodedImage.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decodedSnapshot = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes);
        Assert.True(decodedSnapshot.IsSuccess, string.Join(Environment.NewLine, decodedSnapshot.Diagnostics));
        var snapshot = decodedSnapshot.Snapshot!;
        Assert.Empty(snapshot.Extensions.OfType<SemanticStaticFunctionPointerCallExtension>());

        var parsedSource = ElfParser.Parse(scenario.Source);
        Assert.True(parsedSource.IsSuccess, string.Join(Environment.NewLine, parsedSource.Diagnostics));
        var source = parsedSource.File!;
        var function = Assert.Single(source.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == HostContextContract.EntrySymbol);
        Assert.True(source.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(function.Value),
            function.Size,
            out var functionFileOffset));
        var functionRange = new SemanticSourceRange(
            functionFileOffset,
            new VirtualAddress(function.Value),
            function.Size);
        var sourceAnalysis = new Aarch64FunctionAnalyzer().Analyze(source, function);
        Assert.False(sourceAnalysis.IsComplete);

        var incompleteDiagnostics = new DiagnosticBag();
        var withoutEvidence = SemanticStaticFunctionPointerCallContract.ValidateSourceCallOwnershipCompleteness(
            source,
            snapshot,
            new[] { functionRange },
            sourceAnalysis.Instructions,
            incompleteDiagnostics,
            unwindFdeOwnerEvidenceProvider: null,
            indirectCallFunctionOwnerEvidenceProvider: null,
            nonReturningCallEvidenceProvider: null);

        Assert.False(withoutEvidence);
        Assert.Contains(incompleteDiagnostics.ToArray(), diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains("source CFG analysis is incomplete", StringComparison.Ordinal));

        var ownerEvidenceProvider = FixtureClosedEntryInventoryEvidenceProvider.CreateFactory()(source);
        var completeDiagnostics = new DiagnosticBag();
        var withEvidenceButNoUnwindProvider = SemanticStaticFunctionPointerCallContract.ValidateSourceCallOwnershipCompleteness(
            source,
            snapshot,
            new[] { functionRange },
            sourceAnalysis.Instructions,
            completeDiagnostics,
            unwindFdeOwnerEvidenceProvider: null,
            indirectCallFunctionOwnerEvidenceProvider: ownerEvidenceProvider,
            nonReturningCallEvidenceProvider: null);

        Assert.True(withEvidenceButNoUnwindProvider, string.Join(Environment.NewLine, completeDiagnostics.ToArray()));
        Assert.Empty(completeDiagnostics.ToArray());
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void ProductionDefaultRehydrationRevalidatesDynamicImportOwnerWithClosedEntryInventory()
    {
        var scenario = CreateScenario();
        var decoded = ProtectedImageCodec.Decode(
            scenario.Artifact,
            scenario.SourceSha256,
            scenario.RequestSha256);
        Assert.True(decoded.IsSuccess, string.Join(Environment.NewLine, decoded.Diagnostics));
        var snapshotOperation = Assert.Single(decoded.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var snapshot = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes);
        Assert.True(snapshot.IsSuccess, string.Join(Environment.NewLine, snapshot.Diagnostics));
        var dynamicOwner = Assert.Single(snapshot.Snapshot!.Extensions.OfType<SemanticDynamicImportCallExtension>());
        Assert.Contains(snapshot.Snapshot.Extensions, extension => extension is SemanticIndirectTargetExtension target
            && target.SourceInstruction == dynamicOwner.CallIdentity);
        var withoutDynamicOwner = SemanticPlanSnapshotCodec.Create(new SemanticRewritePlan(
            snapshot.Snapshot.AddressMap,
            snapshot.Snapshot.Plan.Instructions,
            snapshot.Snapshot.Plan.Fixups,
            snapshot.Snapshot.Extensions.Where(extension => extension switch
            {
                SemanticDynamicImportCallExtension => false,
                SemanticIndirectTargetExtension target => target.SourceInstruction != dynamicOwner.CallIdentity,
                SemanticRelocationBindingExtension binding => binding.RelocationSite != dynamicOwner.RelocationSiteIdentity,
                _ => true,
            }),
            snapshot.Snapshot.Plan.Diagnostics));
        Assert.True(withoutDynamicOwner.IsSuccess, string.Join(Environment.NewLine, withoutDynamicOwner.Diagnostics));
        var operations = decoded.Image.Operations.Select(operation => operation is ProtectedImageSemanticPlanSnapshot
            ? new ProtectedImageSemanticPlanSnapshot(withoutDynamicOwner.Snapshot!)
            : operation).ToArray();
        var tamperedArtifact = ProtectedImageCodec.Encode(decoded.Image with { Operations = operations });
        Assert.True(tamperedArtifact.IsSuccess, string.Join(Environment.NewLine, tamperedArtifact.Diagnostics));
        var options = scenario.RehydrationOptions with
        {
            IndirectCallOwnerEvidenceProviderFactory = null,
        };

        var retainedOwnerResult = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            scenario.Artifact,
            options);
        Assert.True(retainedOwnerResult.IsSuccess, string.Join(Environment.NewLine, retainedOwnerResult.Diagnostics));
        Assert.NotNull(retainedOwnerResult.NativeImage);
        Assert.Equal(RehydrationRecord.PassedStatus, retainedOwnerResult.Record.Status);

        var result = GenericRehydrationEngine.Rehydrate(scenario.Source, tamperedArtifact.ArtifactBytes!, options);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanMalformed
            && diagnostic.Message.Contains(
                "no recognized source-revalidated owner contract",
                StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void VersionedObjectGlobDatDataReferenceRetainsItsExactSourceOwner()
    {
        var source = CreateVersionedObjectImportSource();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var import = Assert.Single(parsed.File!.RelaRelocations, relocation =>
            relocation.Type == ElfConstants.RArm64GlobDat);
        var symbol = parsed.File.DynamicSymbols[checked((int)import.SymbolIndex)];
        Assert.Equal(ElfConstants.SttObject, (byte)(symbol.Info & 0x0F));
        Assert.Equal("stderr", Assert.IsType<string>(ElfParserUtilities.TryReadString(
            parsed.File.DynamicMetadata.StringTable,
            symbol.Name,
            out var symbolName) ? symbolName : null));
        Assert.Equal((ushort)2, parsed.File.SymbolVersions.VersionIndices[checked((int)import.SymbolIndex)].RawValue);
        Assert.True(SemanticDynamicImportCallContract.TryProjectVersionFacts(
            parsed.File,
            import.SymbolIndex,
            out var rawVersion,
            out var versionRequirement,
            out var versionFailure), versionFailure);
        Assert.Equal((ushort)2, rawVersion);
        Assert.NotNull(versionRequirement);
        Assert.Equal("libc.so.6", versionRequirement!.FileName);
        Assert.Equal("GLIBC_2.17", versionRequirement.Name);

        var scenario = CreateScenario(source);
        var image = ProtectedImageCodec.Decode(
            scenario.Artifact,
            scenario.SourceSha256,
            scenario.RequestSha256);
        Assert.True(image.IsSuccess, string.Join(Environment.NewLine, image.Diagnostics));
        var snapshotOperation = Assert.Single(image.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decoded = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes);
        Assert.True(decoded.IsSuccess, string.Join(Environment.NewLine, decoded.Diagnostics));
        var owner = Assert.Single(decoded.Snapshot!.Extensions.OfType<SemanticRelocationBindingExtension>(), extension =>
            extension.Binding.RelocationType == ElfConstants.RArm64GlobDat);
        Assert.Equal("stderr", owner.Binding.SymbolName);
        Assert.Equal(SemanticTargetResolution.RuntimeResolved, owner.Binding.Target.Resolution);
        var runtimeBinding = Assert.IsType<string>(owner.Binding.Target.RuntimeBinding);
        Assert.StartsWith($"aarch64:elf-data-import:glob-dat@0x{import.Offset:X}:facts-sha256=", runtimeBinding);
        Assert.Matches("^[a-f0-9]{64}$", runtimeBinding[(runtimeBinding.LastIndexOf('=') + 1)..]);
        Assert.True(decoded.Snapshot.AddressMap.TryGet(owner.RelocationSite, out var site));
        Assert.Equal(import.Offset, site.SourceRange.VirtualAddress.Value);
        Assert.Equal(site.SourceRange, site.OutputRange);

        var rehydrated = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            scenario.Artifact,
            scenario.RehydrationOptions);
        Assert.True(rehydrated.IsSuccess, string.Join(Environment.NewLine, rehydrated.Diagnostics));
        Assert.NotNull(rehydrated.NativeImage);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void SourcePresentGlobDatOwnerInventoryRejectsUnaccountedClaim()
    {
        var source = CreateVersionedObjectImportSource();
        var scenario = CreateScenario(source);
        var image = ProtectedImageCodec.Decode(
            scenario.Artifact,
            scenario.SourceSha256,
            scenario.RequestSha256);
        Assert.True(image.IsSuccess, string.Join(Environment.NewLine, image.Diagnostics));
        var operation = Assert.Single(image.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decoded = SemanticPlanSnapshotCodec.Decode(operation.CanonicalBytes);
        Assert.True(decoded.IsSuccess, string.Join(Environment.NewLine, decoded.Diagnostics));
        var parsedSource = ElfParser.Parse(source);
        Assert.True(parsedSource.IsSuccess, string.Join(Environment.NewLine, parsedSource.Diagnostics));
        Assert.Contains(parsedSource.File!.RelaRelocations, relocation =>
            relocation.Type == ElfConstants.RArm64GlobDat);

        var orphanClaim = new SemanticRelocationBindingExtension(
            SemanticEntityId.RelocationSite("0xDEAD"),
            new RelocationBinding(
                Aarch64RelocationKind.GlobalData,
                SemanticTarget.RuntimeResolved("aarch64:unvalidated-owner@0xDEAD"),
                SymbolIndex: 1,
                RelocationType: ElfConstants.RArm64GlobDat,
                RelocationAddress: new VirtualAddress(0xDEAD)),
            "source-present orphan GLOB_DAT claim");
        var original = decoded.Snapshot!;
        var forgedSnapshot = SemanticPlanSnapshotCodec.Create(new SemanticRewritePlan(
            original.AddressMap,
            original.Plan.Instructions,
            original.Plan.Fixups,
            original.Extensions.Append(orphanClaim),
            original.Plan.Diagnostics));
        Assert.True(forgedSnapshot.IsSuccess, string.Join(Environment.NewLine, forgedSnapshot.Diagnostics));
        var operations = image.Image.Operations
            .Select(candidate => candidate is ProtectedImageSemanticPlanSnapshot
                ? new ProtectedImageSemanticPlanSnapshot(forgedSnapshot.Snapshot!)
                : candidate)
            .ToArray();
        var forgedArtifact = ProtectedImageCodec.Encode(image.Image with { Operations = operations });
        Assert.True(forgedArtifact.IsSuccess, string.Join(Environment.NewLine, forgedArtifact.Diagnostics));

        var rehydrated = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            forgedArtifact.ArtifactBytes!,
            scenario.RehydrationOptions);

        Assert.False(rehydrated.IsSuccess);
        Assert.Null(rehydrated.NativeImage);
        Assert.Contains(rehydrated.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanMalformed
            && diagnostic.Message.Contains(
                "GLOB_DAT claim not accounted for by an explicitly validated GLOB_DAT owner contract",
                StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void VersionedObjectGlobDatOwnerRejectsARefreshedButForgedVersionBinding()
    {
        var source = CreateVersionedObjectImportSource();
        var scenario = CreateScenario(source);
        var image = ProtectedImageCodec.Decode(
            scenario.Artifact,
            scenario.SourceSha256,
            scenario.RequestSha256);
        Assert.True(image.IsSuccess, string.Join(Environment.NewLine, image.Diagnostics));
        var operation = Assert.Single(image.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decoded = SemanticPlanSnapshotCodec.Decode(operation.CanonicalBytes);
        Assert.True(decoded.IsSuccess, string.Join(Environment.NewLine, decoded.Diagnostics));
        var originalOwner = Assert.Single(decoded.Snapshot!.Extensions.OfType<SemanticRelocationBindingExtension>(), extension =>
            extension.Binding.Target.RuntimeBinding?.StartsWith("aarch64:elf-data-import:glob-dat", StringComparison.Ordinal) == true);
        var forgedTarget = SemanticTarget.RuntimeResolved(
            $"aarch64:elf-data-import:glob-dat@0x{originalOwner.Binding.RelocationAddress!.Value.Value:X}:facts-sha256={new string('0', 64)}");
        var extensions = decoded.Snapshot.Extensions
            .Select(extension => ReferenceEquals(extension, originalOwner)
                ? new SemanticRelocationBindingExtension(
                    originalOwner.RelocationSite,
                    originalOwner.Binding with { Target = forgedTarget },
                    originalOwner.Diagnostic)
                : extension)
            .ToArray();
        var forgedSnapshot = SemanticPlanSnapshotCodec.Create(new SemanticRewritePlan(
            decoded.Snapshot.AddressMap,
            decoded.Snapshot.Plan.Instructions,
            decoded.Snapshot.Plan.Fixups,
            extensions,
            decoded.Snapshot.Plan.Diagnostics));
        Assert.True(forgedSnapshot.IsSuccess, string.Join(Environment.NewLine, forgedSnapshot.Diagnostics));
        var operations = image.Image.Operations
            .Select(candidate => candidate is ProtectedImageSemanticPlanSnapshot
                ? new ProtectedImageSemanticPlanSnapshot(forgedSnapshot.Snapshot!)
                : candidate)
            .ToArray();
        var forgedArtifact = ProtectedImageCodec.Encode(image.Image with { Operations = operations });
        Assert.True(forgedArtifact.IsSuccess, string.Join(Environment.NewLine, forgedArtifact.Diagnostics));

        var rehydrated = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            forgedArtifact.ArtifactBytes!,
            scenario.RehydrationOptions);

        Assert.False(rehydrated.IsSuccess);
        Assert.Null(rehydrated.NativeImage);
        Assert.Contains(rehydrated.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanMalformed
            && diagnostic.Message.Contains("GLOB_DAT object-import binding", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("ordinary", true)]
    [InlineData("unrelated-definition", true)]
    [InlineData("definition", false)]
    [InlineData("hidden-definition", false)]
    [InlineData("duplicate", false)]
    [InlineData("alias", false)]
    [InlineData("hidden-only", false)]
    [InlineData("hash", false)]
    [Trait("Category", "Protection")]
    public void ObjectImportVersionRequiresUniqueIndexAndHash(string mutation, bool accepted)
    {
        var source = CreateVersionedObjectImportSource(mutation: mutation);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var relocation = Assert.Single(file.RelaRelocations, candidate =>
            candidate.Type == ElfConstants.RArm64GlobDat);
        var symbol = file.DynamicSymbols[checked((int)relocation.SymbolIndex)];
        Assert.True(ElfParserUtilities.TryReadString(file.DynamicMetadata.StringTable, symbol.Name, out var symbolName));
        Assert.Equal("stderr", symbolName);
        Assert.Equal("GLIBC_2.17", Assert.Single(file.SymbolVersions.NeededVersions).Auxiliaries[0].Name);

        var projected = SemanticDynamicImportCallContract.TryProjectVersionFacts(
            file,
            relocation.SymbolIndex,
            out var rawVersion,
            out var requirement,
            out _);
        Assert.Equal(accepted, projected);
        if (accepted)
        {
            Assert.NotNull(rawVersion);
            Assert.NotNull(requirement);
        }

        var selected = Assert.Single(file.FunctionSymbols, candidate =>
            candidate.IsDynamic && string.Equals(candidate.Name, HostContextContract.EntrySymbol, StringComparison.Ordinal));
        var analyzer = FixtureClosedEntryInventoryEvidenceProvider.CreateAnalyzer(file);
        var analysis = analyzer.Analyze(file, selected);
        Assert.True(analysis.IsComplete, string.Join(Environment.NewLine, analysis.Diagnostics));
        var reference = Assert.Single(analysis.AddressReferences, candidate =>
            candidate.RelocationOwner == relocation);
        Assert.Equal(
            accepted,
            SemanticGlobDatObjectImportOwnerContract.TryCreateSourceOwner(
                file,
                reference,
                relocation,
                out _,
                out _));

        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Dynamic, selected.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var planResult = new FunctionProtectionService(
            FixtureClosedEntryInventoryEvidenceProvider.CreateFactory()).Plan(source, request);
        Assert.Equal(accepted, planResult.IsSuccess);
        if (!accepted)
        {
            Assert.Contains(planResult.Diagnostics, diagnostic =>
                diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
        }

        var ordinaryScenario = CreateScenario(CreateVersionedObjectImportSource());
        var ordinaryImage = ProtectedImageCodec.Decode(
            ordinaryScenario.Artifact,
            ordinaryScenario.SourceSha256,
            ordinaryScenario.RequestSha256).Image!;
        var ordinarySnapshot = SemanticPlanSnapshotCodec.Decode(
            Assert.Single(ordinaryImage.Operations.OfType<ProtectedImageSemanticPlanSnapshot>()).CanonicalBytes).Snapshot!;
        var revalidationDiagnostics = new DiagnosticBag();
        Assert.Equal(
            accepted,
            SemanticGlobDatObjectImportOwnerContract.ValidateSourceElf(
                file,
                ordinarySnapshot,
                new UnwindFdeOwnerEvidenceProvider(file),
                revalidationDiagnostics,
                FixtureClosedEntryInventoryEvidenceProvider.CreateFactory()(file)));

        if (mutation is not ("unrelated-definition" or "definition" or "hidden-definition"))
        {
            var producer = new ProtectedImageProducer(new ProtectionWorkflow(
                new FunctionProtectionService(FixtureClosedEntryInventoryEvidenceProvider.CreateFactory()))).Emit(
                source,
                request,
                new ProtectedImageProducerOptions(
                    UnitId,
                    ProtectedImageProfile.HostContextEntry,
                    ProducerId,
                    ProducerBuild,
                    ConsumerId,
                    Sha256(source),
                    ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes)));
            Assert.Equal(accepted, producer.IsSuccess);
            if (!accepted)
            {
                Assert.Contains(producer.Diagnostics, diagnostic =>
                    diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved);
            }

            var mutatedHash = Sha256(source);
            var mutatedArtifact = ProtectedImageCodec.Encode(ordinaryImage with { SourceSha256 = mutatedHash });
            Assert.True(mutatedArtifact.IsSuccess, string.Join(Environment.NewLine, mutatedArtifact.Diagnostics));
            var rehydrated = GenericRehydrationEngine.Rehydrate(
                source,
                mutatedArtifact.ArtifactBytes!,
                ordinaryScenario.RehydrationOptions with
                {
                    ExpectedSourceSha256 = mutatedHash,
                    IndirectCallOwnerEvidenceProviderFactory = FixtureClosedEntryInventoryEvidenceProvider.CreateFactory(),
                });
            Assert.Equal(accepted, rehydrated.IsSuccess);
            if (!accepted)
            {
                Assert.Null(rehydrated.NativeImage);
                Assert.Contains(rehydrated.Diagnostics, diagnostic =>
                    diagnostic.Code == DiagnosticCode.SemanticPlanMalformed);
            }
        }
    }

    [Fact]
    [Trait("Category", "Protection")]
    public void ObjectImportOwnerRejectsSpanningCopyWriterBeforeItsSlot()
    {
        var source = CreateVersionedObjectImportSource();
        var baseline = ElfParser.Parse(source);
        Assert.True(baseline.IsSuccess, string.Join(Environment.NewLine, baseline.Diagnostics));
        var file = baseline.File!;
        var relocation = Assert.Single(file.RelaRelocations, candidate =>
            candidate.Type == ElfConstants.RArm64GlobDat);
        var relaAddress = Assert.Single(file.DynamicEntries, entry => entry.Tag == ElfConstants.DtRela).Value;
        var relaSize = Assert.Single(file.DynamicEntries, entry => entry.Tag == ElfConstants.DtRelaSz).Value;
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(relaAddress),
            relaSize,
            out var relaFileOffset));
        var addedRelaFileOffset = checked((int)(relaFileOffset.Value + relaSize));
        var newRelaSize = relaSize + ElfConstants.RelaEntrySize64;
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(addedRelaFileOffset), relocation.Offset - 4);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(addedRelaFileOffset + sizeof(ulong)),
            ((ulong)relocation.SymbolIndex << 32) | ElfConstants.RArm64Copy);
        BinaryPrimitives.WriteInt64LittleEndian(source.AsSpan(addedRelaFileOffset + (2 * sizeof(ulong))), 0);
        WriteDynamicTagValue(source, file, ElfConstants.DtRelaSz, newRelaSize);

        var relaSection = Assert.Single(file.SectionHeaders.Select((section, index) => (section, index)), row =>
            row.section.Type == ElfConstants.ShtRela && row.section.Address == relaAddress);
        var relaSectionOffset = checked((int)(file.Header.SectionHeaderOffset
            + ((ulong)relaSection.index * file.Header.SectionHeaderEntrySize)));
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(relaSectionOffset + 32), newRelaSize);

        var firstLoad = Assert.Single(file.ProgramHeaders.Select((header, index) => (header, index)), row =>
            row.header.Type == ElfConstants.PtLoad
            && row.header.Offset == 0
            && row.header.VirtualAddress == 0);
        var firstLoadOffset = checked((int)(file.Header.ProgramHeaderOffset
            + ((ulong)firstLoad.index * file.Header.ProgramHeaderEntrySize)));
        var extendedLoadSize = relaAddress + newRelaSize;
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(firstLoadOffset + ElfProgramHeaderOffsets.FileSize),
            extendedLoadSize);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(firstLoadOffset + ElfProgramHeaderOffsets.MemorySize),
            extendedLoadSize);

        var symbolTableAddress = Assert.Single(file.DynamicEntries, entry => entry.Tag == ElfConstants.DtSymTab).Value;
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(symbolTableAddress
                + ((ulong)relocation.SymbolIndex * ElfConstants.SymbolEntrySize64)),
            ElfConstants.SymbolEntrySize64,
            out var symbolFileOffset));
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)symbolFileOffset.Value + 16)),
            16);

        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var mutatedFile = parsed.File!;
        var selected = Assert.Single(mutatedFile.FunctionSymbols, function =>
            function.IsDynamic && function.Name == HostContextContract.EntrySymbol);
        var analysis = FixtureClosedEntryInventoryEvidenceProvider.CreateAnalyzer(mutatedFile)
            .Analyze(mutatedFile, selected);
        Assert.True(analysis.IsComplete, string.Join(Environment.NewLine, analysis.Diagnostics));
        var owner = Assert.Single(mutatedFile.RelaRelocations, candidate =>
            candidate.Type == ElfConstants.RArm64GlobDat);
        var reference = Assert.Single(analysis.AddressReferences, candidate => candidate.RelocationOwner == owner);

        Assert.False(SemanticGlobDatObjectImportOwnerContract.TryCreateSourceOwner(
            mutatedFile,
            reference,
            owner,
            out _,
            out _));
    }

    [Theory]
    [InlineData("ordinary", true)]
    [InlineData("unrelated-definition", true)]
    [InlineData("definition", false)]
    [InlineData("hidden-definition", false)]
    [InlineData("duplicate", false)]
    [InlineData("alias", false)]
    [InlineData("hidden-only", false)]
    [InlineData("hash", false)]
    [Trait("Category", "Rehydration")]
    public void DynamicImportCallSourceRevalidationRequiresUniqueVersionIndexAndHash(string mutation, bool accepted)
    {
        var baseScenario = CreateScenario();
        var baseImage = ProtectedImageCodec.Decode(
            baseScenario.Artifact,
            baseScenario.SourceSha256,
            baseScenario.RequestSha256).Image!;
        var baseSnapshot = SemanticPlanSnapshotCodec.Decode(
            Assert.Single(baseImage.Operations.OfType<ProtectedImageSemanticPlanSnapshot>()).CanonicalBytes).Snapshot!;
        var baseOwner = Assert.Single(baseSnapshot.Extensions.OfType<SemanticDynamicImportCallExtension>());

        var versionedOrdinarySource = CreateVersionedCallImportSource();
        var ordinaryParsed = ElfParser.Parse(versionedOrdinarySource);
        Assert.True(ordinaryParsed.IsSuccess, string.Join(Environment.NewLine, ordinaryParsed.Diagnostics));
        Assert.True(SemanticDynamicImportCallContract.TryProjectVersionFacts(
            ordinaryParsed.File!,
            baseOwner.SymbolIndex,
            out var rawVersion,
            out var requirement,
            out var versionFailure), versionFailure);
        Assert.NotNull(rawVersion);
        Assert.NotNull(requirement);

        var versionedTableAddress = new VirtualAddress(0x380);
        var versionedOwner = CopyOwner(
            baseOwner,
            relocationTableAddress: versionedTableAddress,
            symbolVersionIndexRaw: rawVersion,
            versionRequirement: requirement);
        var extensions = baseSnapshot.Extensions
            .Select(extension => extension switch
            {
                _ when ReferenceEquals(extension, baseOwner) => versionedOwner,
                SemanticRelocationBindingExtension reloc when reloc.RelocationSite == baseOwner.RelocationSiteIdentity =>
                    new SemanticRelocationBindingExtension(
                        reloc.RelocationSite,
                        reloc.Binding with { RelocationTableAddress = versionedTableAddress },
                        reloc.Diagnostic),
                _ => extension,
            })
            .ToArray();
        var versionedSnapshotResult = SemanticPlanSnapshotCodec.Create(new SemanticRewritePlan(
            baseSnapshot.AddressMap,
            baseSnapshot.Plan.Instructions,
            baseSnapshot.Plan.Fixups,
            extensions,
            baseSnapshot.Plan.Diagnostics));
        Assert.True(versionedSnapshotResult.IsSuccess, string.Join(Environment.NewLine, versionedSnapshotResult.Diagnostics));

        var mutatedSource = CreateVersionedCallImportSource(mutation);
        var mutatedParsed = ElfParser.Parse(mutatedSource);
        Assert.True(mutatedParsed.IsSuccess, string.Join(Environment.NewLine, mutatedParsed.Diagnostics));
        Assert.Equal(
            accepted,
            SemanticDynamicImportCallContract.TryProjectVersionFacts(
                mutatedParsed.File!,
                baseOwner.SymbolIndex,
                out _,
                out _,
                out _));
        var diagnostics = new DiagnosticBag();
        var valid = SemanticDynamicImportCallContract.ValidateSourceElf(
            mutatedParsed.File!,
            versionedSnapshotResult.Snapshot!,
            diagnostics);
        Assert.Equal(accepted, valid);
        if (!accepted)
        {
            Assert.Contains(diagnostics, diagnostic =>
                diagnostic.Code == DiagnosticCode.SemanticDynamicImportOwnerMismatch);
        }
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void DynamicImportCallVersionValidationRejectsCorruptedRequirementElfHash()
    {
        var baseScenario = CreateScenario();
        var baseImage = ProtectedImageCodec.Decode(
            baseScenario.Artifact,
            baseScenario.SourceSha256,
            baseScenario.RequestSha256).Image!;
        var baseSnapshot = SemanticPlanSnapshotCodec.Decode(
            Assert.Single(baseImage.Operations.OfType<ProtectedImageSemanticPlanSnapshot>()).CanonicalBytes).Snapshot!;
        var baseOwner = Assert.Single(baseSnapshot.Extensions.OfType<SemanticDynamicImportCallExtension>());

        var versionedOrdinarySource = CreateVersionedCallImportSource();
        var ordinaryParsed = ElfParser.Parse(versionedOrdinarySource);
        Assert.True(ordinaryParsed.IsSuccess, string.Join(Environment.NewLine, ordinaryParsed.Diagnostics));
        Assert.True(SemanticDynamicImportCallContract.TryProjectVersionFacts(
            ordinaryParsed.File!,
            baseOwner.SymbolIndex,
            out var rawVersion,
            out var requirement,
            out var versionFailure), versionFailure);
        Assert.NotNull(rawVersion);
        Assert.NotNull(requirement);

        var versionedTableAddress = new VirtualAddress(0x380);
        var validOwner = CopyOwner(
            baseOwner,
            relocationTableAddress: versionedTableAddress,
            symbolVersionIndexRaw: rawVersion,
            versionRequirement: requirement);
        var validExtensions = baseSnapshot.Extensions
            .Select(extension => extension switch
            {
                _ when ReferenceEquals(extension, baseOwner) => validOwner,
                SemanticRelocationBindingExtension reloc when reloc.RelocationSite == baseOwner.RelocationSiteIdentity =>
                    new SemanticRelocationBindingExtension(
                        reloc.RelocationSite,
                        reloc.Binding with { RelocationTableAddress = versionedTableAddress },
                        reloc.Diagnostic),
                _ => extension,
            })
            .ToArray();
        var validSnapshotResult = SemanticPlanSnapshotCodec.Create(new SemanticRewritePlan(
            baseSnapshot.AddressMap,
            baseSnapshot.Plan.Instructions,
            baseSnapshot.Plan.Fixups,
            validExtensions,
            baseSnapshot.Plan.Diagnostics));
        Assert.True(validSnapshotResult.IsSuccess, string.Join(Environment.NewLine, validSnapshotResult.Diagnostics));

        var badRequirement = requirement! with { Hash = requirement.Hash ^ 1u };
        var forgedOwner = CopyOwner(
            baseOwner,
            relocationTableAddress: versionedTableAddress,
            symbolVersionIndexRaw: rawVersion,
            versionRequirement: badRequirement);
        var fieldDiagnostics = new DiagnosticBag();
        SemanticDynamicImportCallContract.ValidateExtensionFields(forgedOwner, fieldDiagnostics);
        Assert.True(fieldDiagnostics.HasErrors);
        Assert.Contains(fieldDiagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticDynamicImportOwnerMismatch);

        var forgedCreate = SemanticPlanSnapshotCodec.Create(new SemanticRewritePlan(
            baseSnapshot.AddressMap,
            baseSnapshot.Plan.Instructions,
            baseSnapshot.Plan.Fixups,
            validExtensions.Select(extension => ReferenceEquals(extension, validOwner) ? forgedOwner : extension),
            baseSnapshot.Plan.Diagnostics));
        Assert.False(forgedCreate.IsSuccess);
        Assert.Contains(forgedCreate.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticDynamicImportOwnerMismatch);

        var hashBytes = new byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32LittleEndian(hashBytes, requirement.Hash);
        var originalBytes = validSnapshotResult.Snapshot!.CanonicalBytes;
        var hashOffset = FindUniquePattern(originalBytes, hashBytes);
        var tamperedBytes = originalBytes.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(tamperedBytes.AsSpan(hashOffset), requirement.Hash ^ 1u);
        RefreshSnapshotDigest(tamperedBytes);
        var decoded = SemanticPlanSnapshotCodec.Decode(tamperedBytes);
        Assert.False(decoded.IsSuccess);
        Assert.Contains(decoded.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticDynamicImportOwnerMismatch);

        foreach (var hiddenExtension in new[]
                 {
                     CopyOwner(
                         baseOwner,
                         relocationTableAddress: versionedTableAddress,
                         symbolVersionIndexRaw: (ushort)(rawVersion.Value | SymbolVersionIndex.HiddenMask),
                         versionRequirement: requirement),
                     CopyOwner(
                         baseOwner,
                         relocationTableAddress: versionedTableAddress,
                         symbolVersionIndexRaw: rawVersion,
                         versionRequirement: requirement with { Other = (ushort)(requirement.Other | SymbolVersionIndex.HiddenMask) }),
                 })
        {
            var hiddenDiagnostics = new DiagnosticBag();
            SemanticDynamicImportCallContract.ValidateExtensionFields(hiddenExtension, hiddenDiagnostics);
            Assert.True(hiddenDiagnostics.HasErrors);
            Assert.Contains(hiddenDiagnostics, diagnostic =>
                diagnostic.Code == DiagnosticCode.SemanticDynamicImportOwnerMismatch);
        }
    }

    [Fact]
    [Trait("Category", "Protection")]
    public void VersionedObjectGlobDatWithoutMatchingVerneedOwnerFailsClosed()
    {
        var source = CreateVersionedObjectImportSource(invalidVersionOwner: true);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var function = Assert.Single(parsed.File!.FunctionSymbols, symbol =>
            symbol.IsDynamic && string.Equals(symbol.Name, HostContextContract.EntrySymbol, StringComparison.Ordinal));
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Dynamic, function.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);

        var emitted = new ProtectedImageProducer(new ProtectionWorkflow(
            new FunctionProtectionService(FixtureClosedEntryInventoryEvidenceProvider.CreateFactory()))).Emit(
            source,
            request,
            new ProtectedImageProducerOptions(
                UnitId,
                ProtectedImageProfile.HostContextEntry,
                ProducerId,
                ProducerBuild,
                ConsumerId,
                sourceHash,
                requestHash));

        Assert.False(emitted.IsSuccess);
        Assert.Contains(emitted.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains("DT_VERNEED", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Protection")]
    public void SameNameDefinedDynamicExportInvalidatesClosedEntryInventoryBeforeImportOwnerProof()
    {
        var source = RebindUndefinedImportNameToEntryExport(
            File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, FixturePath)));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var function = Assert.Single(parsed.File!.FunctionSymbols, symbol =>
            symbol.IsDynamic && string.Equals(symbol.Name, HostContextContract.EntrySymbol, StringComparison.Ordinal));
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Dynamic, function.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);

        var emitted = new ProtectedImageProducer(new ProtectionWorkflow(
            new FunctionProtectionService(FixtureClosedEntryInventoryEvidenceProvider.CreateFactory()))).Emit(
            source,
            request,
            new ProtectedImageProducerOptions(
                UnitId,
                ProtectedImageProfile.HostContextEntry,
                ProducerId,
                ProducerBuild,
                ConsumerId,
                Sha256(source),
                requestHash));

        Assert.False(emitted.IsSuccess);
        Assert.Contains(emitted.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains("closed-entry inventory", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void SourceRevalidationRejectsSameNameDefinedDynamicExport()
    {
        var scenario = CreateScenario();
        var image = ProtectedImageCodec.Decode(
            scenario.Artifact,
            scenario.SourceSha256,
            scenario.RequestSha256);
        Assert.True(image.IsSuccess, string.Join(Environment.NewLine, image.Diagnostics));
        var operation = Assert.Single(image.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decoded = SemanticPlanSnapshotCodec.Decode(operation.CanonicalBytes);
        Assert.True(decoded.IsSuccess, string.Join(Environment.NewLine, decoded.Diagnostics));

        var changedSource = RebindUndefinedImportNameToEntryExport(scenario.Source);
        var parsed = ElfParser.Parse(changedSource);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var diagnostics = new DiagnosticBag();
        var valid = SemanticDynamicImportCallContract.ValidateSourceElf(
            parsed.File!,
            decoded.Snapshot!,
            diagnostics);

        Assert.False(valid);
        Assert.Contains(diagnostics, diagnostic =>
            diagnostic.Message.Contains("same-name", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("call")]
    [InlineData("got")]
    [InlineData("rela")]
    [InlineData("dynsym")]
    [InlineData("address-map")]
    [InlineData("omitted-clobber")]
    [InlineData("remove-owner-edges")]
    [InlineData("remove-owner-forged-runtime-binding")]
    [InlineData("intervening-edge-forged-runtime-binding")]
    [InlineData("producer-after-call")]
    [InlineData("adrp-target")]
    [Trait("Category", "Rehydration")]
    public void RefreshedChecksumsDoNotLetTamperedImportOwnerPublishNativeImage(string edge)
    {
        var scenario = edge == "intervening-edge-forged-runtime-binding"
            ? CreateScenarioWithInterveningControlFlowEdge()
            : CreateScenario();
        if (edge == "intervening-edge-forged-runtime-binding")
        {
            // Keep the interval-specific negative meaningful: the intact claim
            // must fail because the source provenance interval crosses the edge.
            // The forged variant below is rejected earlier by exhaustive BLR
            // dispatch because it no longer carries a recognized owner.
            var intervalResult = GenericRehydrationEngine.Rehydrate(
                scenario.Source,
                scenario.Artifact,
                scenario.RehydrationOptions);
            Assert.False(intervalResult.IsSuccess);
            Assert.Null(intervalResult.NativeImage);
            Assert.Contains(intervalResult.Diagnostics, diagnostic =>
                diagnostic.Code == DiagnosticCode.SemanticDynamicImportOwnerMismatch
                && diagnostic.Message.Contains(
                    "not contained in one canonical source basic block",
                    StringComparison.Ordinal));
        }
        var tamperedArtifact = edge is "producer-after-call" or "adrp-target"
            ? RefreshChecksumsAfterRawSnapshotTamper(scenario, edge)
            : RefreshChecksumsAfterTamper(scenario, edge);
        var result = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            tamperedArtifact,
            scenario.RehydrationOptions);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        if (edge is "call"
            or "remove-owner-edges"
            or "remove-owner-forged-runtime-binding"
            or "intervening-edge-forged-runtime-binding")
        {
            Assert.Contains(result.Diagnostics, diagnostic =>
                diagnostic.Code == DiagnosticCode.SemanticPlanMalformed
                && diagnostic.Message.Contains(
                    "no recognized source-revalidated owner contract",
                    StringComparison.Ordinal));
        }
        else
        {
            // These mutations preserve a recognized owner carrier and continue
            // through to the dynamic-import source rederivation diagnostics.
            Assert.Contains(result.Diagnostics, diagnostic =>
                diagnostic.Code == DiagnosticCode.SemanticDynamicImportOwnerMismatch);
        }
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void ExcessiveDynamicImportOwnersFailTheAggregateWorkBound()
    {
        var scenario = CreateScenario();
        var image = ProtectedImageCodec.Decode(
            scenario.Artifact,
            scenario.SourceSha256,
            scenario.RequestSha256).Image!;
        var operation = Assert.Single(image.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var snapshot = SemanticPlanSnapshotCodec.Decode(operation.CanonicalBytes).Snapshot!;
        var owner = Assert.Single(snapshot.Extensions.OfType<SemanticDynamicImportCallExtension>());
        var plan = snapshot.Plan;
        var oversizedPlan = new SemanticRewritePlan(
            plan.AddressMap,
            plan.Instructions,
            plan.Fixups,
            plan.Extensions.Concat(Enumerable.Repeat<ISemanticPlanExtension>(owner, 257)),
            plan.Diagnostics);

        var result = SemanticPlanSnapshotCodec.Create(oversizedPlan);

        Assert.False(result.IsSuccess);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticDynamicImportOwnerMismatch
            && diagnostic.Message.Contains("bounded dynamic-import owner count", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void RehydrationRejectsSelectedRegionsWhenTheEntireSemanticSnapshotIsRemoved()
    {
        var scenario = CreateScenario();
        var imageResult = ProtectedImageCodec.Decode(
            scenario.Artifact,
            scenario.SourceSha256,
            scenario.RequestSha256);
        Assert.True(imageResult.IsSuccess, string.Join(Environment.NewLine, imageResult.Diagnostics));
        var image = imageResult.Image!;
        var operations = image.Operations
            .Where(candidate => candidate is not ProtectedImageSemanticPlanSnapshot)
            .ToArray();
        var encoded = ProtectedImageCodec.Encode(image with { Operations = operations });
        Assert.True(encoded.IsSuccess, string.Join(Environment.NewLine, encoded.Diagnostics));

        var result = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            encoded.ArtifactBytes!,
            scenario.RehydrationOptions);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.ProtectedImageMalformed);
    }

    private static Scenario CreateScenario(byte[]? sourceOverride = null)
    {
        var source = sourceOverride ?? File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, FixturePath));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var function = Assert.Single(parsed.File!.FunctionSymbols, symbol =>
            symbol.IsDynamic && string.Equals(symbol.Name, HostContextContract.EntrySymbol, StringComparison.Ordinal));
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Dynamic, function.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var emitted = new ProtectedImageProducer(new ProtectionWorkflow(
            new FunctionProtectionService(FixtureClosedEntryInventoryEvidenceProvider.CreateFactory()))).Emit(
            source,
            request,
            new ProtectedImageProducerOptions(
                UnitId,
                ProtectedImageProfile.HostContextEntry,
                ProducerId,
                ProducerBuild,
                ConsumerId,
                sourceHash,
                requestHash));
        Assert.True(emitted.IsSuccess, string.Join(Environment.NewLine, emitted.Diagnostics));
        var artifact = emitted.ArtifactBytes!;
        var rehydrationOptions = new RehydrationOptions(
            sourceHash,
            emitted.Role!.RequestSha256,
            UnitId,
            ProtectedImageProfile.HostContextEntry,
            ProducerId,
            ProducerBuild,
            ConsumerId,
            ConsumerBuild)
        {
            IndirectCallOwnerEvidenceProviderFactory = FixtureClosedEntryInventoryEvidenceProvider.CreateFactory(),
        };
        return new Scenario(source, sourceHash, requestHash, artifact, rehydrationOptions);
    }

    private static ElfFile WithPltGotAddress(ElfFile file, ulong address)
    {
        var dynamicEntries = file.DynamicEntries.ToList();
        var indices = dynamicEntries.Select((entry, index) => (entry, index))
            .Where(row => row.entry.Tag == ElfConstants.DtPltGot)
            .Select(row => row.index)
            .ToArray();
        Assert.True(indices.Length <= 1);
        if (indices.Length == 1)
        {
            dynamicEntries[indices[0]] = new DynamicEntry(ElfConstants.DtPltGot, address);
        }
        else
        {
            dynamicEntries.Insert(dynamicEntries.Count - 1, new DynamicEntry(ElfConstants.DtPltGot, address));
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
            dynamicEntries,
            file.RelaRelocations,
            file.SectionRelocations,
            file.RelrWords,
            file.AndroidPackedRelocations,
            file.DynamicSymbols,
            file.FunctionSymbols,
            file.TlsMetadata);
    }

    private static byte[] CreateVersionedObjectImportSource(
        bool invalidVersionOwner = false,
        string mutation = "ordinary")
    {
        var source = CreateVersionedCallImportSource(
            invalidVersionOwner ? "invalid-owner" : mutation);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var relocation = Assert.Single(file.RelaRelocations, candidate =>
            candidate.Type == ElfConstants.RArm64GlobDat);
        var import = file.DynamicSymbols[checked((int)relocation.SymbolIndex)];

        Assert.True(ElfParserUtilities.TryReadString(file.DynamicMetadata.StringTable, import.Name, out var originalName));
        Assert.Equal("getpid", originalName);
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(file.DynamicEntries.Single(entry => entry.Tag == ElfConstants.DtSymTab).Value
                + ((ulong)relocation.SymbolIndex * ElfConstants.SymbolEntrySize64)),
            ElfConstants.SymbolEntrySize64,
            out var symbolOffset));
        source[checked((int)symbolOffset.Value) + 4] = (byte)((1 << 4) | ElfConstants.SttObject);

        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(file.DynamicEntries.Single(entry => entry.Tag == ElfConstants.DtStrTab).Value + import.Name),
            (ulong)"stderr\0"u8.Length,
            out var nameOffset));
        "stderr\0"u8.CopyTo(source.AsSpan(checked((int)nameOffset.Value)));

        var selected = Assert.Single(file.FunctionSymbols, function =>
            function.IsDynamic && function.Name == HostContextContract.EntrySymbol);
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(selected.Value + 24),
            sizeof(uint),
            out var callOffset));
        Assert.Equal(0xD63F0120u, BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(checked((int)callOffset.Value))));
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(checked((int)callOffset.Value)), 0xD503201F); // NOP: retain data load, remove indirect call.
        return source;
    }

    private static byte[] CreateVersionedCallImportSource(string mutation = "ordinary")
    {
        var source = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, FixturePath));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var relocation = Assert.Single(file.RelaRelocations, candidate =>
            candidate.Type == ElfConstants.RArm64GlobDat);

        const ulong dynstrOriginalSize = 18;
        const ulong versionTableAddress = 0x300;
        const ulong versionNeedAddress = 0x320;
        const ulong extraVernauxAddress = 0x340;
        const ulong versionDefAddress = 0x350;
        const ulong relaTableAddress = 0x380;
        const uint providerNameOffset = (uint)dynstrOriginalSize;
        var versionNameOffset = providerNameOffset + (uint)"libc.so.6\0"u8.Length;
        var dynstrNewSize = dynstrOriginalSize + (ulong)"libc.so.6\0"u8.Length + (ulong)"GLIBC_2.17\0"u8.Length;
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(file.DynamicEntries.Single(entry => entry.Tag == ElfConstants.DtStrTab).Value + dynstrOriginalSize),
            dynstrNewSize - dynstrOriginalSize,
            out var appendedStringsOffset));
        "libc.so.6\0"u8.CopyTo(source.AsSpan(checked((int)appendedStringsOffset.Value)));
        "GLIBC_2.17\0"u8.CopyTo(source.AsSpan(checked((int)appendedStringsOffset.Value + "libc.so.6\0"u8.Length)));

        var versionTableOffset = new FileOffset(versionTableAddress);
        for (var index = 0; index < file.DynamicSymbols.Count; index++)
        {
            var rawIndex = (ushort)(index == relocation.SymbolIndex ? 2 : index == 0 ? 0 : 1);
            if (index == relocation.SymbolIndex && mutation == "hidden-only")
            {
                rawIndex |= SymbolVersionIndex.HiddenMask;
            }

            BinaryPrimitives.WriteUInt16LittleEndian(
                source.AsSpan(checked((int)versionTableOffset.Value + (index * sizeof(ushort)))),
                rawIndex);
        }

        var needOffset = checked((int)versionNeedAddress);
        var versionHash = ElfVersionHash("GLIBC_2.17");
        BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(needOffset), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(
            source.AsSpan(needOffset + 2),
            mutation is "duplicate" or "alias" ? (ushort)2 : (ushort)1);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(needOffset + 4), providerNameOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(needOffset + 8), 16);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(needOffset + 12), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(needOffset + 16),
            mutation == "hash" ? versionHash ^ 1u : versionHash);
        BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(needOffset + 20), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(
            source.AsSpan(needOffset + 22),
            mutation == "invalid-owner" ? (ushort)3 : (ushort)2);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(needOffset + 24), versionNameOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(needOffset + 28),
            mutation is "duplicate" or "alias" ? (uint)(extraVernauxAddress - (versionNeedAddress + 16)) : 0u);

        if (mutation is "duplicate" or "alias")
        {
            var extraOffset = checked((int)extraVernauxAddress);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(extraOffset), versionHash);
            BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(extraOffset + 4), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(
                source.AsSpan(extraOffset + 6),
                mutation == "alias" ? (ushort)(2 | SymbolVersionIndex.HiddenMask) : (ushort)2);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(extraOffset + 8), versionNameOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(extraOffset + 12), 0);
        }

        var includeVerdef = mutation is "unrelated-definition" or "definition" or "hidden-definition";
        if (includeVerdef)
        {
            var verdefOffset = checked((int)versionDefAddress);
            source.AsSpan(verdefOffset, 28).Clear();
            BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(verdefOffset), 1);
            BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(verdefOffset + 2), 0);
            var defIndex = mutation switch
            {
                "unrelated-definition" => (ushort)3,
                "hidden-definition" => (ushort)(2 | SymbolVersionIndex.HiddenMask),
                _ => (ushort)2,
            };
            BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(verdefOffset + 4), defIndex);
            BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(verdefOffset + 6), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(verdefOffset + 8), versionHash);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(verdefOffset + 12), 20);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(verdefOffset + 16), 0);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(verdefOffset + 20), versionNameOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(verdefOffset + 24), 0);
        }

        var dynamicHeaderIndex = file.ProgramHeaders.ToList().FindIndex(header => header.Type == ElfConstants.PtDynamic);
        Assert.True(dynamicHeaderIndex >= 0);
        var dynamicHeader = file.ProgramHeaders[dynamicHeaderIndex];
        var dynamicFileOffset = checked((int)dynamicHeader.Offset);
        if (includeVerdef)
        {
            // Expand the second PT_LOAD / PT_DYNAMIC / PT_GNU_RELRO backwards by 0x40
            // into zero-filled padding before .dynamic so DT_VERDEF/DT_VERDEFNUM fit cleanly.
            const ulong expansion = 0x40;
            var newDynamicOffset = dynamicHeader.Offset - expansion;
            var newDynamicAddress = dynamicHeader.VirtualAddress - expansion;
            var newDynamicSize = dynamicHeader.FileSize + expansion;
            var oldDynamicBytes = source.AsSpan(dynamicFileOffset, checked((int)dynamicHeader.FileSize)).ToArray();
            oldDynamicBytes.CopyTo(source.AsSpan(checked((int)newDynamicOffset)));
            dynamicFileOffset = checked((int)newDynamicOffset);

            var phdrBase = checked((int)file.Header.ProgramHeaderOffset);
            for (var index = 0; index < file.ProgramHeaders.Count; index++)
            {
                var header = file.ProgramHeaders[index];
                if (header.Offset == dynamicHeader.Offset)
                {
                    var phdrOffset = phdrBase + (index * file.Header.ProgramHeaderEntrySize);
                    BinaryPrimitives.WriteUInt64LittleEndian(
                        source.AsSpan(phdrOffset + ElfProgramHeaderOffsets.FileOffset),
                        header.Offset - expansion);
                    BinaryPrimitives.WriteUInt64LittleEndian(
                        source.AsSpan(phdrOffset + ElfProgramHeaderOffsets.VirtualAddress),
                        header.VirtualAddress - expansion);
                    BinaryPrimitives.WriteUInt64LittleEndian(
                        source.AsSpan(phdrOffset + ElfProgramHeaderOffsets.PhysicalAddress),
                        header.PhysicalAddress - expansion);
                    BinaryPrimitives.WriteUInt64LittleEndian(
                        source.AsSpan(phdrOffset + ElfProgramHeaderOffsets.FileSize),
                        header.FileSize + expansion);
                    BinaryPrimitives.WriteUInt64LittleEndian(
                        source.AsSpan(phdrOffset + ElfProgramHeaderOffsets.MemorySize),
                        header.MemorySize + expansion);
                }
            }

            var sectionBase = checked((int)file.Header.SectionHeaderOffset);
            var dynamicSectionOffset = sectionBase + (6 * file.Header.SectionHeaderEntrySize);
            BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(dynamicSectionOffset + 16), newDynamicAddress);
            BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(dynamicSectionOffset + 24), newDynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(dynamicSectionOffset + 32), newDynamicSize);
        }

        var nullIndex = file.DynamicEntries.Count - 1;
        var strszIndex = file.DynamicEntries.ToList().FindIndex(entry => entry.Tag == ElfConstants.DtStrSz);
        Assert.True(strszIndex >= 0);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(dynamicFileOffset + (strszIndex * ElfConstants.DynamicEntrySize64) + sizeof(ulong)),
            dynstrNewSize);
        WriteDynamicEntry(source, dynamicFileOffset, nullIndex, ElfConstants.DtNeeded, providerNameOffset);
        WriteDynamicEntry(source, dynamicFileOffset, nullIndex + 1, ElfConstants.DtVersym, versionTableAddress);
        WriteDynamicEntry(source, dynamicFileOffset, nullIndex + 2, ElfConstants.DtVerneed, versionNeedAddress);
        WriteDynamicEntry(source, dynamicFileOffset, nullIndex + 3, ElfConstants.DtVerneedNum, 1);
        var nextDynamicSlot = nullIndex + 4;
        if (includeVerdef)
        {
            WriteDynamicEntry(source, dynamicFileOffset, nextDynamicSlot, ElfConstants.DtVerdef, versionDefAddress);
            WriteDynamicEntry(source, dynamicFileOffset, nextDynamicSlot + 1, ElfConstants.DtVerdefNum, 1);
            nextDynamicSlot += 2;
        }

        WriteDynamicEntry(source, dynamicFileOffset, nextDynamicSlot, ElfConstants.DtNull, 0);

        var relaTableDynamicIndex = file.DynamicEntries.ToList().FindIndex(entry => entry.Tag == ElfConstants.DtRela);
        Assert.True(relaTableDynamicIndex >= 0);
        WriteDynamicEntry(source, dynamicFileOffset, relaTableDynamicIndex, ElfConstants.DtRela, relaTableAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(checked((int)relaTableAddress)), relocation.Offset);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(checked((int)relaTableAddress + sizeof(ulong))), relocation.Info);
        BinaryPrimitives.WriteInt64LittleEndian(source.AsSpan(checked((int)relaTableAddress + (2 * sizeof(ulong)))), relocation.Addend);

        var sectionHeaderTableOffset = checked((int)file.Header.SectionHeaderOffset);
        var dynstrSectionOffset = sectionHeaderTableOffset + (3 * file.Header.SectionHeaderEntrySize);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(dynstrSectionOffset + 32),
            dynstrNewSize);
        var relaSectionOffset = sectionHeaderTableOffset + (4 * file.Header.SectionHeaderEntrySize);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(relaSectionOffset + 16),
            relaTableAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(relaSectionOffset + 24),
            relaTableAddress);

        var firstLoadIndex = file.ProgramHeaders.ToList().FindIndex(header =>
            header.Type == ElfConstants.PtLoad && header.Offset == 0 && header.VirtualAddress == 0);
        Assert.True(firstLoadIndex >= 0);
        var programHeaderTableOffset = checked((int)file.Header.ProgramHeaderOffset
            + (firstLoadIndex * file.Header.ProgramHeaderEntrySize));
        const ulong extendedLoadSize = relaTableAddress + ElfConstants.RelaEntrySize64;
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(programHeaderTableOffset + ElfProgramHeaderOffsets.FileSize),
            extendedLoadSize);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(programHeaderTableOffset + ElfProgramHeaderOffsets.MemorySize),
            extendedLoadSize);

        return source;
    }

    private static void WriteDynamicEntry(byte[] bytes, int dynamicOffset, int index, ulong tag, ulong value)
    {
        var entryOffset = checked(dynamicOffset + (index * ElfConstants.DynamicEntrySize64));
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entryOffset), tag);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entryOffset + sizeof(ulong)), value);
    }

    private static void WriteDynamicTagValue(byte[] bytes, ElfFile file, ulong tag, ulong value)
    {
        var dynamicHeader = Assert.Single(file.ProgramHeaders, header => header.Type == ElfConstants.PtDynamic);
        var dynamicIndex = file.DynamicEntries.ToList().FindIndex(entry => entry.Tag == tag);
        Assert.True(dynamicIndex >= 0);
        var entryOffset = checked((int)dynamicHeader.Offset
            + (dynamicIndex * ElfConstants.DynamicEntrySize64)
            + sizeof(ulong));
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entryOffset), value);
    }

    private static uint ElfVersionHash(string value)
    {
        uint hash = 0;
        foreach (var character in value)
        {
            hash = (hash << 4) + character;
            var high = hash & 0xF0000000;
            if (high != 0)
            {
                hash ^= high >> 24;
            }

            hash &= ~high;
        }

        return hash;
    }

    private static byte[] RebindUndefinedImportNameToEntryExport(byte[] source)
    {
        ArgumentNullException.ThrowIfNull(source);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var entry = Assert.Single(file.DynamicSymbols.Select((symbol, index) => (symbol, index)), row =>
            row.symbol.SectionIndex != 0
            && string.Equals(
                ReadDynamicSymbolName(file, row.symbol),
                HostContextContract.EntrySymbol,
                StringComparison.Ordinal));
        var import = Assert.Single(file.DynamicSymbols.Select((symbol, index) => (symbol, index)), row =>
            row.symbol.SectionIndex == 0
            && string.Equals(ReadDynamicSymbolName(file, row.symbol), "getpid", StringComparison.Ordinal));
        var dynsym = Assert.Single(file.SectionHeaders, section => section.Type == ElfConstants.ShtDynSym);
        var offset = checked((int)dynsym.Offset + (import.index * ElfConstants.SymbolEntrySize64));
        var bytes = source.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset), entry.symbol.Name);
        return bytes;

        static string ReadDynamicSymbolName(ElfFile elf, DynamicSymbol symbol)
        {
            Assert.True(ElfParserUtilities.TryReadString(
                elf.DynamicMetadata.StringTable,
                symbol.Name,
                out var name));
            return name;
        }
    }

    private static Scenario CreateScenarioWithInterveningControlFlowEdge()
    {
        var source = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, FixturePath));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var entry = Assert.Single(parsed.File!.FunctionSymbols, symbol =>
            symbol.IsDynamic && string.Equals(symbol.Name, HostContextContract.EntrySymbol, StringComparison.Ordinal));
        var branchAddress = new VirtualAddress(checked(entry.Value + 12));
        Assert.True(parsed.File.LoadMap.TryVirtualAddressToFileOffset(
            branchAddress,
            sizeof(uint),
            out var branchOffset));
        var branchSite = checked((int)branchOffset.Value);
        Assert.Equal(
            0xAA1F03E1u,
            BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(branchSite, sizeof(uint))));
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(branchSite, sizeof(uint)), 0x14000001u);
        return CreateScenario(source);
    }

    private static byte[] RefreshChecksumsAfterTamper(Scenario scenario, string edge)
    {
        var imageResult = ProtectedImageCodec.Decode(
            scenario.Artifact,
            scenario.SourceSha256,
            scenario.RequestSha256);
        Assert.True(imageResult.IsSuccess, string.Join(Environment.NewLine, imageResult.Diagnostics));
        var image = imageResult.Image!;
        var operation = Assert.Single(image.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decodedSnapshot = SemanticPlanSnapshotCodec.Decode(operation.CanonicalBytes);
        Assert.True(decodedSnapshot.IsSuccess, string.Join(Environment.NewLine, decodedSnapshot.Diagnostics));
        var sourcePlan = decodedSnapshot.Snapshot!.Plan;
        var mapEntries = sourcePlan.AddressMap.Entries.ToArray();
        var instructions = sourcePlan.Instructions.ToArray();
        var extensions = sourcePlan.Extensions.ToList();
        var ownerIndex = extensions.FindIndex(extension => extension is SemanticDynamicImportCallExtension);
        Assert.True(ownerIndex >= 0);
        var owner = (SemanticDynamicImportCallExtension)extensions[ownerIndex];

        switch (edge)
        {
            case "call":
            {
                var fakeCallMap = Assert.Single(mapEntries, entry => entry.Identity == owner.CallIdentity);
                var fakeAddress = instructions
                    .Where(instruction => string.Equals(instruction.Mnemonic, "RET", StringComparison.OrdinalIgnoreCase))
                    .MinBy(instruction => instruction.SourceVirtualAddress.Value)!
                    .SourceVirtualAddress;
                var fakeEntry = Assert.Single(mapEntries, entry =>
                    entry.Identity == SemanticEntityId.Instruction(fakeAddress));
                var sourceCall = Assert.Single(instructions, instruction => instruction.SourceVirtualAddress == owner.CallAddress);
                var fakeCall = new SemanticInstruction(
                    fakeAddress,
                    fakeEntry.SourceRange.FileOffset,
                    sourceCall.Encoding,
                    sourceCall.Mnemonic,
                    fakeEntry.SourceRange,
                    sourceCall.Operands,
                    sourceCall.RegisterEffects,
                    sourceCall.FlagEffects,
                    sourceCall.ControlFlow,
                    sourceCall.ControlFlowTarget,
                    sourceCall.PcRelativeExpression,
                    sourceCall.LiteralReference,
                    sourceCall.Relocations,
                    sourceCall.References,
                    sourceCall.OpaquePreservation);
                instructions = instructions
                    .Where(instruction => instruction.SourceVirtualAddress != fakeAddress)
                    .Append(fakeCall)
                    .ToArray();
                var changedOwner = CopyOwner(owner, callAddress: fakeAddress);
                extensions[ownerIndex] = changedOwner;
                var indirectIndex = extensions.FindIndex(extension =>
                    extension is SemanticIndirectTargetExtension target
                    && target.SourceAddress == owner.CallAddress);
                var originalTarget = Assert.IsType<SemanticIndirectTargetExtension>(extensions[indirectIndex]);
                extensions[indirectIndex] = new SemanticIndirectTargetExtension(
                    SemanticEntityId.Instruction(fakeAddress),
                    fakeAddress,
                    originalTarget.Target,
                    originalTarget.Diagnostic);
                _ = fakeCallMap;
                break;
            }
            case "got":
            {
                var changedRange = owner.GotRange with
                {
                    FileOffset = new FileOffset(checked(owner.GotRange.FileOffset.Value + 1)),
                };
                extensions[ownerIndex] = CopyOwner(owner, gotRange: changedRange);
                mapEntries = mapEntries.Select(entry => entry.Identity.Kind switch
                {
                    SemanticEntityKind.RelocationTarget when entry.SourceRange == owner.GotRange =>
                        entry with { SourceRange = changedRange },
                    SemanticEntityKind.RelocationSite when entry.Identity == owner.RelocationSiteIdentity =>
                        entry with { SourceRange = changedRange },
                    _ => entry,
                }).ToArray();
                break;
            }
            case "rela":
            {
                var changedTableAddress = new VirtualAddress(checked(owner.RelocationTableAddress.Value + 8));
                extensions[ownerIndex] = CopyOwner(owner, relocationTableAddress: changedTableAddress);
                var relocationIndex = extensions.FindIndex(extension =>
                    extension is SemanticRelocationBindingExtension relocation
                    && relocation.RelocationSite == owner.RelocationSiteIdentity);
                var oldRelocation = Assert.IsType<SemanticRelocationBindingExtension>(extensions[relocationIndex]);
                extensions[relocationIndex] = new SemanticRelocationBindingExtension(
                    oldRelocation.RelocationSite,
                    oldRelocation.Binding with { RelocationTableAddress = changedTableAddress },
                    oldRelocation.Diagnostic);
                break;
            }
            case "dynsym":
                extensions[ownerIndex] = CopyOwner(owner, symbolNameOffset: checked(owner.SymbolNameOffset + 1));
                break;
            case "omitted-clobber":
            {
                var clobberAddress = new VirtualAddress(checked(owner.PageProducerAddress.Value + 8));
                Assert.Contains(instructions, instruction => instruction.SourceVirtualAddress == clobberAddress);
                instructions = instructions.Where(instruction => instruction.SourceVirtualAddress != clobberAddress).ToArray();
                break;
            }
            case "remove-owner-edges":
                extensions.RemoveAll(extension => extension is SemanticDynamicImportCallExtension
                    || extension is SemanticIndirectTargetExtension target && target.SourceAddress == owner.CallAddress
                    || extension is SemanticRelocationBindingExtension relocation && relocation.RelocationSite == owner.RelocationSiteIdentity);
                break;
            case "remove-owner-forged-runtime-binding":
            case "intervening-edge-forged-runtime-binding":
            {
                var forgedBinding = SemanticTarget.RuntimeResolved("fixture:forged-runtime-target");
                var callInstructionIndex = Array.FindIndex(instructions, instruction =>
                    instruction.SourceVirtualAddress == owner.CallAddress);
                Assert.True(callInstructionIndex >= 0);
                var sourceCall = instructions[callInstructionIndex];
                var references = sourceCall.References
                    .Select(reference => reference.Kind == SemanticReferenceKind.ControlFlowTarget
                        ? reference with { Target = forgedBinding }
                        : reference)
                    .ToArray();
                instructions[callInstructionIndex] = new SemanticInstruction(
                    sourceCall.SourceVirtualAddress,
                    sourceCall.SourceFileOffset,
                    sourceCall.Encoding,
                    sourceCall.Mnemonic,
                    sourceCall.SourceRange,
                    sourceCall.Operands,
                    sourceCall.RegisterEffects,
                    sourceCall.FlagEffects,
                    sourceCall.ControlFlow,
                    forgedBinding,
                    sourceCall.PcRelativeExpression,
                    sourceCall.LiteralReference,
                    sourceCall.Relocations,
                    references,
                    sourceCall.OpaquePreservation);

                var indirectIndex = extensions.FindIndex(extension =>
                    extension is SemanticIndirectTargetExtension target
                    && target.SourceAddress == owner.CallAddress);
                var originalTarget = Assert.IsType<SemanticIndirectTargetExtension>(extensions[indirectIndex]);
                extensions[indirectIndex] = new SemanticIndirectTargetExtension(
                    originalTarget.SourceInstruction,
                    originalTarget.SourceAddress,
                    forgedBinding,
                    originalTarget.Diagnostic);
                extensions.RemoveAll(extension => extension is SemanticDynamicImportCallExtension
                    || extension is SemanticRelocationBindingExtension relocation
                        && relocation.RelocationSite == owner.RelocationSiteIdentity);
                break;
            }
            case "address-map":
            {
                var siteEntryIndex = Array.FindIndex(mapEntries, entry => entry.Identity == owner.RelocationSiteIdentity);
                var oldSiteEntry = mapEntries[siteEntryIndex];
                mapEntries[siteEntryIndex] = oldSiteEntry with
                {
                    OutputRange = oldSiteEntry.OutputRange with
                    {
                        FileOffset = new FileOffset(checked(oldSiteEntry.OutputRange.FileOffset.Value + 8)),
                    },
                };
                break;
            }
            default:
                throw new ArgumentOutOfRangeException(nameof(edge));
        }

        var map = AddressMap.Create(mapEntries);
        Assert.True(map.IsSuccess, string.Join(Environment.NewLine, map.Diagnostics));
        var tamperedPlan = new SemanticRewritePlan(
            map.Map!,
            instructions,
            sourcePlan.Fixups,
            extensions,
            sourcePlan.Diagnostics);
        var canonical = SemanticPlanSnapshotCodec.Create(tamperedPlan);
        Assert.True(canonical.IsSuccess, string.Join(Environment.NewLine, canonical.Diagnostics));
        var operations = image.Operations
            .Select(candidate => candidate is ProtectedImageSemanticPlanSnapshot
                ? new ProtectedImageSemanticPlanSnapshot(canonical.Snapshot!)
                : candidate)
            .ToArray();
        var encodedImage = ProtectedImageCodec.Encode(image with { Operations = operations });
        Assert.True(encodedImage.IsSuccess, string.Join(Environment.NewLine, encodedImage.Diagnostics));
        return encodedImage.ArtifactBytes!;
    }

    private static byte[] RefreshChecksumsAfterRawSnapshotTamper(Scenario scenario, string edge)
    {
        var imageResult = ProtectedImageCodec.Decode(
            scenario.Artifact,
            scenario.SourceSha256,
            scenario.RequestSha256);
        Assert.True(imageResult.IsSuccess, string.Join(Environment.NewLine, imageResult.Diagnostics));
        var image = imageResult.Image!;
        var operation = Assert.Single(image.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decoded = SemanticPlanSnapshotCodec.Decode(operation.CanonicalBytes);
        Assert.True(decoded.IsSuccess, string.Join(Environment.NewLine, decoded.Diagnostics));
        var owner = Assert.Single(decoded.Snapshot!.Extensions.OfType<SemanticDynamicImportCallExtension>());
        var originalBytes = operation.CanonicalBytes;
        var tamperedBytes = originalBytes.ToArray();

        switch (edge)
        {
            case "producer-after-call":
            {
                var sequence = new byte[owner.ProducerAddresses.Count * sizeof(ulong)];
                for (var index = 0; index < owner.ProducerAddresses.Count; index++)
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(
                        sequence.AsSpan(index * sizeof(ulong), sizeof(ulong)),
                        owner.ProducerAddresses[index].Value);
                }

                var sequenceOffset = FindUniquePattern(originalBytes, sequence);
                BinaryPrimitives.WriteUInt64LittleEndian(
                    tamperedBytes.AsSpan(sequenceOffset + ((owner.ProducerAddresses.Count - 1) * sizeof(ulong)), sizeof(ulong)),
                    checked(owner.CallAddress.Value + sizeof(uint)));
                break;
            }
            case "adrp-target":
            {
                var pageBytes = new byte[sizeof(ulong)];
                BinaryPrimitives.WriteUInt64LittleEndian(pageBytes, owner.PageAddress.Value);
                var payload = originalBytes.AsSpan(0, originalBytes.Length - 32).ToArray();
                var searchOffset = 0;
                var foundExpressionTarget = false;
                while ((searchOffset = FindPattern(payload, pageBytes, searchOffset)) >= 0)
                {
                    var candidateBytes = originalBytes.ToArray();
                    BinaryPrimitives.WriteUInt64LittleEndian(
                        candidateBytes.AsSpan(searchOffset, sizeof(ulong)),
                        checked(owner.PageAddress.Value + 0x1000));
                    RefreshSnapshotDigest(candidateBytes);
                    var candidate = SemanticPlanSnapshotCodec.Decode(candidateBytes);
                    if (!candidate.IsSuccess && candidate.Diagnostics.Any(diagnostic =>
                            diagnostic.Code == DiagnosticCode.SemanticDynamicImportOwnerMismatch
                            && diagnostic.Message.Contains("ADRP page producer", StringComparison.Ordinal)))
                    {
                        tamperedBytes = candidateBytes;
                        foundExpressionTarget = true;
                        break;
                    }

                    searchOffset++;
                }

                Assert.True(foundExpressionTarget, "The canonical ADRP PC-relative target did not have a checksum-refreshed rejection witness.");
                break;
            }
            default:
                throw new ArgumentOutOfRangeException(nameof(edge));
        }

        RefreshSnapshotDigest(tamperedBytes);
        var refreshed = SemanticPlanSnapshotCodec.Decode(tamperedBytes);
        if (edge == "producer-after-call")
        {
            Assert.False(refreshed.IsSuccess);
            Assert.Contains(refreshed.Diagnostics, diagnostic =>
                diagnostic.Code == DiagnosticCode.SemanticDynamicImportOwnerMismatch);
        }

        var artifact = scenario.Artifact.ToArray();
        var embeddedOffset = FindUniquePattern(artifact, originalBytes);
        tamperedBytes.CopyTo(artifact.AsSpan(embeddedOffset));
        SHA256.HashData(tamperedBytes).CopyTo(artifact.AsSpan(embeddedOffset - 32, 32));
        SHA256.HashData(artifact.AsSpan(0, artifact.Length - 32)).CopyTo(artifact.AsSpan(artifact.Length - 32));
        return artifact;
    }

    private static void RefreshSnapshotDigest(byte[] canonicalBytes)
    {
        var digestOffset = canonicalBytes.Length - 32;
        SHA256.HashData(canonicalBytes.AsSpan(0, digestOffset)).CopyTo(canonicalBytes.AsSpan(digestOffset));
    }

    private static int FindUniquePattern(byte[] bytes, byte[] pattern)
    {
        var first = FindPattern(bytes, pattern);
        Assert.True(first >= 0, "The requested byte pattern was not present.");
        Assert.Equal(-1, FindPattern(bytes, pattern, first + 1));
        return first;
    }

    private static int FindPattern(byte[] bytes, byte[] pattern, int startIndex = 0)
    {
        for (var index = startIndex; index <= bytes.Length - pattern.Length; index++)
        {
            if (bytes.AsSpan(index, pattern.Length).SequenceEqual(pattern))
            {
                return index;
            }
        }

        return -1;
    }

    private static SemanticDynamicImportCallExtension CopyOwner(
        SemanticDynamicImportCallExtension owner,
        VirtualAddress? callAddress = null,
        SemanticSourceRange? gotRange = null,
        VirtualAddress? relocationTableAddress = null,
        uint? symbolNameOffset = null,
        ushort? symbolVersionIndexRaw = null,
        SemanticDynamicImportVersionRequirement? versionRequirement = null) =>
        new(
            callAddress is { } changedCall ? SemanticEntityId.Instruction(changedCall) : owner.CallIdentity,
            callAddress ?? owner.CallAddress,
            owner.TargetRegister,
            owner.ProducerAddresses,
            owner.PageProducerAddress,
            owner.LoadProducerAddress,
            owner.PageAddress,
            gotRange ?? owner.GotRange,
            owner.RelocationSiteIdentity,
            owner.RelocationOffset,
            owner.RelocationInfo,
            owner.RelocationAddend,
            owner.RelocationIsPlt,
            relocationTableAddress ?? owner.RelocationTableAddress,
            owner.SymbolIndex,
            symbolNameOffset ?? owner.SymbolNameOffset,
            owner.SymbolName,
            owner.SymbolInfo,
            owner.SymbolOther,
            owner.SymbolBinding,
            owner.SymbolType,
            owner.SymbolVisibility,
            owner.SymbolSectionIndex,
            owner.SymbolValue,
            owner.SymbolSize,
            symbolVersionIndexRaw ?? owner.SymbolVersionIndexRaw,
            versionRequirement ?? owner.VersionRequirement);

    private static string Sha256(ReadOnlySpan<byte> bytes) =>
        Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    private sealed record Scenario(
        byte[] Source,
        string SourceSha256,
        string RequestSha256,
        byte[] Artifact,
        RehydrationOptions RehydrationOptions);
}
