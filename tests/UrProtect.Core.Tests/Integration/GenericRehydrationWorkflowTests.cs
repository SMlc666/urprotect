using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.ArtifactProtocol;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.ElfLayout;
using UrProtect.Core.StructuralElf;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.Application.Rehydration;
using UrProtect.Core.Infrastructure.Rehydration;
using UrProtect.Core.SemanticPlanning;
using UrProtect.Core.Tests.Application;
using UrProtect.Core.Tests.Structural;

namespace UrProtect.Core.Tests.Integration;

public sealed class GenericRehydrationTests
{
    private const string FixturePath = "Fixtures/SymbolVersions/liburp-versioned.so";
    private const string JumpTableGuardReentryFixturePath = "Fixtures/JumpTableGuardReentry/no-return-fallthrough.so";
    private const string GlobDatIndirectTailFixturePath = "Fixtures/DynamicImports/liburp-glob-dat-indirect-tail.so";
    private const string HostContextDynamicImportFixturePath = "Fixtures/DynamicImports/liburp-glob-dat-indirect.so";
    private const string UnitId = "compat.protection-symbolized-fixture.glibc.outer-execveat";
    private const string ProducerId = "gcc-c-protection-fixture";
    private const string ConsumerId = "urprotect.rehydrator.v1";
    private static readonly string ProducerBuild = new('a', 64);
    private static readonly string ConsumerBuild = new('b', 64);
    [Theory]
    [InlineData("terminal", true)]
    [InlineData("return", false)]
    [InlineData("local-epilogue", false)]
    public void RecursiveTerminalProofChecksLocalCalleeAtBothBoundaries(string body, bool accepted)
    {
        var source = Cli.CliApplicationTests.StackFailureFixture();
        // Give register_tm_clones an exact five-word extent. The selected
        // caller at 0x6a0 has only a final BL to this unselected body.
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(0x10038 + 33 * 24 + 16), 20);
        Write(0x6a0, 0x97ffffd8);
        Write(0x600, 0xa9bf7bfd); // save incoming LR
        Write(0x604, 0xd503201f);
        Write(0x608, 0x97ffffe6); // BL __stack_chk_fail@plt
        Write(0x60c, 0xa8c17bfd); // restore incoming LR
        Write(0x610, 0xd65f03c0);
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Dynamic, 9) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var hash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var baseline = EmitCaller();
        Assert.True(baseline.IsSuccess, string.Join(Environment.NewLine, baseline.Diagnostics));
        var image = ProtectedImageCodec.Decode(baseline.ArtifactBytes!, Sha256(source), hash).Image!;

        if (body == "local-epilogue")
        {
            Write(0x604, 0x94000002); // BL 0x60c, bypassing the terminal continuation
        }
        else if (body == "return")
        {
            Write(0x608, 0xd503201f);
        }

        var file = Assert.IsType<ElfFile>(ElfParser.Parse(source).File);
        var helper = Assert.Single(file.FunctionSymbols, symbol => symbol.Value == 0x600 && symbol.Size == 20);
        var analysis = new Aarch64FunctionAnalyzer().Analyze(file, helper);
        Assert.True(analysis.IsComplete, string.Join(Environment.NewLine, analysis.Diagnostics));
        Assert.Equal(Aarch64ControlFlowKind.Return, analysis.Instructions[^1].Decode.Instruction!.ControlFlow);
        var producer = EmitCaller();
        var rebound = ProtectedImageCodec.Encode(image with { SourceSha256 = Sha256(source) });
        Assert.True(rebound.IsSuccess);
        var consumer = GenericRehydrationEngine.Rehydrate(source, rebound.ArtifactBytes!, Options(source, hash));
        Assert.Equal((accepted, accepted), (producer.IsSuccess, consumer.IsSuccess));
        if (!accepted)
        {
            Assert.Null(producer.ArtifactBytes);
            Assert.Null(consumer.NativeImage);
            Assert.Contains(producer.Diagnostics, d => d.Code == DiagnosticCode.ProtectionUnsupportedInstruction
                && d.Message.Contains("non-returning call", StringComparison.Ordinal));
            Assert.Contains(consumer.Diagnostics, d => d.Code == DiagnosticCode.SemanticPlanMalformed
                && d.Message.Contains("non-returning owner", StringComparison.Ordinal));
        }

        void Write(int offset, uint instruction) =>
            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(offset), instruction);

        ProtectedImageEmissionResult EmitCaller() => new ProtectedImageProducer().Emit(source, request,
            new ProtectedImageProducerOptions(UnitId, ProtectedImageProfile.OuterExecveat, ProducerId,
                ProducerBuild, ConsumerId, Sha256(source), hash));
    }

    [Theory]
    [InlineData("valid", true)]
    [InlineData("wrong-call-source", false)]
    [InlineData("wrong-continuation-source", false)]
    [InlineData("wrong-target", false)]
    [InlineData("missing-continuation", false)]
    [InlineData("extra-edge", false)]
    [InlineData("premature-end", false)]
    [InlineData("empty-proof", false)]
    [InlineData("duplicate-proof", false)]
    public void TerminalBlRequiresExactSuccessors(string mutation, bool expected)
    {
        var file = ElfParser.Parse(Cli.CliApplicationTests.StackFailureFixture()).File!;
        var selected = Assert.Single(file.FunctionSymbols, symbol => symbol.IsDynamic && symbol.Name == "selected_unknown");
        var analysis = new Aarch64FunctionAnalyzer().Analyze(file, selected);
        var block = Assert.Single(analysis.Blocks);
        var edges = block.Successors.ToList();
        var target = edges[0].TargetAddress!.Value;
        var proof = new Aarch64NonReturningCallResolution(selected.Value, target, mutation == "empty-proof" ? "" : "test");
        switch (mutation)
        {
            case "wrong-call-source": edges[0] = edges[0] with { SourceAddress = 0 }; break;
            case "wrong-continuation-source": edges[1] = edges[1] with { SourceAddress = 0 }; break;
            case "wrong-target": edges[0] = edges[0] with { TargetAddress = target + 4 }; break;
            case "missing-continuation": edges.RemoveAt(1); break;
            case "extra-edge": edges.Add(edges[0] with { Kind = Aarch64ControlFlowEdgeKind.Return }); break;
            case "premature-end": selected = selected with { Size = selected.Size + 4 }; break;
        }

        var changed = analysis with
        {
            Function = selected,
            Blocks = new[] { block with { Successors = edges } },
            NonReturningCallResolutions = mutation == "duplicate-proof" ? new[] { proof, proof } : new[] { proof },
        };
        Assert.Equal(expected, FunctionProtectionService.HasClosedBoundedControlFlow(changed));
    }

    [Theory]
    [InlineData("valid")]
    [InlineData("owner")]
    [InlineData("output")]
    [InlineData("omitted")]
    [InlineData("both-omitted")]
    [InlineData("extent")]
    [InlineData("encoding")]
    public void TerminalCallPublicationRechecksSourceAndOutput(string mutation)
    {
        var source = Cli.CliApplicationTests.StackFailureFixture();
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Dynamic, 9) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var emitted = new ProtectedImageProducer().Emit(source, request, new ProtectedImageProducerOptions(
            UnitId, ProtectedImageProfile.OuterExecveat, ProducerId, ProducerBuild, ConsumerId,
            Sha256(source), requestHash));
        Assert.True(emitted.IsSuccess, string.Join(Environment.NewLine, emitted.Diagnostics));
        var image = ProtectedImageCodec.Decode(emitted.ArtifactBytes!, Sha256(source), requestHash).Image!;
        var operation = Assert.Single(image.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var snapshot = SemanticPlanSnapshotCodec.Decode(operation.CanonicalBytes).Snapshot!;
        var call = Assert.Single(snapshot.Plan.Instructions);
        var region = Assert.Single(image.Operations.OfType<ProtectedImageEmitRegion>());
        if (mutation == "owner")
        {
            source[0x340 + 0x33] = (byte)'X';
            image = image with { SourceSha256 = Sha256(source) };
        }
        else if (mutation == "output")
        {
            Assert.True(snapshot.AddressMap.TryGet(SemanticEntityId.Instruction(call.SourceVirtualAddress), out var entry));
            var relative = entry.OutputAddress.Value - Assert.Single(snapshot.AddressMap.Functions).OutputAddress.Value;
            region.CodeBytes[checked((int)relative)] ^= 1;
        }
        else if (mutation == "extent")
        {
            // Strip only the selected dynamic symbol's extent (static alias
            // has the same extent, so remove both size fields).
            var file = ElfParser.Parse(source).File!;
            foreach (var symbol in file.FunctionSymbols.Where(item => item.Value == region.SourceAddress.Value))
            {
                var table = file.SectionHeaders.Single(section => section.Type == (symbol.IsDynamic ? 11u : 2u));
                BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(checked((int)(table.Offset
                    + (ulong)symbol.TableIndex * 24 + 16))), 0);
            }

            image = image with { SourceSha256 = Sha256(source) };
        }
        else if (mutation is "omitted" or "both-omitted" or "encoding")
        {
            var fixup = Assert.Single(snapshot.Plan.Fixups);
            var changed = new SemanticFixup(fixup.Kind, fixup.SourceAddress, fixup.SourceFileOffset,
                fixup.OriginalEncoding ^ 1u, fixup.Target, fixup.SourceRange, fixup.Expression,
                fixup.Relocation, fixup.Relaxation, fixup.RelaxationOptions);
            var stripped = SemanticPlanSnapshotCodec.Create(new SemanticRewritePlan(
                snapshot.AddressMap,
                mutation == "encoding" ? snapshot.Plan.Instructions : Array.Empty<SemanticInstruction>(),
                mutation switch
                {
                    "encoding" => new[] { changed },
                    "both-omitted" => Array.Empty<SemanticFixup>(),
                    _ => snapshot.Plan.Fixups,
                },
                snapshot.Extensions, snapshot.Plan.Diagnostics));
            Assert.True(stripped.IsSuccess, string.Join(Environment.NewLine, stripped.Diagnostics));
            image = image with
            {
                Operations = image.Operations.Select(item => item == operation
                    ? new ProtectedImageSemanticPlanSnapshot(stripped.Snapshot!) : item).ToArray(),
            };
        }

        var encoded = ProtectedImageCodec.Encode(image);
        Assert.True(encoded.IsSuccess, string.Join(Environment.NewLine, encoded.Diagnostics));
        var result = GenericRehydrationEngine.Rehydrate(source, encoded.ArtifactBytes!, Options(source, requestHash));
        if (mutation == "valid")
        {
            Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
            return;
        }

        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.SemanticPlanMalformed
            && diagnostic.Message.Contains(mutation == "extent" ? "exact source ELF function" : "terminal BL", StringComparison.Ordinal));
    }


    [Fact]
    [Trait("Category", "Rehydration")]
    public void ProductionPlanningRejectsHostContextCallbackClaimsWithoutClosedEntryInventory()
    {
        var source = HostContextClosedEntryInventoryTests.CreateFixtureWithExecutableDataSvc();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var entry = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == HostContextContract.EntrySymbol);
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(entry.Table, entry.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var producerContextFactoryCalls = 0;
        var producer = new ProtectedImageProducer(new ProtectionWorkflow(
            new FunctionProtectionService(SyntheticClosedEntryEvidenceProvider.CreateFactory()))).Emit(
            source,
            request,
            new ProtectedImageProducerOptions(
                UnitId,
                ProtectedImageProfile.HostContextEntry,
                ProducerId,
                ProducerBuild,
                ConsumerId,
                sourceHash,
                requestHash)
            {
                HostContextProofContextProviderFactory = (file, profile, entrySymbol) =>
                {
                    producerContextFactoryCalls++;
                    return HostContextProofContextFactory.TryCreate(file, profile, entrySymbol);
                },
            });
        Assert.False(producer.IsSuccess);
        Assert.Equal(1, producerContextFactoryCalls);
        Assert.Null(producer.ArtifactBytes);
        Assert.Contains(producer.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains("closed-entry inventory", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void PublicationValidatorRejectsRetainedHostContextClaimWhenSourceInventoryIsUnavailable()
    {
        var source = HostContextClosedEntryInventoryTests.MakeFixtureLoadSegmentsNonExecutableMetadata(
            File.ReadAllBytes(Path.Combine(
                AppContext.BaseDirectory,
                "Fixtures/HostContextCfi/host-context-cfi-fixture.so")));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var entry = Assert.Single(file.FunctionSymbols, function =>
            function.IsDynamic && function.Name == HostContextContract.EntrySymbol);
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(entry.Table, entry.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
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
                sourceHash,
                requestHash));
        Assert.True(producer.IsSuccess, string.Join(Environment.NewLine, producer.Diagnostics));

        var image = ProtectedImageCodec.Decode(
            producer.ArtifactBytes!,
            sourceHash,
            producer.Role!.RequestSha256);
        Assert.True(image.IsSuccess, string.Join(Environment.NewLine, image.Diagnostics));
        var operation = Assert.Single(image.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var snapshot = SemanticPlanSnapshotCodec.Decode(operation.CanonicalBytes);
        Assert.True(snapshot.IsSuccess, string.Join(Environment.NewLine, snapshot.Diagnostics));
        Assert.Contains(snapshot.Snapshot!.Extensions.OfType<SemanticIndirectTargetExtension>(), extension =>
            extension.Target.RuntimeBinding?.StartsWith("aarch64:host-context:", StringComparison.Ordinal) == true);

        var unavailableSource = HostContextClosedEntryInventoryTests.CreateFixtureWithExecutableDataSvc();
        var unavailableParse = ElfParser.Parse(unavailableSource);
        Assert.True(unavailableParse.IsSuccess, string.Join(Environment.NewLine, unavailableParse.Diagnostics));
        var diagnostics = new DiagnosticBag();
        Assert.False(HostContextCallbackOwnerValidator.ValidateSourceElf(
            unavailableParse.File!,
            snapshot.Snapshot,
            ProtectedImageProfile.HostContextEntry,
            HostContextContract.EntrySymbol,
            diagnostics,
            FixtureClosedEntryInventoryEvidenceProvider.CreateFactory()(unavailableParse.File!)));
        Assert.Contains(diagnostics.ToArray(), diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanMalformed
            && diagnostic.Message.Contains("closed-entry HostContext proof context", StringComparison.OrdinalIgnoreCase));

    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void HostContextProfileWithoutSelectedBlrDoesNotRequireCallbackEntryInventory()
    {
        var source = HostContextClosedEntryInventoryTests.CreateFixtureWithExecutableDataSvc();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var entry = Assert.Single(file.FunctionSymbols, function =>
            function.IsDynamic && function.Name == HostContextContract.EntrySymbol);
        Assert.Null(HostContextClosedEntryInventory.TryCreate(file, entry, out _));

        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(entry.Value),
            entry.Size,
            out var entryOffset));
        var decoder = new AsmStoneAdapter();
        var removedCallbackCall = false;
        for (ulong relative = 0; relative < entry.Size; relative += sizeof(uint))
        {
            var address = checked(entry.Value + relative);
            var offset = checked((int)(entryOffset.Value + relative));
            var encoding = BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(offset, sizeof(uint)));
            var decoded = decoder.Decode(encoding, address);
            Assert.True(decoded.IsSuccess, decoded.Diagnostic);
            if (!string.Equals(decoded.Instruction?.Mnemonic, "BLR", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(offset, sizeof(uint)), 0xD503201Fu);
            removedCallbackCall = true;
        }

        Assert.True(removedCallbackCall, "The source fixture must contain a HostContext callback BLR to remove.");
        parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        file = parsed.File!;
        entry = Assert.Single(file.FunctionSymbols, function =>
            function.IsDynamic && function.Name == HostContextContract.EntrySymbol);

        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(entry.Table, entry.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var producerContextFactoryCalls = 0;
        var producer = new ProtectedImageProducer(new ProtectionWorkflow(
            new FunctionProtectionService(SyntheticClosedEntryEvidenceProvider.CreateFactory()))).Emit(
            source,
            request,
            new ProtectedImageProducerOptions(
                UnitId,
                ProtectedImageProfile.HostContextEntry,
                ProducerId,
                ProducerBuild,
                ConsumerId,
                sourceHash,
                requestHash)
            {
                HostContextProofContextProviderFactory = (_, _, _) =>
                {
                    producerContextFactoryCalls++;
                    return null;
                },
            });
        Assert.True(producer.IsSuccess, string.Join(Environment.NewLine, producer.Diagnostics));
        Assert.Equal(0, producerContextFactoryCalls);
        var decodedImage = ProtectedImageCodec.Decode(
            producer.ArtifactBytes!,
            sourceHash,
            producer.Role!.RequestSha256);
        Assert.True(decodedImage.IsSuccess, string.Join(Environment.NewLine, decodedImage.Diagnostics));
        var snapshotOperation = Assert.Single(
            decodedImage.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decodedSnapshot = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes);
        Assert.True(decodedSnapshot.IsSuccess, string.Join(Environment.NewLine, decodedSnapshot.Diagnostics));
        Assert.DoesNotContain(decodedSnapshot.Snapshot!.Extensions.OfType<SemanticIndirectTargetExtension>(), extension =>
            extension.Target.RuntimeBinding?.StartsWith("aarch64:host-context:", StringComparison.Ordinal) == true);

        var rehydrationContextFactoryCalls = 0;
        var rehydrated = GenericRehydrationEngine.Rehydrate(
            source,
            producer.ArtifactBytes!,
            new RehydrationOptions(
                sourceHash,
                producer.Role.RequestSha256,
                UnitId,
                ProtectedImageProfile.HostContextEntry,
                ProducerId,
                ProducerBuild,
                ConsumerId,
                ConsumerBuild,
                ExpectedEntrySymbol: HostContextContract.EntrySymbol)
            {
                HostContextProofContextProviderFactory = (_, _, _) =>
                {
                    rehydrationContextFactoryCalls++;
                    return null;
                },
            });
        Assert.True(rehydrated.IsSuccess, string.Join(Environment.NewLine, rehydrated.Diagnostics));
        Assert.Equal(0, rehydrationContextFactoryCalls);

        var validatorDiagnostics = new DiagnosticBag();
        Assert.True(HostContextCallbackOwnerValidator.ValidateSourceElf(
            file,
            decodedSnapshot.Snapshot,
            ProtectedImageProfile.HostContextEntry,
            HostContextContract.EntrySymbol,
            validatorDiagnostics),
            string.Join(Environment.NewLine, validatorDiagnostics.ToArray()));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void RetainedOwnerDispatchRejectsPointerAuthenticatedIndirectCallForms()
    {
        var source = HostContextClosedEntryInventoryTests.MakeFixtureLoadSegmentsNonExecutableMetadata(
            File.ReadAllBytes(Path.Combine(
                AppContext.BaseDirectory,
                "Fixtures/HostContextCfi/host-context-cfi-fixture.so")));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var entry = Assert.Single(file.FunctionSymbols, function =>
            function.IsDynamic && function.Name == HostContextContract.EntrySymbol);
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(entry.Table, entry.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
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
                sourceHash,
                requestHash));
        Assert.True(producer.IsSuccess, string.Join(Environment.NewLine, producer.Diagnostics));

        var image = ProtectedImageCodec.Decode(
            producer.ArtifactBytes!,
            sourceHash,
            producer.Role!.RequestSha256);
        Assert.True(image.IsSuccess, string.Join(Environment.NewLine, image.Diagnostics));
        var snapshotOperation = Assert.Single(image.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var snapshot = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes);
        Assert.True(snapshot.IsSuccess, string.Join(Environment.NewLine, snapshot.Diagnostics));
        var sourceCall = Assert.Single(snapshot.Snapshot!.Plan.Instructions,
            instruction => instruction.Mnemonic.Equals("BLR", StringComparison.OrdinalIgnoreCase)
                && instruction.ControlFlow == Aarch64ControlFlowKind.IndirectBranch);

        var baselineDiagnostics = new DiagnosticBag();
        Assert.True(GenericRehydrationEngine.ValidateRetainedIndirectCallOwnerDispatch(
            file,
            snapshot.Snapshot,
            baselineDiagnostics),
            string.Join(Environment.NewLine, baselineDiagnostics.ToArray()));

        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(checked((int)sourceCall.SourceFileOffset.Value)),
            0xD73F0A11u); // BLRAA X16, X17: same indirect-call class, unsupported owner form.
        var mutatedParse = ElfParser.Parse(source);
        Assert.True(mutatedParse.IsSuccess, string.Join(Environment.NewLine, mutatedParse.Diagnostics));
        var diagnostics = new DiagnosticBag();

        Assert.False(GenericRehydrationEngine.ValidateRetainedIndirectCallOwnerDispatch(
            mutatedParse.File!,
            snapshot.Snapshot,
            diagnostics));
        Assert.Contains(diagnostics.ToArray(), diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanMalformed
            && diagnostic.Message.Contains("indirect call form", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void ProductionDefaultRehydrationRejectsOmittedInImageOwnerWithoutClosedEntryInventory()
    {
        var source = ElfFixture.RelativeGotFunctionPointerCallPie();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, function => function.Value == 0x1200);
        var syntheticOwnerProvider = SyntheticClosedEntryEvidenceProvider.CreateFactory()(parsed.File);
        Assert.True(syntheticOwnerProvider.TryProveClosedFunctionEntry(
            parsed.File,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out _));
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(selected.Table, selected.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var producer = new ProtectedImageProducer(new ProtectionWorkflow(
            new FunctionProtectionService(SyntheticClosedEntryEvidenceProvider.CreateFactory()))).Emit(
            source,
            request,
            new ProtectedImageProducerOptions(
                UnitId,
                ProtectedImageProfile.OuterExecveat,
                ProducerId,
                ProducerBuild,
                ConsumerId,
                sourceHash,
                requestHash));
        Assert.True(producer.IsSuccess, string.Join(Environment.NewLine, producer.Diagnostics));

        var image = ProtectedImageCodec.Decode(producer.ArtifactBytes!, sourceHash, producer.Role!.RequestSha256);
        Assert.True(image.IsSuccess, string.Join(Environment.NewLine, image.Diagnostics));
        var operation = Assert.Single(image.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decoded = SemanticPlanSnapshotCodec.Decode(operation.CanonicalBytes);
        Assert.True(decoded.IsSuccess, string.Join(Environment.NewLine, decoded.Diagnostics));
        var targetClaim = Assert.Single(decoded.Snapshot!.Extensions.OfType<SemanticIndirectTargetExtension>(), extension =>
            extension.Target.RuntimeBinding?.StartsWith("aarch64:in-image-function:", StringComparison.Ordinal) == true);
        var plan = decoded.Snapshot.Plan;
        var withoutOwner = SemanticPlanSnapshotCodec.Create(new SemanticRewritePlan(
            plan.AddressMap,
            plan.Instructions,
            plan.Fixups,
            plan.Extensions.Where(extension => !ReferenceEquals(extension, targetClaim)),
            plan.Diagnostics));
        Assert.True(withoutOwner.IsSuccess, string.Join(Environment.NewLine, withoutOwner.Diagnostics));
        var operations = image.Image.Operations.Select(candidate => candidate is ProtectedImageSemanticPlanSnapshot
            ? new ProtectedImageSemanticPlanSnapshot(withoutOwner.Snapshot!)
            : candidate).ToArray();
        var tamperedArtifact = ProtectedImageCodec.Encode(image.Image with { Operations = operations });
        Assert.True(tamperedArtifact.IsSuccess, string.Join(Environment.NewLine, tamperedArtifact.Diagnostics));

        // Keep the no-inventory proof independent from the tampered-owner case:
        // the intact retained claim reaches the closed-entry gate, while the
        // omitted claim is rejected earlier by exhaustive BLR-owner dispatch.
        var intactResult = GenericRehydrationEngine.Rehydrate(
            source,
            producer.ArtifactBytes!,
            Options(source, producer.Role.RequestSha256));
        Assert.False(intactResult.IsSuccess);
        Assert.Null(intactResult.NativeImage);
        Assert.Contains(intactResult.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanMalformed
            && diagnostic.Message.Contains("closed-entry inventory", StringComparison.OrdinalIgnoreCase));

        var result = GenericRehydrationEngine.Rehydrate(
            source,
            tamperedArtifact.ArtifactBytes!,
            Options(source, producer.Role.RequestSha256));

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
    public void HostContextIndirectCallbackWithoutRelocationOwnersPassesOwnerRevalidation()
    {
        var source = ElfFixture.HostContextJoinCallbackIntactPie();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        Assert.Empty(parsed.File!.RelaRelocations);
        var entry = Assert.Single(parsed.File.FunctionSymbols, function =>
            function.IsDynamic && function.Name == HostContextContract.EntrySymbol);
        var entryInventoryProvider = (FixtureClosedEntryInventoryEvidenceProvider)
            FixtureClosedEntryInventoryEvidenceProvider.CreateFactory()(parsed.File);
        Assert.True(entryInventoryProvider.TryProveClosedFunctionEntry(
            parsed.File,
            entry,
            entry.Value,
            checked(entry.Value + entry.Size),
            out _), entryInventoryProvider.LastFailure);
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(entry.Table, entry.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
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
                sourceHash,
                requestHash));

        Assert.True(producer.IsSuccess, string.Join(Environment.NewLine, producer.Diagnostics));
        Assert.Contains(producer.Functions, function =>
            function.Function.Table == entry.Table
            && function.Function.TableIndex == entry.TableIndex
            && function.Transformed);

        var decodedArtifact = ProtectedImageCodec.Decode(
            producer.ArtifactBytes!,
            sourceHash,
            producer.Role!.RequestSha256);
        Assert.True(decodedArtifact.IsSuccess, string.Join(Environment.NewLine, decodedArtifact.Diagnostics));
        var snapshotOperation = Assert.Single(
            decodedArtifact.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decodedSnapshot = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes);
        Assert.True(decodedSnapshot.IsSuccess, string.Join(Environment.NewLine, decodedSnapshot.Diagnostics));
        var unwindEvidence = new UnwindFdeOwnerEvidenceProvider(parsed.File);

        var relativeDiagnostics = new DiagnosticBag();
        Assert.True(
            SemanticRelativeRelocationOwnerContract.ValidateSourceElf(
                parsed.File,
                decodedSnapshot.Snapshot!,
                unwindEvidence,
                relativeDiagnostics),
            string.Join(Environment.NewLine, relativeDiagnostics.ToArray()));

        var globDatDiagnostics = new DiagnosticBag();
        Assert.True(
            SemanticGlobDatObjectImportOwnerContract.ValidateSourceElf(
                parsed.File,
                decodedSnapshot.Snapshot!,
                unwindEvidence,
                globDatDiagnostics),
            string.Join(Environment.NewLine, globDatDiagnostics.ToArray()));

        var ownerlessRelativeClaim = new SemanticRelocationBindingExtension(
            SemanticEntityId.RelocationSite("0x2000"),
            new RelocationBinding(
                Aarch64RelocationKind.Relative,
                SemanticTarget.Exact(new VirtualAddress(0x2100)),
                Addend: 0x2100,
                RelocationType: ElfConstants.RArm64Relative,
                RelocationAddress: new VirtualAddress(0x2000)),
            "fixture claim without a source relocation");
        var forgedRelativeSnapshot = CreateSnapshotWithExtension(decodedSnapshot.Snapshot!, ownerlessRelativeClaim);
        var forgedRelativeDiagnostics = new DiagnosticBag();
        Assert.False(SemanticRelativeRelocationOwnerContract.ValidateSourceElf(
            parsed.File,
            forgedRelativeSnapshot,
            unwindEvidence,
            forgedRelativeDiagnostics));
        Assert.Contains(forgedRelativeDiagnostics.ToArray(), diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanMalformed
            && diagnostic.Message.Contains("claims R_AARCH64_RELATIVE owners", StringComparison.Ordinal));

        var ownerlessGlobDatClaim = new SemanticRelocationBindingExtension(
            SemanticEntityId.RelocationSite("0x3000"),
            new RelocationBinding(
                Aarch64RelocationKind.GlobalData,
                SemanticTarget.RuntimeResolved(
                    $"aarch64:elf-data-import:glob-dat@0x3000:facts-sha256={new string('0', 64)}"),
                SymbolIndex: 1,
                RelocationType: ElfConstants.RArm64GlobDat,
                RelocationAddress: new VirtualAddress(0x3000)),
            "fixture claim without a source relocation");
        var forgedGlobDatSnapshot = CreateSnapshotWithExtension(decodedSnapshot.Snapshot!, ownerlessGlobDatClaim);
        var forgedGlobDatDiagnostics = new DiagnosticBag();
        Assert.False(SemanticGlobDatObjectImportOwnerContract.ValidateSourceElf(
            parsed.File,
            forgedGlobDatSnapshot,
            unwindEvidence,
            forgedGlobDatDiagnostics));
        Assert.Contains(forgedGlobDatDiagnostics.ToArray(), diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanMalformed
            && diagnostic.Message.Contains("claims GLOB_DAT relocation owners", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void ProductionDefaultRehydrationRejectsTamperedHostContextCallbackBindingAndProjection()
    {
        var source = HostContextFixtureWithWritableTlsOwner();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var entry = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == HostContextContract.EntrySymbol);
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(entry.Table, entry.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var producer = new ProtectedImageProducer().Emit(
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
        Assert.True(producer.IsSuccess, string.Join(Environment.NewLine, producer.Diagnostics));

        var decodedImage = ProtectedImageCodec.Decode(
            producer.ArtifactBytes!,
            sourceHash,
            producer.Role!.RequestSha256);
        Assert.True(decodedImage.IsSuccess, string.Join(Environment.NewLine, decodedImage.Diagnostics));
        var snapshotOperation = Assert.Single(
            decodedImage.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decodedSnapshot = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes);
        Assert.True(decodedSnapshot.IsSuccess, string.Join(Environment.NewLine, decodedSnapshot.Diagnostics));
        var snapshot = decodedSnapshot.Snapshot!;
        var claim = Assert.Single(snapshot.Extensions.OfType<SemanticIndirectTargetExtension>(), extension =>
            extension.Target.RuntimeBinding?.StartsWith("aarch64:host-context:", StringComparison.Ordinal) == true);
        var forgedTarget = SemanticTarget.RuntimeResolved("aarch64:host-context:emit-diagnostic:v1");
        var forgedClaim = new SemanticIndirectTargetExtension(
            claim.SourceInstruction,
            claim.SourceAddress,
            forgedTarget,
            claim.Diagnostic);
        var forgedInstructions = snapshot.Plan.Instructions.Select(instruction =>
            instruction.SourceVirtualAddress != claim.SourceAddress
                ? instruction
                : new SemanticInstruction(
                    instruction.SourceVirtualAddress,
                    instruction.SourceFileOffset,
                    instruction.Encoding,
                    instruction.Mnemonic,
                    instruction.SourceRange,
                    instruction.Operands,
                    instruction.RegisterEffects,
                    instruction.FlagEffects,
                    instruction.ControlFlow,
                    forgedTarget,
                    instruction.PcRelativeExpression,
                    instruction.LiteralReference,
                    instruction.Relocations,
                    instruction.References.Select(reference => reference.Kind == SemanticReferenceKind.ControlFlowTarget
                        ? reference with { Target = forgedTarget }
                        : reference),
                    instruction.OpaquePreservation)).ToArray();
        var forgedSnapshot = SemanticPlanSnapshotCodec.Create(new SemanticRewritePlan(
            snapshot.AddressMap,
            forgedInstructions,
            snapshot.Plan.Fixups,
            snapshot.Extensions.Select(extension => ReferenceEquals(extension, claim) ? forgedClaim : extension),
            snapshot.Plan.Diagnostics));
        Assert.True(forgedSnapshot.IsSuccess, string.Join(Environment.NewLine, forgedSnapshot.Diagnostics));
        var forgedOperations = decodedImage.Image.Operations.Select(operation =>
            operation is ProtectedImageSemanticPlanSnapshot
                ? new ProtectedImageSemanticPlanSnapshot(forgedSnapshot.Snapshot!)
                : operation).ToArray();
        var forgedArtifact = ProtectedImageCodec.Encode(decodedImage.Image with { Operations = forgedOperations });
        Assert.True(forgedArtifact.IsSuccess, string.Join(Environment.NewLine, forgedArtifact.Diagnostics));

        var result = GenericRehydrationEngine.Rehydrate(
            source,
            forgedArtifact.ArtifactBytes!,
            new RehydrationOptions(
                sourceHash,
                producer.Role.RequestSha256,
                UnitId,
                ProtectedImageProfile.HostContextEntry,
                ProducerId,
                ProducerBuild,
                ConsumerId,
                ConsumerBuild,
                HostContextContract.EntrySymbol));

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanMalformed
            && diagnostic.Message.Contains("HostContext callback", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void ProductionDefaultRehydrationRejectsOmittedHostContextCallbackClaim()
    {
        var source = HostContextFixtureWithWritableTlsOwner();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var entry = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == HostContextContract.EntrySymbol);
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(entry.Table, entry.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var producer = new ProtectedImageProducer().Emit(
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
        Assert.True(producer.IsSuccess, string.Join(Environment.NewLine, producer.Diagnostics));

        var decodedImage = ProtectedImageCodec.Decode(
            producer.ArtifactBytes!,
            sourceHash,
            producer.Role!.RequestSha256);
        Assert.True(decodedImage.IsSuccess, string.Join(Environment.NewLine, decodedImage.Diagnostics));
        var snapshotOperation = Assert.Single(
            decodedImage.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decodedSnapshot = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes);
        Assert.True(decodedSnapshot.IsSuccess, string.Join(Environment.NewLine, decodedSnapshot.Diagnostics));
        var snapshot = decodedSnapshot.Snapshot!;
        Assert.Contains(snapshot.Extensions.OfType<SemanticIndirectTargetExtension>(), extension =>
            extension.Target.RuntimeBinding?.StartsWith("aarch64:host-context:", StringComparison.Ordinal) == true);
        var withoutCallbackClaims = SemanticPlanSnapshotCodec.Create(new SemanticRewritePlan(
            snapshot.AddressMap,
            snapshot.Plan.Instructions,
            snapshot.Plan.Fixups,
            snapshot.Extensions.Where(extension => extension is not SemanticIndirectTargetExtension target
                || target.Target.RuntimeBinding?.StartsWith("aarch64:host-context:", StringComparison.Ordinal) != true),
            snapshot.Plan.Diagnostics));
        Assert.True(withoutCallbackClaims.IsSuccess, string.Join(Environment.NewLine, withoutCallbackClaims.Diagnostics));
        var forgedOperations = decodedImage.Image.Operations.Select(operation =>
            operation is ProtectedImageSemanticPlanSnapshot
                ? new ProtectedImageSemanticPlanSnapshot(withoutCallbackClaims.Snapshot!)
                : operation).ToArray();
        var forgedArtifact = ProtectedImageCodec.Encode(decodedImage.Image with { Operations = forgedOperations });
        Assert.True(forgedArtifact.IsSuccess, string.Join(Environment.NewLine, forgedArtifact.Diagnostics));

        var result = GenericRehydrationEngine.Rehydrate(
            source,
            forgedArtifact.ArtifactBytes!,
            new RehydrationOptions(
                sourceHash,
                producer.Role.RequestSha256,
                UnitId,
                ProtectedImageProfile.HostContextEntry,
                ProducerId,
                ProducerBuild,
                ConsumerId,
                ConsumerBuild,
                HostContextContract.EntrySymbol));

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
    public void OperationStreamMaterializesDeterministicDistinctAndReparsedNativeImage()
    {
        var source = CreateSourceWithProgramHeaderSlot();
        var emitted = Emit(source);
        var options = Options(source, emitted.Role!.RequestSha256);

        var first = GenericRehydrationEngine.Rehydrate(source, emitted.ArtifactBytes!, options);
        var second = GenericRehydrationEngine.Rehydrate(source, emitted.ArtifactBytes!, options);

        Assert.True(first.IsSuccess, string.Join(Environment.NewLine, first.Diagnostics));
        Assert.True(second.IsSuccess, string.Join(Environment.NewLine, second.Diagnostics));
        Assert.NotNull(first.NativeImage);
        Assert.Equal(first.NativeImage!.Bytes, second.NativeImage!.Bytes);
        Assert.NotEqual(Sha256(source), first.NativeImage.Descriptor.NativeImageSha256);
        Assert.NotEqual(Sha256(emitted.ArtifactBytes!), first.NativeImage.Descriptor.NativeImageSha256);
        Assert.Equal(first.Record.NativeImageSha256, first.NativeImage.Descriptor.NativeImageSha256);
        Assert.Equal(UnitId, first.Record.UnitId);
        Assert.Equal("outer-execveat", first.Record.Profile);
        Assert.Equal("outer-execveat-validated", first.Record.ProfileValidationStatus);
        Assert.Equal("kernel.execveat-at-empty-path", first.Record.LoaderIdentity);
        Assert.Equal("kernel.execveat-at-empty-path", first.NativeImage.Descriptor.LoaderIdentity);
        Assert.Equal(ConsumerId, first.Record.ConsumerId);
        Assert.Equal("passed", first.Record.Status);
        Assert.True(ElfParser.Parse(first.NativeImage.Bytes).IsSuccess);
        Assert.Contains(first.NativeImage.ParsedImage.ProgramHeaders, header =>
            header.Type == ElfConstants.PtLoad
            && header.Flags == (ElfConstants.PfR | ElfConstants.PfX)
            && header.Offset >= (ulong)source.Length);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void RehydrationAndLayoutIgnoreUnknownBytesInAnUnselectedExecutableFunction()
    {
        var source = CreateSourceWithProgramHeaderSlot();
        var parsed = ElfParser.Parse(source);
        Assert.NotNull(parsed.File);
        var unrelated = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.Table == ElfSymbolTableKind.Static && function.TableIndex == 21);
        Assert.True(unrelated.Size >= sizeof(uint));
        Assert.True(parsed.File.LoadMap.TryVirtualAddressToFileOffset(
            unrelated.Value,
            sizeof(uint),
            out var unrelatedOffset));
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(checked((int)unrelatedOffset)),
            0xFFFFFFFF);

        var emitted = Emit(source);
        var result = GenericRehydrationEngine.Rehydrate(
            source,
            emitted.ArtifactBytes!,
            Options(source, emitted.Role!.RequestSha256));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.NativeImage);
        Assert.NotNull(result.NativeImage!.LayoutEvidence);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void RehydrationAcceptsAValidNonTlsSemanticSnapshotHandoff()
    {
        var source = ElfFixture.ExactIndirectBranchFunctionPie();
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByAddress(0x1200) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var emitted = new ProtectedImageProducer().Emit(
            source,
            request,
            new ProtectedImageProducerOptions(
                UnitId,
                ProtectedImageProfile.OuterExecveat,
                ProducerId,
                ProducerBuild,
                ConsumerId,
                sourceHash,
                requestHash));
        Assert.True(emitted.IsSuccess, string.Join(Environment.NewLine, emitted.Diagnostics));
        var decoded = ProtectedImageCodec.Decode(emitted.ArtifactBytes!).Image!;
        var snapshotOperation = Assert.Single(
            decoded.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var result = GenericRehydrationEngine.Rehydrate(
            source,
            emitted.ArtifactBytes!,
            Options(source, emitted.Role!.RequestSha256));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.NativeImage);
        Assert.Equal("passed", result.Record.Status);
        Assert.DoesNotContain(
            result.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.ProtectedImageMalformed);
        Assert.NotEmpty(snapshotOperation.CanonicalBytes);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void RelativeJumpTableSnapshotFlowsThroughSharedLayoutAndReparse()
    {
        var source = ElfFixture.RelativeJumpTableFunctionPie();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var selected = Assert.Single(
            parsed.File!.FunctionSymbols,
            function => function.Table == ElfSymbolTableKind.Static
                && function.Value == 0x1200);
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, selected.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var emitted = new ProtectedImageProducer().Emit(
            source,
            request,
            new ProtectedImageProducerOptions(
                UnitId,
                ProtectedImageProfile.OuterExecveat,
                ProducerId,
                ProducerBuild,
                ConsumerId,
                sourceHash,
                requestHash));
        Assert.True(emitted.IsSuccess, string.Join(Environment.NewLine, emitted.Diagnostics));

        var decoded = ProtectedImageCodec.Decode(emitted.ArtifactBytes!, sourceHash, requestHash);
        Assert.True(decoded.IsSuccess, string.Join(Environment.NewLine, decoded.Diagnostics));
        var snapshot = Assert.Single(
            decoded.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        Assert.NotEmpty(snapshot.CanonicalBytes);

        var result = GenericRehydrationEngine.Rehydrate(
            source,
            emitted.ArtifactBytes!,
            Options(source, emitted.Role!.RequestSha256));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.NativeImage);
        Assert.NotNull(result.NativeImage!.LayoutEvidence);
        Assert.Contains(
            result.NativeImage.LayoutEvidence!.JumpTableEdits,
            edit => edit.Kind == ElfLayoutEditKind.JumpTableEntry);
        Assert.Equal(RehydrationRecord.PassedStatus, result.Record.Status);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void RehydrationReprovesNoReturnGuardFallthroughFromSourceBytes()
    {
        var source = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, JumpTableGuardReentryFixturePath));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        Assert.Contains(parsed.File!.RelaRelocations, relocation => relocation.Type == ElfConstants.RArm64Relative);
        Assert.Contains(parsed.File.RelaRelocations, relocation => relocation.Type == ElfConstants.RArm64GlobDat);
        var main = Assert.Single(parsed.File.FunctionSymbols, function => function.IsDynamic && function.Name == "main");
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(main.Table, main.TableIndex, main.Name, main.Value) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var emitted = new ProtectedImageProducer().Emit(
            source,
            request,
            new ProtectedImageProducerOptions(
                UnitId,
                ProtectedImageProfile.OuterExecveat,
                ProducerId,
                ProducerBuild,
                ConsumerId,
                Sha256(source),
                requestHash));
        Assert.True(emitted.IsSuccess, string.Join(Environment.NewLine, emitted.Diagnostics));

        var decoded = ProtectedImageCodec.Decode(emitted.ArtifactBytes!, Sha256(source), requestHash);
        Assert.True(decoded.IsSuccess, string.Join(Environment.NewLine, decoded.Diagnostics));
        var snapshotOperation = Assert.Single(decoded.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var snapshot = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes).Snapshot!;
        Assert.Contains(snapshot.Plan.Fixups, fixup =>
            fixup.Kind == SemanticFixupKind.Branch26
            && fixup.Target.SourceAddress is { } target
            && (target.Value < main.Value || target.Value >= main.Value + main.Size));

        var intactResult = GenericRehydrationEngine.Rehydrate(
            source,
            emitted.ArtifactBytes!,
            Options(source, requestHash));
        Assert.True(intactResult.IsSuccess, string.Join(Environment.NewLine, intactResult.Diagnostics));
        Assert.NotNull(intactResult.NativeImage);
        Assert.Equal(RehydrationRecord.PassedStatus, intactResult.Record.Status);

        var guard = Assert.Single(parsed.File.FunctionSymbols, function => function.Name == "guard_noreturn");
        Assert.True(parsed.File.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(guard.Value),
            sizeof(uint),
            out var guardFileOffset));
        var changedSource = source.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(
            changedSource.AsSpan(checked((int)guardFileOffset.Value), sizeof(uint)),
            0xd65f03c0u); // RET replaces the source-proved local no-return loop.
        var reboundArtifact = ProtectedImageCodec.Encode(decoded.Image with { SourceSha256 = Sha256(changedSource) });
        Assert.True(reboundArtifact.IsSuccess, string.Join(Environment.NewLine, reboundArtifact.Diagnostics));

        var result = GenericRehydrationEngine.Rehydrate(
            changedSource,
            reboundArtifact.ArtifactBytes!,
            Options(changedSource, requestHash));

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanMalformed
            && diagnostic.Message.Contains("reanalyzed for RELATIVE relocation ownership", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(ProtectedImageProfile.OuterExecveat)]
    [InlineData(ProtectedImageProfile.HostContextEntry)]
    [Trait("Category", "Rehydration")]
    public void RehydrationRevalidatesGlobDatIndirectCallWithExternalTailFixup(ProtectedImageProfile profile)
    {
        var source = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, GlobDatIndirectTailFixturePath));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        Assert.DoesNotContain(parsed.File!.RelaRelocations, relocation => relocation.Type == ElfConstants.RArm64Relative);
        Assert.Single(parsed.File.RelaRelocations, relocation => relocation.Type == ElfConstants.RArm64GlobDat);
        var entry = Assert.Single(parsed.File.FunctionSymbols, function =>
            function.IsDynamic && function.Name == HostContextContract.EntrySymbol);
        if (profile == ProtectedImageProfile.HostContextEntry)
        {
            var proofContext = HostContextProofContextFactory.TryCreate(parsed.File, profile, entry.Name);
            Assert.True(
                proofContext?.ClosedEntryEvidence is not null,
                proofContext?.ClosedEntryFailureDiagnostic?.Message);
        }
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(entry.Table, entry.TableIndex, entry.Name, entry.Value) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceSha256 = Sha256(source);
        var requestSha256 = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var unitId = profile == ProtectedImageProfile.HostContextEntry
            ? "dynamic-import.tail-fixup.glibc.host-context-entry"
            : "dynamic-import.tail-fixup.glibc.outer-execveat";
        Func<ElfFile, IAarch64IndirectCallFunctionOwnerEvidenceProvider> providerFactory =
            profile == ProtectedImageProfile.HostContextEntry
                ? HostContextOnlyClosedEntryEvidenceProvider.CreateFactory()
                : SyntheticClosedEntryEvidenceProvider.CreateFactory();
        var producerContextFactoryCalls = 0;
        var emitted = new ProtectedImageProducer(new ProtectionWorkflow(
                new FunctionProtectionService(providerFactory)))
            .Emit(
                source,
                request,
                new ProtectedImageProducerOptions(
                    unitId,
                    profile,
                    ProducerId,
                    ProducerBuild,
                    ConsumerId,
                    sourceSha256,
                    requestSha256)
                {
                    HostContextProofContextProviderFactory = (file, expectedProfile, entrySymbol) =>
                    {
                        producerContextFactoryCalls++;
                        return HostContextProofContextFactory.TryCreate(file, expectedProfile, entrySymbol);
                    },
                });
        Assert.True(emitted.IsSuccess, string.Join(Environment.NewLine, emitted.Diagnostics));
        Assert.Equal(profile == ProtectedImageProfile.HostContextEntry ? 1 : 0, producerContextFactoryCalls);

        var decoded = ProtectedImageCodec.Decode(emitted.ArtifactBytes!, sourceSha256, requestSha256);
        Assert.True(decoded.IsSuccess, string.Join(Environment.NewLine, decoded.Diagnostics));
        var snapshotOperation = Assert.Single(decoded.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var snapshot = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes);
        Assert.True(snapshot.IsSuccess, string.Join(Environment.NewLine, snapshot.Diagnostics));
        Assert.Contains(snapshot.Snapshot!.Plan.Fixups, fixup =>
            fixup.Kind == SemanticFixupKind.Branch26
            && fixup.SourceAddress.Value >= entry.Value
            && fixup.SourceAddress.Value < entry.Value + entry.Size
            && fixup.Target.SourceAddress is { } target
            && (target.Value < entry.Value || target.Value >= entry.Value + entry.Size));

        var snapshotlessArtifact = ProtectedImageCodec.Encode(decoded.Image with
        {
            Operations = decoded.Image.Operations
                .Where(operation => operation is not ProtectedImageSemanticPlanSnapshot)
                .ToArray(),
        });
        Assert.True(snapshotlessArtifact.IsSuccess, string.Join(Environment.NewLine, snapshotlessArtifact.Diagnostics));
        var rejectedContextFactoryCalls = 0;
        var rejected = GenericRehydrationEngine.Rehydrate(
            source,
            snapshotlessArtifact.ArtifactBytes!,
            new RehydrationOptions(
                sourceSha256,
                requestSha256,
                unitId,
                profile,
                ProducerId,
                ProducerBuild,
                ConsumerId,
                ConsumerBuild,
                ExpectedEntrySymbol: HostContextContract.EntrySymbol)
            {
                HostContextProofContextProviderFactory = (file, expectedProfile, entrySymbol) =>
                {
                    rejectedContextFactoryCalls++;
                    return null;
                },
            });
        Assert.False(rejected.IsSuccess);
        Assert.Null(rejected.NativeImage);
        Assert.Equal(0, rejectedContextFactoryCalls);
        Assert.Contains(rejected.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.ProtectedImageMalformed);

        var contextFactoryCalls = 0;
        var options = new RehydrationOptions(
            sourceSha256,
            requestSha256,
            unitId,
            profile,
            ProducerId,
            ProducerBuild,
            ConsumerId,
            ConsumerBuild,
            ExpectedEntrySymbol: profile == ProtectedImageProfile.HostContextEntry
                ? HostContextContract.EntrySymbol
                : null)
        {
            IndirectCallOwnerEvidenceProviderFactory = providerFactory,
            HostContextProofContextProviderFactory = (file, expectedProfile, entrySymbol) =>
            {
                contextFactoryCalls++;
                return HostContextProofContextFactory.TryCreate(file, expectedProfile, entrySymbol);
            },
        };
        var result = GenericRehydrationEngine.Rehydrate(source, emitted.ArtifactBytes!, options);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.Equal(profile == ProtectedImageProfile.HostContextEntry ? 1 : 0, contextFactoryCalls);
        Assert.NotNull(result.NativeImage);
        Assert.Equal(RehydrationRecord.PassedStatus, result.Record.Status);
        Assert.True(ElfParser.Parse(result.NativeImage!.Bytes).IsSuccess);
    }

    [Theory]
    [InlineData("source-digest")]
    [InlineData("artifact-decode")]
    [InlineData("source-profile")]
    [Trait("Category", "Rehydration")]
    public void RejectedHostContextRehydrationDoesNotConstructSourceProofProviders(string rejection)
    {
        var source = rejection == "source-profile"
            ? ElfFixture.TlsStaticRelocationPie()
            : File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, HostContextDynamicImportFixturePath));
        var sourceSha256 = Sha256(source);
        var providerFactoryCalls = 0;
        var hostContextFactoryCalls = 0;
        var unitId = "rejected-host-context-proof-work";
        var selectors = new[] { "rejected-entry-a", "rejected-entry-b" };
        var passes = new[] { ProtectionPass.ControlFlowFlattening };
        var requestSha256 = ProtectedImageCodec.ComputeRequestSha256(selectors, passes);
        var encodedArtifact = ProtectedImageCodec.Encode(new ProtectedImageDocument(
            unitId,
            ProtectedImageProfile.HostContextEntry,
            sourceSha256,
            ProducerId,
            ProducerBuild,
            ConsumerId,
            requestSha256,
            selectors,
            passes,
            new ProtectedImageOperation[]
            {
                new ProtectedImageEmitRegion(1, new VirtualAddress(0x1000), sizeof(uint), new byte[sizeof(uint)]),
                new ProtectedImageEntryBranchFixup(1, 1, new VirtualAddress(0x1000), 0, 0, ProtectedImageFixupKind.Aarch64Branch26),
                new ProtectedImageEmitRegion(2, new VirtualAddress(0x2000), sizeof(uint), new byte[sizeof(uint)]),
                new ProtectedImageEntryBranchFixup(2, 2, new VirtualAddress(0x2000), 0, 0, ProtectedImageFixupKind.Aarch64Branch26),
            }));
        Assert.True(encodedArtifact.IsSuccess, string.Join(Environment.NewLine, encodedArtifact.Diagnostics));
        var expectedSourceSha256 = rejection == "source-digest"
            ? new string('0', sourceSha256.Length)
            : sourceSha256;
        var options = new RehydrationOptions(
            expectedSourceSha256,
            requestSha256,
            unitId,
            ProtectedImageProfile.HostContextEntry,
            ProducerId,
            ProducerBuild,
            ConsumerId,
            ConsumerBuild,
            ExpectedEntrySymbol: HostContextContract.EntrySymbol)
        {
            IndirectCallOwnerEvidenceProviderFactory = file =>
            {
                providerFactoryCalls++;
                return new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(file));
            },
            HostContextProofContextProviderFactory = (_, _, _) =>
            {
                hostContextFactoryCalls++;
                return null;
            },
        };

        var artifactBytes = rejection == "artifact-decode"
            ? new byte[128]
            : encodedArtifact.ArtifactBytes!;
        var result = GenericRehydrationEngine.Rehydrate(source, artifactBytes, options);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Equal(0, providerFactoryCalls);
        Assert.Equal(0, hostContextFactoryCalls);
        Assert.Contains(result.Diagnostics, diagnostic => rejection == "source-digest"
            ? diagnostic.Code == DiagnosticCode.ProtectedImageSourceMismatch
            : rejection == "source-profile"
                ? diagnostic.Code == DiagnosticCode.UnsupportedPackInput
                : diagnostic.Code == DiagnosticCode.ProtectedImageMalformed);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void RejectsTransformedTlsRelocationWhenSemanticSnapshotIsMissing()
    {
        var source = ElfFixture.TlsStaticRelocationPie();
        var selectors = new[] { "tls-fixture" };
        var passes = new[] { ProtectionPass.ControlFlowFlattening };
        var requestSha256 = ProtectedImageCodec.ComputeRequestSha256(selectors, passes);
        var sourceSha256 = Sha256(source);
        var image = new ProtectedImageDocument(
            "tls-fixture",
            ProtectedImageProfile.OuterExecveat,
            sourceSha256,
            "tls-test-producer",
            ProducerBuild,
            ConsumerId,
            requestSha256,
            selectors,
            passes,
            new ProtectedImageOperation[]
            {
                new ProtectedImageEmitRegion(1, new VirtualAddress(0x1200), sizeof(uint), new byte[] { 0, 0, 0, 0 }),
                new ProtectedImageEntryBranchFixup(
                    1,
                    1,
                    new VirtualAddress(0x1200),
                    0,
                    0,
                    ProtectedImageFixupKind.Aarch64Branch26),
            });
        var artifact = ProtectedImageCodec.Encode(image);
        Assert.True(artifact.IsSuccess, string.Join(Environment.NewLine, artifact.Diagnostics));
        var options = new RehydrationOptions(
            sourceSha256,
            requestSha256,
            image.UnitId,
            image.Profile,
            image.ProducerId,
            ProducerBuild,
            ConsumerId,
            ConsumerBuild);

        var result = GenericRehydrationEngine.Rehydrate(source, artifact.ArtifactBytes!, options);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void OccupiedProgramHeaderTableUsesRelocatedTableWithoutNativeImageFallback()
    {
        var source = File.ReadAllBytes(FixturePath);
        var emitted = Emit(source);
        var result = GenericRehydrationEngine.Rehydrate(source, emitted.ArtifactBytes!, Options(source, emitted.Role!.RequestSha256));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.NativeImage);
        Assert.NotNull(result.NativeImage!.LayoutEvidence);
        Assert.Equal(ElfLayoutStrategy.RelocatedProgramHeaderTable, result.NativeImage.LayoutEvidence!.Strategy);
        Assert.Equal("relocated-program-header-table", result.Record.LayoutStrategy);
        Assert.Equal(ElfConstants.PtLoad, result.NativeImage.ParsedImage.ProgramHeaders[^1].Type);
        Assert.True(result.NativeImage.ParsedImage.Header.ProgramHeaderOffset >= (ulong)source.Length);
        Assert.Equal(
            (ushort)(ElfParser.Parse(source).File!.Header.ProgramHeaderCount + 1),
            result.NativeImage.ParsedImage.Header.ProgramHeaderCount);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void SourceRequestProfileProducerAndConsumerBindingsFailClosed()
    {
        var source = CreateSourceWithProgramHeaderSlot();
        var emitted = Emit(source);
        var image = ProtectedImageCodec.Decode(emitted.ArtifactBytes!, Sha256(source)).Image!;
        var artifact = emitted.ArtifactBytes!;
        var baseline = Options(source, image.RequestSha256);

        AssertFailure(baseline with { ExpectedSourceSha256 = new string('c', 64) }, source, artifact, DiagnosticCode.ProtectedImageSourceMismatch);
        AssertFailure(baseline with { ExpectedRequestSha256 = new string('d', 64) }, source, artifact, DiagnosticCode.ProtectedImageRequestMismatch);
        AssertFailure(baseline with { ExpectedProfile = ProtectedImageProfile.HostContextEntry }, source, artifact, DiagnosticCode.ProtectedImageProfileMismatch);
        AssertFailure(baseline with { ExpectedProducerId = "other.producer" }, source, artifact, DiagnosticCode.ProtectedImageRoleMismatch);
        AssertFailure(baseline with { ExpectedProducerBuildSha256 = new string('e', 64) }, source, artifact, DiagnosticCode.ProtectedImageRoleMismatch);
        AssertFailure(baseline with { ExpectedConsumerId = "other.consumer.v1" }, source, artifact, DiagnosticCode.ProtectedImageConsumerMismatch);

        var tampered = artifact.ToArray();
        tampered[^1] ^= 0x80;
        AssertFailure(baseline, source, tampered, DiagnosticCode.ProtectedImageIntegrityMismatch);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void PublisherAtomicallyRetainsSuccessRecordsAndOmitsNativeImageOnFailure()
    {
        var source = CreateSourceWithProgramHeaderSlot();
        var emitted = Emit(source);
        var result = GenericRehydrationEngine.Rehydrate(source, emitted.ArtifactBytes!, Options(source, emitted.Role!.RequestSha256));
        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        using var directory = new TemporaryDirectory();
        var nativePath = directory.Path("native-image.bin");
        var rolePath = directory.Path("native-image.json");
        var recordPath = directory.Path("rehydration.json");

        var publication = RehydrationPublisher.Publish(result, nativePath, rolePath, recordPath);

        Assert.True(publication.Published, string.Join(Environment.NewLine, publication.Diagnostics));
        Assert.Equal(result.NativeImage!.Bytes, File.ReadAllBytes(nativePath));
        using var roleDocument = JsonDocument.Parse(File.ReadAllText(rolePath));
        Assert.Equal("native-image", roleDocument.RootElement.GetProperty("artifactRole").GetString());
        Assert.Equal(result.Record.NativeImageSha256, roleDocument.RootElement.GetProperty("nativeImageSha256").GetString());
        Assert.Equal(Sha256(File.ReadAllBytes(recordPath)), roleDocument.RootElement.GetProperty("rehydrationRecordSha256").GetString());
        Assert.Empty(Directory.GetFiles(directory.Root, "*.tmp", SearchOption.AllDirectories));

        var failed = GenericRehydrationEngine.Rehydrate(
            File.ReadAllBytes(FixturePath),
            emitted.ArtifactBytes!,
            Options(File.ReadAllBytes(FixturePath), emitted.Role!.RequestSha256));
        var failedDirectory = Directory.CreateTempSubdirectory("urprotect-rehydration-failure-");
        try
        {
            var failedPublication = RehydrationPublisher.Publish(
                failed,
                System.IO.Path.Combine(failedDirectory.FullName, "native-image.bin"),
                System.IO.Path.Combine(failedDirectory.FullName, "native-image.json"),
                System.IO.Path.Combine(failedDirectory.FullName, "rehydration.json"));
            Assert.True(failedPublication.Published, string.Join(Environment.NewLine, failedPublication.Diagnostics));
            Assert.False(File.Exists(System.IO.Path.Combine(failedDirectory.FullName, "native-image.bin")));
            Assert.False(File.Exists(System.IO.Path.Combine(failedDirectory.FullName, "native-image.json")));
            using var failedRecord = JsonDocument.Parse(File.ReadAllText(System.IO.Path.Combine(failedDirectory.FullName, "rehydration.json")));
            Assert.Equal("failed", failedRecord.RootElement.GetProperty("status").GetString());
            Assert.False(failedRecord.RootElement.TryGetProperty("nativeImageSha256", out _));
        }
        finally
        {
            failedDirectory.Delete(recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void PublisherRetainsLargeUnwindEditsAsCompactNativeImageBoundSummaries()
    {
        var source = CreateSourceWithProgramHeaderSlot();
        var emitted = Emit(source);
        var result = GenericRehydrationEngine.Rehydrate(
            source,
            emitted.ArtifactBytes!,
            Options(source, emitted.Role!.RequestSha256));
        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));

        var originalBytes = result.NativeImage!.Bytes;
        // Large synthetic replacement bytes isolate the serializer bound; the output range is retained exactly.
        var appendedBytes = new byte[1_100_000];
        for (var index = 0; index < appendedBytes.Length; index++)
        {
            appendedBytes[index] = (byte)(index % 251);
        }
        var nativeBytes = new byte[originalBytes.Length + appendedBytes.Length];
        originalBytes.CopyTo(nativeBytes, 0);
        appendedBytes.CopyTo(nativeBytes, originalBytes.Length);
        var nativeHash = Sha256(nativeBytes);
        var evidence = result.Record.LayoutEvidence! with
        {
            OutputLength = (ulong)nativeBytes.Length,
            OutputSha256 = nativeHash,
            UnwindEdits = new[]
            {
                new ElfLayoutByteEdit(
                    new FileOffset((ulong)originalBytes.Length),
                    appendedBytes,
                    ElfLayoutEditKind.UnwindMetadata),
            },
        };
        var nativeImage = result.NativeImage with
        {
            Bytes = nativeBytes,
            Descriptor = result.NativeImage.Descriptor with
            {
                NativeImageSha256 = nativeHash,
                NativeImageSize = nativeBytes.LongLength,
            },
            LayoutEvidence = evidence,
        };
        var record = result.Record with
        {
            NativeImageSha256 = nativeHash,
            NativeImageSize = nativeBytes.LongLength,
            LayoutEvidence = evidence,
        };
        var expandedResult = new RehydrationResult(nativeImage, record, result.Diagnostics);

        using var directory = new TemporaryDirectory();
        var publication = RehydrationPublisher.Publish(
            expandedResult,
            directory.Path("native-image.bin"),
            directory.Path("native-image.json"),
            directory.Path("rehydration.json"));

        Assert.True(publication.Published, string.Join(Environment.NewLine, publication.Diagnostics));
        var recordBytes = File.ReadAllBytes(directory.Path("rehydration.json"));
        Assert.True(recordBytes.Length < 1024 * 1024);
        using var document = JsonDocument.Parse(recordBytes);
        var reportProjection = RehydrationPublisher.CreateRecordJsonProjection(expandedResult.Record);
        Assert.Equal(JsonSerializer.Serialize(document.RootElement), JsonSerializer.Serialize(reportProjection));
        var layout = document.RootElement.GetProperty("layoutEvidence");
        Assert.Equal(4, layout.GetProperty("schemaVersion").GetInt32());
        var edit = Assert.Single(layout.GetProperty("unwindEdits").EnumerateArray());
        Assert.Equal((ulong)originalBytes.Length, edit.GetProperty("offset").GetProperty("value").GetUInt64());
        Assert.Equal(appendedBytes.Length, edit.GetProperty("byteLength").GetInt32());
        Assert.Equal(Sha256(appendedBytes), edit.GetProperty("bytesSha256").GetString());
        Assert.False(edit.TryGetProperty("bytes", out _));

        var mismatchedEditBytes = appendedBytes.ToArray();
        mismatchedEditBytes[^1] ^= 0x01;
        var mismatchedEvidence = evidence with
        {
            UnwindEdits = new[]
            {
                new ElfLayoutByteEdit(
                    new FileOffset((ulong)originalBytes.Length),
                    mismatchedEditBytes,
                    ElfLayoutEditKind.UnwindMetadata),
            },
        };
        var mismatchedResult = expandedResult with
        {
            Record = expandedResult.Record with { LayoutEvidence = mismatchedEvidence },
        };
        var rejected = RehydrationPublisher.Publish(
            mismatchedResult,
            directory.Path("mismatched-native-image.bin"),
            directory.Path("mismatched-native-image.json"),
            directory.Path("mismatched-rehydration.json"));
        Assert.False(rejected.Published);
        Assert.False(File.Exists(directory.Path("mismatched-native-image.bin")));
        Assert.False(File.Exists(directory.Path("mismatched-native-image.json")));
        Assert.False(File.Exists(directory.Path("mismatched-rehydration.json")));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void PublisherRejectsPartialOrMismatchedSuccessBindings()
    {
        var source = CreateSourceWithProgramHeaderSlot();
        var emitted = Emit(source);
        var result = GenericRehydrationEngine.Rehydrate(source, emitted.ArtifactBytes!, Options(source, emitted.Role!.RequestSha256));
        Assert.True(result.IsSuccess);
        using var directory = new TemporaryDirectory();
        var imagePath = directory.Path("native-image.bin");
        var rolePath = directory.Path("native-image.json");
        var recordPath = directory.Path("rehydration.json");
        File.WriteAllText(rolePath, "preexisting");

        var publication = RehydrationPublisher.Publish(result, imagePath, rolePath, recordPath);

        Assert.False(publication.Published);
        Assert.False(File.Exists(imagePath));
        Assert.Equal("preexisting", File.ReadAllText(rolePath));
        Assert.False(File.Exists(recordPath));
        Assert.Empty(Directory.GetFiles(directory.Root, "*.tmp", SearchOption.AllDirectories));
    }

    private static void AssertFailure(
        RehydrationOptions options,
        byte[] source,
        byte[] artifact,
        DiagnosticCode expectedCode)
    {
        var result = GenericRehydrationEngine.Rehydrate(source, artifact, options);
        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Equal(RehydrationRecord.FailedStatus, result.Record.Status);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == expectedCode);
    }

    private static byte[] HostContextFixtureWithWritableTlsOwner()
    {
        var source = ElfFixture.HostContextJoinCallbackIntactPie();
        var firstLoadFlagsOffset = ElfFixture.FirstProgramHeaderOffset + ElfProgramHeaderOffsets.Flags;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(firstLoadFlagsOffset),
            ElfConstants.PfR | ElfConstants.PfW);
        return source;
    }

    private static byte[] CreateSourceWithProgramHeaderSlot()
    {
        var bytes = File.ReadAllBytes(FixturePath);
        var parsed = ElfParser.Parse(bytes);
        Assert.NotNull(parsed.File);
        var relroIndex = parsed.File!.ProgramHeaders
            .Select((header, index) => (header, index))
            .Where(item => item.header.Type == ElfConstants.PtGnuRelro)
            .Select(item => item.index)
            .Single();
        var programHeaderOffset = checked(parsed.File.Header.ProgramHeaderOffset
            + checked((ulong)relroIndex * parsed.File.Header.ProgramHeaderEntrySize));
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(
            bytes.AsSpan(checked((int)programHeaderOffset), sizeof(uint)),
            ElfConstants.PtNull);
        return bytes;
    }

    private static ProtectedImageEmissionResult Emit(byte[] source)
    {
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Static, 23) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var options = new ProtectedImageProducerOptions(
            UnitId,
            ProtectedImageProfile.OuterExecveat,
            ProducerId,
            ProducerBuild,
            ConsumerId,
            sourceHash,
            requestHash);
        var result = new ProtectedImageProducer().Emit(source, request, options);
        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        return result;
    }

    private static RehydrationOptions Options(byte[] source, string requestHash) => new(
        Sha256(source),
        requestHash,
        UnitId,
        ProtectedImageProfile.OuterExecveat,
        ProducerId,
        ProducerBuild,
        ConsumerId,
        ConsumerBuild);

    private static SemanticPlanSnapshot CreateSnapshotWithExtension(
        SemanticPlanSnapshot snapshot,
        ISemanticPlanExtension extension)
    {
        var result = SemanticPlanSnapshotCodec.Create(new SemanticRewritePlan(
            snapshot.AddressMap,
            snapshot.Plan.Instructions,
            snapshot.Plan.Fixups,
            snapshot.Extensions.Append(extension),
            snapshot.Plan.Diagnostics));
        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        return result.Snapshot!;
    }

    private static string Sha256(ReadOnlySpan<byte> bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    private sealed class HostContextOnlyClosedEntryEvidenceProvider : IAarch64IndirectCallFunctionOwnerEvidenceProvider
    {
        private readonly IndirectCallFunctionOwnerEvidenceProvider ownerProvider;

        private HostContextOnlyClosedEntryEvidenceProvider(ElfFile source)
        {
            ownerProvider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(source));
        }

        public static Func<ElfFile, IAarch64IndirectCallFunctionOwnerEvidenceProvider> CreateFactory() =>
            file => new HostContextOnlyClosedEntryEvidenceProvider(file);

        public bool TryResolveFunctionOwner(
            ElfFile file,
            ulong targetAddress,
            out Aarch64IndirectCallFunctionOwnerEvidence? evidence) =>
            ownerProvider.TryResolveFunctionOwner(file, targetAddress, out evidence);

        public bool TryResolveRelativeFunctionPointerOwner(
            ElfFile file,
            ulong slotAddress,
            RelaRelocation relocation,
            out Aarch64RelativeFunctionPointerOwnerEvidence? evidence) =>
            ownerProvider.TryResolveRelativeFunctionPointerOwner(file, slotAddress, relocation, out evidence);

        public bool TryProveClosedFunctionEntry(
            ElfFile file,
            ElfFunctionSymbol selectedFunction,
            ulong functionStart,
            ulong functionEnd,
            out Aarch64IndirectCallClosedEntryEvidence? evidence)
        {
            evidence = null;
            return false;
        }
    }

    private sealed class SyntheticClosedEntryEvidenceProvider : IAarch64IndirectCallFunctionOwnerEvidenceProvider
    {
        private readonly ElfFile source;
        private readonly IndirectCallFunctionOwnerEvidenceProvider ownerProvider;

        private SyntheticClosedEntryEvidenceProvider(ElfFile source)
        {
            this.source = source;
            ownerProvider = new IndirectCallFunctionOwnerEvidenceProvider(new UnwindFdeOwnerEvidenceProvider(source));
        }

        public static Func<ElfFile, IAarch64IndirectCallFunctionOwnerEvidenceProvider> CreateFactory() =>
            file => new SyntheticClosedEntryEvidenceProvider(file);

        public bool TryResolveFunctionOwner(
            ElfFile file,
            ulong targetAddress,
            out Aarch64IndirectCallFunctionOwnerEvidence? evidence) =>
            ownerProvider.TryResolveFunctionOwner(file, targetAddress, out evidence);

        public bool TryResolveRelativeFunctionPointerOwner(
            ElfFile file,
            ulong slotAddress,
            RelaRelocation relocation,
            out Aarch64RelativeFunctionPointerOwnerEvidence? evidence) =>
            ownerProvider.TryResolveRelativeFunctionPointerOwner(file, slotAddress, relocation, out evidence);

        public bool TryProveClosedFunctionEntry(
            ElfFile file,
            ElfFunctionSymbol selectedFunction,
            ulong functionStart,
            ulong functionEnd,
            out Aarch64IndirectCallClosedEntryEvidence? evidence)
        {
            evidence = null;
            if (!ReferenceEquals(file, source)
                || selectedFunction.Value != functionStart
                || selectedFunction.Size == 0
                || selectedFunction.Size > ulong.MaxValue - selectedFunction.Value
                || selectedFunction.Value + selectedFunction.Size != functionEnd
                || source.FunctionSymbols.Count(candidate => candidate == selectedFunction) != 1)
            {
                return false;
            }

            evidence = new Aarch64IndirectCallClosedEntryEvidence(
                functionStart,
                functionEnd,
                Convert.ToHexString(SHA256.HashData(source.Bytes.Span)),
                $"test-only-synthetic-closed-entry:{functionStart:X}:{selectedFunction.Size:X}");
            return true;
        }
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("urprotect-rehydration-");

        public string Root => directory.FullName;

        public string Path(string name) => System.IO.Path.Combine(directory.FullName, name);

        public void Dispose() => directory.Delete(recursive: true);
    }
}
