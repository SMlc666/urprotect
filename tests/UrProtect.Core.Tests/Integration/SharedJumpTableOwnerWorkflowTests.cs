using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.Application.Rehydration;
using UrProtect.Core.ArtifactProtocol;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.SemanticPlanning;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Tests.Integration;

public sealed class SharedJumpTableOwnerWorkflowTests
{
    private const string FixturePath = "Fixtures/SharedJumpTable/liburp-shared-jump-table.so";
    private const string MultiConsumerFixturePath = "Fixtures/SharedJumpTable/liburp-shared-jump-table-multi-consumer.so";
    private const string UnitId = "shared-jump-table.owner-section.glibc.host-context-entry";
    private const string ProducerId = "gcc-aarch64-shared-jump-table-fixture";
    private const string ConsumerId = "urprotect.rehydrator.v1";
    private static readonly string ProducerBuild = new('a', 64);
    private static readonly string ConsumerBuild = new('b', 64);

    [Fact]
    [Trait("Category", "Protect")]
    public void MultipleAdditionalConsumersAndRepeatedSitesAreRetainedInDeterministicOrder()
    {
        var source = ReadMultiConsumerSource();
        var scenario = CreateScenario(source);
        var (image, snapshot) = DecodeSnapshot(scenario);
        var table = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());
        var owners = table.OwnerReferences;

        Assert.Equal(SemanticJumpTableOwnership.Shared, table.Ownership);
        Assert.False(table.OwnerInventoryComplete);
        Assert.NotEqual(SemanticJumpTableOwnership.SelectedFunctionPrivate, table.Ownership);
        Assert.Equal(8, owners.Count);
        Assert.Equal(owners.OrderBy(owner => owner.InstructionAddress), owners);
        Assert.Equal(3, owners.Select(owner => owner.OwnerFunctionStart).Distinct().Count());
        Assert.Equal(2, owners.Where(owner => !owner.IsSelectedFunction)
            .Select(owner => owner.OwnerFunctionStart)
            .Distinct()
            .Count());

        var repeatedOwner = Assert.Single(
            owners.Where(owner => !owner.IsSelectedFunction)
                .GroupBy(owner => owner.OwnerFunctionStart),
            group => group.Count() == 4);
        Assert.Equal(2, repeatedOwner.Count(owner => owner.RelocationType is
            ElfConstants.RArm64AdrPrelPgHi21 or ElfConstants.RArm64AdrPrelPgHi21Nc));
        Assert.Equal(2, repeatedOwner.Count(owner =>
            owner.RelocationType == ElfConstants.RArm64AddAbsLo12Nc));

        AssertClonePreservesSourceAndRetargetsSelectedReference(scenario, image, snapshot);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RepeatedVerifiedSitesStillProveSharedWhenAnotherConsumerReadIsMalformed()
    {
        var source = ReadMultiConsumerSource();
        var malformedSource = WriteFunctionInstruction(
            source,
            "urp_observer_two",
            2 * sizeof(uint),
            0xD503201F);
        var scenario = CreateScenario(malformedSource);
        var (image, snapshot) = DecodeSnapshot(scenario);
        var table = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());

        Assert.Equal(SemanticJumpTableOwnership.Shared, table.Ownership);
        Assert.False(table.OwnerInventoryComplete);
        Assert.NotEqual(SemanticJumpTableOwnership.SelectedFunctionPrivate, table.Ownership);
        Assert.Equal(8, table.OwnerReferences.Count);

        AssertClonePreservesSourceAndRetargetsSelectedReference(scenario, image, snapshot);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void MalformedEarlierOwnerDoesNotPreventLaterVerifiedConsumerFromProvingShared()
    {
        var source = ReadMultiConsumerSource();
        var malformedEarlierOwner = WriteFunctionInstruction(
            WriteFunctionInstruction(source, "urp_observer", sizeof(uint) * 2, 0xD503201F),
            "urp_observer",
            sizeof(uint) * 5,
            0xD503201F);
        var scenario = CreateScenario(malformedEarlierOwner);
        var (image, snapshot) = DecodeSnapshot(scenario);
        var table = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());

        Assert.Equal(SemanticJumpTableOwnership.Shared, table.Ownership);
        Assert.False(table.OwnerInventoryComplete);
        Assert.NotEqual(SemanticJumpTableOwnership.SelectedFunctionPrivate, table.Ownership);
        Assert.Equal(8, table.OwnerReferences.Count);
        AssertClonePreservesSourceAndRetargetsSelectedReference(scenario, image, snapshot);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void RehydrationRejectsOmittedAdditionalOwnerAfterSnapshotReencoding()
    {
        var scenario = CreateScenario(ReadMultiConsumerSource());
        var (image, snapshot) = DecodeSnapshot(scenario);
        var original = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());
        var omittedOwnerRows = original.OwnerReferences.Where(owner =>
            !owner.IsSelectedFunction && owner.OwnerFunctionName == "urp_observer_two").ToArray();
        Assert.Equal(2, omittedOwnerRows.Length);
        var forgedTable = CopyTable(original, original.OwnerReferences.Where(owner =>
            owner.OwnerFunctionName != "urp_observer_two"));
        var forgedArtifact = EncodeWithTable(scenario, image, snapshot, forgedTable);

        var result = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            forgedArtifact,
            scenario.RehydrationOptions);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanSnapshotMalformed
            && diagnostic.Message.Contains("rederived jump-table ownership", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void RehydrationRejectsDuplicatedAdditionalOwnerAfterSnapshotReencoding()
    {
        var scenario = CreateScenario(ReadMultiConsumerSource());
        var (image, snapshot) = DecodeSnapshot(scenario);
        var original = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());
        var duplicatedOwnerRows = original.OwnerReferences.Where(owner =>
            !owner.IsSelectedFunction && owner.OwnerFunctionName == "urp_observer_two").ToArray();
        Assert.Equal(2, duplicatedOwnerRows.Length);
        var forgedTable = CopyTable(original, original.OwnerReferences.Concat(duplicatedOwnerRows));
        var forgedArtifact = EncodeWithTable(scenario, image, snapshot, forgedTable);

        var result = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            forgedArtifact,
            scenario.RehydrationOptions);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanSnapshotMalformed
            && diagnostic.Message.Contains("rederived jump-table ownership", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void PartialRepeatedOwnerReadAndOtherConsumerMalformedRemainAmbiguous()
    {
        var source = ReadMultiConsumerSource();
        var malformedSource = WriteFunctionInstruction(
            WriteFunctionInstruction(
                source,
                "urp_observer",
                sizeof(uint) * 5,
                0xD503201F),
            "urp_observer_two",
            sizeof(uint) * 2,
            0xD503201F);
        var scenario = CreateScenario(malformedSource);
        var (image, snapshot) = DecodeSnapshot(scenario);
        var table = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());

        Assert.Equal(SemanticJumpTableOwnership.Ambiguous, table.Ownership);
        Assert.NotEqual(SemanticJumpTableOwnership.Shared, table.Ownership);
        Assert.NotEqual(SemanticJumpTableOwnership.SelectedFunctionPrivate, table.Ownership);
        Assert.False(table.OwnerInventoryComplete);
        Assert.Equal(8, table.OwnerReferences.Count);

        AssertClonePreservesSourceAndRetargetsSelectedReference(scenario, image, snapshot);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void OwnerReferenceOverflowFailsClosedWithoutTruncatingEvidence()
    {
        var source = WithOwnerReferenceOverflow(ReadMultiConsumerSource());
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_entry");
        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Dynamic, selected.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.False(result.IsSuccess);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains("owner-reference limit of 1024", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SharedJumpTableOwnersRetainExactExecutableFunctionSectionFacts()
    {
        var source = ReadSource();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_entry");
        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Dynamic, selected.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var snapshot = result.Plan!.SemanticSnapshot!;
        var table = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(SemanticJumpTableOwnership.Shared, table.Ownership);
        Assert.Equal(4, table.OwnerReferences.Count);
        foreach (var owner in table.OwnerReferences)
        {
            Assert.Equal(owner.TargetSectionIndex, owner.OwnerFunctionSectionIndex);
            var section = parsed.File.SectionHeaders[checked((int)owner.OwnerFunctionSectionIndex)];
            Assert.Equal(section, owner.OwnerFunctionSection);
            Assert.NotEqual(ElfConstants.ShtNobits, section.Type);
            Assert.NotEqual(0UL, section.Flags & ElfConstants.ShfExecInstr);
            Assert.Contains(parsed.File.FunctionSymbols, function =>
                function.Name == owner.OwnerFunctionName
                && function.Value == owner.OwnerFunctionStart
                && function.Size == owner.OwnerFunctionSize
                && function.SectionIndex == owner.OwnerFunctionSectionIndex);
            Assert.True(owner.InstructionAddress >= owner.OwnerFunctionStart);
            Assert.True(owner.InstructionAddress + sizeof(uint)
                <= owner.OwnerFunctionStart + owner.OwnerFunctionSize);
        }

        var mismatch = table.OwnerReferences[0] with
        {
            TargetSectionIndex = checked(table.OwnerReferences[0].TargetSectionIndex + 1),
        };
        var invalidTable = CopyTable(table, table.OwnerReferences
            .Select((owner, index) => index == 0 ? mismatch : owner));
        var invalidPlan = new SemanticRewritePlan(
            snapshot.Plan.AddressMap,
            snapshot.Plan.Instructions,
            snapshot.Plan.Fixups,
            snapshot.Plan.Extensions.Select(extension => extension is SemanticJumpTableExtension ? invalidTable : extension),
            snapshot.Plan.Diagnostics);

        var invalidSnapshot = SemanticPlanSnapshotCodec.Create(invalidPlan);

        Assert.False(invalidSnapshot.IsSuccess);
        Assert.Contains(invalidSnapshot.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanSnapshotMalformed
            && diagnostic.Message.Contains("target section", StringComparison.OrdinalIgnoreCase));

        var originalOwner = table.OwnerReferences[0];
        var sectionOutsideFunction = originalOwner with
        {
            OwnerFunctionSection = originalOwner.OwnerFunctionSection with
            {
                Address = originalOwner.OwnerFunctionStart + originalOwner.OwnerFunctionSize,
            },
        };
        var invalidContainmentTable = CopyTable(table, table.OwnerReferences
            .Select((owner, index) => index == 0 ? sectionOutsideFunction : owner));
        var invalidContainmentPlan = new SemanticRewritePlan(
            snapshot.Plan.AddressMap,
            snapshot.Plan.Instructions,
            snapshot.Plan.Fixups,
            snapshot.Plan.Extensions.Select(extension => extension is SemanticJumpTableExtension
                ? invalidContainmentTable
                : extension),
            snapshot.Plan.Diagnostics);
        var invalidContainmentSnapshot = SemanticPlanSnapshotCodec.Create(invalidContainmentPlan);

        Assert.False(invalidContainmentSnapshot.IsSuccess);
        Assert.Contains(invalidContainmentSnapshot.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanSnapshotMalformed
            && diagnostic.Message.Contains("section", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void AdditionalOwnerRelocationsWithoutLdrswReadRemainAmbiguousAndUseReadOnlyClone()
    {
        var source = ReadSource();
        var ldrsw = FindObserverInstruction(source, instruction =>
            instruction.Mnemonic.Equals("ldrsw", StringComparison.OrdinalIgnoreCase));
        var mutatedSource = WriteObserverInstruction(source, ldrsw, 0xD503201F);

        AssertUnselectedObserverDoesNotProveShared(mutatedSource);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void AdditionalOwnerLdrswWithDifferentBaseRemainsAmbiguousAndUsesReadOnlyClone()
    {
        var source = ReadSource();
        var ldrsw = FindObserverInstruction(source, instruction =>
            instruction.Mnemonic.Equals("ldrsw", StringComparison.OrdinalIgnoreCase));
        var memory = Assert.Single(ldrsw.Instruction.Operands, operand => operand.Memory is not null).Memory!;
        Assert.Equal(1, memory.Base.Index);
        var wrongBase = (ldrsw.Encoding & ~(0x1Fu << 5)) | (9u << 5);

        AssertUnselectedObserverDoesNotProveShared(WriteObserverInstruction(source, ldrsw, wrongBase));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void AdditionalOwnerLdrswWithSignedIndexRemainsAmbiguousAndUsesReadOnlyClone()
    {
        var source = ReadSource();
        var ldrsw = FindObserverInstruction(source, instruction =>
            instruction.Mnemonic.Equals("ldrsw", StringComparison.OrdinalIgnoreCase));
        var memory = Assert.Single(ldrsw.Instruction.Operands, operand => operand.Memory is not null).Memory!;
        Assert.Equal("Uxtw", memory.IndexModifierKind);
        Assert.Equal(2, memory.IndexModifierAmount);
        var wrongIndexForm = ldrsw.Encoding | (1u << 15);
        var decoded = new AsmStoneAdapter().Decode(wrongIndexForm, ldrsw.Address);
        Assert.True(decoded.IsSuccess, decoded.Diagnostic);
        Assert.Equal("Sxtw", Assert.Single(
            decoded.Instruction!.Operands,
            operand => operand.Memory is not null).Memory!.IndexModifierKind);

        AssertUnselectedObserverDoesNotProveShared(WriteObserverInstruction(source, ldrsw, wrongIndexForm));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void AdditionalOwnerLdrshWithWrongElementWidthRemainsAmbiguousAndUsesReadOnlyClone()
    {
        var source = ReadSource();
        var ldrsw = FindObserverInstruction(source, instruction =>
            instruction.Mnemonic.Equals("ldrsw", StringComparison.OrdinalIgnoreCase));
        var wrongWidth = (ldrsw.Encoding & ~((0b11u << 30) | (0b11u << 22)))
            | (0b01u << 30)
            | (0b11u << 22);
        var decoded = new AsmStoneAdapter().Decode(wrongWidth, ldrsw.Address);
        Assert.True(decoded.IsSuccess, decoded.Diagnostic);
        Assert.Equal("ldrsh", decoded.Instruction!.Mnemonic, ignoreCase: true);
        Assert.Equal(sizeof(short), Assert.Single(
            decoded.Instruction.Operands,
            operand => operand.Memory is not null).Memory!.AccessSize);

        AssertUnselectedObserverDoesNotProveShared(WriteObserverInstruction(source, ldrsw, wrongWidth));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void AdditionalOwnerWithNonAdjacentRelocationSitesRemainsAmbiguousAndUsesReadOnlyClone()
    {
        var source = ReadSource();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var observer = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_observer");
        var pageRelocation = Assert.Single(parsed.File.SectionRelocations, row =>
            row.Symbol?.Name == "urp_shared_jump_table"
            && row.Relocation.Type is ElfConstants.RArm64AdrPrelPgHi21 or ElfConstants.RArm64AdrPrelPgHi21Nc
            && row.Relocation.Offset >= observer.Value
            && row.Relocation.Offset - observer.Value < observer.Size);
        var addRelocation = Assert.Single(parsed.File.SectionRelocations, row =>
            row.Symbol?.Name == "urp_shared_jump_table"
            && row.Relocation.Type == ElfConstants.RArm64AddAbsLo12Nc
            && row.Relocation.Offset >= observer.Value
            && row.Relocation.Offset - observer.Value < observer.Size);
        var registerAdd = FindObserverInstruction(source, instruction =>
            instruction.Mnemonic.Equals("add", StringComparison.OrdinalIgnoreCase)
            && instruction.Operands.All(operand => operand.Kind != Aarch64OperandKind.Immediate));
        Assert.Equal(pageRelocation.Relocation.Offset + sizeof(uint), addRelocation.Relocation.Offset);
        Assert.True(registerAdd.Address > pageRelocation.Relocation.Offset + sizeof(uint));
        var relocationFileOffset = GetSectionRelocationFileOffset(parsed.File, addRelocation);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)relocationFileOffset), sizeof(ulong)),
            registerAdd.Address);

        AssertUnselectedObserverDoesNotProveShared(source);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void AdditionalOwnerAddResolvingToAnotherTableAddressRemainsAmbiguousAndUsesReadOnlyClone()
    {
        var source = ReadSource();
        var adrp = FindObserverInstruction(source, instruction =>
            instruction.Mnemonic.Equals("adrp", StringComparison.OrdinalIgnoreCase));
        var add = FindObserverInstruction(source, instruction =>
            instruction.Address == adrp.Address + sizeof(uint)
            && instruction.Mnemonic.Equals("add", StringComparison.OrdinalIgnoreCase));
        var immediate = (add.Encoding >> 10) & 0xFFF;
        var wrongImmediate = immediate == 0xFFF ? immediate - 1 : immediate + 1;
        var wrongAddressAdd = (add.Encoding & ~(0xFFFu << 10)) | (wrongImmediate << 10);

        AssertUnselectedObserverDoesNotProveShared(WriteObserverInstruction(source, add, wrongAddressAdd));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void AdditionalOwnerRelocatedAddWithWrongOpcodeRemainsAmbiguousAndUsesReadOnlyClone()
    {
        var source = ReadSource();
        var adrp = FindObserverInstruction(source, instruction =>
            instruction.Mnemonic.Equals("adrp", StringComparison.OrdinalIgnoreCase));
        var add = FindObserverInstruction(source, instruction =>
            instruction.Address == adrp.Address + sizeof(uint)
            && instruction.Mnemonic.Equals("add", StringComparison.OrdinalIgnoreCase));

        AssertUnselectedObserverDoesNotProveShared(WriteObserverInstruction(source, add, 0xD503201F));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void AdditionalOwnerAddWithDifferentInputRegisterRemainsAmbiguousAndUsesReadOnlyClone()
    {
        var source = ReadSource();
        var adrp = FindObserverInstruction(source, instruction =>
            instruction.Mnemonic.Equals("adrp", StringComparison.OrdinalIgnoreCase));
        var add = FindObserverInstruction(source, instruction =>
            instruction.Address == adrp.Address + sizeof(uint)
            && instruction.Mnemonic.Equals("add", StringComparison.OrdinalIgnoreCase));
        var originalInputRegister = (add.Encoding >> 5) & 0x1F;
        Assert.Equal(1u, originalInputRegister);
        var wrongInputRegister = (add.Encoding & ~(0x1Fu << 5)) | (9u << 5);

        AssertUnselectedObserverDoesNotProveShared(WriteObserverInstruction(source, add, wrongInputRegister));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void RehydrationRejectsReencodedSharedUpgradeWithoutSourceTableRead()
    {
        var source = ReadSource();
        var ldrsw = FindObserverInstruction(source, instruction =>
            instruction.Mnemonic.Equals("ldrsw", StringComparison.OrdinalIgnoreCase));
        var mutatedSource = WriteObserverInstruction(source, ldrsw, 0xD503201F);
        var scenario = CreateScenario(mutatedSource);
        var (image, snapshot) = DecodeSnapshot(scenario);
        var original = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());
        var forgedTable = CopyTable(
            original,
            original.OwnerReferences,
            ownership: SemanticJumpTableOwnership.Shared);
        var forgedArtifact = EncodeWithTable(scenario, image, snapshot, forgedTable);

        var result = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            forgedArtifact,
            scenario.RehydrationOptions);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanSnapshotMalformed
            && diagnostic.Message.Contains("rederived jump-table ownership or selected source reference differs", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void RehydrationRejectsReencodedAmbiguousDowngradeWhenSourceTableReadIsProven()
    {
        var scenario = CreateScenario();
        var (image, snapshot) = DecodeSnapshot(scenario);
        var original = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());
        var forgedTable = CopyTable(
            original,
            original.OwnerReferences,
            ownership: SemanticJumpTableOwnership.Ambiguous);
        var forgedArtifact = EncodeWithTable(scenario, image, snapshot, forgedTable);

        var result = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            forgedArtifact,
            scenario.RehydrationOptions);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanSnapshotMalformed
            && diagnostic.Message.Contains("rederived jump-table ownership or selected source reference differs", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void PriorV4SharedOrdinalIsRejectedRatherThanReinterpreted()
    {
        var source = ReadSource();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_entry");
        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Dynamic, selected.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));
        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));

        var snapshot = result.Plan!.SemanticSnapshot!;
        var table = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(SemanticJumpTableOwnership.Shared, table.Ownership);
        Assert.Equal((byte)1, checked((byte)table.Ownership));
        var priorV4Bytes = snapshot.CanonicalBytes!;
        Assert.Equal("URP-SPS6", Encoding.ASCII.GetString(priorV4Bytes, 0, 8));

        // The payload's Shared ordinal 1 matches the historical v4 value. Only
        // the nested header and digest are changed to the prior strict contract.
        Encoding.ASCII.GetBytes("URP-SPS4").CopyTo(priorV4Bytes, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(priorV4Bytes.AsSpan(8, sizeof(ushort)), 4);
        RefreshSnapshotDigest(priorV4Bytes);

        var rejected = SemanticPlanSnapshotCodec.Decode(priorV4Bytes);

        Assert.False(rejected.IsSuccess);
        Assert.Null(rejected.Snapshot);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void AdditionalOwnerWithoutUniqueExecutableFileMappingRemainsAmbiguous()
    {
        var source = ReadSource();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var observer = Assert.Single(file.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_observer");
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(observer.Value),
            observer.Size,
            out var observerFileOffset));

        WriteExecutableLoadMapping(source, file, observer.Value, observerFileOffset.Value, observer.Size);

        var duplicateParse = ElfParser.Parse(source);
        Assert.True(duplicateParse.IsSuccess, string.Join(Environment.NewLine, duplicateParse.Diagnostics));
        Assert.Equal(2, duplicateParse.File!.LoadMap.Segments.Count(segment => segment.IsExecutable
            && segment.ContainsVirtualAddress(observer.Value, observer.Size)));
        var selected = Assert.Single(duplicateParse.File.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_entry");
        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Dynamic, selected.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var table = Assert.Single(result.Plan!.SemanticSnapshot!.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(SemanticJumpTableOwnership.Ambiguous, table.Ownership);
        Assert.Equal(SemanticJumpTableRewritePolicy.CopiedAndRetargeted, table.RewritePolicy);
        Assert.False(table.OwnerInventoryComplete);
        Assert.Equal(4, table.OwnerReferences.Count);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void AdditionalOwnerWithExecutableMappingOnlyAtLoadSiteRemainsAmbiguous()
    {
        var source = ReadSource();
        var load = FindObserverInstruction(source, instruction =>
            instruction.Mnemonic.Equals("ldrsw", StringComparison.OrdinalIgnoreCase));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var alternateFileOffset = checked(load.FileOffset + sizeof(uint));
        Assert.True(alternateFileOffset <= (ulong)source.Length);
        Assert.True(sizeof(uint) <= (ulong)source.Length - alternateFileOffset);
        WriteExecutableLoadMapping(
            source,
            file,
            load.Address,
            alternateFileOffset,
            sizeof(uint));

        var duplicateParse = ElfParser.Parse(source);
        Assert.True(duplicateParse.IsSuccess, string.Join(Environment.NewLine, duplicateParse.Diagnostics));
        Assert.Equal(2, duplicateParse.File!.LoadMap.Segments.Count(segment => segment.IsExecutable
            && segment.ContainsVirtualAddress(load.Address, sizeof(uint))));
        var selected = Assert.Single(duplicateParse.File.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_entry");
        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Dynamic, selected.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var table = Assert.Single(result.Plan!.SemanticSnapshot!.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(SemanticJumpTableOwnership.Ambiguous, table.Ownership);
        Assert.Equal(SemanticJumpTableRewritePolicy.CopiedAndRetargeted, table.RewritePolicy);
        Assert.False(table.OwnerInventoryComplete);
        Assert.Equal(4, table.OwnerReferences.Count);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SectionMismatchedShInfoDiscardsTheCompleteSharedOwnerProof()
    {
        var source = ReadSource();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var relocation = file.SectionRelocations[0];
        var functionSectionIndex = Assert.Single(file.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_entry").SectionIndex;
        var replacementSectionIndex = Enumerable.Range(1, file.SectionHeaders.Count - 1)
            .Select(index => (uint)index)
            .First(index => index != functionSectionIndex);
        var sectionHeaderOffset = file.Header.SectionHeaderOffset
            + checked((ulong)relocation.RelocationSectionIndex * file.Header.SectionHeaderEntrySize)
            + 44;
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(checked((int)sectionHeaderOffset), sizeof(uint)),
            replacementSectionIndex);

        var mutatedParse = ElfParser.Parse(source);
        Assert.True(mutatedParse.IsSuccess, string.Join(Environment.NewLine, mutatedParse.Diagnostics));
        Assert.All(mutatedParse.File!.SectionRelocations, row =>
            Assert.Equal(replacementSectionIndex, row.TargetSectionIndex));
        var selected = Assert.Single(mutatedParse.File.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_entry");
        var result = new FunctionProtectionService().Plan(
            source,
            new FunctionProtectionOptions(
                new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Dynamic, selected.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening }));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var table = Assert.Single(result.Plan!.SemanticSnapshot!.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(SemanticJumpTableOwnership.Ambiguous, table.Ownership);
        Assert.Empty(table.OwnerReferences);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void GlobalDefaultVisibleTableWithOnlySelectedOwnerEvidenceRemainsAmbiguousAndIsCopied()
    {
        var source = MakeGlobalVisibleWithSelectedOwnerEvidenceOnly(ReadSource());
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var tableSymbols = parsed.File!.SectionRelocations
            .Select(row => row.Symbol)
            .Where(symbol => symbol?.Name == "urp_shared_jump_table")
            .DistinctBy(symbol => (symbol!.SymbolTableSectionIndex, symbol.SymbolIndex))
            .ToArray();
        var tableSymbol = Assert.Single(tableSymbols);
        Assert.Equal(1, tableSymbol!.Binding);
        Assert.Equal(0, tableSymbol.Visibility);

        var scenario = CreateScenario(source);
        var image = ProtectedImageCodec.Decode(scenario.Artifact, scenario.SourceSha256, scenario.RequestSha256);
        Assert.True(image.IsSuccess, string.Join(Environment.NewLine, image.Diagnostics));
        var snapshotOperation = Assert.Single(image.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var snapshotResult = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes);
        Assert.True(snapshotResult.IsSuccess, string.Join(Environment.NewLine, snapshotResult.Diagnostics));
        var table = Assert.Single(snapshotResult.Snapshot!.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(SemanticJumpTableOwnership.Ambiguous, table.Ownership);
        Assert.NotEqual(SemanticJumpTableOwnership.Shared, table.Ownership);
        Assert.NotEqual(SemanticJumpTableOwnership.SelectedFunctionPrivate, table.Ownership);
        Assert.False(table.OwnerInventoryComplete);
        Assert.Equal(2, table.OwnerReferences.Count);
        Assert.All(table.OwnerReferences, owner => Assert.True(owner.IsSelectedFunction));

        AssertClonePreservesSourceAndRetargetsSelectedReference(scenario, image.Image, snapshotResult.Snapshot!);
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void StrippedOwnerEvidenceRemainsAmbiguousAndUsesTheReadOnlyClone()
    {
        var source = ReadSource();
        StripSectionHeaders(source);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        Assert.Empty(parsed.File!.SectionHeaders);
        Assert.Empty(parsed.File.SectionRelocations);

        var scenario = CreateScenario(source);
        var image = ProtectedImageCodec.Decode(scenario.Artifact, scenario.SourceSha256, scenario.RequestSha256);
        Assert.True(image.IsSuccess, string.Join(Environment.NewLine, image.Diagnostics));
        var snapshotOperation = Assert.Single(image.Image!.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var snapshotResult = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes);
        Assert.True(snapshotResult.IsSuccess, string.Join(Environment.NewLine, snapshotResult.Diagnostics));
        var table = Assert.Single(snapshotResult.Snapshot!.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(SemanticJumpTableOwnership.Ambiguous, table.Ownership);
        Assert.Empty(table.OwnerReferences);
        Assert.False(table.OwnerInventoryComplete);

        AssertClonePreservesSourceAndRetargetsSelectedReference(scenario, image.Image, snapshotResult.Snapshot!);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ConflictingSelectedReferenceRelocationFailsBeforeProtectedArtifactPublication()
    {
        var source = ReadSource();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_entry");
        var addRelocation = Assert.Single(parsed.File.SectionRelocations, row =>
            row.Relocation.Offset >= selected.Value
            && row.Relocation.Offset - selected.Value < selected.Size
            && row.Relocation.Type == ElfConstants.RArm64AddAbsLo12Nc);
        var relocationInfoOffset = GetSectionRelocationFileOffset(parsed.File, addRelocation) + 8;
        var conflictingInfo = ((ulong)addRelocation.Relocation.SymbolIndex << 32)
            | ElfConstants.RArm64AdrPrelPgHi21;
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)relocationInfoOffset), sizeof(ulong)),
            conflictingInfo);

        var changedParse = ElfParser.Parse(source);
        Assert.True(changedParse.IsSuccess, string.Join(Environment.NewLine, changedParse.Diagnostics));
        var changedEntry = Assert.Single(changedParse.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_entry");
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Dynamic, changedEntry.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var emitted = new ProtectedImageProducer().Emit(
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
        Assert.Null(emitted.ArtifactBytes);
        Assert.Contains(emitted.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains("conflicting or malformed section-linked relocation evidence", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void RehydrationRejectsSelectedReferenceSiteTamperingAfterSnapshotReencoding()
    {
        var scenario = CreateScenario();
        var (image, snapshot) = DecodeSnapshot(scenario);
        var original = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());
        var originalAdd = Assert.Single(original.TableReferenceProducers, producer =>
            producer.Kind == Aarch64JumpTableReferenceKind.AddLow12);
        var alternateAdd = Assert.Single(snapshot.Plan.Instructions, instruction =>
            instruction.Mnemonic.Equals("ADD", StringComparison.OrdinalIgnoreCase)
            && instruction.SourceVirtualAddress.Value != originalAdd.InstructionAddress
            && instruction.Operands.Any(operand =>
                operand.Kind == Aarch64OperandKind.Immediate && operand.Immediate is not null));
        var producers = original.TableReferenceProducers.Select(producer =>
            producer.Kind == Aarch64JumpTableReferenceKind.AddLow12
                ? producer with { InstructionAddress = alternateAdd.SourceVirtualAddress.Value }
                : producer);
        var owners = original.OwnerReferences.Where(owner =>
            !(owner.IsSelectedFunction && owner.RelocationType == ElfConstants.RArm64AddAbsLo12Nc));
        var forgedTable = CopyTable(original, owners, producers);
        var forgedArtifact = EncodeWithTable(scenario, image, snapshot, forgedTable);
        var result = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            forgedArtifact,
            scenario.RehydrationOptions);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanSnapshotMalformed
            && diagnostic.Message.Contains("rederived jump-table ownership or selected source reference differs", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void RehydrationRejectsOmittedOwnerEvidenceAfterSnapshotReencoding()
    {
        var scenario = CreateScenario();
        var (image, snapshot) = DecodeSnapshot(scenario);
        var original = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());
        var omitted = Assert.Single(original.OwnerReferences, owner =>
            owner.IsSelectedFunction && owner.RelocationType == ElfConstants.RArm64AddAbsLo12Nc);
        var forgedTable = CopyTable(original, original.OwnerReferences.Where(owner => owner != omitted));
        var forgedArtifact = EncodeWithTable(scenario, image, snapshot, forgedTable);

        var result = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            forgedArtifact,
            scenario.RehydrationOptions);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanSnapshotMalformed
            && diagnostic.Message.Contains("rederived jump-table ownership", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Rehydration")]
    public void RehydrationCrossChecksSelfReportedOwnerSectionAgainstSourceElf()
    {
        var scenario = CreateScenario();
        var decodedImage = ProtectedImageCodec.Decode(
            scenario.Artifact,
            scenario.SourceSha256,
            scenario.RequestSha256);
        Assert.True(decodedImage.IsSuccess, string.Join(Environment.NewLine, decodedImage.Diagnostics));
        var image = decodedImage.Image!;
        var snapshotOperation = Assert.Single(image.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decodedSnapshot = SemanticPlanSnapshotCodec.Decode(snapshotOperation.CanonicalBytes);
        Assert.True(decodedSnapshot.IsSuccess, string.Join(Environment.NewLine, decodedSnapshot.Diagnostics));
        var snapshot = decodedSnapshot.Snapshot!;
        var original = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());
        var forgedOwners = original.OwnerReferences.Select(owner => owner with
        {
            TargetSectionIndex = checked(owner.OwnerFunctionSectionIndex + 1),
            OwnerFunctionSectionIndex = checked(owner.OwnerFunctionSectionIndex + 1),
        }).ToArray();
        var forgedTable = CopyTable(original, forgedOwners);
        var forgedPlan = new SemanticRewritePlan(
            snapshot.Plan.AddressMap,
            snapshot.Plan.Instructions,
            snapshot.Plan.Fixups,
            snapshot.Plan.Extensions.Select(extension => extension is SemanticJumpTableExtension ? forgedTable : extension),
            snapshot.Plan.Diagnostics);
        var forgedSnapshot = SemanticPlanSnapshotCodec.Create(forgedPlan);
        Assert.True(forgedSnapshot.IsSuccess, string.Join(Environment.NewLine, forgedSnapshot.Diagnostics));
        var operations = image.Operations.Select(operation => operation is ProtectedImageSemanticPlanSnapshot
            ? new ProtectedImageSemanticPlanSnapshot(forgedSnapshot.Snapshot!)
            : operation).ToArray();
        var forgedArtifact = ProtectedImageCodec.Encode(image with { Operations = operations });
        Assert.True(forgedArtifact.IsSuccess, string.Join(Environment.NewLine, forgedArtifact.Diagnostics));

        var result = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            forgedArtifact.ArtifactBytes!,
            scenario.RehydrationOptions);

        Assert.False(result.IsSuccess);
        Assert.Null(result.NativeImage);
        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.SemanticPlanSnapshotMalformed
            && diagnostic.Message.Contains("source section header", StringComparison.Ordinal));
    }

    private static byte[] MakeGlobalVisibleWithSelectedOwnerEvidenceOnly(byte[] source)
    {
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var tableSymbol = Assert.Single(parsed.File!.SectionRelocations
            .Select(row => row.Symbol)
            .Where(symbol => symbol?.Name == "urp_shared_jump_table")
            .DistinctBy(symbol => (symbol!.SymbolTableSectionIndex, symbol.SymbolIndex)));
        var symbolOffset = GetSectionSymbolFileOffset(parsed.File, tableSymbol!);
        var info = source[checked((int)symbolOffset + 4)];
        source[checked((int)symbolOffset + 4)] = (byte)((info & 0x0F) | 0x10);
        source[checked((int)symbolOffset + 5)] = 0;

        var globalParsed = ElfParser.Parse(source);
        Assert.True(globalParsed.IsSuccess, string.Join(Environment.NewLine, globalParsed.Diagnostics));
        var selected = Assert.Single(globalParsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_entry");
        var observer = Assert.Single(globalParsed.File.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_observer");
        var observerRows = globalParsed.File.SectionRelocations.Where(row =>
            row.Symbol?.Name == "urp_shared_jump_table"
            && row.Relocation.Offset >= observer.Value
            && row.Relocation.Offset - observer.Value < observer.Size).ToArray();
        Assert.Equal(2, observerRows.Length);
        foreach (var row in observerRows)
        {
            var infoOffset = GetSectionRelocationFileOffset(globalParsed.File, row) + 8;
            BinaryPrimitives.WriteUInt64LittleEndian(
                source.AsSpan(checked((int)infoOffset), sizeof(ulong)),
                row.Relocation.Type);
        }

        var reparsed = ElfParser.Parse(source);
        Assert.True(reparsed.IsSuccess, string.Join(Environment.NewLine, reparsed.Diagnostics));
        var selectedReferences = reparsed.File!.SectionRelocations
            .Where(row => row.Symbol?.Name == "urp_shared_jump_table")
            .ToArray();
        Assert.Equal(2, selectedReferences.Length);
        Assert.All(selectedReferences, row =>
        {
            Assert.Equal(1, row.Symbol!.Binding);
            Assert.Equal(0, row.Symbol.Visibility);
            Assert.InRange(row.Relocation.Offset, selected.Value, selected.Value + selected.Size - sizeof(uint));
        });
        return source;
    }

    private static void StripSectionHeaders(byte[] source)
    {
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(40, sizeof(ulong)), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(60, sizeof(ushort)), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(62, sizeof(ushort)), 0);
    }

    private static ulong GetSectionSymbolFileOffset(ElfFile file, ElfSectionSymbolIdentity symbol)
    {
        var table = file.SectionHeaders[checked((int)symbol.SymbolTableSectionIndex)];
        var offset = checked(table.Offset + (ulong)symbol.SymbolIndex * table.EntrySize);
        Assert.True(offset <= (ulong)file.Bytes.Length);
        Assert.True(ElfConstants.SymbolEntrySize64 <= (ulong)file.Bytes.Length - offset);
        return offset;
    }

    private static ulong GetSectionRelocationFileOffset(ElfFile file, ElfSectionRelocation relocation)
    {
        var section = file.SectionHeaders[relocation.RelocationSectionIndex];
        Assert.True(relocation.RelocationSourceAddress.Value >= section.Address);
        var delta = relocation.RelocationSourceAddress.Value - section.Address;
        Assert.True(delta <= section.Size);
        Assert.True(ElfConstants.RelaEntrySize64 <= section.Size - delta);
        var offset = checked(section.Offset + delta);
        Assert.True(offset <= (ulong)file.Bytes.Length);
        Assert.True(ElfConstants.RelaEntrySize64 <= (ulong)file.Bytes.Length - offset);
        return offset;
    }

    private static void AssertClonePreservesSourceAndRetargetsSelectedReference(
        Scenario scenario,
        ProtectedImageDocument image,
        SemanticPlanSnapshot snapshot)
    {
        var sourceParse = ElfParser.Parse(scenario.Source);
        Assert.True(sourceParse.IsSuccess, string.Join(Environment.NewLine, sourceParse.Diagnostics));
        var source = sourceParse.File!;
        var table = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());
        var rehydrated = GenericRehydrationEngine.Rehydrate(
            scenario.Source,
            scenario.Artifact,
            scenario.RehydrationOptions);
        Assert.True(rehydrated.IsSuccess, string.Join(Environment.NewLine, rehydrated.Diagnostics));
        var native = rehydrated.NativeImage!;
        var layout = Assert.IsType<UrProtect.Core.ElfLayout.ElfLayoutEvidence>(native.LayoutEvidence);
        var clone = Assert.Single(layout.JumpTableClones);
        Assert.Equal(table.Ownership, clone.Ownership);
        Assert.Equal(SemanticJumpTableRewritePolicy.CopiedAndRetargeted, clone.RewritePolicy);
        Assert.Equal(ElfConstants.PfR, clone.Permissions);
        Assert.NotEqual(clone.SourceTableRange.VirtualAddress, clone.OutputRange.VirtualAddress);
        Assert.NotEqual(clone.SourceTableRange.FileOffset, clone.OutputRange.FileOffset);
        Assert.Equal(table.TableRange.Size, clone.OutputRange.Size);
        var readOnlySegments = native.ParsedImage.LoadMap.Segments.Where(segment =>
            segment.Flags == ElfConstants.PfR
            && segment.ContainsVirtualAddress(clone.OutputRange.VirtualAddress.Value, clone.OutputRange.Size)
            && segment.ContainsFileOffset(clone.OutputRange.FileOffset.Value, clone.OutputRange.Size)).ToArray();
        Assert.Single(readOnlySegments);

        var originalTableBytes = scenario.Source.AsSpan(
            checked((int)table.TableRange.FileOffset.Value),
            checked((int)table.TableRange.Size)).ToArray();
        Assert.Equal(originalTableBytes, native.Bytes.AsSpan(
            checked((int)table.TableRange.FileOffset.Value),
            checked((int)table.TableRange.Size)).ToArray());

        var observer = Assert.Single(source.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_observer");
        Assert.True(source.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(observer.Value),
            observer.Size,
            out var observerOffset));
        Assert.Equal(scenario.Source.AsSpan(checked((int)observerOffset.Value), checked((int)observer.Size)).ToArray(),
            native.Bytes.AsSpan(checked((int)observerOffset.Value), checked((int)observer.Size)).ToArray());

        var observersTwo = source.FunctionSymbols
            .Where(function => function.Name == "urp_observer_two")
            .DistinctBy(function => (function.Name, function.Value, function.Size, function.SectionIndex))
            .ToArray();
        foreach (var observerTwo in observersTwo)
        {
            Assert.True(source.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(observerTwo.Value),
                observerTwo.Size,
                out var observerTwoOffset));
            Assert.Equal(scenario.Source.AsSpan(
                    checked((int)observerTwoOffset.Value),
                    checked((int)observerTwo.Size)).ToArray(),
                native.Bytes.AsSpan(
                    checked((int)observerTwoOffset.Value),
                    checked((int)observerTwo.Size)).ToArray());
        }

        var selected = Assert.Single(source.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_entry");
        var region = Assert.Single(image.Operations.OfType<ProtectedImageEmitRegion>(), candidate =>
            candidate.SourceAddress.Value == selected.Value && candidate.SourceSize == selected.Size);
        var functionMap = Assert.Single(snapshot.Plan.AddressMap.Entries, entry =>
            entry.Identity.Kind == SemanticEntityKind.Function
            && entry.SourceRange.VirtualAddress.Value == selected.Value
            && entry.SourceRange.Size == selected.Size);
        var placementIdentity = $"region:{region.RegionId:D10}";
        var placement = Assert.Single(layout.Placements, candidate =>
            candidate.Identity == placementIdentity && candidate.SourceIdentity == placementIdentity);
        var decoder = new AsmStoneAdapter();
        var observedTableAddress = new VirtualAddress(0);
        foreach (var producer in table.TableReferenceProducers)
        {
            Assert.True(snapshot.Plan.AddressMap.TryGet(
                SemanticEntityId.Instruction(new VirtualAddress(producer.InstructionAddress)),
                out var instructionMap));
            Assert.True(instructionMap.OutputRange.VirtualAddress.Value >= functionMap.OutputRange.VirtualAddress.Value);
            var relativeOffset = instructionMap.OutputRange.VirtualAddress.Value
                - functionMap.OutputRange.VirtualAddress.Value;
            Assert.True(relativeOffset <= placement.Size);
            Assert.True(sizeof(uint) <= placement.Size - relativeOffset);
            var outputAddress = checked(placement.VirtualAddress.Value + relativeOffset);
            Assert.True(native.ParsedImage.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(outputAddress),
                sizeof(uint),
                out var outputOffset));
            var word = BinaryPrimitives.ReadUInt32LittleEndian(
                native.Bytes.AsSpan(checked((int)outputOffset.Value), sizeof(uint)));
            var decoded = decoder.Decode(word, outputAddress);
            Assert.True(decoded.IsSuccess, decoded.Diagnostic);
            if (producer.Kind == Aarch64JumpTableReferenceKind.AdrpPage)
            {
                Assert.Equal("ADRP", decoded.Instruction!.Mnemonic.ToUpperInvariant());
                Assert.Equal(clone.OutputRange.VirtualAddress.Value & ~0xFFFUL, decoded.Instruction.DirectTarget);
                observedTableAddress = new VirtualAddress(decoded.Instruction.DirectTarget!.Value);
            }
            else
            {
                Assert.Equal("ADD", decoded.Instruction!.Mnemonic.ToUpperInvariant());
                var immediate = ((ulong)(word >> 10) & 0xFFFUL) << (((word >> 22) & 1) == 0 ? 0 : 12);
                observedTableAddress = new VirtualAddress(observedTableAddress.Value + immediate);
            }
        }

        Assert.Equal(clone.OutputRange.VirtualAddress, observedTableAddress);
    }

    private static (ProtectedImageDocument Image, SemanticPlanSnapshot Snapshot) DecodeSnapshot(Scenario scenario)
    {
        var decodedImage = ProtectedImageCodec.Decode(
            scenario.Artifact,
            scenario.SourceSha256,
            scenario.RequestSha256);
        Assert.True(decodedImage.IsSuccess, string.Join(Environment.NewLine, decodedImage.Diagnostics));
        var image = decodedImage.Image!;
        var operation = Assert.Single(image.Operations.OfType<ProtectedImageSemanticPlanSnapshot>());
        var decodedSnapshot = SemanticPlanSnapshotCodec.Decode(operation.CanonicalBytes);
        Assert.True(decodedSnapshot.IsSuccess, string.Join(Environment.NewLine, decodedSnapshot.Diagnostics));
        return (image, decodedSnapshot.Snapshot!);
    }

    private static byte[] EncodeWithTable(
        Scenario scenario,
        ProtectedImageDocument image,
        SemanticPlanSnapshot snapshot,
        SemanticJumpTableExtension replacement)
    {
        var plan = new SemanticRewritePlan(
            snapshot.Plan.AddressMap,
            snapshot.Plan.Instructions,
            snapshot.Plan.Fixups,
            snapshot.Plan.Extensions.Select(extension => extension is SemanticJumpTableExtension ? replacement : extension),
            snapshot.Plan.Diagnostics);
        var encodedSnapshot = SemanticPlanSnapshotCodec.Create(plan);
        Assert.True(encodedSnapshot.IsSuccess, string.Join(Environment.NewLine, encodedSnapshot.Diagnostics));
        var operations = image.Operations.Select(operation => operation is ProtectedImageSemanticPlanSnapshot
            ? new ProtectedImageSemanticPlanSnapshot(encodedSnapshot.Snapshot!)
            : operation).ToArray();
        var encodedArtifact = ProtectedImageCodec.Encode(image with { Operations = operations });
        Assert.True(encodedArtifact.IsSuccess, string.Join(Environment.NewLine, encodedArtifact.Diagnostics));
        return encodedArtifact.ArtifactBytes!;
    }

    private static SemanticJumpTableExtension CopyTable(
        SemanticJumpTableExtension table,
        IEnumerable<Aarch64JumpTableOwnerReference> owners,
        IEnumerable<Aarch64JumpTableReferenceProducer>? producers = null,
        SemanticJumpTableOwnership? ownership = null) =>
        new(
            table.TableIdentity,
            table.TableRange,
            table.EntrySize,
            table.Targets,
            table.Encoding,
            table.BaseAddress,
            table.TargetBaseAddress,
            table.SourceInstruction,
            table.IsSigned,
            table.Scale,
            table.Addend,
            table.LowerBound,
            table.UpperBound,
            table.DefaultTarget,
            ownership ?? table.Ownership,
            table.RewritePolicy,
            table.OutputRange,
            table.Entries,
            table.Diagnostic,
            producers ?? table.TableReferenceProducers,
            owners,
            table.OwnerInventoryComplete);

    private static void AssertUnselectedObserverDoesNotProveShared(byte[] source)
    {
        var scenario = CreateScenario(source);
        var (image, snapshot) = DecodeSnapshot(scenario);
        var table = Assert.Single(snapshot.Extensions.OfType<SemanticJumpTableExtension>());
        Assert.Equal(SemanticJumpTableOwnership.Ambiguous, table.Ownership);
        Assert.False(table.OwnerInventoryComplete);
        Assert.Equal(4, table.OwnerReferences.Count);
        Assert.Equal(2, table.OwnerReferences.Count(owner => owner.IsSelectedFunction));
        Assert.Equal(2, table.OwnerReferences.Count(owner => !owner.IsSelectedFunction));

        AssertClonePreservesSourceAndRetargetsSelectedReference(scenario, image, snapshot);
    }

    private static ObservedInstruction FindObserverInstruction(
        byte[] source,
        Func<Aarch64Instruction, bool> predicate)
    {
        ArgumentNullException.ThrowIfNull(predicate);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var observer = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_observer");
        Assert.True(observer.Size > 0);
        Assert.Equal(0UL, observer.Size % sizeof(uint));
        var executableSegments = parsed.File.LoadMap.Segments
            .Where(segment => segment.IsExecutable
                && segment.ContainsVirtualAddress(observer.Value, observer.Size))
            .ToArray();
        var segment = Assert.Single(executableSegments);
        var functionDelta = observer.Value - segment.VirtualAddress;
        Assert.True(segment.FileOffset <= ulong.MaxValue - functionDelta);
        var functionFileOffset = segment.FileOffset + functionDelta;
        Assert.True(functionFileOffset <= (ulong)source.Length);
        Assert.True(observer.Size <= (ulong)source.Length - functionFileOffset);

        var decoder = new AsmStoneAdapter();
        var matches = new List<ObservedInstruction>();
        for (ulong offset = 0; offset < observer.Size; offset += sizeof(uint))
        {
            var fileOffset = checked(functionFileOffset + offset);
            var address = checked(observer.Value + offset);
            var encoding = BinaryPrimitives.ReadUInt32LittleEndian(
                source.AsSpan(checked((int)fileOffset), sizeof(uint)));
            var decoded = decoder.Decode(encoding, address);
            Assert.True(decoded.IsSuccess, decoded.Diagnostic);
            if (predicate(decoded.Instruction!))
            {
                matches.Add(new ObservedInstruction(address, fileOffset, encoding, decoded.Instruction!));
            }
        }

        return Assert.Single(matches);
    }

    private static void WriteExecutableLoadMapping(
        byte[] source,
        ElfFile file,
        ulong virtualAddress,
        ulong fileOffset,
        ulong size)
    {
        var headerOffset = checked(file.Header.ProgramHeaderOffset
            + ((ulong)file.Header.ProgramHeaderCount - 1) * file.Header.ProgramHeaderEntrySize);
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(checked((int)headerOffset + ElfProgramHeaderOffsets.Type), sizeof(uint)),
            ElfConstants.PtLoad);
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(checked((int)headerOffset + ElfProgramHeaderOffsets.Flags), sizeof(uint)),
            ElfConstants.PfR | ElfConstants.PfX);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)headerOffset + ElfProgramHeaderOffsets.FileOffset), sizeof(ulong)),
            fileOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)headerOffset + ElfProgramHeaderOffsets.VirtualAddress), sizeof(ulong)),
            virtualAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)headerOffset + ElfProgramHeaderOffsets.PhysicalAddress), sizeof(ulong)),
            virtualAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)headerOffset + ElfProgramHeaderOffsets.FileSize), sizeof(ulong)),
            size);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)headerOffset + ElfProgramHeaderOffsets.MemorySize), sizeof(ulong)),
            size);
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)headerOffset + ElfProgramHeaderOffsets.Alignment), sizeof(ulong)),
            sizeof(uint));
    }

    private static byte[] WriteObserverInstruction(
        byte[] source,
        ObservedInstruction instruction,
        uint encoding)
    {
        var result = source.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(
            result.AsSpan(checked((int)instruction.FileOffset), sizeof(uint)),
            encoding);
        return result;
    }

    private static byte[] WriteFunctionInstruction(
        byte[] source,
        string functionName,
        ulong functionOffset,
        uint encoding)
    {
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var function = Assert.Single(file.FunctionSymbols
            .Where(candidate => candidate.Name == functionName)
            .DistinctBy(candidate => (
                candidate.Name,
                candidate.Value,
                candidate.Size,
                candidate.SectionIndex)));
        Assert.True(functionOffset <= function.Size);
        Assert.True(sizeof(uint) <= function.Size - functionOffset);
        var instructionAddress = checked(function.Value + functionOffset);
        var executableSegments = file.LoadMap.Segments.Where(segment =>
            segment.IsExecutable && segment.ContainsVirtualAddress(instructionAddress, sizeof(uint))).ToArray();
        var segment = Assert.Single(executableSegments);
        var delta = instructionAddress - segment.VirtualAddress;
        Assert.True(segment.FileOffset <= ulong.MaxValue - delta);
        var fileOffset = segment.FileOffset + delta;
        Assert.True(fileOffset <= (ulong)source.Length);
        Assert.True(sizeof(uint) <= (ulong)source.Length - fileOffset);

        var result = source.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(
            result.AsSpan(checked((int)fileOffset), sizeof(uint)),
            encoding);
        return result;
    }

    private static byte[] WithOwnerReferenceOverflow(byte[] source)
    {
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        Assert.NotEmpty(file.SectionRelocations);
        var relocation = file.SectionRelocations[0];
        var section = file.SectionHeaders[relocation.RelocationSectionIndex];
        Assert.Equal(8UL, section.Size / ElfConstants.RelaEntrySize64);
        const int rows = SemanticPlanSnapshotLimits.MaximumJumpTableOwnerReferences + 1;
        var relocationBytes = checked(rows * (int)ElfConstants.RelaEntrySize64);
        var output = new byte[checked(source.Length + relocationBytes)];
        source.CopyTo(output, 0);

        var originalOffset = checked((int)section.Offset);
        var originalSize = checked((int)section.Size);
        var relocationOffset = source.Length;
        source.AsSpan(originalOffset, originalSize).CopyTo(output.AsSpan(relocationOffset));
        var lastRow = source.AsSpan(originalOffset + originalSize - (int)ElfConstants.RelaEntrySize64,
            (int)ElfConstants.RelaEntrySize64).ToArray();
        for (var index = checked((int)(section.Size / ElfConstants.RelaEntrySize64)); index < rows; index++)
        {
            lastRow.CopyTo(output.AsSpan(relocationOffset + index * (int)ElfConstants.RelaEntrySize64));
        }

        var sectionHeaderOffset = checked((int)file.Header.SectionHeaderOffset
            + relocation.RelocationSectionIndex * file.Header.SectionHeaderEntrySize);
        BinaryPrimitives.WriteUInt64LittleEndian(
            output.AsSpan(sectionHeaderOffset + 24, sizeof(ulong)),
            checked((ulong)relocationOffset));
        BinaryPrimitives.WriteUInt64LittleEndian(
            output.AsSpan(sectionHeaderOffset + 32, sizeof(ulong)),
            checked((ulong)relocationBytes));
        return output;
    }

    private readonly record struct ObservedInstruction(
        ulong Address,
        ulong FileOffset,
        uint Encoding,
        Aarch64Instruction Instruction);

    private static byte[] ReadSource() =>
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, FixturePath));

    private static byte[] ReadMultiConsumerSource() =>
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, MultiConsumerFixturePath));

    private static Scenario CreateScenario(byte[]? sourceOverride = null)
    {
        var source = sourceOverride?.ToArray() ?? ReadSource();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_entry");
        var request = new FunctionProtectionOptions(
            new[] { FunctionSelector.ByIdentity(ElfSymbolTableKind.Dynamic, selected.TableIndex) },
            new[] { ProtectionPass.ControlFlowFlattening });
        var sourceHash = Sha256(source);
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(request.Selectors, request.Passes);
        var emitted = new ProtectedImageProducer().Emit(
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
        return new Scenario(
            source,
            sourceHash,
            requestHash,
            emitted.ArtifactBytes!,
            new RehydrationOptions(
                sourceHash,
                emitted.Role!.RequestSha256,
                UnitId,
                ProtectedImageProfile.HostContextEntry,
                ProducerId,
                ProducerBuild,
                ConsumerId,
                ConsumerBuild));
    }

    private static void RefreshSnapshotDigest(byte[] bytes)
    {
        var digestOffset = bytes.Length - 32;
        SHA256.HashData(bytes.AsSpan(0, digestOffset)).CopyTo(bytes.AsSpan(digestOffset));
    }

    private static string Sha256(ReadOnlySpan<byte> bytes) =>
        Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    private sealed record Scenario(
        byte[] Source,
        string SourceSha256,
        string RequestSha256,
        byte[] Artifact,
        RehydrationOptions RehydrationOptions);
}
