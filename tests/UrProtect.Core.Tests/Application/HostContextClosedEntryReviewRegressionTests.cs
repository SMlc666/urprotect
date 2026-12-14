using System.Buffers.Binary;
using System.Reflection;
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
    public void GenericClosedEntryInventoryAcceptsDirectCallToSelectedEntry()
    {
        AssertGenericClosedEntryInventoryAcceptsDirectTransfer(
            Aarch64InstructionEncodingFamily.Call26,
            callSiteOffset: 32,
            expectedInstruction: "HINT");
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GenericClosedEntryInventoryAcceptsDirectBranchToSelectedEntry()
    {
        AssertGenericClosedEntryInventoryAcceptsDirectTransfer(
            Aarch64InstructionEncodingFamily.Branch26,
            callSiteOffset: 60,
            expectedInstruction: "RET");
    }

    private static void AssertGenericClosedEntryInventoryAcceptsDirectTransfer(
        Aarch64InstructionEncodingFamily family,
        uint callSiteOffset,
        string expectedInstruction)
    {
        var (source, file, selected, observer) = ReadStaticFixture();
        // This small fixture does not otherwise use X29 after establishing it.
        // Clear the alias so these cases isolate entry-transfer handling from
        // an explicit pointer to the caller's saved X30 slot.
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(FileOffsetOf(file, checked(observer.Value + sizeof(uint)))),
            0xD503201Fu);
        var callAddress = checked(observer.Value + callSiteOffset);
        var originalCall = new AsmStoneAdapter().Decode(
            BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(FileOffsetOf(file, callAddress))),
            callAddress);
        Assert.True(originalCall.IsSuccess, originalCall.Diagnostic);
        Assert.Equal(expectedInstruction, originalCall.Instruction!.Mnemonic, ignoreCase: true);
        var call = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            family,
            callAddress,
            selected.Value));
        Assert.True(call.IsSuccess, call.Diagnostic);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(FileOffsetOf(file, callAddress)), call.Encoding);

        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var changedFile = parsed.File!;
        var changedSelected = Assert.Single(changedFile.FunctionSymbols, function =>
            function.Table == selected.Table && function.TableIndex == selected.TableIndex);
        var ownerProvider = new IndirectCallFunctionOwnerEvidenceProvider(
            new UnwindFdeOwnerEvidenceProvider(changedFile));

        var proved = ownerProvider.TryProveClosedFunctionEntry(
            changedFile,
            changedSelected,
            changedSelected.Value,
            checked(changedSelected.Value + changedSelected.Size),
            out var evidence);
        // The provider proves the selected entry's route closure. It does not
        // claim that the observer preserves its own incoming X30 after BL.
        Assert.True(proved);
        Assert.NotNull(evidence);
        Assert.Equal(changedSelected.Value, evidence!.FunctionStart);
        Assert.Equal(checked(changedSelected.Value + changedSelected.Size), evidence.FunctionEnd);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GenericClosedEntryInventoryRejectsDirectTransferIntoSelectedInterior()
    {
        var (source, file, selected, observer) = ReadStaticFixture();
        var callAddress = checked(observer.Value + 60);
        var branch = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Branch26,
            callAddress,
            checked(selected.Value + sizeof(uint))));
        Assert.True(branch.IsSuccess, branch.Diagnostic);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(FileOffsetOf(file, callAddress)), branch.Encoding);

        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var changedFile = parsed.File!;
        var changedSelected = Assert.Single(changedFile.FunctionSymbols, function =>
            function.Table == selected.Table && function.TableIndex == selected.TableIndex);
        var ownerProvider = new IndirectCallFunctionOwnerEvidenceProvider(
            new UnwindFdeOwnerEvidenceProvider(changedFile));

        Assert.False(ownerProvider.TryProveClosedFunctionEntry(
            changedFile,
            changedSelected,
            changedSelected.Value,
            checked(changedSelected.Value + changedSelected.Size),
            out var evidence));
        Assert.Null(evidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GenericClosedEntryInventoryStillRejectsUnselectedComputedCall()
    {
        var (source, file, selected, observer) = ReadStaticFixture();
        var callAddress = checked(observer.Value + 32);
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(FileOffsetOf(file, callAddress)),
            0xD63F0000u); // BLR X0 has no bounded target set.

        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var changedFile = parsed.File!;
        var changedSelected = Assert.Single(changedFile.FunctionSymbols, function =>
            function.Table == selected.Table && function.TableIndex == selected.TableIndex);
        var ownerProvider = new IndirectCallFunctionOwnerEvidenceProvider(
            new UnwindFdeOwnerEvidenceProvider(changedFile));

        Assert.False(ownerProvider.TryProveClosedFunctionEntry(
            changedFile,
            changedSelected,
            changedSelected.Value,
            checked(changedSelected.Value + changedSelected.Size),
            out var evidence));
        Assert.Null(evidence);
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
    public void LinkRegisterAddressOfSelectedExtentCannotReachAnInImageReturnGadget()
    {
        var (source, file, selected, observer) = ReadStaticFixture();
        var adr = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            observer.Value,
            selected.Value,
            DestinationRegister: 30));
        var branch = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Branch26,
            observer.Value + sizeof(uint),
            selected.Value - sizeof(uint)));
        Assert.True(adr.IsSuccess, adr.Diagnostic);
        Assert.True(branch.IsSuccess, branch.Diagnostic);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(FileOffsetOf(file, observer.Value)), adr.Encoding);
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(FileOffsetOf(file, observer.Value + sizeof(uint))),
            branch.Encoding);
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(FileOffsetOf(file, selected.Value - sizeof(uint))),
            0xD65F03C0); // RET X30 at the word before the selected entry.

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void StackPairX30SaveUsesSecondElementSlotForReload()
    {
        var (source, file, selected) = ReadDynamicFixture();
        Assert.Equal(0UL, selected.Size % sizeof(uint));
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 4);
        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^4] = 0xA9BF7BFDu; // STP X29, X30, [SP, #-16]!
        words[^3] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var currentSelected = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.Table == selected.Table && function.TableIndex == selected.TableIndex);
        Assert.NotNull(HostContextClosedEntryInventory.TryCreate(parsed.File, currentSelected, out var failure));
        Assert.Null(failure);
    }

    [Theory]
    [InlineData("pre-index-writeback")]
    [InlineData("pair-output-alias")]
    [Trait("Category", "Protect")]
    public void PairLoadStackBaseFactsUseThePreInstructionState(string variant)
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 15);
        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        var adrIndex = variant == "pre-index-writeback" ? 7 : 9;
        var adr = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            checked(selected.Value + (ulong)(adrIndex * sizeof(uint))),
            checked(selected.Value + sizeof(uint)),
            DestinationRegister: 1));
        Assert.True(adr.IsSuccess, adr.Diagnostic);

        if (variant == "pre-index-writeback")
        {
            words[0] = 0xD100C3FFu; // SUB SP, SP, #48.
            words[1] = 0xF90007FEu; // STR X30, [SP, #8] saves the safe return at -40.
            words[2] = 0x910023F3u; // ADD X19, SP, #8 -> -40.
            words[3] = 0xF90013F3u; // STR X19, [SP, #32] -> StackBaseSpills[-16] = -40.
            words[4] = 0x910063E0u; // ADD X0, SP, #24 -> -24.
            words[5] = 0x8B1F0000u; // ADD X0, X0, XZR hides its stack-base provenance.
            words[6] = 0xF9000BE0u; // STR X0, [SP, #16] puts -24 at -32.
            words[7] = adr.Encoding; // ADR X1, selected+4.
            words[8] = 0xF9000FE1u; // STR X1, [SP, #24] puts selected+4 at -24.
            words[9] = 0xA9C153F3u; // LDP X19, X20, [SP, #16]!
            words[10] = 0xF940027Eu; // LDR X30, [X19] loads selected+4 at runtime.
            words[11] = 0x910083FFu; // ADD SP, SP, #32.
            words[12] = 0xD65F03C0u; // RET.
        }
        else
        {
            words[0] = 0xD10183FFu; // SUB SP, SP, #96.
            words[1] = 0xF9000BFEu; // STR X30, [SP, #16] saves the safe return at -80.
            words[2] = 0x910043F3u; // ADD X19, SP, #16 -> -80.
            words[3] = 0xF9000FF3u; // STR X19, [SP, #24] -> StackBaseSpills[-72] = -80.
            words[4] = 0xF9001BF3u; // STR X19, [SP, #48] -> StackBaseSpills[-48] = -80.
            words[5] = 0x9100C3F3u; // ADD X19, SP, #48 -> pair base -48.
            words[6] = 0x910023E0u; // ADD X0, SP, #8 -> -88.
            words[7] = 0x8B1F0000u; // ADD X0, X0, XZR hides its stack-base provenance.
            words[8] = 0xF9001FE0u; // STR X0, [SP, #56] puts -88 at -40.
            words[9] = adr.Encoding; // ADR X1, selected+4.
            words[10] = 0xF90007E1u; // STR X1, [SP, #8] puts selected+4 at -88.
            words[11] = 0xA9405273u; // LDP X19, X20, [X19].
            words[12] = 0xF940029Eu; // LDR X30, [X20] loads selected+4 at runtime.
            words[13] = 0x910183FFu; // ADD SP, SP, #96.
            words[14] = 0xD65F03C0u; // RET.
        }

        var decoder = new AsmStoneAdapter();
        var pairIndex = variant == "pre-index-writeback" ? 9 : 11;
        var decodedPair = decoder.Decode(
            words[pairIndex],
            checked(selected.Value + (ulong)(pairIndex * sizeof(uint))));
        Assert.True(decodedPair.IsSuccess, decodedPair.Diagnostic);
        Assert.Equal("LDP", decodedPair.Instruction!.Mnemonic, ignoreCase: true);
        Assert.Equal(Aarch64MemoryEffect.Read, decodedPair.Instruction.MemoryEffect);

        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    /*
     * Generated-table GPR pair forms handled by Aarch64Decoder's pair-memory
     * classifier: STP/ LDP W and X offset, pre-index, and post-index forms
     * (STPWi/LDPWi, STPWpre/LDPWpre, STPWpost/LDPWpost, STPXi/LDPXi,
     * STPXpre/LDPXpre, STPXpost/LDPXpost), plus STNP/LDNP W and X offset
     * forms (STNPWi/LDNPWi, STNPXi/LDNPXi). Their `GPR32z`/`GPR64z` lanes
     * include XZR/WZR placeholders; lane order must remain two entries even
     * when a lane is zero. SIMD pair forms are outside this GPR classifier
     * and remain unclassified/fail-closed.
     */
    [Fact]
    [Trait("Category", "Protect")]
    public void LdnpWithZeroFirstLaneCannotRestoreX30FromFirstSlot()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 3);
        const uint ldnpXzrX30FromSp = 0xA8407BFFu;
        var decoder = new AsmStoneAdapter();
        var decoded = decoder.Decode(ldnpXzrX30FromSp, selected.Value + ((ulong)(instructionCount - 2) * sizeof(uint)));
        Assert.True(decoded.IsSuccess, decoded.Diagnostic);
        Assert.Equal("LDNP", decoded.Instruction!.Mnemonic, ignoreCase: true);
        Assert.Equal(Aarch64MemoryEffect.Read, decoded.Instruction.MemoryEffect);
        var lanes = GetDataRegisterLanes(decoded.Instruction, Aarch64OperandDirection.Output);
        Assert.Equal(2, lanes.Length);
        Assert.Equal(Aarch64RegisterRole.Zero, lanes[0].Role);
        Assert.Equal(30, lanes[1].Index);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^3] = 0xF90003FEu; // STR X30, [SP] creates only lane-zero provenance.
        words[^2] = ldnpXzrX30FromSp; // X30 actually loads from [SP, #8].
        words[^1] = 0xD65F03C0u; // RET X30 must reject the unproven second lane.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void StnpSecondLaneStackBaseSpillSurvivesFirstLaneOverwriteAndInvalidatesAtCall()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 10);
        const uint stnpX0X19SpPlus16 = 0xA8014FE0u;
        var decoder = new AsmStoneAdapter();
        var storeAddress = selected.Value + checked((ulong)((instructionCount - 8) * sizeof(uint)));
        var decoded = decoder.Decode(stnpX0X19SpPlus16, storeAddress);
        Assert.True(decoded.IsSuccess, decoded.Diagnostic);
        Assert.Equal("STNP", decoded.Instruction!.Mnemonic, ignoreCase: true);
        Assert.Equal(Aarch64MemoryEffect.PlainWrite, decoded.Instruction.MemoryEffect);
        var lanes = GetDataRegisterLanes(decoded.Instruction, Aarch64OperandDirection.Input);
        Assert.Equal(2, lanes.Length);
        Assert.Equal(0, lanes[0].Index);
        Assert.Equal(19, lanes[1].Index);

        var callAddress = selected.Value + checked((ulong)((instructionCount - 4) * sizeof(uint)));
        var externalCallee = checked(selected.Value + selected.Size + 0x1000);
        var call = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Call26,
            callAddress,
            externalCallee));
        Assert.True(call.IsSuccess, call.Diagnostic);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^10] = 0xA9BF7BFDu; // Save X30 at [SP, #8].
        words[^9] = 0x910023F3u; // ADD X19, SP, #8; alias the saved X30 slot.
        words[^8] = stnpX0X19SpPlus16; // The tracked alias is in lane 1 at [SP, #24].
        words[^7] = 0xF9000BFFu; // STR XZR, [SP, #16] overwrites lane 0 only.
        words[^6] = 0xD2800013u; // MOVZ X19, #0; discard the only tracked GPR alias.
        words[^5] = 0xF9400FF4u; // LDR X20, [SP, #24] reloads the lane-1 alias.
        words[^4] = call.Encoding;
        words[^3] = 0xF94007FEu; // The unknown callee may have changed the saved X30 slot.
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30 must reject.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void StpLdpZeroLanePositionsCannotShiftX30SlotIdentity()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 4);
        const uint stpX30XzrPreIndexed = 0xA9BF7FFEu;
        const uint ldpXzrX30FromSp = 0xA9407BFFu;
        var decoder = new AsmStoneAdapter();
        var storeAddress = selected.Value + checked((ulong)((instructionCount - 4) * sizeof(uint)));
        var store = decoder.Decode(stpX30XzrPreIndexed, storeAddress);
        var load = decoder.Decode(ldpXzrX30FromSp, storeAddress + sizeof(uint));
        Assert.True(store.IsSuccess, store.Diagnostic);
        Assert.True(load.IsSuccess, load.Diagnostic);
        Assert.Equal(Aarch64MemoryEffect.PlainWrite, store.Instruction!.MemoryEffect);
        Assert.Equal(Aarch64MemoryEffect.Read, load.Instruction!.MemoryEffect);
        var storeLanes = GetDataRegisterLanes(store.Instruction, Aarch64OperandDirection.Input);
        var loadLanes = GetDataRegisterLanes(load.Instruction, Aarch64OperandDirection.Output);
        Assert.Equal(2, storeLanes.Length);
        Assert.Equal(30, storeLanes[0].Index);
        Assert.Equal(Aarch64RegisterRole.Zero, storeLanes[1].Role);
        Assert.Equal(2, loadLanes.Length);
        Assert.Equal(Aarch64RegisterRole.Zero, loadLanes[0].Role);
        Assert.Equal(30, loadLanes[1].Index);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^4] = stpX30XzrPreIndexed; // Save X30 in lane 0.
        words[^3] = ldpXzrX30FromSp; // But load X30 from lane 1, which is unproven.
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30 must reject.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    /*
     * Multi-destination GPR audit from the generated instruction table:
     * LDP/LDNP are the only GPR pair forms that the route inventory models
     * as ordinary loads with per-lane stack provenance. LDPSW has two GPR
     * outputs but does not enter that transfer; the generic stack-base copy
     * proof requires a single output. LDXP/LDAXP are RMW and clear saved
     * facts. CASP/RCW pair updates are conditional/RMW and clear saved facts;
     * MOPS and other multi-output forms have no address/stack provenance
     * transfer here. Scalar load writeback forms expose multiple memory rows
     * and remain Unclassified. Non-GPR outputs taint escaped stack-base state.
     * The generated GPR pair load families that do use lane provenance must
     * reject duplicate destinations and writeback-base overlap.
     */
    [Theory]
    [InlineData(0xA9407BFEu, "LDP", Aarch64MemoryEffect.Unclassified)]
    [InlineData(0xA8407BFEu, "LDNP", Aarch64MemoryEffect.Unclassified)]
    [InlineData(0x69407BFEu, "LDPSW", Aarch64MemoryEffect.Read)]
    [InlineData(0xC87F7BFEu, "LDXP", Aarch64MemoryEffect.ReadModifyWrite)]
    [InlineData(0xC87FFBFEu, "LDAXP", Aarch64MemoryEffect.ReadModifyWrite)]
    [Trait("Category", "Protect")]
    public void DuplicatePairDestinationsCannotRetainTrustedRegisterProvenance(
        uint loadEncoding,
        string expectedMnemonic,
        Aarch64MemoryEffect expectedMemoryEffect)
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 3);
        var decoder = new AsmStoneAdapter();
        var loadAddress = selected.Value + checked((ulong)((instructionCount - 2) * sizeof(uint)));
        var decoded = decoder.Decode(loadEncoding, loadAddress);
        Assert.True(decoded.IsSuccess, decoded.Diagnostic);
        Assert.Equal(expectedMnemonic, decoded.Instruction!.Mnemonic, ignoreCase: true);
        Assert.Equal(expectedMemoryEffect, decoded.Instruction.MemoryEffect);
        var lanes = GetDataRegisterLanes(decoded.Instruction, Aarch64OperandDirection.Output);
        Assert.Equal(2, lanes.Length);
        Assert.Equal(30, lanes[0].Index);
        Assert.Equal(30, lanes[1].Index);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^3] = 0xA9BF77FEu; // STP X30, X29, [SP, #-16]!: safe X30 is lane zero.
        words[^2] = loadEncoding; // Duplicate X30 destinations have constrained UNKNOWN results.
        words[^1] = 0xD65F03C0u; // RET X30 must not accept either stale lane's provenance.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Theory]
    [InlineData(0xA8C177DEu, "LDP")] // LDP X30, X29, [X30], #16.
    [InlineData(0xF84087DEu, "LDR")] // LDR X30, [X30], #8.
    [Trait("Category", "Protect")]
    public void WritebackLoadCannotAliasItsDataDestination(uint encoding, string expectedMnemonic)
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 3);
        var decoder = new AsmStoneAdapter();
        var loadAddress = selected.Value + checked((ulong)((instructionCount - 2) * sizeof(uint)));
        var decoded = decoder.Decode(encoding, loadAddress);
        Assert.True(decoded.IsSuccess, decoded.Diagnostic);
        Assert.Equal(expectedMnemonic, decoded.Instruction!.Mnemonic, ignoreCase: true);
        Assert.Equal(Aarch64MemoryEffect.Unclassified, decoded.Instruction.MemoryEffect);
        Assert.Contains(decoded.Instruction.Operands, operand =>
            operand.Kind == Aarch64OperandKind.Memory
            && operand.Memory is { WritesBack: true, Base.Index: 30 });

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^3] = 0xA9BF77FEu; // STP X30, X29, [SP, #-16]!: X30 begins as a safe external return.
        words[^2] = encoding; // Writeback and a data result overlap X30.
        words[^1] = 0xD65F03C0u; // RET X30 must not rely on either result.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void HandledX30LoadCannotReuseItsOldStackBaseForAnotherLoad()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 6);
        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^6] = 0xA9BF77FEu; // STP X30, X29, [SP, #-16]!: save the external return in lane 0.
        words[^5] = 0x910003FEu; // ADD X30, SP, #0: make X30 point at the saved slot.
        words[^4] = 0xF94003DEu; // LDR X30, [X30]: restore the saved external return.
        words[^3] = 0xF94003DEu; // LDR X30, [X30]: this base is now the external return, not the slot.
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30 must reject the unproven second load result.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void CallLinkRegisterWriteCannotRetainOldStackBaseProvenance()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 11);
        var callAddress = selected.Value + checked((ulong)((instructionCount - 9) * sizeof(uint)));
        var externalCallee = checked(selected.Value + selected.Size + 0x0400_0000UL);
        var call = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Call26,
            callAddress,
            externalCallee));
        Assert.True(call.IsSuccess, call.Diagnostic);
        Assert.DoesNotContain(file.RelaRelocations, relocation => relocation.Offset == callAddress);
        Assert.DoesNotContain(file.SectionRelocations, relocation => relocation.Relocation.Offset == callAddress);

        var adrAddress = selected.Value + checked((ulong)((instructionCount - 5) * sizeof(uint)));
        var externalReturn = checked(selected.Value + selected.Size + 0x100UL);
        var adrDelta = checked((long)(externalReturn - adrAddress));
        Assert.InRange(adrDelta, -1_048_576, 1_048_575);
        var adrImmediate = checked((uint)adrDelta) & 0x1F_FFFFu;
        var adrX30 = 0x1000_0000u
            | ((adrImmediate & 0x3u) << 29)
            | (((adrImmediate >> 2) & 0x7_FFFFu) << 5)
            | 30u;

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^11] = 0xA9BF77FEu; // STP X30, X29, [SP, #-16]!: save the external return.
        words[^10] = 0x910003FEu; // ADD X30, SP, #0: retain the old saved-slot address.
        words[^9] = call.Encoding; // BL overwrites X30 with the in-function continuation.
        words[^8] = 0x910003F3u; // ADD X19, SP, #0: establish a fresh tracked stack pointer.
        words[^7] = 0xF90003F3u; // STR X19, [SP]: create a stack-base spill at the saved slot.
        words[^6] = 0xF94003D4u; // LDR X20, [X30]: stale X30 stack-base facts must not recover the spill.
        words[^5] = adrX30; // ADR X30, externalReturn: restore a valid terminal return value.
        words[^4] = 0xF90003FEu; // STR X30, [SP]: retain that external return in the LR slot.
        words[^3] = 0xF940029Eu; // LDR X30, [X20]: only the recovered stack-base fact restores LR.
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30 is valid only if the untracked load did not fake the slot.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void PairWritebackRejectsWViewDestinationAliasingXViewBase()
    {
        const uint encoding = 0x28C177DEu; // LDP W30, W29, [X30], #8.
        var decoder = new AsmStoneAdapter();
        var decoded = decoder.Decode(encoding, 0x1000);
        Assert.True(decoded.IsSuccess, decoded.Diagnostic);
        Assert.Equal("LDP", decoded.Instruction!.Mnemonic, ignoreCase: true);
        Assert.Equal(Aarch64MemoryEffect.Unclassified, decoded.Instruction.MemoryEffect);
        Assert.Contains(decoded.Instruction.Operands, operand =>
            operand.Kind == Aarch64OperandKind.Memory
            && operand.Memory is { WritesBack: true, Base.Width: 64, Base.Index: 30 });
        var outputs = GetDataRegisterLanes(decoded.Instruction, Aarch64OperandDirection.Output);
        Assert.Equal(2, outputs.Length);
        Assert.Equal(32, outputs[0].Width);
        Assert.Equal(30, outputs[0].Index);

        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 4);
        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^4] = 0xA9BF77FEu; // STP X30, X29, [SP, #-16]!: preserve a safe link value.
        words[^3] = 0x910003FEu; // ADD X30, SP, #0.
        words[^2] = encoding; // W30 data destination aliases the X30 writeback base.
        words[^1] = 0xD65F03C0u; // RET X30 must not consume stale provenance.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void PairStoreWritebackBaseAliasIsUnclassified()
    {
        const uint encoding = 0xA9815273u; // STP X19, X20, [X19, #16]!.
        var decoded = new AsmStoneAdapter().Decode(encoding, 0x1000);
        Assert.True(decoded.IsSuccess, decoded.Diagnostic);
        Assert.Equal("STP", decoded.Instruction!.Mnemonic, ignoreCase: true);
        Assert.Equal(Aarch64MemoryEffect.Unclassified, decoded.Instruction.MemoryEffect);
        Assert.Contains(decoded.Instruction.Operands, operand =>
            operand.Kind == Aarch64OperandKind.Memory
            && operand.Memory is { WritesBack: true, Base.Class: Aarch64RegisterClass.General, Base.Index: 19 });
        var inputs = GetDataRegisterLanes(decoded.Instruction, Aarch64OperandDirection.Input);
        Assert.Equal(2, inputs.Length);
        Assert.Equal(19, inputs[0].Index);
        Assert.Equal(20, inputs[1].Index);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void UnclassifiedScalarWritebackCannotRetainOldStackBaseProvenance()
    {
        const uint loadX0FromX19PostIndexed = 0xF8400660u;
        var decoder = new AsmStoneAdapter();
        var decoded = decoder.Decode(loadX0FromX19PostIndexed, 0x1000);
        Assert.True(decoded.IsSuccess, decoded.Diagnostic);
        Assert.Equal("LDR", decoded.Instruction!.Mnemonic, ignoreCase: true);
        Assert.Equal(Aarch64MemoryEffect.Unclassified, decoded.Instruction.MemoryEffect);
        Assert.Contains(decoded.Instruction.Operands, operand =>
            operand.Kind == Aarch64OperandKind.Memory
            && operand.Memory is { WritesBack: true, Base.Index: 19 });

        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 8);
        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^8] = 0xA9BF77FEu; // STP X30, X29, [SP, #-16]!: save the external return.
        words[^7] = 0x910003F3u; // ADD X19, SP, #0.
        words[^6] = 0x910003F4u; // ADD X20, SP, #0.
        words[^5] = loadX0FromX19PostIndexed; // Real X19 advances; the unclassified path must forget it.
        words[^4] = 0xF900029Eu; // STR X30, [X20]: save a safe return at the tracked old offset.
        words[^3] = 0xF940027Eu; // LDR X30, [X19]: real X19 now addresses a different slot.
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30 must reject the unproven load result.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void NonOverlappingStackStorePreservesSavedX30()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 5);
        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^5] = 0xA9BF7BFDu; // STP X29, X30, [SP, #-16]!
        words[^4] = 0xF9000BE0u; // STR X0, [SP, #16] does not overlap saved X30 at [SP, #8].
        words[^3] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var currentSelected = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.Table == selected.Table && function.TableIndex == selected.TableIndex);
        var inventory = HostContextClosedEntryInventory.TryCreate(parsed.File, currentSelected, out var failure);
        Assert.NotNull(inventory);
        Assert.Null(failure);
    }

    [Theory]
    [InlineData(0x390023E0u)] // STRB W0, [SP, #8].
    [InlineData(0x790013E0u)] // STRH W0, [SP, #8].
    [InlineData(0xB9000BE0u)] // STR W0, [SP, #8].
    [InlineData(0xF90007E0u)] // STR X0, [SP, #8].
    [Trait("Category", "Protect")]
    public void OverlappingStackStoreWidthInvalidatesSavedX30(uint storeEncoding)
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 6);
        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        var storeAddress = selected.Value + checked((ulong)((instructionCount - 4) * sizeof(uint)));
        var selectedAddress = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            storeAddress - sizeof(uint),
            selected.Value,
            DestinationRegister: 0));
        Assert.True(selectedAddress.IsSuccess, selectedAddress.Diagnostic);

        words[^6] = 0xA9BF7BFDu; // STP X29, X30, [SP, #-16]!
        words[^5] = selectedAddress.Encoding; // ADR X0, selected entry.
        words[^4] = storeEncoding; // Partial/full overwrite of the saved X30 at [SP, #8].
        words[^3] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void OverlappingStoreThroughStackAliasInvalidatesSavedX30()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 7);
        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        var addressInstruction = selected.Value + checked((ulong)((instructionCount - 6) * sizeof(uint)));
        var selectedAddress = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            addressInstruction,
            selected.Value,
            DestinationRegister: 0));
        Assert.True(selectedAddress.IsSuccess, selectedAddress.Diagnostic);

        words[^7] = 0xA9BF7BFDu; // STP X29, X30, [SP, #-16]!
        words[^6] = selectedAddress.Encoding; // ADR X0, selected entry.
        words[^5] = 0x910003E9u; // ADD X9, SP, #0; preserve an alias to the adjusted stack base.
        words[^4] = 0xF9000520u; // STR X0, [X9, #8] overwrites the saved X30 slot.
        words[^3] = 0xF94007FEu; // LDR X30, [SP, #8] reads the overwritten slot.
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    /*
     * Generated-table memory-write audit (AsmStone A64GeneratedInstructionTable,
     * source commit 87b1a2f; decoder ClassifyMemoryEffect):
     * - PlainWrite admits scalar STR/STRB/STRH, STUR*, STLR*, STLUR* and the
     *   general-register STP/STNP forms. The latter project one element in
     *   Memory.AccessSize but transfer two (W/X) elements. FP S/D/Q pair stores
     *   are Unclassified by HasWellFormedGeneralRegisterPairMemoryEffect and
     *   clear all saved slots.
     * - ConditionalWrite admits CAS/CAS{A,L,AL}{B,H}, CASP{,L,A,AL} W/X,
     *   CASPT{,L,A,AL} X, STXR/STLXR scalar widths, and STXP/STLXP W/X pairs.
     *   CASP and STXP pair bindings expose one element width, not both elements.
     * - ReadModifyWrite includes SWP scalar widths; the generated Load|Store
     *   families (exclusive LDXR/LDXP, LSE LDADD/LDCLR/LDEOR/LDSET/LD{S,U}MAX/
     *   MIN, floating STBF/STF/LDF atomics, and RCW*); and D128 pair forms:
     *   RCWCASP/RCWSCASP, LDCLRP, LDSETP, RCWCLRP, RCWSWPP, RCWSETP, each
     *   with relaxed/acquire/release/acqrel encodings where generated. The
     *   generated SWPP form is Unclassified and therefore clears all slots.
     *   The pair forms likewise cannot trust one projected AccessSize.
     * - Generated SIMD structure/list stores ST1-ST4 (including indexed and
     *   post-index forms) and multi-range CPY* store forms do not belong to the
     *   decoder's proven scalar/pair whitelist: they are Unclassified, which
     *   must stay a whole-slot clear. Any future generated write form outside
     *   those validated shapes must take the same fail-closed route.
     * The RMW/ConditionalWrite handler therefore invalidates all saved slots;
     * it never derives a supposedly complete atomic footprint from a single
     * projected AccessSize or a mnemonic-prefix allowlist.
     */
    [Theory]
    [InlineData(0xC8A07D21u, "CAS", Aarch64MemoryEffect.ConditionalWrite)]
    [InlineData(0x48207FE2u, "CASP", Aarch64MemoryEffect.ConditionalWrite)]
    [InlineData(0xC82407E0u, "STXP", Aarch64MemoryEffect.ConditionalWrite)]
    [InlineData(0xF8200121u, "LDADD", Aarch64MemoryEffect.ReadModifyWrite)]
    [InlineData(0xF8208121u, "SWP", Aarch64MemoryEffect.ReadModifyWrite)]
    [InlineData(0x19200FE0u, "RCWCASP", Aarch64MemoryEffect.ReadModifyWrite)]
    [InlineData(0x59200FE0u, "RCWSCASP", Aarch64MemoryEffect.ReadModifyWrite)]
    [InlineData(0x192013E0u, "LDCLRP", Aarch64MemoryEffect.ReadModifyWrite)]
    [InlineData(0x192033E0u, "LDSETP", Aarch64MemoryEffect.ReadModifyWrite)]
    [InlineData(0x192083E0u, "SWPP", Aarch64MemoryEffect.Unclassified)]
    [InlineData(0x192093E0u, "RCWCLRP", Aarch64MemoryEffect.ReadModifyWrite)]
    [InlineData(0x1920A3E0u, "RCWSWPP", Aarch64MemoryEffect.ReadModifyWrite)]
    [InlineData(0x1920B3E0u, "RCWSETP", Aarch64MemoryEffect.ReadModifyWrite)]
    [Trait("Category", "Protect")]
    public void AtomicMemoryWriteInvalidatesSavedX30AtTrackedStackAlias(
        uint atomicEncoding,
        string expectedMnemonic,
        Aarch64MemoryEffect expectedMemoryEffect)
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 6);
        var decoder = new AsmStoneAdapter();
        var atomic = decoder.Decode(atomicEncoding, selected.Value + ((ulong)(instructionCount - 4) * sizeof(uint)));
        Assert.True(atomic.IsSuccess, atomic.Diagnostic);
        Assert.Equal(expectedMnemonic, atomic.Instruction!.Mnemonic, ignoreCase: true);
        Assert.Equal(expectedMemoryEffect, atomic.Instruction.MemoryEffect);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^6] = 0xA9BF7BFDu; // STP X29, X30, [SP, #-16]!
        words[^5] = 0x910023E9u; // ADD X9, SP, #8; alias the saved X30 slot.
        words[^4] = atomicEncoding;
        words[^3] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Theory]
    [InlineData("ldur-spill-reload")]
    [InlineData("indexed-ldr-spill-reload")]
    [InlineData("non-gpr-ldr-spill-reload")]
    [InlineData("unknown-base-ldr-spill-reload")]
    [Trait("Category", "Protect")]
    public void StackBaseSpillReloadCannotHideCallerStackEscapeBeforeCall(string variant)
    {
        var (source, file, selected, helper) = ReadStaticFixture();
        var selectedCount = checked((int)(selected.Size / sizeof(uint)));
        var helperCount = checked((int)(helper.Size / sizeof(uint)));
        Assert.True(selectedCount >= 14);
        Assert.True(helperCount >= 3);

        var instructions = new List<uint>
        {
            0xD10083FFu, // SUB SP, SP, #32.
            0xF90007FEu, // STR X30, [SP, #8] saves the safe return.
            0x910003E0u, // ADD X0, SP, #0.
            0xF9000BE0u, // STR X0, [SP, #16] spills the stack pointer.
            0xD2800000u, // MOVZ X0, #0.
        };

        switch (variant)
        {
            case "ldur-spill-reload":
                instructions.Add(0xF84103E0u); // LDUR X0, [SP, #16].
                break;
            case "indexed-ldr-spill-reload":
                instructions.Add(0xD2800041u); // MOVZ X1, #2.
                instructions.Add(0xF8617BE0u); // LDR X0, [SP, X1, LSL #3].
                break;
            case "non-gpr-ldr-spill-reload":
                instructions.Add(0xFD400BE0u); // LDR D0, [SP, #16].
                instructions.Add(0x9E660000u); // FMOV X0, D0.
                break;
            case "unknown-base-ldr-spill-reload":
                instructions.Add(0xD2800201u); // MOVZ X1, #16.
                instructions.Add(0x8B2163F3u); // ADD X19, SP, X1; stack-derived but unmodeled.
                instructions.Add(0xD2800000u); // MOVZ X0, #0.
                instructions.Add(0xF9400260u); // LDR X0, [X19] reloads the spilled stack pointer.
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(variant), variant, null);
        }

        instructions.Add(0xF9000BFFu); // STR XZR, [SP, #16] erases the tracked spill.
        var callIndex = instructions.Count;
        instructions.Add(0);
        instructions.Add(0xF94007FEu); // LDR X30, [SP, #8].
        instructions.Add(0x910083FFu); // ADD SP, SP, #32.
        instructions.Add(0xD65F03C0u); // RET X30 must not use the stale saved return.

        var callAddress = checked(selected.Value + (ulong)(callIndex * sizeof(uint)));
        var call = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Call26,
            callAddress,
            helper.Value));
        Assert.True(call.IsSuccess, call.Diagnostic);
        instructions[callIndex] = call.Encoding;

        var decoder = new AsmStoneAdapter();
        foreach (var (encoding, expectedMnemonic) in variant switch
        {
            "ldur-spill-reload" => new[] { (0xF84103E0u, "LDUR") },
            "indexed-ldr-spill-reload" => new[] { (0xF8617BE0u, "LDR") },
            "non-gpr-ldr-spill-reload" => new[] { (0xFD400BE0u, "LDR"), (0x9E660000u, "FMOV") },
            _ => new[] { (0x8B2163F3u, "ADD"), (0xF9400260u, "LDR") },
        })
        {
            var decoded = decoder.Decode(encoding, callAddress);
            Assert.True(decoded.IsSuccess, decoded.Diagnostic);
            Assert.Equal(expectedMnemonic, decoded.Instruction!.Mnemonic, ignoreCase: true);
        }

        var helperAdr = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            helper.Value,
            checked(selected.Value + sizeof(uint)),
            DestinationRegister: 1));
        Assert.True(helperAdr.IsSuccess, helperAdr.Diagnostic);
        var helperInstructions = Enumerable.Repeat(0xD503201Fu, helperCount).ToArray();
        helperInstructions[0] = helperAdr.Encoding; // ADR X1, selected+4.
        helperInstructions[1] = 0xF9000401u; // STR X1, [X0, #8] overwrites the caller's saved LR.
        helperInstructions[2] = 0xD65F03C0u; // RET.

        for (var index = 0; index < selectedCount; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                index < instructions.Count ? instructions[index] : 0xD503201Fu);
        }

        for (var index = 0; index < helperCount; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, helper.Value + checked((ulong)(index * sizeof(uint))))),
                helperInstructions[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    /*
     * Stack-base escape inventory for this GPR-only abstract state:
     * - General-to-General copies/adjustments and exact 64-bit SP-relative
     *   spills/reloads have explicit transfer functions; unknown GPR results
     *   remain marked unknown until overwritten.
     * - A tracked GPR input written to any untracked register class escapes:
     *   FloatingPoint, Vector, SveVector, Predicate, System, and Special. This
     *   covers generated FMOV W/X<->H/S/D and vector-lane forms, INS/DUP and
     *   scalar-to-SVE forms without depending on mnemonic spelling.
     * - Exact full-width SP-relative stack spills are tracked by slot. Stores
     *   to unknown/non-SP memory, indexed or otherwise unsupported spill forms,
     *   structure/vector-list stores, and unclassified side effects escape.
     * - Exact local callees are summarized over bounded control flow. At
     *   validated AAPCS call boundaries, stack-based caller facts are retained
     *   only with a known SP, no escaped or aliased stack base, and no saved
     *   LR/address slot below SP. Unresolved and unknown-ABI calls fail
     *   closed; Go ABI calls do not retain X19-X29 provenance.
     * - A tracked input consumed by an opaque side-effect-only instruction is
     *   also escaped, covering system/implicit destinations that have no typed
     *   register output in the semantic projection.
     */
    [Fact]
    [Trait("Category", "Protect")]
    public void MovingStackDerivedPointerIntoFloatingPointRegisterEscapesBeforeCall()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 8);

        var decoder = new AsmStoneAdapter();
        var transferAddress = selected.Value + checked((ulong)((instructionCount - 6) * sizeof(uint)));
        var transfer = decoder.Decode(0x9E670260u, transferAddress); // FMOV D0, X19.
        Assert.True(transfer.IsSuccess, transfer.Diagnostic);
        Assert.Equal("FMOV", transfer.Instruction!.Mnemonic, ignoreCase: true);
        Assert.Contains(transfer.Instruction.Operands, operand =>
            operand.Direction == Aarch64OperandDirection.Input
            && operand.Register is { Class: Aarch64RegisterClass.General, Index: 19, Width: 64 });
        Assert.Contains(transfer.Instruction.Operands, operand =>
            operand.Direction == Aarch64OperandDirection.Output
            && operand.Register is { Class: Aarch64RegisterClass.FloatingPoint, Index: 0, Width: 64 });

        var callAddress = selected.Value + checked((ulong)((instructionCount - 4) * sizeof(uint)));
        var externalCallee = checked(selected.Value + selected.Size + 0x1000);
        var call = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Call26,
            callAddress,
            externalCallee));
        Assert.True(call.IsSuccess, call.Diagnostic);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^8] = 0xA9BF7BFDu; // STP X29, X30, [SP, #-16]!
        words[^7] = 0x910023F3u; // ADD X19, SP, #8; alias the saved X30 slot.
        words[^6] = transfer.Instruction.Encoding;
        words[^5] = 0xD2800013u; // MOVZ X19, #0; erase the tracked GPR alias.
        words[^4] = call.Encoding;
        words[^3] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void CallMayOverwritePassedSavedX30SlotBeforeReload()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 6);
        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        var callAddress = selected.Value + checked((ulong)((instructionCount - 4) * sizeof(uint)));
        var externalCallee = checked(selected.Value + selected.Size + 0x1000);
        var call = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Call26,
            callAddress,
            externalCallee));
        Assert.True(call.IsSuccess, call.Diagnostic);

        words[^6] = 0xA9BF7BFDu; // STP X29, X30, [SP, #-16]!
        words[^5] = 0x910003E0u; // ADD X0, SP, #0; callee can adjust this escaped pointer to overwrite saved LR.
        words[^4] = call.Encoding;
        words[^3] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Theory]
    [InlineData("callee-positive-sp-write")]
    [InlineData("callee-frame-reuses-below-sp-slot")]
    [Trait("Category", "Protect")]
    public void CallsInvalidateCallerStackSlotsWithoutAnEscape(string variant)
    {
        var (source, file, selected, helper) = ReadStaticFixture();
        var selectedCount = checked((int)(selected.Size / sizeof(uint)));
        var helperCount = checked((int)(helper.Size / sizeof(uint)));
        Assert.True(selectedCount >= 8);
        Assert.True(helperCount >= 5);

        var words = Enumerable.Repeat(0xD503201Fu, selectedCount).ToArray();
        words[0] = 0xD10083FFu; // SUB SP, SP, #32.
        words[1] = 0xF90007FEu; // STR X30, [SP, #8] saves a safe return at SP-24.
        int callIndex;
        if (variant == "callee-positive-sp-write")
        {
            callIndex = 2;
            words[3] = 0xF94007FEu; // LDR X30, [SP, #8].
            words[4] = 0x910083FFu; // ADD SP, SP, #32.
            words[5] = 0xD65F03C0u; // RET X30.
        }
        else
        {
            words[2] = 0x910043FFu; // ADD SP, SP, #16; the saved slot is now below SP.
            callIndex = 3;
            words[4] = 0xD10043FFu; // SUB SP, SP, #16.
            words[5] = 0xF94007FEu; // LDR X30, [SP, #8] reloads SP_entry-24.
            words[6] = 0x910083FFu; // ADD SP, SP, #32.
            words[7] = 0xD65F03C0u; // RET X30.
        }

        var callAddress = checked(selected.Value + (ulong)(callIndex * sizeof(uint)));
        var call = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Call26,
            callAddress,
            helper.Value));
        Assert.True(call.IsSuccess, call.Diagnostic);
        words[callIndex] = call.Encoding;

        var helperWords = Enumerable.Repeat(0xD503201Fu, helperCount).ToArray();
        var adrIndex = variant == "callee-positive-sp-write" ? 0 : 1;
        var adr = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            checked(helper.Value + (ulong)(adrIndex * sizeof(uint))),
            checked(selected.Value + sizeof(uint)),
            DestinationRegister: 1));
        Assert.True(adr.IsSuccess, adr.Diagnostic);

        if (variant == "callee-positive-sp-write")
        {
            helperWords[0] = adr.Encoding; // ADR X1, selected+4.
            helperWords[1] = 0xF90007E1u; // STR X1, [SP, #8] overwrites the caller slot.
            helperWords[2] = 0xD65F03C0u; // RET.
        }
        else
        {
            helperWords[0] = 0xA9BE7BFDu; // STP X29, X30, [SP, #-32]!.
            helperWords[1] = adr.Encoding; // ADR X1, selected+4.
            helperWords[2] = 0xF9000FE1u; // STR X1, [SP, #24] overwrites the caller slot.
            helperWords[3] = 0x910083FFu; // ADD SP, SP, #32.
            helperWords[4] = 0xD65F03C0u; // RET.
        }

        for (var index = 0; index < selectedCount; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        for (var index = 0; index < helperCount; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, helper.Value + checked((ulong)(index * sizeof(uint))))),
                helperWords[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void UnchangedCallEffectBackedgeDoesNotRequeueSafeLoopForever()
    {
        var (source, file, selected, helper) = ReadStaticFixture();
        var selectedCount = checked((int)(selected.Size / sizeof(uint)));
        var helperCount = checked((int)(helper.Size / sizeof(uint)));
        Assert.True(selectedCount >= 6);
        Assert.True(helperCount >= 3);

        var caller = Enumerable.Repeat(0xD503201Fu, selectedCount).ToArray();
        caller[0] = 0xD10083FFu; // SUB SP, SP, #32.
        caller[1] = 0xF90007FEu; // STR X30, [SP, #8].
        caller[2] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + (2 * sizeof(uint))),
            helper.Value);
        caller[3] = 0xF94007FEu; // LDR X30, [SP, #8].
        caller[4] = 0x910083FFu; // ADD SP, SP, #32.
        caller[5] = 0xD65F03C0u; // RET.

        var callee = Enumerable.Repeat(0xD503201Fu, helperCount).ToArray();
        callee[0] = EncodeCompareBranch(helper.Value, checked(helper.Value + (2 * sizeof(uint))));
        callee[1] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Branch26,
            checked(helper.Value + sizeof(uint)),
            helper.Value);
        callee[2] = 0xD65F03C0u; // Return on the loop exit.

        WriteFunctionWords(source, file, selected, caller);
        WriteFunctionWords(source, file, helper, callee);

        AssertInventoryAccepts(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ConditionalCallEffectJoinReprocessesChangedSavedSlotState()
    {
        var (source, file, selected, helper) = ReadStaticFixture();
        var selectedCount = checked((int)(selected.Size / sizeof(uint)));
        var helperCount = checked((int)(helper.Size / sizeof(uint)));
        Assert.True(selectedCount >= 6);
        Assert.True(helperCount >= 5);

        var caller = Enumerable.Repeat(0xD503201Fu, selectedCount).ToArray();
        caller[0] = 0xD10083FFu; // SUB SP, SP, #32.
        caller[1] = 0xF90007FEu; // STR X30, [SP, #8].
        caller[2] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + (2 * sizeof(uint))),
            helper.Value);
        caller[3] = 0xF94007FEu; // LDR X30, [SP, #8].
        caller[4] = 0x910083FFu; // ADD SP, SP, #32.
        caller[5] = 0xD65F03C0u; // RET.

        var helperTarget = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            checked(helper.Value + sizeof(uint)),
            checked(selected.Value + sizeof(uint)),
            DestinationRegister: 1));
        Assert.True(helperTarget.IsSuccess, helperTarget.Diagnostic);
        var callee = Enumerable.Repeat(0xD503201Fu, helperCount).ToArray();
        callee[0] = 0x34000060u; // CBZ W0, join at instruction 3.
        callee[1] = helperTarget.Encoding; // ADR X1, selected+4.
        callee[2] = 0xF90007E1u; // STR X1, [SP, #8] overwrites saved X30.
        callee[3] = 0xD503201Fu; // join: NOP.
        callee[4] = 0xD65F03C0u; // RET.

        WriteFunctionWords(source, file, selected, caller);
        WriteFunctionWords(source, file, helper, callee);

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ReturnedStackBaseSpillCannotBeForgottenBeforeAValidatedCall()
    {
        var (source, file, selected, helper) = ReadStaticFixture();
        var selectedCount = checked((int)(selected.Size / sizeof(uint)));
        var helperCount = checked((int)(helper.Size / sizeof(uint)));
        var callback = Assert.Single(file.FunctionSymbols, symbol => symbol.Name == "urp_static_callback");
        Assert.True(selectedCount >= 8);
        Assert.True(helperCount >= 3);

        var caller = Enumerable.Repeat(0xD503201Fu, selectedCount).ToArray();
        caller[0] = 0xD10083FFu; // SUB SP, SP, #32.
        caller[1] = 0xF90007FEu; // STR X30, [SP, #8].
        caller[2] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + (2 * sizeof(uint))),
            helper.Value);
        caller[3] = 0xF9400BE0u; // LDR X0, [SP, #16] gets the callee's leaked pointer.
        caller[4] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + (4 * sizeof(uint))),
            callback.Value);
        caller[5] = 0xF94007FEu; // LDR X30, [SP, #8].
        caller[6] = 0x910083FFu; // ADD SP, SP, #32.
        caller[7] = 0xD65F03C0u; // RET.

        var callee = Enumerable.Repeat(0xD503201Fu, helperCount).ToArray();
        callee[0] = 0x910023E1u; // ADD X1, SP, #8; address of saved X30.
        callee[1] = 0xF9000BE1u; // STR X1, [SP, #16] leaks it to the caller.
        callee[2] = 0xD65F03C0u; // RET.
        WriteFunctionWords(source, file, selected, caller);
        WriteFunctionWords(source, file, helper, callee);

        Assert.False(IsLinkRouteClosed(
            source,
            selected,
            new HashSet<ulong> { callback.Value },
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void LocalNoOpCallCannotLoseCallerRegisterStackBaseTaint()
    {
        var (source, file, selected, observer) = ReadStaticFixture();
        var callback = Assert.Single(file.FunctionSymbols, symbol => symbol.Name == "urp_static_callback");
        var selectedCount = checked((int)(selected.Size / sizeof(uint)));
        var observerCount = checked((int)(observer.Size / sizeof(uint)));
        Assert.True(selectedCount >= 9);
        Assert.True(observerCount >= 2);

        var caller = Enumerable.Repeat(0xD503201Fu, selectedCount).ToArray();
        caller[0] = 0xD10083FFu; // SUB SP, SP, #32.
        caller[1] = 0xF90007FEu; // STR X30, [SP, #8].
        caller[2] = 0x910023E9u; // ADD X9, SP, #8.
        caller[3] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + (3 * sizeof(uint))),
            observer.Value);
        caller[4] = 0xAA0903E0u; // MOV X0, X9.
        caller[5] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + (5 * sizeof(uint))),
            callback.Value);
        caller[6] = 0xF94007FEu; // LDR X30, [SP, #8].
        caller[7] = 0x910083FFu; // ADD SP, SP, #32.
        caller[8] = 0xD65F03C0u; // RET X30.

        var noOp = Enumerable.Repeat(0xD503201Fu, observerCount).ToArray();
        noOp[1] = 0xD65F03C0u; // RET; X9 remains a pointer to the saved X30 slot.
        WriteFunctionWords(source, file, selected, caller);
        WriteFunctionWords(source, file, observer, noOp);

        Assert.False(IsLinkRouteClosed(
            source,
            selected,
            new HashSet<ulong> { callback.Value },
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void LocalCallReturningStackBaseInX0CannotLoseTheAlias()
    {
        var (source, file, selected, observer) = ReadStaticFixture();
        var callback = Assert.Single(file.FunctionSymbols, symbol => symbol.Name == "urp_static_callback");
        var selectedCount = checked((int)(selected.Size / sizeof(uint)));
        var observerCount = checked((int)(observer.Size / sizeof(uint)));
        Assert.True(selectedCount >= 8);
        Assert.True(observerCount >= 2);

        var caller = Enumerable.Repeat(0xD503201Fu, selectedCount).ToArray();
        caller[0] = 0xD10083FFu; // SUB SP, SP, #32.
        caller[1] = 0xF90007FEu; // STR X30, [SP, #8].
        caller[2] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + (2 * sizeof(uint))),
            observer.Value);
        caller[3] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + (3 * sizeof(uint))),
            callback.Value);
        caller[4] = 0xF94007FEu; // LDR X30, [SP, #8].
        caller[5] = 0x910083FFu; // ADD SP, SP, #32.
        caller[6] = 0xD65F03C0u; // RET X30.

        var leak = Enumerable.Repeat(0xD503201Fu, observerCount).ToArray();
        leak[0] = 0x910023E0u; // ADD X0, SP, #8; return the caller's saved-X30 address.
        leak[1] = 0xD65F03C0u; // RET.
        WriteFunctionWords(source, file, selected, caller);
        WriteFunctionWords(source, file, observer, leak);

        Assert.False(IsLinkRouteClosed(
            source,
            selected,
            new HashSet<ulong> { callback.Value },
            out _));
    }

    [Theory]
    [InlineData("ldur")]
    [InlineData("reallocated-sp")]
    [Trait("Category", "Protect")]
    public void ReturnedStackBaseSpillBelowEntrySpRemainsTaintedAcrossReloadForms(string reloadRoute)
    {
        var (source, file, selected, helper) = ReadStaticFixture();
        var callback = Assert.Single(file.FunctionSymbols, symbol => symbol.Name == "urp_static_callback");
        var selectedCount = checked((int)(selected.Size / sizeof(uint)));
        var helperCount = checked((int)(helper.Size / sizeof(uint)));
        Assert.True(selectedCount >= 10);
        Assert.True(helperCount >= 5);

        var caller = Enumerable.Repeat(0xD503201Fu, selectedCount).ToArray();
        caller[0] = 0xD10083FFu; // SUB SP, SP, #32; helper entry SP is -32.
        caller[1] = 0xF90007FEu; // STR X30, [SP, #8]; saved slot is -24.
        caller[2] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + (2 * sizeof(uint))),
            helper.Value);
        int callbackIndex;
        if (reloadRoute == "ldur")
        {
            caller[3] = 0xF85F03E0u; // LDUR X0, [SP, #-16] reloads helper spill at -48.
            callbackIndex = 4;
            caller[5] = 0xF94007FEu; // LDR X30, [SP, #8].
            caller[6] = 0x910083FFu; // ADD SP, SP, #32.
            caller[7] = 0xD65F03C0u; // RET X30.
        }
        else
        {
            caller[3] = 0xD10083FFu; // SUB SP, SP, #32; caller can address the helper's -48 spill.
            caller[4] = 0xF9400BE0u; // LDR X0, [SP, #16].
            caller[5] = 0x910083FFu; // ADD SP, SP, #32.
            callbackIndex = 6;
            caller[7] = 0xF94007FEu; // LDR X30, [SP, #8].
            caller[8] = 0x910083FFu; // ADD SP, SP, #32.
            caller[9] = 0xD65F03C0u; // RET X30.
        }

        caller[callbackIndex] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + checked((ulong)callbackIndex * sizeof(uint))),
            callback.Value);

        var callee = Enumerable.Repeat(0xD503201Fu, helperCount).ToArray();
        callee[0] = 0xD10083FFu; // SUB SP, SP, #32; helper SP is now -64.
        callee[1] = 0x9100A3E1u; // ADD X1, SP, #40; address of caller's saved X30 at -24.
        callee[2] = 0xF9000BE1u; // STR X1, [SP, #16] creates a spill at -48 (< entry SP -32).
        callee[3] = 0x910083FFu; // ADD SP, SP, #32.
        callee[4] = 0xD65F03C0u; // RET.
        WriteFunctionWords(source, file, selected, caller);
        WriteFunctionWords(source, file, helper, callee);

        Assert.False(IsLinkRouteClosed(
            source,
            selected,
            new HashSet<ulong> { callback.Value },
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ClosedEntryOwnerPrepassCannotRetainImportedStackSlotAcrossDirectCall()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var imported = Assert.Single(file.RelaRelocations, relocation =>
            relocation.Type == ElfConstants.RArm64GlobDat && !relocation.IsPlt);
        var words = new List<uint>
        {
            0xD10083FFu, // SUB SP, SP, #32.
            0xF90007FEu, // STR X30, [SP, #8].
        };
        var pageAddress = imported.Offset & ~0xFFFUL;
        var adrp = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelPgHi21,
            checked(selected.Value + (ulong)(words.Count * sizeof(uint))),
            pageAddress,
            DestinationRegister: 1));
        Assert.True(adrp.IsSuccess, adrp.Diagnostic);
        words.Add(adrp.Encoding);
        words.Add(0xAA0103E2u); // MOV X2, X1.
        words.Add(0xAA1F03E1u); // MOV X1, XZR.
        words.Add(0xAA1F03E0u); // MOV X0, XZR.
        words.Add(0xF947FC49u); // LDR X9, [X2, #4088]; exact GLOB_DAT owner.
        words.Add(0xF9000BE9u); // STR X9, [SP, #16] spills the imported owner.
        words.Add(0xD2800000u); // MOVZ X0, #0.
        for (var register = 1; register <= 8; register++)
        {
            words.Add(0xAA0003E0u | checked((uint)register)); // MOV Xn, X0; no stack pointer escapes.
        }

        var directCallAddress = checked(selected.Value + (ulong)(words.Count * sizeof(uint)));
        words.Add(EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            directCallAddress,
            checked(selected.Value + 0x100)));
        words.Add(0xF9400BE9u); // LDR X9, [SP, #16].
        var indirectCallAddress = checked(selected.Value + (ulong)(words.Count * sizeof(uint)));
        words.Add(0xD63F0120u); // BLR X9.
        words.Add(0xF94007FEu); // LDR X30, [SP, #8].
        words.Add(0x910083FFu); // ADD SP, SP, #32.
        words.Add(0xD65F03C0u); // RET.

        var rows = DecodeSyntheticFunction(file, selected.Value, words);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocationIndex));
        Assert.NotNull(relocationIndex);
        var ownerProvider = new IndirectCallFunctionOwnerEvidenceProvider(
            new UnwindFdeOwnerEvidenceProvider(file));
        var result = Aarch64IndirectCallProofAnalyzer.AnalyzeForClosedEntryCallEffects(
            file,
            rows,
            selected,
            selected.Value,
            checked(selected.Value + checked((ulong)words.Count * sizeof(uint))),
            proofContext: null,
            ownerProvider,
            relocationIndex!.DynamicRelocations,
            relocationIndex.SectionRelocations,
            relocationIndex.DynamicNonPltCount,
            relocationIndex.DynamicPltCount);

        Assert.DoesNotContain(indirectCallAddress, result.ValidatedAapcsCallSites);
        Assert.Contains(indirectCallAddress, result.Failures.Keys);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ClosedEntryOwnerPrepassCannotRetainElfAddressStackSlotAcrossDirectCall()
    {
        var (_, file, selected, _) = ReadStaticFixture();
        var safeOwner = Assert.Single(file.FunctionSymbols, symbol => symbol.Name == "urp_static_callback");
        var callbackAddress = checked(selected.Value + (2 * sizeof(uint)));
        var adr = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            callbackAddress,
            safeOwner.Value,
            DestinationRegister: 8));
        Assert.True(adr.IsSuccess, adr.Diagnostic);

        var caller = Enumerable.Repeat(0xD503201Fu, 19).ToArray();
        caller[0] = 0xD10083FFu; // SUB SP, SP, #32.
        caller[1] = 0xF90007FEu; // STR X30, [SP, #8].
        caller[2] = adr.Encoding; // ADR X8, safe in-image function entry.
        caller[3] = 0xF9000BE8u; // STR X8, [SP, #16] spills the ElfAddress owner.
        caller[4] = 0xD2800000u; // MOVZ X0, #0.
        for (var register = 1; register <= 8; register++)
        {
            caller[4 + register] = 0xAA0003E0u | checked((uint)register); // MOV Xn, X0.
        }

        var directCallIndex = 13;
        caller[directCallIndex] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + checked((ulong)directCallIndex * sizeof(uint))),
            safeOwner.Value);
        caller[14] = 0xF9400BE8u; // LDR X8, [SP, #16].
        caller[15] = 0xD63F0100u; // BLR X8.
        caller[16] = 0xF94007FEu; // LDR X30, [SP, #8].
        caller[17] = 0x910083FFu; // ADD SP, SP, #32.
        caller[18] = 0xD65F03C0u; // RET X30.
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocationIndex));
        Assert.NotNull(relocationIndex);
        var ownerProvider = new IndirectCallFunctionOwnerEvidenceProvider(
            new UnwindFdeOwnerEvidenceProvider(file));
        var callAddress = checked(selected.Value + (15 * sizeof(uint)));
        var proof = Aarch64IndirectCallProofAnalyzer.AnalyzeForClosedEntryCallEffects(
            file,
            DecodeSyntheticFunction(file, selected.Value, caller),
            selected,
            selected.Value,
            checked(selected.Value + checked((ulong)caller.Length * sizeof(uint))),
            proofContext: null,
            ownerProvider,
            relocationIndex!.DynamicRelocations,
            relocationIndex.SectionRelocations,
            relocationIndex.DynamicNonPltCount,
            relocationIndex.DynamicPltCount);
        Assert.DoesNotContain(callAddress, proof.Resolutions.Keys);
        Assert.Contains(callAddress, proof.Failures.Keys);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ExistingStackBaseSpillAtOutgoingStackArgumentBlocksValidatedCall()
    {
        var (source, file, selected, _) = ReadStaticFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        var callback = Assert.Single(file.FunctionSymbols, symbol => symbol.Name == "urp_static_callback");
        Assert.True(instructionCount >= 9);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[0] = 0xD10083FFu; // SUB SP, SP, #32.
        words[1] = 0xF90007FEu; // STR X30, [SP, #8].
        words[2] = 0x910023E0u; // ADD X0, SP, #8; address of saved X30.
        words[3] = 0xF90003E0u; // STR X0, [SP] outgoing stack argument.
        words[4] = 0xD2800000u; // MOVZ X0, #0 clears the register argument.
        words[5] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + (5 * sizeof(uint))),
            callback.Value);
        words[6] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[7] = 0x910083FFu; // ADD SP, SP, #32.
        words[8] = 0xD65F03C0u; // RET.
        WriteFunctionWords(source, file, selected, words);

        Assert.False(IsLinkRouteClosed(
            source,
            selected,
            new HashSet<ulong> { callback.Value },
            out _));
    }

    [Theory]
    [InlineData("below-sp")]
    [InlineData("unknown-sp")]
    [Trait("Category", "Protect")]
    public void ValidatedCallCannotPreserveSavedSlotWithUnsafeStackPointer(string variant)
    {
        var (source, file, selected, _) = ReadStaticFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        var callback = Assert.Single(file.FunctionSymbols, symbol => symbol.Name == "urp_static_callback");
        Assert.True(instructionCount >= 10);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[0] = 0xD10083FFu; // SUB SP, SP, #32.
        words[1] = 0xF90007FEu; // STR X30, [SP, #8], slot is entry-SP-24.
        var callIndex = 3;
        if (variant == "below-sp")
        {
            words[2] = 0x910043FFu; // ADD SP, SP, #16; saved slot is now below SP.
            callIndex = 3;
            words[4] = 0xD10043FFu; // SUB SP, SP, #16 before reloading.
        }
        else
        {
            words[2] = 0x910003F3u; // ADD X19, SP, #0 saves a known SP value.
            words[3] = 0x9100001Fu; // ADD SP, X0, #0 makes SP unknown.
            callIndex = 4;
            words[6] = 0x9100027Fu; // ADD SP, X19, #0 restores the known SP.
        }

        words[callIndex] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + ((ulong)callIndex * sizeof(uint))),
            callback.Value);
        var reloadIndex = variant == "below-sp" ? 5 : 7;
        words[reloadIndex] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[reloadIndex + 1] = 0x910083FFu; // ADD SP, SP, #32.
        words[reloadIndex + 2] = 0xD65F03C0u; // RET.
        WriteFunctionWords(source, file, selected, words);

        Assert.False(IsLinkRouteClosed(
            source,
            selected,
            new HashSet<ulong> { callback.Value },
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ValidatedCallCannotPreserveRegisterAddressSpillBelowStackPointer()
    {
        var (source, file, selected, _) = ReadStaticFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        var callback = Assert.Single(file.FunctionSymbols, symbol => symbol.Name == "urp_static_callback");
        Assert.True(instructionCount >= 12);

        var callbackTarget = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            checked(selected.Value + (2 * sizeof(uint))),
            callback.Value,
            DestinationRegister: 9));
        Assert.True(callbackTarget.IsSuccess, callbackTarget.Diagnostic);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[0] = 0xD10103FFu; // SUB SP, SP, #64.
        words[1] = 0xF9001BFEu; // STR X30, [SP, #48] saves X30 at entry-SP-16.
        words[2] = callbackTarget.Encoding; // ADR X9, exact local callback target.
        words[3] = 0xF90007E9u; // STR X9, [SP, #8] spills its address below the later SP.
        words[4] = 0x910043FFu; // ADD SP, SP, #16; current SP is entry-SP-48.
        words[5] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + (5 * sizeof(uint))),
            callback.Value);
        words[6] = 0xD10043FFu; // SUB SP, SP, #16.
        words[7] = 0xF94007E9u; // LDR X9, [SP, #8] reloads the spilled target.
        words[8] = 0xD63F0120u; // BLR X9 reaches the exact local observer.
        words[9] = 0xF9401BFEu; // LDR X30, [SP, #48].
        words[10] = 0x910103FFu; // ADD SP, SP, #64.
        words[11] = 0xD65F03C0u; // RET.
        WriteFunctionWords(source, file, selected, words);

        Assert.False(IsLinkRouteClosed(
            source,
            selected,
            new HashSet<ulong> { callback.Value },
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ValidatedCallCannotRetainCalleeSavedStackBaseAlias()
    {
        var (source, file, selected, _) = ReadStaticFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        var callback = Assert.Single(file.FunctionSymbols, symbol => symbol.Name == "urp_static_callback");
        Assert.True(instructionCount >= 7);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[0] = 0xD10083FFu; // SUB SP, SP, #32.
        words[1] = 0xF90007FEu; // STR X30, [SP, #8].
        words[2] = 0x910023F3u; // ADD X19, SP, #8 aliases saved X30.
        words[3] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + (3 * sizeof(uint))),
            callback.Value);
        words[4] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[5] = 0x910083FFu; // ADD SP, SP, #32.
        words[6] = 0xD65F03C0u; // RET.
        WriteFunctionWords(source, file, selected, words);

        Assert.False(IsLinkRouteClosed(
            source,
            selected,
            new HashSet<ulong> { callback.Value },
            out _));
    }

    [Theory]
    [InlineData("safe")]
    [InlineData("malicious")]
    [Trait("Category", "Protect")]
    public void ExactAapcsCallPreservesCalleeSavedX19TargetForBoundedLocalSummary(string targetKind)
    {
        var (source, file, selected, observer) = ReadStaticFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        var callback = Assert.Single(file.FunctionSymbols, symbol => symbol.Name == "urp_static_callback");
        Assert.True(instructionCount >= 8);

        var localTarget = targetKind == "malicious" ? observer.Value : callback.Value;
        var x19Target = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            checked(selected.Value + (2 * sizeof(uint))),
            localTarget,
            DestinationRegister: 19));
        Assert.True(x19Target.IsSuccess, x19Target.Diagnostic);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[0] = 0xD10083FFu; // SUB SP, SP, #32.
        words[1] = 0xF90007FEu; // STR X30, [SP, #8].
        words[2] = x19Target.Encoding; // ADR X19, exact local target.
        words[3] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + (3 * sizeof(uint))),
            callback.Value);
        words[4] = 0xD63F0260u; // BLR X19.
        words[5] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[6] = 0x910083FFu; // ADD SP, SP, #32.
        words[7] = 0xD65F03C0u; // RET.
        WriteFunctionWords(source, file, selected, words);

        var observerCount = checked((int)(observer.Size / sizeof(uint)));
        if (targetKind == "malicious")
        {
            var maliciousTarget = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
                Aarch64InstructionEncodingFamily.AdrPrelLo21,
                observer.Value,
                checked(selected.Value + sizeof(uint)),
                DestinationRegister: 1));
            Assert.True(maliciousTarget.IsSuccess, maliciousTarget.Diagnostic);
            var maliciousBody = Enumerable.Repeat(0xD503201Fu, observerCount).ToArray();
            maliciousBody[0] = maliciousTarget.Encoding; // ADR X1, selected+4.
            maliciousBody[1] = 0xF90007E1u; // STR X1, [SP, #8] overwrites saved X30.
            maliciousBody[2] = 0xD65F03C0u; // RET.
            WriteFunctionWords(source, file, observer, maliciousBody);
        }
        else
        {
            var safeBody = Enumerable.Repeat(0xD503201Fu, observerCount).ToArray();
            safeBody[0] = 0xD65F03C0u;
            WriteFunctionWords(source, file, observer, safeBody);
        }

        var routeClosed = IsLinkRouteClosed(
            source,
            selected,
            new HashSet<ulong> { callback.Value },
            out _);
        Assert.Equal(targetKind == "safe", routeClosed);
    }

    [Theory]
    [InlineData(0xD2920008u, "MOVZ")]
    [InlineData(0xAA1F0128u, "ORR")]
    [Trait("Category", "Protect")]
    public void UnresolvedSelectedBlrCannotKeepSavedX30Facts(uint targetProducer, string mnemonic)
    {
        var (source, file, selected, _) = ReadStaticFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 8);

        var decodedTarget = new AsmStoneAdapter().Decode(targetProducer, selected.Value + (2 * sizeof(uint)));
        Assert.True(decodedTarget.IsSuccess, decodedTarget.Diagnostic);
        Assert.Equal(mnemonic, decodedTarget.Instruction!.Mnemonic, ignoreCase: true);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[0] = 0xD10083FFu; // SUB SP, SP, #32.
        words[1] = 0xF90007FEu; // STR X30, [SP, #8].
        words[2] = targetProducer; // Construct a computed target with no exact owner fact.
        words[3] = 0xD63F0100u; // BLR X8.
        words[4] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[5] = 0x910083FFu; // ADD SP, SP, #32.
        words[6] = 0xD65F03C0u; // RET.
        WriteFunctionWords(source, file, selected, words);

        AssertInventoryRejects(source, selected);
    }

    [Theory]
    [InlineData(0x294187E0u, "LDP", false)] // LDP W0, W1, [SP, #12], lane 1 overlaps.
    [InlineData(0x694187E0u, "LDPSW", false)] // LDPSW X0, X1, [SP, #12], lane 1 overlaps.
    [InlineData(0xA9400660u, "LDP", true)] // LDP X0, X1, [X19], unaligned lane-1 overlap.
    [InlineData(0xA94087E0u, "LDP", false)] // Exact X lane load is a positive control.
    [Trait("Category", "Protect")]
    public void PairLoadSecondLaneOverlapRetainsStackBaseTaint(
        uint pairLoad,
        string mnemonic,
        bool useUnalignedStackBase)
    {
        var (source, file, selected, observer) = ReadStaticFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 13);
        var decoder = new AsmStoneAdapter();
        var pairAddress = selected.Value + ((useUnalignedStackBase ? 5UL : 4UL) * sizeof(uint));
        var decoded = decoder.Decode(pairLoad, pairAddress);
        Assert.True(decoded.IsSuccess, decoded.Diagnostic);
        Assert.Equal(mnemonic, decoded.Instruction!.Mnemonic, ignoreCase: true);
        Assert.Equal(Aarch64MemoryEffect.Read, decoded.Instruction.MemoryEffect);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[0] = 0xD10083FFu; // SUB SP, SP, #32.
        words[1] = 0xF90007FEu; // STR X30, [SP, #8].
        words[2] = 0x910043E9u; // ADD X9, SP, #16; derived pointer.
        words[3] = 0xF9000BE9u; // STR X9, [SP, #16] stack-base spill.
        var pairIndex = useUnalignedStackBase ? 5 : 4;
        if (useUnalignedStackBase)
        {
            words[4] = 0x910013F3u; // ADD X19, SP, #4; pair lane 1 partly overlaps the spill.
        }

        words[pairIndex] = pairLoad;
        words[pairIndex + 1] = 0xF9000BFFu; // STR XZR, [SP, #16] clears the spill slot.
        words[pairIndex + 2] = 0xAA0103E0u; // MOV X0, X1.
        words[pairIndex + 3] = 0xD2800009u; // MOVZ X9, #0.
        words[pairIndex + 4] = EncodeDirectBranch(
            Aarch64InstructionEncodingFamily.Call26,
            checked(selected.Value + ((ulong)(pairIndex + 4) * sizeof(uint))),
            observer.Value); // Safe local callee; only the loaded alias should reject it.
        words[pairIndex + 5] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[pairIndex + 6] = 0x910083FFu; // ADD SP, SP, #32.
        words[pairIndex + 7] = 0xD65F03C0u; // RET.
        WriteFunctionWords(source, file, selected, words);
        var observerWords = Enumerable.Repeat(
            0xD503201Fu,
            checked((int)(observer.Size / sizeof(uint)))).ToArray();
        Assert.NotEmpty(observerWords);
        observerWords[0] = 0xD65F03C0u;
        WriteFunctionWords(source, file, observer, observerWords);

        Assert.False(IsLinkRouteClosed(source, selected, new HashSet<ulong>(), out _));
        AssertInventoryRejects(source, selected);
    }

    [Theory]
    [InlineData("direct")]
    [InlineData("blr-local")]
    [Trait("Category", "Protect")]
    public void ExactLocalCalleeWithoutStackWritesPreservesSavedX30(string callKind)
    {
        var (source, file, selected, helper) = ReadStaticFixture();
        var selectedCount = checked((int)(selected.Size / sizeof(uint)));
        var helperCount = checked((int)(helper.Size / sizeof(uint)));
        Assert.True(selectedCount >= 7);
        Assert.True(helperCount >= 1);

        var words = Enumerable.Repeat(0xD503201Fu, selectedCount).ToArray();
        words[0] = 0xD10083FFu; // SUB SP, SP, #32.
        words[1] = 0xF90007FEu; // STR X30, [SP, #8].
        int reloadIndex;
        if (callKind == "direct")
        {
            var call = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
                Aarch64InstructionEncodingFamily.Call26,
                checked(selected.Value + (2 * sizeof(uint))),
                helper.Value));
            Assert.True(call.IsSuccess, call.Diagnostic);
            words[2] = call.Encoding;
            reloadIndex = 3;
        }
        else if (callKind == "blr-local")
        {
            var address = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
                Aarch64InstructionEncodingFamily.AdrPrelLo21,
                checked(selected.Value + (2 * sizeof(uint))),
                helper.Value,
                DestinationRegister: 9));
            Assert.True(address.IsSuccess, address.Diagnostic);
            words[2] = address.Encoding; // ADR X9, exact local helper entry.
            words[3] = 0xD63F0120u; // BLR X9.
            reloadIndex = 4;
        }
        else
        {
            throw new ArgumentOutOfRangeException(nameof(callKind), callKind, null);
        }

        words[reloadIndex] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[reloadIndex + 1] = 0x910083FFu; // ADD SP, SP, #32.
        words[reloadIndex + 2] = 0xD65F03C0u; // RET X30.

        var helperWords = Enumerable.Repeat(0xD503201Fu, helperCount).ToArray();
        helperWords[0] = 0xD65F03C0u; // RET without touching caller-visible stack memory.
        for (var index = 0; index < selectedCount; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        for (var index = 0; index < helperCount; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, helper.Value + checked((ulong)(index * sizeof(uint))))),
                helperWords[index]);
        }

        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var reloaded = parsed.File!;
        var selectedReloaded = Assert.Single(reloaded.FunctionSymbols, function =>
            function.Table == selected.Table && function.TableIndex == selected.TableIndex);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            reloaded.RelaRelocations,
            reloaded.SectionRelocations,
            out var relocationIndex));
        Assert.NotNull(relocationIndex);
        var ownerEvidence = HostContextClosedEntryInventory.TryCreateForFunctionOwner(
            reloaded,
            selectedReloaded,
            relocationIndex!,
            out _,
            out var ownerFailureReason);
        Assert.True(ownerEvidence is not null, ownerFailureReason);
        var evidence = HostContextClosedEntryInventory.TryCreate(reloaded, selectedReloaded, out var failure);
        Assert.True(evidence is not null, failure?.Message);
        Assert.Null(failure);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ExactLocalIndirectCalleeStackWriteInvalidatesSavedX30()
    {
        var (source, file, selected, helper) = ReadStaticFixture();
        var selectedCount = checked((int)(selected.Size / sizeof(uint)));
        var helperCount = checked((int)(helper.Size / sizeof(uint)));
        Assert.True(selectedCount >= 7);
        Assert.True(helperCount >= 3);

        var words = Enumerable.Repeat(0xD503201Fu, selectedCount).ToArray();
        words[0] = 0xD10083FFu; // SUB SP, SP, #32.
        words[1] = 0xF90007FEu; // STR X30, [SP, #8].
        var target = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            checked(selected.Value + (2 * sizeof(uint))),
            helper.Value,
            DestinationRegister: 9));
        Assert.True(target.IsSuccess, target.Diagnostic);
        words[2] = target.Encoding; // ADR X9, exact local helper entry.
        words[3] = 0xD63F0120u; // BLR X9.
        words[4] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[5] = 0x910083FFu; // ADD SP, SP, #32.
        words[6] = 0xD65F03C0u; // RET X30.

        var helperWords = Enumerable.Repeat(0xD503201Fu, helperCount).ToArray();
        var maliciousTarget = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            helper.Value,
            checked(selected.Value + sizeof(uint)),
            DestinationRegister: 1));
        Assert.True(maliciousTarget.IsSuccess, maliciousTarget.Diagnostic);
        helperWords[0] = maliciousTarget.Encoding; // ADR X1, selected+4.
        helperWords[1] = 0xF90007E1u; // STR X1, [SP, #8] overwrites caller X30.
        helperWords[2] = 0xD65F03C0u; // RET.

        for (var index = 0; index < selectedCount; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        for (var index = 0; index < helperCount; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, helper.Value + checked((ulong)(index * sizeof(uint))))),
                helperWords[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void StackSpilledStaticTargetCannotHideLocalCalleeStackWrite()
    {
        var (source, file, selected, _) = ReadStaticFixture();
        var callAddress = checked(selected.Value + 0x20);
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(callAddress),
            sizeof(uint),
            out var callOffset));
        Assert.Equal(0xD503201Fu, BinaryPrimitives.ReadUInt32LittleEndian(
            source.AsSpan(checked((int)callOffset.Value), sizeof(uint))));
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(checked((int)callOffset.Value), sizeof(uint)),
            0xD63F0020u); // Restore BLR X1 after the exact ADRP/ADD stack spill/reload.
        AssertInventoryAccepts(source, selected);

        var callee = Assert.Single(file.FunctionSymbols, function => function.Name == "urp_static_callback");
        Assert.True(callee.Size >= 2 * sizeof(uint));
        var calleeWords = Enumerable.Repeat(0xD503201Fu, checked((int)(callee.Size / sizeof(uint)))).ToArray();
        calleeWords[0] = 0xF90007F3u; // STR X19, [SP, #8] overwrites the caller's saved X30.
        calleeWords[1] = 0xD65F03C0u; // RET.
        for (var index = 0; index < calleeWords.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, callee.Value + checked((ulong)(index * sizeof(uint))))),
                calleeWords[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void CallInvalidatesSavedX30WhenStackSlotPointerIsCopiedAndOriginalRegisterClobbered()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 8);
        var callAddress = selected.Value + checked((ulong)((instructionCount - 4) * sizeof(uint)));
        var externalCallee = checked(selected.Value + selected.Size + 0x1000);
        var call = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Call26,
            callAddress,
            externalCallee));
        Assert.True(call.IsSuccess, call.Diagnostic);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^8] = 0xA9BF7BFDu; // STP X29, X30, [SP, #-16]!
        words[^7] = 0x910023F3u; // ADD X19, SP, #8; address of saved X30.
        words[^6] = 0xAA1303E0u; // MOV X0, X19; copy pointer passed to callee.
        words[^5] = 0xD2800013u; // MOVZ X19, #0; destroy the only other pointer copy.
        words[^4] = call.Encoding;
        words[^3] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void CallInvalidatesSavedX30WhenStackSlotPointerEscapesThroughSpillAndReload()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 9);
        var callAddress = selected.Value + checked((ulong)((instructionCount - 4) * sizeof(uint)));
        var externalCallee = checked(selected.Value + selected.Size + 0x1000);
        var call = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Call26,
            callAddress,
            externalCallee));
        Assert.True(call.IsSuccess, call.Diagnostic);

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^9] = 0xA9BF7BFDu; // STP X29, X30, [SP, #-16]!
        words[^8] = 0x910023F3u; // ADD X19, SP, #8; address of saved X30.
        words[^7] = 0xF9000BF3u; // STR X19, [SP, #16]; spill stack-derived pointer.
        words[^6] = 0xD2800013u; // MOVZ X19, #0; clear source register.
        words[^5] = 0xF9400BE0u; // LDR X0, [SP, #16]; reload pointer for callee.
        words[^4] = call.Encoding;
        words[^3] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void CallMayOverwriteSavedX30SlotAddressExposedThroughFramePointer()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 6);
        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        var callAddress = selected.Value + checked((ulong)((instructionCount - 4) * sizeof(uint)));
        var externalCallee = checked(selected.Value + selected.Size + 0x1000);
        var call = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Call26,
            callAddress,
            externalCallee));
        Assert.True(call.IsSuccess, call.Diagnostic);

        words[^6] = 0xA9BF7BFDu; // STP X29, X30, [SP, #-16]!
        words[^5] = 0x910003FDu; // ADD X29, SP, #0; expose the saved LR slot to the callee.
        words[^4] = call.Encoding;
        words[^3] = 0xF94007FEu; // LDR X30, [SP, #8].
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Theory]
    [InlineData(0xB9400BFEu, "LDR")] // LDR W30, [SP, #8].
    [InlineData(0x2940FBFDu, "LDP")] // LDP W29, W30, [SP, #4].
    [Trait("Category", "Protect")]
    public void NarrowStackReloadCannotRestoreSavedX30Provenance(uint reloadEncoding, string expectedMnemonic)
    {
        var (source, file, selected) = ReadDynamicFixture();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        Assert.True(instructionCount >= 5);
        var decoder = new AsmStoneAdapter();
        var reloadAddress = selected.Value + checked((ulong)((instructionCount - 4) * sizeof(uint)));
        var reload = decoder.Decode(reloadEncoding, reloadAddress);
        Assert.True(reload.IsSuccess, reload.Diagnostic);
        Assert.Equal(expectedMnemonic, reload.Instruction!.Mnemonic, ignoreCase: true);
        Assert.Contains(reload.Instruction.Operands, operand => operand.Memory?.AccessSize == sizeof(uint));

        var words = Enumerable.Repeat(0xD503201Fu, instructionCount).ToArray();
        words[^4] = 0xA9BF7BFDu; // Save the safe external X30 in a full-width stack slot.
        words[^3] = reloadEncoding;
        words[^2] = 0x910043FFu; // ADD SP, SP, #16.
        words[^1] = 0xD65F03C0u; // RET X30.
        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                words[index]);
        }

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void UnknownAbiCallCannotPreserveCalleeSavedRegisterProvenance()
    {
        var (source, file, selected) = ReadDynamicFixture();
        Assert.True(selected.Size >= 5 * sizeof(uint));

        var encoder = new Aarch64InstructionEncoder();
        var instructionCount = checked((int)(selected.Size / sizeof(uint)));
        var producerAddress = selected.Value + checked((ulong)((instructionCount - 5) * sizeof(uint)));
        var externalCallee = selected.Value + selected.Size + 0x1000;
        var page = externalCallee & ~0xFFFUL;
        var adrp = encoder.TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelPgHi21,
            producerAddress,
            page,
            DestinationRegister: 19));
        var callAddress = producerAddress + (2 * sizeof(uint));
        var call = encoder.TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Call26,
            callAddress,
            externalCallee));
        Assert.True(call.IsSuccess, call.Diagnostic);

        var selectedWords = Enumerable.Repeat(0xD503201Fu, checked((int)(selected.Size / sizeof(uint)))).ToArray();
        Assert.True(adrp.IsSuccess, adrp.Diagnostic);
        selectedWords[^5] = adrp.Encoding;
        var lowOffset = checked((uint)(externalCallee & 0xFFFUL));
        selectedWords[^4] = 0x91000000u | (lowOffset << 10) | (19u << 5) | 19u;
        selectedWords[^3] = call.Encoding;
        selectedWords[^2] = 0x9100027Eu; // ADD X30, X19, #0.
        selectedWords[^1] = 0xD65F03C0u; // RET X30.
        for (var index = 0; index < selectedWords.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + checked((ulong)(index * sizeof(uint))))),
                selectedWords[index]);
        }

        // The external call may use Go ABIInternal or another unknown ABI and
        // overwrite X19 with the selected entry before the caller returns via it.
        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void StraightLineStackSlotStateWorkExhaustsAggregateInventoryBudget()
    {
        var (_, file, selected) = ReadDynamicFixture();
        var sectionNameTable = file.SectionHeaders[file.Header.SectionNameIndex];
        var sectionNameBytes = file.Bytes.Slice(
            checked((int)sectionNameTable.Offset),
            checked((int)sectionNameTable.Size));
        var sectionNames = new string[file.SectionHeaders.Count];
        for (var index = 0; index < sectionNames.Length; index++)
        {
            Assert.True(ElfParserUtilities.TryReadString(
                sectionNameBytes,
                file.SectionHeaders[index].Name,
                out sectionNames[index]));
        }

        var decoder = new AsmStoneAdapter();
        var instructions = new List<(ulong Address, Aarch64Instruction Instruction)>();
        const int uniqueSlots = 1_500;
        for (var index = 0; index < uniqueSlots; index++)
        {
            // STR X30, [SP, #(index * 8)]; unique slots make each straight-line
            // state clone grow, without requiring a CFG merge to expose the cost.
            var encoding = 0xF90003FEu | (checked((uint)index) << 10);
            var address = checked(selected.Value + ((ulong)index * sizeof(uint)));
            var decoded = decoder.Decode(encoding, address);
            Assert.True(decoded.IsSuccess, decoded.Diagnostic);
            instructions.Add((address, decoded.Instruction!));
        }

        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocationIndex));
        Assert.NotNull(relocationIndex);
        Assert.False(HostContextLinkRegisterRouteInventory.IsClosed(
            file,
            sectionNames,
            selected,
            instructions,
            relocationIndex!,
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void LifecycleArrayBudgetDeduplicatesRangesAndCapsAggregateBytesAndSlots()
    {
        var budget = new LifecycleArrayWorkBudget();
        const ulong firstAddress = 0x1000;
        const ulong oneMiB = 1024 * 1024;

        Assert.True(budget.TryReserve(firstAddress, oneMiB, out var duplicate));
        Assert.False(duplicate);
        Assert.True(budget.TryReserve(firstAddress, oneMiB, out duplicate));
        Assert.True(duplicate);
        Assert.False(budget.TryReserve(firstAddress + oneMiB, sizeof(ulong), out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SelectedFunctionCannotReturnWithItsInFunctionCallContinuationInX30()
    {
        var (source, file, selected, observer) = ReadStaticFixture();
        Assert.Equal(16UL * sizeof(uint), selected.Size);
        for (ulong offset = 0; offset < selected.Size; offset += sizeof(uint))
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + offset)),
                0xD503201Fu); // NOP
        }

        var callAddress = selected.Value + selected.Size - (2 * sizeof(uint));
        var call = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Call26,
            callAddress,
            observer.Value));
        Assert.True(call.IsSuccess, call.Diagnostic);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(FileOffsetOf(file, callAddress)), call.Encoding);
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(FileOffsetOf(file, callAddress + sizeof(uint))),
            0xD65F03C0u); // RET X30 would loop to the call continuation in this function.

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
    public void UnselectedVtableOrSetjmpDispatchCannotSupplyAnUninventoriedEntry()
    {
        var (source, file, selected, observer) = ReadStaticFixture();
        BinaryPrimitives.WriteUInt32LittleEndian(
            source.AsSpan(FileOffsetOf(file, observer.Value)),
            0xD63F0000u); // BLR X0 is an unbounded in-image computed call.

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
    public void IRelativeResolverWithUnmodeledReturnedTargetInvalidatesClosedEntryInventory()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var relocation = Assert.Single(file.RelaRelocations);
        var resolverAddress = selected.Value + selected.Size + sizeof(uint);
        Assert.False(Contains(selected.Value, selected.Size, resolverAddress, sizeof(uint)));
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(relocation.SourceAddress), ElfConstants.RelaEntrySize64, out var relocationOffset));
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)relocationOffset.Value + sizeof(ulong))),
            ElfConstants.RArm64IRelative);
        BinaryPrimitives.WriteInt64LittleEndian(
            source.AsSpan(checked((int)relocationOffset.Value + (2 * sizeof(ulong)))),
            checked((long)resolverAddress));

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void IfuncResolverWithUnmodeledReturnedTargetInvalidatesClosedEntryInventory()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var sectionSymbol = Assert.Single(file.DynamicSymbols.Select((symbol, index) => (symbol, index)),
            row => (row.symbol.Info & 0x0Fu) == 3);
        var dynsym = Assert.Single(file.SectionHeaders, section => section.Type == ElfConstants.ShtDynSym);
        var symbolOffset = checked((int)dynsym.Offset + (sectionSymbol.index * ElfConstants.SymbolEntrySize64));
        var resolverAddress = selected.Value + selected.Size + sizeof(uint);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(symbolOffset + 8), resolverAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(symbolOffset + 16), sizeof(uint));
        BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(symbolOffset + 6), sectionSymbol.symbol.SectionIndex);
        source[symbolOffset + 4] = (byte)((source[symbolOffset + 4] & 0xF0) | 10); // STT_GNU_IFUNC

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
    public void LoaderDirectLifecycleEntryIntoSelectedExtentInvalidatesInventory()
    {
        foreach (var tag in new[] { ElfConstants.DtInit, ElfConstants.DtFini })
        {
            var (source, _, selected) = ReadDynamicFixture();
            AppendDynamicEntries(source, new DynamicEntry(tag, selected.Value));

            AssertInventoryRejects(source, selected);
        }
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void ElfEntryIntoSelectedExtentInvalidatesHostContextInventory()
    {
        var (source, _, selected) = ReadDynamicFixture();
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(ElfHeaderOffsets.Entry),
            selected.Value);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        Assert.Equal(selected.Value, parsed.File!.Header.Entry);

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void DynamicSymbolAliasIntoSelectedInteriorInvalidatesInventory()
    {
        var (source, file, selected) = ReadDynamicFixture();
        foreach (var relativeOffset in new[] { 0UL, 24UL, 40UL, 52UL })
        {
            // Remove the stack/LR-save asymmetry and callback transfer so the
            // alias itself is the only new route in this regression.
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + relativeOffset)),
                0xD503201Fu);
        }

        var routeOnlyBaseline = ElfParser.Parse(source);
        Assert.True(routeOnlyBaseline.IsSuccess, string.Join(Environment.NewLine, routeOnlyBaseline.Diagnostics));
        var routeOnlyFunction = Assert.Single(routeOnlyBaseline.File!.FunctionSymbols,
            function => function.IsDynamic && function.TableIndex == selected.TableIndex);
        Assert.NotNull(HostContextClosedEntryInventory.TryCreate(routeOnlyBaseline.File, routeOnlyFunction, out _));

        var dynsym = Assert.Single(file.SectionHeaders.Select((section, index) => (section, index)),
            row => row.section.Type == ElfConstants.ShtDynSym);
        var interiorAlias = Assert.Single(file.DynamicSymbols.Select((symbol, index) => (symbol, index)),
            row => row.symbol.Value == selected.Value
                && (row.symbol.Info & 0x0Fu) == 3); // Existing .text STT_SECTION row, not relocation-owned.
        var textIndex = Assert.Single(file.SectionHeaders.Select((section, index) => (section, index)),
            row => NameOf(file, row.section) == ".text").index;
        var symbolOffset = checked((int)dynsym.section.Offset
            + (interiorAlias.index * ElfConstants.SymbolEntrySize64));
        source[symbolOffset + 4] = (byte)((1 << 4) | ElfConstants.SttFunc); // Global function alias.
        BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(symbolOffset + 6), checked((ushort)textIndex));
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(symbolOffset + 8), selected.Value + sizeof(uint));
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(symbolOffset + 16), sizeof(uint));

        var changed = ElfParser.Parse(source);
        Assert.True(changed.IsSuccess, string.Join(Environment.NewLine, changed.Diagnostics));
        Assert.Contains(changed.File!.FunctionSymbols, function => function.IsDynamic
            && function.Value == selected.Value + sizeof(uint)
            && function.Size == sizeof(uint));
        Assert.DoesNotContain(changed.File.RelaRelocations, relocation => relocation.SymbolIndex == interiorAlias.index);

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SecondExportedDynamicSymbolAtSelectedEntryInvalidatesHostContextSeed()
    {
        var (source, file, selected) = ReadDynamicFixture();
        foreach (var relativeOffset in new[] { 0UL, 24UL, 40UL, 52UL })
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, selected.Value + relativeOffset)),
                0xD503201Fu);
        }

        var routeOnlyBaseline = ElfParser.Parse(source);
        Assert.True(routeOnlyBaseline.IsSuccess, string.Join(Environment.NewLine, routeOnlyBaseline.Diagnostics));
        var routeOnlyFunction = Assert.Single(routeOnlyBaseline.File!.FunctionSymbols,
            function => function.IsDynamic && function.TableIndex == selected.TableIndex);
        Assert.NotNull(HostContextClosedEntryInventory.TryCreate(routeOnlyBaseline.File, routeOnlyFunction, out _));

        var dynsym = Assert.Single(file.SectionHeaders.Select((section, index) => (section, index)),
            row => row.section.Type == ElfConstants.ShtDynSym);
        var alias = Assert.Single(file.DynamicSymbols.Select((symbol, index) => (symbol, index)),
            row => row.symbol.Value == selected.Value
                && (row.symbol.Info & 0x0Fu) == 3); // Existing unnamed STT_SECTION row.
        var textIndex = Assert.Single(file.SectionHeaders.Select((section, index) => (section, index)),
            row => NameOf(file, row.section) == ".text").index;
        var symbolOffset = checked((int)dynsym.section.Offset
            + (alias.index * ElfConstants.SymbolEntrySize64));
        source[symbolOffset + 4] = (byte)((1 << 4) | ElfConstants.SttFunc); // Second global function alias.
        BinaryPrimitives.WriteUInt16LittleEndian(source.AsSpan(symbolOffset + 6), checked((ushort)textIndex));
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(symbolOffset + 8), selected.Value);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(symbolOffset + 16), selected.Size);

        var changed = ElfParser.Parse(source);
        Assert.True(changed.IsSuccess, string.Join(Environment.NewLine, changed.Diagnostics));
        Assert.Contains(changed.File!.DynamicSymbols, symbol => symbol.SectionIndex == textIndex
            && symbol.Value == selected.Value
            && (symbol.Info >> 4) == 1
            && (symbol.Info & 0x0Fu) == ElfConstants.SttFunc);
        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void DynamicLoaderInterpositionMetadataInvalidatesClosedEntryInventory()
    {
        foreach (var tag in new[]
        {
            ElfConstants.DtConfig,
            ElfConstants.DtDepAudit,
            ElfConstants.DtAudit,
            ElfConstants.DtAuxiliary,
            ElfConstants.DtFilter,
        })
        {
            var (source, _, selected) = ReadDynamicFixture();
            AppendDynamicEntries(source, new DynamicEntry(tag, 0x1D8));

            AssertInventoryRejects(source, selected);
        }
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RuntimeRelocationIntoExecutableLoadInvalidatesClosedEntryInventory()
    {
        var (source, file, selected) = ReadDynamicFixture();
        var relocation = Assert.Single(file.RelaRelocations);
        Assert.Contains(file.ProgramHeaders, header => header.Type == ElfConstants.PtLoad
            && (header.Flags & ElfConstants.PfX) != 0
            && Contains(header.VirtualAddress, header.FileSize, selected.Value, sizeof(uint)));
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(relocation.SourceAddress), ElfConstants.RelaEntrySize64, out var offset));
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)offset.Value)),
            selected.Value);

        var changed = ElfParser.Parse(source);
        Assert.True(changed.IsSuccess, string.Join(Environment.NewLine, changed.Diagnostics));
        Assert.Equal(selected.Value, Assert.Single(changed.File!.RelaRelocations).Offset);

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelocationWriteRangeSpanningIntoExecutableLoadInvalidatesClosedEntryInventory()
    {
        var (_, file, _) = ReadDynamicFixture();
        var executableLoad = Assert.Single(file.ProgramHeaders, header =>
            header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0);
        Assert.True(executableLoad.VirtualAddress >= sizeof(uint));
        var original = Assert.Single(file.RelaRelocations);
        var spanning = original with
        {
            Offset = executableLoad.VirtualAddress - sizeof(uint),
            Info = (1UL << 32) | ElfConstants.RArm64Abs64,
        };
        var mutated = WithDynamicRelocations(file, new[] { spanning });
        Assert.True(spanning.Offset < executableLoad.VirtualAddress
            && spanning.Offset + sizeof(ulong) > executableLoad.VirtualAddress);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            mutated.RelaRelocations,
            mutated.SectionRelocations,
            out var index));
        var check = typeof(HostContextClosedEntryInventory).GetMethod(
            "HasUnmodeledLoaderMutationOrInterposition",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.NotNull(check);

        var rejects = Assert.IsType<bool>(check!.Invoke(
            null,
            new object[] { mutated, Array.Empty<ulong>(), index! }));

        Assert.True(rejects);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void PartialRelocationWriteIntoDirectBranchInstructionIsDetected()
    {
        var (_, file, selected) = ReadDynamicFixture();
        var partial = new ElfSectionRelocation(
            0,
            new FileOffset(0),
            new VirtualAddress(0),
            0,
            0,
            new RelaRelocation(
                selected.Value + 1,
                ElfConstants.RArm64Abs32,
                0,
                0,
                IsPlt: false),
            null);
        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations.Append(partial),
            out var index));
        var check = typeof(HostContextClosedEntryInventory).GetMethod(
            "HasRelocationAt",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.NotNull(check);

        var detected = Assert.IsType<bool>(check!.Invoke(null, new object[] { file, index!, selected.Value }));

        Assert.True(detected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void UnmappedRelrRelocationSlotInvalidatesClosedEntryInventory()
    {
        var (source, file, selected) = ReadDynamicFixture();
        const ulong relrTableAddress = 0x1FFE8;
        AppendDynamicEntries(
            source,
            new DynamicEntry(ElfConstants.DtRelr, relrTableAddress),
            new DynamicEntry(ElfConstants.DtRelrSz, sizeof(ulong)),
            new DynamicEntry(ElfConstants.DtRelrEnt, sizeof(ulong)));
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(relrTableAddress), sizeof(ulong), out var relrOffset));
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)relrOffset.Value)),
            0x1F000); // Aligned RELR target slot outside every PT_LOAD.

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void DuplicateOrPartialRelrAndAndroidRelrMetadataInvalidatesClosedEntryInventory()
    {
        var (validSource, validFile, selected) = ReadDynamicFixture();
        const ulong firstRelrAddress = 0x1FFE8;
        const ulong secondRelrAddress = 0x1FFF0;
        Assert.True(validFile.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(firstRelrAddress), sizeof(ulong), out var firstOffset));
        Assert.True(validFile.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(secondRelrAddress), sizeof(ulong), out var secondOffset));

        // 1. Valid single RELR with unrelated slot inside RW PT_LOAD.
        var validWithRelr = validSource.ToArray();
        BinaryPrimitives.WriteUInt64LittleEndian(validWithRelr.AsSpan(checked((int)firstOffset.Value)), 0x1FFF8);
        AppendDynamicEntries(
            validWithRelr,
            new DynamicEntry(ElfConstants.DtRelr, firstRelrAddress),
            new DynamicEntry(ElfConstants.DtRelrSz, sizeof(ulong)),
            new DynamicEntry(ElfConstants.DtRelrEnt, sizeof(ulong)));
        var parsedValid = ElfParser.Parse(validWithRelr);
        Assert.True(parsedValid.IsSuccess, string.Join(Environment.NewLine, parsedValid.Diagnostics));
        var selectedValid = Assert.Single(parsedValid.File!.FunctionSymbols, function =>
            function.Table == selected.Table && function.TableIndex == selected.TableIndex);
        Assert.NotNull(HostContextClosedEntryInventory.TryCreate(parsedValid.File, selectedValid, out _));

        // 2. Duplicate DT_RELR (first unrelated, second pointing to executable entry) must fail closed even on parsed.File.
        var duplicateRelr = validSource.ToArray();
        BinaryPrimitives.WriteUInt64LittleEndian(duplicateRelr.AsSpan(checked((int)firstOffset.Value)), 0x1FFF8);
        BinaryPrimitives.WriteUInt64LittleEndian(duplicateRelr.AsSpan(checked((int)secondOffset.Value)), selected.Value);
        AppendDynamicEntries(
            duplicateRelr,
            new DynamicEntry(ElfConstants.DtRelr, firstRelrAddress),
            new DynamicEntry(ElfConstants.DtRelr, secondRelrAddress),
            new DynamicEntry(ElfConstants.DtRelrSz, sizeof(ulong)),
            new DynamicEntry(ElfConstants.DtRelrEnt, sizeof(ulong)));
        AssertInventoryRejectsRegardlessOfParseErrors(duplicateRelr, selected);

        // 3. Complete unrelated DT_RELR plus partial DT_ANDROID_RELR must fail closed even on parsed.File.
        var mixedPartial = validSource.ToArray();
        BinaryPrimitives.WriteUInt64LittleEndian(mixedPartial.AsSpan(checked((int)firstOffset.Value)), 0x1FFF8);
        AppendDynamicEntries(
            mixedPartial,
            new DynamicEntry(ElfConstants.DtRelr, firstRelrAddress),
            new DynamicEntry(ElfConstants.DtRelrSz, sizeof(ulong)),
            new DynamicEntry(ElfConstants.DtRelrEnt, sizeof(ulong)),
            new DynamicEntry(ElfConstants.DtAndroidRelr, secondRelrAddress));
        AssertInventoryRejectsRegardlessOfParseErrors(mixedPartial, selected);

        // 4. Complete unrelated DT_RELR plus DT_ANDROID_RELRCOUNT must fail closed.
        var mixedAndroidCount = validSource.ToArray();
        BinaryPrimitives.WriteUInt64LittleEndian(mixedAndroidCount.AsSpan(checked((int)firstOffset.Value)), 0x1FFF8);
        AppendDynamicEntries(
            mixedAndroidCount,
            new DynamicEntry(ElfConstants.DtRelr, firstRelrAddress),
            new DynamicEntry(ElfConstants.DtRelrSz, sizeof(ulong)),
            new DynamicEntry(ElfConstants.DtRelrEnt, sizeof(ulong)),
            new DynamicEntry(ElfConstants.DtAndroidRelrCount, 1));
        AssertInventoryRejectsRegardlessOfParseErrors(mixedAndroidCount, selected);

        // 5. DT_RELCOUNT alone must fail closed.
        var relCount = validSource.ToArray();
        AppendDynamicEntries(relCount, new DynamicEntry(ElfConstants.DtRelCount, 1));
        AssertInventoryRejectsRegardlessOfParseErrors(relCount, selected);

        static void AssertInventoryRejectsRegardlessOfParseErrors(byte[] mutated, ElfFunctionSymbol originalSelected)
        {
            var parsed = ElfParser.Parse(mutated);
            Assert.NotNull(parsed.File);
            var target = Assert.Single(parsed.File!.FunctionSymbols, function =>
                function.Table == originalSelected.Table && function.TableIndex == originalSelected.TableIndex);
            Assert.Null(HostContextClosedEntryInventory.TryCreate(parsed.File, target, out _));
        }
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void DynamicTextRelocationMetadataInvalidatesClosedEntryInventory()
    {
        var (source, _, selected) = ReadDynamicFixture();
        AppendDynamicEntries(source, new DynamicEntry(ElfConstants.DtTextRel, 0));

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RawNonExecutableLoadPointerIntoSelectedInteriorInvalidatesInventory()
    {
        var (source, file, selected) = ReadDynamicFixture();
        const ulong pointerSlot = 0x1FFE8;
        Assert.Contains(file.ProgramHeaders, header => header.Type == ElfConstants.PtLoad
            && (header.Flags & ElfConstants.PfX) == 0
            && Contains(header.VirtualAddress, header.FileSize, pointerSlot, sizeof(ulong)));
        Assert.DoesNotContain(file.RelaRelocations, relocation => relocation.Offset == pointerSlot);
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(pointerSlot), sizeof(ulong), out var offset));
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)offset.Value)),
            selected.Value + sizeof(uint));

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void UnknownRelocationTypeCannotSupplyAnUnclassifiedPointerTarget()
    {
        var (_, file, selected) = ReadDynamicFixture();
        var unknown = new RelaRelocation(
            0x1FFE8,
            0xDEADBEEF,
            0,
            0x1F000,
            IsPlt: false);
        var changed = WithDynamicRelocations(file, new[] { unknown });

        Assert.Null(HostContextClosedEntryInventory.TryCreate(changed, selected, out _));
    }

    [Theory]
    [InlineData(ElfConstants.RArm64Prel64, "NotPointer")]
    [InlineData(0xDEADBEEFu, "Unsupported")]
    [Trait("Category", "Protect")]
    public void NonAbsoluteRelocationKindsCannotBeInterpretedAsSymbolPlusAddend(
        uint type,
        string expectedDisposition)
    {
        var (_, file, selected) = ReadDynamicFixture();
        var relocation = new RelaRelocation(
            0x1FFE8,
            ((ulong)checked((uint)selected.TableIndex) << 32) | type,
            0,
            0x1F000,
            IsPlt: false);
        var targetKind = HostContextClosedEntryInventory.TryGetRelocationTarget(
            file,
            relocation,
            sectionSymbol: null,
            isDynamic: true,
            out var target);

        Assert.Equal(expectedDisposition, targetKind.ToString());
        Assert.Equal(expectedDisposition == "Pointer", target != 0);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeRelocationTargetRequiresDynamicZeroSymbolRecord()
    {
        var (_, file, selected) = ReadDynamicFixture();
        var dynamicRelative = new RelaRelocation(
            0x1FFE8,
            ElfConstants.RArm64Relative,
            checked((long)selected.Value),
            0x1F000,
            IsPlt: false);
        Assert.Equal(
            "Pointer",
            HostContextClosedEntryInventory.TryGetRelocationTarget(
                file,
                dynamicRelative,
                sectionSymbol: null,
                isDynamic: true,
                out var dynamicTarget).ToString());
        Assert.Equal(selected.Value, dynamicTarget);

        Assert.Equal(
            "Unsupported",
            HostContextClosedEntryInventory.TryGetRelocationTarget(
                file,
                dynamicRelative,
                sectionSymbol: null,
                isDynamic: false,
                out var sectionTarget).ToString());
        Assert.Equal(0UL, sectionTarget);

        var nonzeroSymbolRelative = dynamicRelative with
        {
            Info = ((ulong)checked((uint)selected.TableIndex) << 32) | ElfConstants.RArm64Relative,
        };
        Assert.Equal(
            "Unsupported",
            HostContextClosedEntryInventory.TryGetRelocationTarget(
                file,
                nonzeroSymbolRelative,
                sectionSymbol: null,
                isDynamic: true,
                out var invalidTarget).ToString());
        Assert.Equal(0UL, invalidTarget);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SectionBackedRelocationRejectsReservedAndOutOfRangeSymbolIndices()
    {
        var (_, file, selected) = ReadDynamicFixture();
        var relocation = new RelaRelocation(
            0x1FFE8,
            ((ulong)selected.TableIndex << 32) | ElfConstants.RArm64Abs64,
            0,
            0x1F000,
            IsPlt: false);
        Assert.True(file.SectionHeaders.Count > 1);

        var ordinarySymbol = new ElfSectionSymbolIdentity(
            selected.TableIndex,
            1,
            0,
            selected.Name,
            (byte)((selected.Binding << 4) | ElfConstants.SttFunc),
            selected.Other,
            1,
            selected.Value,
            selected.Size);
        Assert.Equal(
            "Pointer",
            HostContextClosedEntryInventory.TryGetRelocationTarget(
                file,
                relocation,
                ordinarySymbol,
                isDynamic: false,
                out var ordinaryTarget).ToString());
        Assert.Equal(selected.Value, ordinaryTarget);

        var absoluteSymbol = ordinarySymbol with { SectionIndex = ElfConstants.ShnAbs };
        Assert.Equal(
            "Pointer",
            HostContextClosedEntryInventory.TryGetRelocationTarget(
                file,
                relocation,
                absoluteSymbol,
                isDynamic: false,
                out var absoluteTarget).ToString());
        Assert.Equal(selected.Value, absoluteTarget);

        foreach (var sectionIndex in new ushort[]
        {
            ElfConstants.ShnLoReserve,
            0xFF01,
            ElfConstants.ShnCommon,
            ElfConstants.ShnXindex,
            checked((ushort)file.SectionHeaders.Count),
        })
        {
            var invalidSymbol = ordinarySymbol with { SectionIndex = sectionIndex };
            var disposition = HostContextClosedEntryInventory.TryGetRelocationTarget(
                file,
                relocation,
                invalidSymbol,
                isDynamic: false,
                out var target);

            Assert.Equal("Unsupported", disposition.ToString());
            Assert.Equal(0UL, target);
        }
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void SectionLinkedUndefinedSymbolCannotFallBackToAnUnrelatedDynamicSymbol()
    {
        var (_, file, selected) = ReadDynamicFixture();
        var relocation = new RelaRelocation(
            0x1FFE8,
            ((ulong)checked((uint)selected.TableIndex) << 32) | ElfConstants.RArm64Abs64,
            0,
            0x1F000,
            IsPlt: false);
        var sectionSymbol = new ElfSectionSymbolIdentity(
            7,
            1,
            0,
            selected.Name,
            (byte)((selected.Binding << 4) | ElfConstants.SttObject),
            selected.Other,
            ElfConstants.ShnUndefined,
            0,
            0);

        var disposition = HostContextClosedEntryInventory.TryGetRelocationTarget(
            file,
            relocation,
            sectionSymbol,
            isDynamic: false,
            out var target);

        Assert.Equal("Unsupported", disposition.ToString());
        Assert.Equal(0UL, target);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void DynamicRelocationRejectsReservedAndOutOfRangeSymbolIndices()
    {
        var (_, file, selected) = ReadDynamicFixture();
        var relocation = new RelaRelocation(
            0x1FFE8,
            ((ulong)selected.TableIndex << 32) | ElfConstants.RArm64Abs64,
            0,
            0x1F000,
            IsPlt: false);
        var symbolIndex = checked((int)selected.TableIndex);
        Assert.True(symbolIndex > 0);

        Assert.Equal(
            "Pointer",
            HostContextClosedEntryInventory.TryGetRelocationTarget(
                file,
                relocation,
                sectionSymbol: null,
                isDynamic: true,
                out var ordinaryTarget).ToString());
        Assert.Equal(selected.Value, ordinaryTarget);

        foreach (var sectionIndex in new ushort[]
        {
            ElfConstants.ShnLoReserve,
            0xFF01,
            ElfConstants.ShnCommon,
            ElfConstants.ShnXindex,
            checked((ushort)file.SectionHeaders.Count),
        })
        {
            var symbols = file.DynamicSymbols.ToArray();
            symbols[symbolIndex] = symbols[symbolIndex] with { SectionIndex = sectionIndex };
            var changedFile = WithDynamicSymbols(file, symbols);
            var disposition = HostContextClosedEntryInventory.TryGetRelocationTarget(
                changedFile,
                relocation,
                sectionSymbol: null,
                isDynamic: true,
                out var target);

            Assert.Equal("Unsupported", disposition.ToString());
            Assert.Equal(0UL, target);
        }

        var absoluteSymbols = file.DynamicSymbols.ToArray();
        absoluteSymbols[symbolIndex] = absoluteSymbols[symbolIndex] with
        {
            SectionIndex = ElfConstants.ShnAbs,
        };
        var absoluteFile = WithDynamicSymbols(file, absoluteSymbols);
        Assert.Equal(
            "Pointer",
            HostContextClosedEntryInventory.TryGetRelocationTarget(
                absoluteFile,
                relocation,
                sectionSymbol: null,
                isDynamic: true,
                out var absoluteTarget).ToString());
        Assert.Equal(selected.Value, absoluteTarget);

        var unresolvedImportIndex = -1;
        for (var index = 1; index < file.DynamicSymbols.Count; index++)
        {
            var candidate = file.DynamicSymbols[index];
            if (candidate.SectionIndex == ElfConstants.ShnUndefined
                && ElfParserUtilities.TryReadString(
                    file.DynamicMetadata.StringTable,
                    candidate.Name,
                    out var name)
                && !string.IsNullOrEmpty(name)
                && ElfParserUtilities.TryFindDefinedLoaderVisibleDynamicSymbol(
                    file,
                    name,
                    out var hasDefinition)
                && !hasDefinition)
            {
                unresolvedImportIndex = index;
                break;
            }
        }

        Assert.True(unresolvedImportIndex > 0, "Fixture must contain an unresolved dynamic import.");
        var unresolvedImportRelocation = new RelaRelocation(
            0x1FFE8,
            ((ulong)checked((uint)unresolvedImportIndex) << 32) | ElfConstants.RArm64GlobDat,
            0,
            0x1F000,
            IsPlt: false);
        Assert.Equal(
            "NotPointer",
            HostContextClosedEntryInventory.TryGetRelocationTarget(
                file,
                unresolvedImportRelocation,
                sectionSymbol: null,
                isDynamic: true,
                out _).ToString());
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void Absolute64LongMinAddendFailsClosedWithoutOverflow()
    {
        var (_, file, selected) = ReadDynamicFixture();
        var relocation = new RelaRelocation(
            0x1FFE8,
            ((ulong)checked((uint)selected.TableIndex) << 32) | ElfConstants.RArm64Abs64,
            long.MinValue,
            0x1F000,
            IsPlt: false);

        var disposition = HostContextClosedEntryInventory.TryGetRelocationTarget(
            file,
            relocation,
            sectionSymbol: null,
            isDynamic: true,
            out var target);

        Assert.Equal("Unsupported", disposition.ToString());
        Assert.Equal(0UL, target);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RawPointerInNonExecutableSectionMappedByExecutableLoadInvalidatesInventory()
    {
        var (source, file, selected, _) = ReadStaticFixture();
        var hiddenSection = Assert.Single(file.SectionHeaders.Select((section, index) => (section, index)),
            row => NameOf(file, row.section) == ".note.GNU-stack");
        var executableLoad = Assert.Single(file.ProgramHeaders, header =>
            header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0);
        var hiddenOffset = executableLoad.Offset + executableLoad.FileSize;
        var hiddenAddress = executableLoad.VirtualAddress + executableLoad.FileSize;
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)hiddenOffset)),
            selected.Value + sizeof(uint));

        var sectionHeader = checked((int)(file.Header.SectionHeaderOffset
            + ((ulong)hiddenSection.index * file.Header.SectionHeaderEntrySize)));
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(sectionHeader + 8), ElfConstants.ShfAlloc);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(sectionHeader + 16), hiddenAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(sectionHeader + 24), hiddenOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(sectionHeader + 32), sizeof(ulong));

        var loadIndex = Assert.Single(file.ProgramHeaders.Select((header, index) => (header, index)),
            row => row.header == executableLoad).index;
        var loadHeader = checked((int)(file.Header.ProgramHeaderOffset
            + ((ulong)loadIndex * file.Header.ProgramHeaderEntrySize)));
        var executableSizeThroughHiddenPointer = checked(hiddenAddress - executableLoad.VirtualAddress + sizeof(ulong));
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(loadHeader + 32), executableSizeThroughHiddenPointer);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(loadHeader + 40), executableSizeThroughHiddenPointer);

        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RawSelectedEntryAddressAloneIsNotAnImageLocalControlTransfer()
    {
        var (source, file, selected) = ReadDynamicFixture();
        const ulong pointerSlot = 0x1FFE8;
        Assert.DoesNotContain(file.RelaRelocations, relocation => relocation.Offset == pointerSlot);
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(pointerSlot), sizeof(ulong), out var offset));
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(checked((int)offset.Value)), selected.Value);
        var changed = ElfParser.Parse(source);
        Assert.True(changed.IsSuccess, string.Join(Environment.NewLine, changed.Diagnostics));
        var changedSelected = Assert.Single(changed.File!.FunctionSymbols,
            function => function.IsDynamic && function.TableIndex == selected.TableIndex);

        Assert.NotNull(HostContextClosedEntryInventory.TryCreate(changed.File, changedSelected, out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void WritableUnprotectedLifecycleArrayCannotBeAssumedEntryFree()
    {
        var (source, file, selected) = ReadDynamicFixture();
        const ulong arraySlot = 0x1FFE8;
        Assert.Contains(file.ProgramHeaders, header => header.Type == ElfConstants.PtLoad
            && (header.Flags & ElfConstants.PfW) != 0
            && Contains(header.VirtualAddress, header.FileSize, arraySlot, sizeof(ulong)));
        Assert.DoesNotContain(file.ProgramHeaders, header => header.Type == ElfConstants.PtGnuRelro
            && Contains(header.VirtualAddress, header.FileSize, arraySlot, sizeof(ulong)));
        Assert.DoesNotContain(file.RelaRelocations, relocation => relocation.Offset == arraySlot);
        AppendDynamicEntries(
            source,
            new DynamicEntry(ElfConstants.DtInitArray, arraySlot),
            new DynamicEntry(ElfConstants.DtInitArraySz, sizeof(ulong)));
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(arraySlot),
            sizeof(ulong),
            out var slotOffset));
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(checked((int)slotOffset.Value)), 0);

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void StaticPieWritableRelroLifecycleArrayIsNotTreatedAsLoaderSealed()
    {
        var (source, original, selected) = ReadDynamicFixture();
        const ulong arraySlot = 0x1FFE8;
        Assert.Contains(original.ProgramHeaders, header => header.Type == ElfConstants.PtLoad
            && (header.Flags & ElfConstants.PfW) != 0
            && Contains(header.VirtualAddress, header.FileSize, arraySlot, sizeof(ulong)));
        AppendDynamicEntries(
            source,
            new DynamicEntry(ElfConstants.DtInitArray, arraySlot),
            new DynamicEntry(ElfConstants.DtInitArraySz, sizeof(ulong)));
        Assert.True(original.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(arraySlot),
            sizeof(ulong),
            out var slotOffset));
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)slotOffset.Value)),
            0);

        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var selectedInFile = Assert.Single(file.FunctionSymbols, function =>
            function.Table == selected.Table && function.TableIndex == selected.TableIndex);
        var executableLoad = Assert.Single(file.ProgramHeaders, header =>
            header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0);
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(arraySlot),
            sizeof(ulong),
            out var arrayFileOffset));
        var relroHeader = new ProgramHeader(
            ElfConstants.PtGnuRelro,
            ElfConstants.PfR,
            arrayFileOffset.Value,
            arraySlot,
            arraySlot,
            sizeof(ulong),
            sizeof(ulong),
            sizeof(ulong));
        var interpreter = new ProgramHeader(
            ElfConstants.PtInterp,
            ElfConstants.PfR,
            0,
            0,
            0,
            0,
            0,
            1);
        var loaderHeaders = file.ProgramHeaders.Append(interpreter).Append(relroHeader).ToArray();
        var dynamicImage = WithProgramHeadersAndEntry(file, loaderHeaders, file.Header.Entry);
        Assert.NotEqual(ElfFileKind.StaticPieExecutable, dynamicImage.Kind);
        Assert.True(HostContextClosedEntryInventory.IsLoaderStableFileBackedRange(
            dynamicImage,
            arraySlot,
            sizeof(ulong)));

        var staticPieHeaders = loaderHeaders
            .Where(header => header.Type != ElfConstants.PtInterp)
            .ToArray();
        Assert.NotEqual(loaderHeaders.Length, staticPieHeaders.Length);
        var staticPie = WithProgramHeadersAndEntry(
            file,
            staticPieHeaders,
            executableLoad.VirtualAddress);
        Assert.Equal(ElfFileKind.StaticPieExecutable, staticPie.Kind);
        Assert.False(HostContextClosedEntryInventory.IsLoaderStableFileBackedRange(
            staticPie,
            arraySlot,
            sizeof(ulong)));
        Assert.Null(HostContextClosedEntryInventory.TryCreate(staticPie, selectedInFile, out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RawInitArrayEntryIntoSelectedExtentInvalidatesInventory()
    {
        var (source, file, selected) = ReadDynamicFixture();
        const ulong arraySlot = 0x1FFE8;
        Assert.DoesNotContain(file.RelaRelocations, relocation => relocation.Offset == arraySlot);
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(arraySlot), sizeof(ulong), out var slotOffset));
        AppendDynamicEntries(
            source,
            new DynamicEntry(ElfConstants.DtInitArray, arraySlot),
            new DynamicEntry(ElfConstants.DtInitArraySz, sizeof(ulong)));
        BinaryPrimitives.WriteUInt64LittleEndian(
            source.AsSpan(checked((int)slotOffset.Value)),
            selected.Value);

        AssertInventoryRejects(source, selected);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void RelativeRelocationInLoaderLifecycleArrayCannotEnterSelectedExtent()
    {
        foreach (var (addressTag, sizeTag) in new[]
        {
            (ElfConstants.DtPreinitArray, ElfConstants.DtPreinitArraySz),
            (ElfConstants.DtInitArray, ElfConstants.DtInitArraySz),
            (ElfConstants.DtFiniArray, ElfConstants.DtFiniArraySz),
        })
        {
            var (source, file, selected) = ReadDynamicFixture();
            const ulong arraySlot = 0x1FFF8;
            AppendDynamicEntries(
                source,
                new DynamicEntry(addressTag, arraySlot),
                new DynamicEntry(sizeTag, sizeof(ulong)));
            var relocation = Assert.Single(file.RelaRelocations);
            Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(relocation.SourceAddress),
                ElfConstants.RelaEntrySize64,
                out var relaOffset));
            BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(checked((int)relaOffset.Value)), arraySlot);
            BinaryPrimitives.WriteUInt64LittleEndian(
                source.AsSpan(checked((int)relaOffset.Value + sizeof(ulong))),
                ElfConstants.RArm64Relative);
            BinaryPrimitives.WriteInt64LittleEndian(
                source.AsSpan(checked((int)relaOffset.Value + (2 * sizeof(ulong)))),
                checked((long)selected.Value));

            AssertInventoryRejects(source, selected);
        }
    }

    [Theory]
    [InlineData("b")]
    [InlineData("bl")]
    [InlineData("b-cond")]
    [InlineData("cbz")]
    [InlineData("tbz")]
    [Trait("Category", "Protect")]
    public void LiveDirectTransferInNonExecutableFlagSectionInsideExecutableLoadInvalidatesInventory(string branchKind)
    {
        var (source, file, selected, _) = ReadStaticFixture();
        var hiddenSection = Assert.Single(file.SectionHeaders.Select((section, index) => (section, index)),
            row => NameOf(file, row.section) == ".note.GNU-stack");
        var executableLoad = Assert.Single(file.ProgramHeaders, header =>
            header.Type == ElfConstants.PtLoad && (header.Flags & ElfConstants.PfX) != 0);
        var hiddenOffset = executableLoad.Offset + executableLoad.FileSize;
        var hiddenAddress = executableLoad.VirtualAddress + executableLoad.FileSize;
        var hiddenEncoding = branchKind switch
        {
            "b" => EncodeDirectBranch(
                Aarch64InstructionEncodingFamily.Branch26,
                hiddenAddress,
                selected.Value),
            "bl" => EncodeDirectBranch(
                Aarch64InstructionEncodingFamily.Call26,
                hiddenAddress,
                selected.Value),
            "b-cond" => EncodeDirectBranch(
                Aarch64InstructionEncodingFamily.ConditionalBranch19,
                hiddenAddress,
                selected.Value),
            "cbz" => EncodeCompareBranch(hiddenAddress, selected.Value),
            "tbz" => EncodeTestBranch(hiddenAddress, selected.Value),
            _ => throw new InvalidOperationException($"Unknown direct branch kind '{branchKind}'."),
        };
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(checked((int)hiddenOffset)), hiddenEncoding);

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
        var decodedBranch = new AsmStoneAdapter().Decode(hiddenEncoding, hiddenAddress);
        Assert.True(decodedBranch.IsSuccess);
        Assert.Equal(selected.Value, decodedBranch.Instruction!.DirectTarget);

        AssertInventoryRejects(source, selected);
    }

    private static uint EncodeDirectBranch(
        Aarch64InstructionEncodingFamily family,
        ulong address,
        ulong target)
    {
        var branch = new Aarch64InstructionEncoder().TryCreate(
            new Aarch64InstructionBuildRequest(family, address, target));
        Assert.True(branch.IsSuccess, branch.Diagnostic);
        return branch.Encoding;
    }

    private static uint EncodeCompareBranch(ulong address, ulong target)
    {
        var delta = checked((long)target - (long)address);
        Assert.Equal(0, delta % sizeof(uint));
        var immediate = unchecked((uint)(delta >> 2)) & 0x7FFFFu;
        return 0x34000000u | (immediate << 5);
    }

    private static uint EncodeTestBranch(ulong address, ulong target)
    {
        var delta = checked((long)target - (long)address);
        Assert.Equal(0, delta % sizeof(uint));
        var immediate = unchecked((uint)(delta >> 2)) & 0x3FFFu;
        return 0x36000000u | (immediate << 5);
    }

    private static (byte[] Source, ElfFile File, ElfFunctionSymbol Selected, ElfFunctionSymbol Observer)
        ReadStaticFixture()
    {
        var bytes = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, StaticFixturePath));
        bytes = FixtureClosedEntryInventoryEvidenceProvider.CreateStaticFunctionPointerClosedEntryVariant(bytes);
        var parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var selectedBeforeIsolation = Assert.Single(file.FunctionSymbols,
            function => function.IsDynamic && function.Name == "urp_entry");
        var selectedCallAddress = checked(selectedBeforeIsolation.Value + 0x20);
        var selectedCall = new AsmStoneAdapter().Decode(
            BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(FileOffsetOf(file, selectedCallAddress))),
            selectedCallAddress);
        Assert.True(selectedCall.IsSuccess, selectedCall.Diagnostic);
        Assert.True(selectedCall.Instruction!.IsIndirectCall);
        BinaryPrimitives.WriteUInt32LittleEndian(
            bytes.AsSpan(FileOffsetOf(file, selectedCallAddress)),
            0xD503201Fu); // Keep this shared route fixture free of an unmodeled BLR.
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

    private static void WriteFunctionWords(
        byte[] source,
        ElfFile file,
        ElfFunctionSymbol function,
        IReadOnlyList<uint> words)
    {
        var instructionCount = checked((int)(function.Size / sizeof(uint)));
        Assert.True(words.Count <= instructionCount);
        for (var index = 0; index < instructionCount; index++)
        {
            var encoding = index < words.Count ? words[index] : 0xD503201Fu;
            BinaryPrimitives.WriteUInt32LittleEndian(
                source.AsSpan(FileOffsetOf(file, function.Value + checked((ulong)(index * sizeof(uint))))),
                encoding);
        }
    }

    private static Aarch64FunctionInstruction[] DecodeSyntheticFunction(
        ElfFile file,
        ulong start,
        IReadOnlyList<uint> words)
    {
        var startOffset = FileOffsetOf(file, start);
        var decoder = new AsmStoneAdapter();
        var rows = new Aarch64FunctionInstruction[words.Count];
        for (var index = 0; index < words.Count; index++)
        {
            var address = checked(start + checked((ulong)index * sizeof(uint)));
            var word = words[index];
            var decoded = decoder.Decode(word, address);
            Assert.True(decoded.IsSuccess, decoded.Diagnostic);
            rows[index] = new Aarch64FunctionInstruction(
                checked((ulong)startOffset + checked((ulong)index * sizeof(uint))),
                address,
                word,
                decoded);
        }

        return rows;
    }

    private static bool IsLinkRouteClosed(
        byte[] source,
        ElfFunctionSymbol originalSelected,
        IReadOnlySet<ulong> validatedAapcsCallTargets,
        out string? failureReason)
    {
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var selected = Assert.Single(file.FunctionSymbols, function =>
            function.Table == originalSelected.Table && function.TableIndex == originalSelected.TableIndex);
        var sectionNameTable = file.SectionHeaders[file.Header.SectionNameIndex];
        var sectionNameBytes = file.Bytes.Slice(
            checked((int)sectionNameTable.Offset),
            checked((int)sectionNameTable.Size));
        var sectionNames = new string[file.SectionHeaders.Count];
        for (var index = 0; index < sectionNames.Length; index++)
        {
            Assert.True(ElfParserUtilities.TryReadString(
                sectionNameBytes,
                file.SectionHeaders[index].Name,
                out sectionNames[index]));
        }

        var instructions = new List<(ulong Address, Aarch64Instruction Instruction)>();
        var decoder = new AsmStoneAdapter();
        foreach (var section in file.SectionHeaders.Where(section => (section.Flags & 0x4) != 0))
        {
            Assert.Equal(0UL, section.Size % sizeof(uint));
            var sectionOffset = checked((int)section.Offset);
            var sectionSize = checked((int)section.Size);
            for (var relative = 0; relative < sectionSize; relative += sizeof(uint))
            {
                var address = checked(section.Address + (ulong)relative);
                var encoding = BinaryPrimitives.ReadUInt32LittleEndian(
                    file.Bytes.Span.Slice(sectionOffset + relative, sizeof(uint)));
                var decoded = decoder.Decode(encoding, address);
                Assert.True(decoded.IsSuccess, decoded.Diagnostic);
                instructions.Add((address, decoded.Instruction!));
            }
        }

        Assert.True(BoundedRelocationOffsetIndex.TryCreate(
            file.RelaRelocations,
            file.SectionRelocations,
            out var relocationIndex));
        Assert.NotNull(relocationIndex);
        return HostContextLinkRegisterRouteInventory.IsClosed(
            file,
            sectionNames,
            selected,
            instructions,
            relocationIndex!,
            out failureReason,
            validatedAapcsCallTargets: validatedAapcsCallTargets);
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
        var selectedBeforeIsolation = Assert.Single(file.FunctionSymbols,
            function => function.IsDynamic && function.Name == "urp_entry");
        var importCallAddress = checked(selectedBeforeIsolation.Value + 0x18);
        var importCall = new AsmStoneAdapter().Decode(
            BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(FileOffsetOf(file, importCallAddress))),
            importCallAddress);
        Assert.True(importCall.IsSuccess, importCall.Diagnostic);
        Assert.True(importCall.Instruction!.IsIndirectCall);
        BinaryPrimitives.WriteUInt32LittleEndian(
            bytes.AsSpan(FileOffsetOf(file, importCallAddress)),
            0xD503201Fu); // Isolate stack-provenance tests from the unmodeled PLT callee.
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

    private static Aarch64RegisterView[] GetDataRegisterLanes(
        Aarch64Instruction instruction,
        Aarch64OperandDirection direction) => instruction.Operands
        .Where(operand => operand.Kind is Aarch64OperandKind.Register or Aarch64OperandKind.RegisterPair
            && operand.Direction == direction)
        .SelectMany(operand => operand.Register is { } register
            ? new[] { register }
            : operand.Registers)
        .Where(register => register.Class == Aarch64RegisterClass.General
            && register.Role != Aarch64RegisterRole.StackPointer)
        .ToArray();

    private static void AssertInventoryRejects(byte[] source, ElfFunctionSymbol originalSelected)
    {
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var selected = Assert.Single(file.FunctionSymbols, function => function.Table == originalSelected.Table
            && function.TableIndex == originalSelected.TableIndex);
        Assert.Null(HostContextClosedEntryInventory.TryCreate(file, selected, out _));
    }

    private static void AssertInventoryAccepts(byte[] source, ElfFunctionSymbol originalSelected)
    {
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var selected = Assert.Single(file.FunctionSymbols, function => function.Table == originalSelected.Table
            && function.TableIndex == originalSelected.TableIndex);
        Assert.NotNull(HostContextClosedEntryInventory.TryCreate(file, selected, out var failure));
        Assert.Null(failure);
    }

    private static ElfFile WithDynamicRelocations(ElfFile file, IReadOnlyList<RelaRelocation> relocations) => new(
        file.Bytes,
        file.Header,
        file.ProgramHeaders,
        file.SectionHeaders,
        file.LoadMap,
        file.Notes,
        file.DynamicMetadata,
        file.SymbolVersions,
        file.DynamicEntries,
        relocations,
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

    private static ElfFile WithProgramHeadersAndEntry(
        ElfFile file,
        IReadOnlyList<ProgramHeader> headers,
        ulong entry) => new(
        file.Bytes,
        file.Header with
        {
            Entry = entry,
            ProgramHeaderCount = checked((ushort)headers.Count),
        },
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

    private static void AppendDynamicEntries(byte[] source, params DynamicEntry[] additions)
    {
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var dynamic = Assert.Single(file.ProgramHeaders.Select((header, index) => (header, index)), row =>
            row.header.Type == ElfConstants.PtDynamic);
        var terminator = Assert.Single(file.DynamicEntries.Select((entry, index) => (entry, index)), row =>
            row.entry.IsTerminator);
        var entryOffset = checked((int)dynamic.header.Offset
            + (terminator.index * ElfConstants.DynamicEntrySize64));
        for (var index = 0; index < additions.Length; index++)
        {
            var offset = entryOffset + (index * ElfConstants.DynamicEntrySize64);
            BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(offset), additions[index].Tag);
            BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(offset + sizeof(ulong)), additions[index].Value);
        }

        var terminatorOffset = entryOffset + (additions.Length * ElfConstants.DynamicEntrySize64);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(terminatorOffset), ElfConstants.DtNull);
        BinaryPrimitives.WriteUInt64LittleEndian(source.AsSpan(terminatorOffset + sizeof(ulong)), 0);
    }

    private static int FileOffsetOf(ElfFile file, ulong address)
    {
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(address), sizeof(uint), out var offset));
        return checked((int)offset.Value);
    }

    private static bool Contains(ulong containerStart, ulong containerSize, ulong address, ulong size) =>
        address >= containerStart
        && address - containerStart <= containerSize
        && size <= containerSize - (address - containerStart);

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
