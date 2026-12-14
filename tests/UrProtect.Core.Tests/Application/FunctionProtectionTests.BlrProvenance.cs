using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Tests.Application;

public sealed partial class FunctionProtectionTests
{
    [Fact]
    [Trait("Category", "Protect")]
    public void BlrProofRequiresClosedEntryInventoryWhenExternalBranchEntersAfterProducer()
    {
        var (file, selected) = CreateExternalBranchIntoBlrElf();
        var externalBranch = new AsmStoneAdapter().Decode(
            BinaryPrimitives.ReadUInt32LittleEndian(file.Bytes.Span.Slice(0x300, sizeof(uint))),
            selected.Value + 0x100);
        Assert.True(externalBranch.IsSuccess, externalBranch.Diagnostic);
        Assert.Equal(selected.Value + 8, externalBranch.Instruction!.DirectTarget);

        var unwindProvider = new UnwindFdeOwnerEvidenceProvider(file);
        var ownerProvider = new IndirectCallFunctionOwnerEvidenceProvider(unwindProvider);
        var analysis = new Aarch64FunctionAnalyzer(new AsmStoneAdapter(), unwindProvider, ownerProvider)
            .Analyze(file, selected);

        Assert.False(analysis.IsComplete);
        Assert.Contains(analysis.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Message.Contains("closed-entry", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void GoAbiInternalBlrInvalidatesProvenanceInX19()
    {
        var (file, selected, goTarget) = CreateGoAbiInternalX19ClobberElf();
        var unwindProvider = new UnwindFdeOwnerEvidenceProvider(file);
        var innerOwnerProvider = new IndirectCallFunctionOwnerEvidenceProvider(unwindProvider);
        var ownerProvider = CreateTestClosedEntryEvidenceProvider(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            innerOwnerProvider);
        Assert.True(innerOwnerProvider.TryResolveFunctionOwner(file, goTarget, out var goOwner));
        Assert.NotNull(goOwner);
        Assert.StartsWith("go-pclntab:", goOwner.OwnerIdentity, StringComparison.Ordinal);

        var analysis = new Aarch64FunctionAnalyzer(new AsmStoneAdapter(), unwindProvider, ownerProvider)
            .Analyze(file, selected);

        Assert.False(analysis.IsComplete);
        Assert.Contains(analysis.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved
            && diagnostic.Offset == selected.Value + 20);
    }

    private static (ElfFile File, ElfFunctionSymbol Selected, ulong GoTarget) CreateGoAbiInternalX19ClobberElf()
    {
        const ulong selectedStart = 0x1_0000_0200;
        const ulong goTarget = 0x1_0000_1200;
        const ulong pclntabAddress = 0x1_0000_0400;
        const int selectedFileOffset = 0x200;
        const int goFileOffset = 0x300;
        const int pclntabFileOffset = 0x400;
        const int selectedSize = 7 * sizeof(uint);
        const int goSize = 2 * sizeof(uint);
        const int pclntabSize = 108;
        var bytes = new byte[pclntabFileOffset + pclntabSize];

        var encoder = new Aarch64InstructionEncoder();
        var adrpX19 = encoder.TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelPgHi21,
            selectedStart,
            goTarget & ~0xFFFUL,
            DestinationRegister: 19));
        var adrpX2 = encoder.TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelPgHi21,
            selectedStart + 8,
            goTarget & ~0xFFFUL,
            DestinationRegister: 2));
        if (!adrpX19.IsSuccess || !adrpX2.IsSuccess)
        {
            throw new InvalidOperationException(adrpX19.Diagnostic ?? adrpX2.Diagnostic);
        }

        var selectedInstructions = new uint[]
        {
            adrpX19.Encoding,
            0x91080273, // ADD X19, X19, #0x200
            adrpX2.Encoding,
            0x91080042, // ADD X2, X2, #0x200
            0xD63F0040, // BLR X2: exact Go ABIInternal entry
            0xD63F0260, // BLR X19: stale caller-saved-by-Go target
            0xD65F03C0, // RET
        };
        for (var index = 0; index < selectedInstructions.Length; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                bytes.AsSpan(selectedFileOffset + (index * sizeof(uint))),
                selectedInstructions[index]);
        }

        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(goFileOffset), 0xD65F03C0);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(goFileOffset + sizeof(uint)), 0xD65F03C0);

        var sectionNames = new List<byte> { 0 };
        uint AddSectionName(string name)
        {
            var offset = checked((uint)sectionNames.Count);
            sectionNames.AddRange(Encoding.ASCII.GetBytes(name));
            sectionNames.Add(0);
            return offset;
        }

        var shstrtabName = AddSectionName(".shstrtab");
        var pclntabName = AddSectionName(".gopclntab");
        var selectedName = AddSectionName(".text");
        var goName = AddSectionName(".text.go");
        var sectionNameBytes = sectionNames.ToArray();
        sectionNameBytes.CopyTo(bytes.AsSpan(0x40));

        WriteGoPclntabF0(bytes, pclntabFileOffset, goTarget);
        var programHeaders = new[]
        {
            new ProgramHeader(ElfConstants.PtLoad, ElfConstants.PfR | ElfConstants.PfX,
                selectedFileOffset, selectedStart, 0, selectedSize, selectedSize, sizeof(uint)),
            new ProgramHeader(ElfConstants.PtLoad, ElfConstants.PfR | ElfConstants.PfX,
                goFileOffset, goTarget, 0, goSize, goSize, sizeof(uint)),
            new ProgramHeader(ElfConstants.PtLoad, ElfConstants.PfR,
                pclntabFileOffset, pclntabAddress, 0, pclntabSize, pclntabSize, sizeof(uint)),
        };
        var sectionHeaders = new[]
        {
            default,
            new SectionHeader(shstrtabName, ElfConstants.ShtStrTab, 0, 0, 0x40,
                checked((ulong)sectionNameBytes.Length), 0, 0, 1, 0),
            new SectionHeader(pclntabName, ElfConstants.ShtProgbits, ElfConstants.ShfAlloc,
                pclntabAddress, pclntabFileOffset, pclntabSize, 0, 0, 4, 0),
            new SectionHeader(selectedName, ElfConstants.ShtProgbits,
                ElfConstants.ShfAlloc | ElfConstants.ShfExecInstr,
                selectedStart, selectedFileOffset, selectedSize, 0, 0, sizeof(uint), 0),
            new SectionHeader(goName, ElfConstants.ShtProgbits,
                ElfConstants.ShfAlloc | ElfConstants.ShfExecInstr,
                goTarget, goFileOffset, goSize, 0, 0, sizeof(uint), 0),
        };
        var selected = new ElfFunctionSymbol(
            "caller",
            ElfSymbolTableKind.Static,
            1,
            1,
            0,
            3,
            selectedStart,
            selectedSize);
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
            new[] { selected },
            ElfTlsMetadata.Empty);
        return (file, selected, goTarget);
    }

    private static TestClosedEntryFunctionOwnerEvidenceProvider CreateTestClosedEntryEvidenceProvider(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        ulong functionStart,
        ulong functionEnd,
        IAarch64IndirectCallFunctionOwnerEvidenceProvider inner) =>
        new TestClosedEntryFunctionOwnerEvidenceProvider(
            file,
            selectedFunction,
            functionStart,
            functionEnd,
            inner);

    private static Aarch64FunctionAnalysis AnalyzeWithTestClosedEntryEvidence(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        Aarch64HostContextProofContext? proofContext = null,
        AsmStoneAdapter? decoder = null)
    {
        if (!selectedFunction.TryGetEnd(out var functionEnd))
        {
            throw new InvalidOperationException("The test function has no bounded end.");
        }

        proofContext = AttachSyntheticClosedEntryEvidenceForAnalysisTest(
            file,
            selectedFunction,
            functionEnd,
            proofContext);

        var unwindProvider = new UnwindFdeOwnerEvidenceProvider(file);
        var ownerProvider = CreateTestClosedEntryEvidenceProvider(
            file,
            selectedFunction,
            selectedFunction.Value,
            functionEnd,
            new IndirectCallFunctionOwnerEvidenceProvider(unwindProvider));
        return new Aarch64FunctionAnalyzer(decoder ?? new AsmStoneAdapter(), unwindProvider, ownerProvider)
            .Analyze(file, selectedFunction, proofContext);
    }

    private static Aarch64HostContextProofContext? AttachSyntheticClosedEntryEvidenceForAnalysisTest(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        ulong functionEnd,
        Aarch64HostContextProofContext? proofContext)
    {
        if (proofContext is null
            || proofContext.ClosedEntryEvidence is not null
            || !proofContext.MatchesSource(file)
            || !proofContext.MatchesEntry(selectedFunction)
            || selectedFunction.Value > ulong.MaxValue - selectedFunction.Size
            || functionEnd != selectedFunction.Value + selectedFunction.Size)
        {
            return proofContext;
        }

        // These tests isolate selected-function provenance behavior. The real
        // source inventory is tested separately; make the test-only closure
        // assumption explicit so an absent production inventory cannot mask
        // the analyzer behavior under test.
        var evidence = new Aarch64IndirectCallClosedEntryEvidence(
            selectedFunction.Value,
            functionEnd,
            proofContext.SourceSha256,
            "test-fixture:synthetic-closed-entry-inventory");
        return new Aarch64HostContextProofContext(
            proofContext.EntryFunction,
            proofContext.SourceSha256,
            proofContext.AbiVersion,
            proofContext.MinimumContextSize,
            proofContext.ThreadLifetimeContextSize,
            proofContext.StructSizeOffset,
            proofContext.CapabilitiesOffset,
            proofContext.UserDataOffset,
            proofContext.EmitDiagnosticCallbackOffset,
            proofContext.CreateImageThreadCallbackOffset,
            proofContext.JoinImageThreadCallbackOffset,
            proofContext.ThreadLifetimeCapabilityMask,
            evidence,
            proofContext.ClosedEntryFailureDiagnostic);
    }

    private sealed class TestClosedEntryFunctionOwnerEvidenceProvider(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        ulong functionStart,
        ulong functionEnd,
        IAarch64IndirectCallFunctionOwnerEvidenceProvider inner)
        : IAarch64IndirectCallFunctionOwnerEvidenceProvider
    {
        public bool TryResolveFunctionOwner(
            ElfFile ownerFile,
            ulong targetAddress,
            out Aarch64IndirectCallFunctionOwnerEvidence? evidence) =>
            inner.TryResolveFunctionOwner(ownerFile, targetAddress, out evidence);

        public bool TryResolveRelativeFunctionPointerOwner(
            ElfFile ownerFile,
            ulong slotAddress,
            RelaRelocation relocation,
            out Aarch64RelativeFunctionPointerOwnerEvidence? evidence) =>
            inner.TryResolveRelativeFunctionPointerOwner(ownerFile, slotAddress, relocation, out evidence);

        public bool TryProveClosedFunctionEntry(
            ElfFile ownerFile,
            ElfFunctionSymbol function,
            ulong start,
            ulong end,
            out Aarch64IndirectCallClosedEntryEvidence? evidence)
        {
            if (!ReferenceEquals(file, ownerFile)
                || function != selectedFunction
                || start != functionStart
                || end != functionEnd)
            {
                evidence = null;
                return false;
            }

            evidence = new Aarch64IndirectCallClosedEntryEvidence(
                functionStart,
                functionEnd,
                Convert.ToHexString(SHA256.HashData(file.Bytes.Span)),
                "test-fixture:complete-closed-entry-inventory");
            return true;
        }
    }

    private static (ElfFile File, ElfFunctionSymbol Selected) CreateExternalBranchIntoBlrElf()
    {
        const ulong selectedStart = 0x1_0000_0200;
        const ulong targetStart = 0x1_0000_0220;
        const ulong externalBranchAddress = 0x1_0000_0300;
        const int codeFileOffset = 0x200;
        const int codeSize = 0x104;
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
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(codeFileOffset + 4), 0x91088042); // ADD X2, X2, #0x220
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(codeFileOffset + 8), 0xD63F0040); // BLR X2
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(codeFileOffset + 12), 0xD65F03C0); // RET
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(codeFileOffset + 0x20), 0xD65F03C0); // target RET
        BinaryPrimitives.WriteUInt32LittleEndian(
            bytes.AsSpan(codeFileOffset + checked((int)(externalBranchAddress - selectedStart))),
            0x17FFFFC2); // B from +0x100 into the selected BLR at +8.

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
        var branchSource = new ElfFunctionSymbol(
            "external_branch_source",
            ElfSymbolTableKind.Static,
            3,
            1,
            0,
            1,
            externalBranchAddress,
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
            new[] { selected, target, branchSource },
            ElfTlsMetadata.Empty);
        return (file, selected);
    }

    private static void WriteGoPclntabF0(byte[] bytes, int baseOffset, ulong textStart)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(baseOffset), 0xFFFFFFF0);
        bytes[baseOffset + 6] = 4;
        bytes[baseOffset + 7] = 8;
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(baseOffset + 8), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(baseOffset + 16), 0);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(baseOffset + 24), textStart);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(baseOffset + 32), 72);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(baseOffset + 40), 73);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(baseOffset + 48), 76);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(baseOffset + 56), 80);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(baseOffset + 64), 88);
        bytes[baseOffset + 72] = 0;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(baseOffset + 88), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(baseOffset + 92), 12);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(baseOffset + 96), 8);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(baseOffset + 100), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(baseOffset + 104), 0);
    }
}
