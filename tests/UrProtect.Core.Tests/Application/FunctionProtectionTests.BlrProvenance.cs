using System.Buffers.Binary;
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
    public void GoAbiInternalBlrInvalidatesProvenanceInX19()
    {
        var (file, selected, goTarget) = CreateGoAbiInternalX19ClobberElf();
        var unwindProvider = new UnwindFdeOwnerEvidenceProvider(file);
        var ownerProvider = new IndirectCallFunctionOwnerEvidenceProvider(unwindProvider);
        Assert.True(ownerProvider.TryResolveFunctionOwner(file, goTarget, out var goOwner));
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
