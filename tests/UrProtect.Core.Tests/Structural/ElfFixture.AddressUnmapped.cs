using System.Buffers.Binary;
using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Tests.Structural;

internal static partial class ElfFixture
{
    public static byte[] RelativeJumpTableEntryPrefixReturnsToIndexedLoadPie() =>
        RelativeJumpTableEntryPrefixExitPie(externalTailBranch: false);

    public static byte[] RelativeJumpTableEntryPrefixBranchesToExternalTailPie() =>
        RelativeJumpTableEntryPrefixExitPie(externalTailBranch: true);

    private static byte[] RelativeJumpTableEntryPrefixExitPie(bool externalTailBranch)
    {
        var bytes = RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true);

        const int codeOffset = 0x200;
        const int originalCodeSize = 0x4C;
        const int codeSize = 0x58;
        const int originalTableOffset = codeOffset + originalCodeSize;
        const int tableOffset = codeOffset + codeSize;
        const int tableSize = 4 * sizeof(short);
        const int sectionHeaderOffset = 0x300;
        const int symbolTableOffset = 0x500;
        const int targetSymbolIndex = 3;
        const ulong indexedLoadAddress = 0x1218;

        bytes.AsSpan(originalTableOffset, tableSize).CopyTo(bytes.AsSpan(tableOffset));
        bytes.AsSpan(codeOffset, originalCodeSize).CopyTo(bytes.AsSpan(codeOffset + sizeof(uint)));

        // The new entry branch selects a prefix-only LR-clobber route. Its
        // fallthrough retains the original guarded jump-table sequence.
        WriteUInt32(bytes.AsSpan(), codeOffset, EncodeConditionalBranch(0x1200, 0x1250, conditionCode: 0));
        WriteUInt32(bytes.AsSpan(), codeOffset + (2 * sizeof(uint)), 0x91096021); // ADD X1, X1, #0x258

        var adr = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelLo21,
            Address: 0x1250,
            TargetOrImmediate: indexedLoadAddress,
            DestinationRegister: 30));
        if (!adr.IsSuccess)
        {
            throw new InvalidOperationException(adr.Diagnostic);
        }

        WriteUInt32(bytes.AsSpan(), codeOffset + originalCodeSize + sizeof(uint), adr.Encoding);
        if (externalTailBranch)
        {
            const ulong externalTargetAddress = 0x1260;
            var branch = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
                Aarch64InstructionEncodingFamily.Branch26,
                Address: 0x1254,
                TargetOrImmediate: externalTargetAddress));
            if (!branch.IsSuccess)
            {
                throw new InvalidOperationException(branch.Diagnostic);
            }

            WriteUInt32(bytes.AsSpan(), codeOffset + originalCodeSize + (2 * sizeof(uint)), branch.Encoding);
            var targetFileOffset = codeOffset + checked((int)(externalTargetAddress - 0x1200));
            WriteUInt32(bytes.AsSpan(), targetFileOffset, 0xD65F03C0); // owned tail_target: RET X30
            var loadSize = checked((ulong)(targetFileOffset + sizeof(uint) - codeOffset));
            WriteUInt64(bytes.AsSpan(), SecondProgramHeaderOffset + ElfProgramHeaderOffsets.FileSize, loadSize);
            WriteUInt64(bytes.AsSpan(), SecondProgramHeaderOffset + ElfProgramHeaderOffsets.MemorySize, loadSize);
            WriteUInt64(
                bytes.AsSpan(),
                sectionHeaderOffset + (4 * ElfConstants.SectionHeaderSize64) + 32,
                loadSize);

            var strings = Encoding.ASCII.GetBytes("\0tls_value\0tail_selected\0tail_target\0");
            var targetNameOffset = checked((uint)strings.Length - (uint)"tail_target\0".Length);
            strings.CopyTo(bytes.AsSpan(0x580));
            WriteUInt64(bytes.AsSpan(), sectionHeaderOffset + ElfConstants.SectionHeaderSize64 + 24, 0x580);
            WriteUInt64(bytes.AsSpan(), sectionHeaderOffset + ElfConstants.SectionHeaderSize64 + 32, checked((ulong)strings.Length));
            WriteUInt64(
                bytes.AsSpan(),
                sectionHeaderOffset + (2 * ElfConstants.SectionHeaderSize64) + 32,
                checked((ulong)((targetSymbolIndex + 1) * ElfConstants.SymbolEntrySize64)));

            var targetSymbolOffset = symbolTableOffset + (targetSymbolIndex * ElfConstants.SymbolEntrySize64);
            WriteUInt32(bytes.AsSpan(), targetSymbolOffset, targetNameOffset);
            bytes[targetSymbolOffset + 4] = (byte)((1 << 4) | ElfConstants.SttFunc);
            BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(targetSymbolOffset + 6), 4);
            WriteUInt64(bytes.AsSpan(), targetSymbolOffset + 8, externalTargetAddress);
            WriteUInt64(bytes.AsSpan(), targetSymbolOffset + 16, sizeof(uint));
        }
        else
        {
            WriteUInt32(bytes.AsSpan(), codeOffset + originalCodeSize + (2 * sizeof(uint)), 0xD65F03C0); // RET X30
            WriteUInt64(
                bytes.AsSpan(),
                SecondProgramHeaderOffset + ElfProgramHeaderOffsets.FileSize,
                checked((ulong)(codeSize + tableSize)));
            WriteUInt64(
                bytes.AsSpan(),
                SecondProgramHeaderOffset + ElfProgramHeaderOffsets.MemorySize,
                checked((ulong)(codeSize + tableSize)));
            WriteUInt64(
                bytes.AsSpan(),
                sectionHeaderOffset + (4 * ElfConstants.SectionHeaderSize64) + 32,
                codeSize);
        }

        WriteUInt64(bytes.AsSpan(), symbolTableOffset + (2 * ElfConstants.SymbolEntrySize64) + 16, codeSize);
        return bytes;
    }

    public static byte[] RelativeJumpTableCallAtDecodedRangeEndToInFunctionLoopPie()
    {
        var bytes = RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true,
            dispatchTargetFallsThroughFunctionEnd: true);
        var words = new uint[]
        {
            0x90000001, // ADRP X1, table page
            0x91094021, // ADD X1, X1, #0x250
            0x71000C1F, // CMP W0, #3
            0x54000049, // B.LS in-range table load
            0x14000005, // B to in-range block at 0x1224
            0x78605822, // load: LDRH W2, [X1, W0, UXTW #1]
            0x10000063, // ADR X3, first table target at 0x1224
            0x8B22A861, // ADD X1, X3, W2, SXTH #2
            0xD61F0020, // BR X1
            0xD503201F,
            0xD503201F,
            0xD503201F,
            0xD503201F,
            0xD503201F,
            0xD503201F,
            0xD503201F,
            0xD503201F,
            0x14000000, // in-function callee at 0x1244: loop forever
            0xD503201F, // table destination falls through to final BL
            0x97FFFFFE, // final decoded instruction: BL 0x1244
        };
        WriteWords(bytes, words);
        var entries = new short[] { 0, 9, 8, 7 };
        for (var index = 0; index < 4; index++)
        {
            BinaryPrimitives.WriteInt16LittleEndian(
                bytes.AsSpan(0x250 + (index * sizeof(short)), sizeof(short)),
                entries[index]);
        }

        return bytes;
    }

    public static byte[] RelativeJumpTableExternalBranchAfterLinkRegisterClobberPie()
    {
        var bytes = RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true,
            dispatchTargetFallsThroughFunctionEnd: true);
        PrepareRelativeJumpTableExternalTailTarget(bytes, 0x1250);

        var words = new uint[]
        {
            0x90000001, // ADRP X1, table page
            0x91096021, // ADD X1, X1, #0x258
            0x71000C1F, // CMP W0, #3
            0x54000049, // B.LS in-range table load
            0x1400000E, // B to default at 0x1248
            0x78605822, // load: LDRH W2, [X1, W0, UXTW #1]
            0x10000063, // ADR X3, case0
            0x8B22A861, // ADD X1, X3, W2, SXTH #2
            0xD61F0020, // BR X1
            0x52800080, // case0: MOV W0, #4; clobber the checked index
            0x10FFFF7E, // ADR X30, indexed load at 0x1214
            0x14000009, // B to owned external function at 0x1250
            0x52800CE0, // case1: MOV W0, #103
            0xD65F03C0, // RET
            0x128000C0, // case2: MOV W0, #-7
            0xD65F03C0, // RET
            0x52800B60, // case3: MOV W0, #91
            0xD65F03C0, // RET
            0x12800000, // default: MOV W0, #-1
            0xD65F03C0, // RET
        };
        WriteWords(bytes, words);
        WriteUInt32(bytes.AsSpan(), 0x250, 0xD65F03C0); // tail_target: RET X30
        WriteSignedHalfwordJumpTable(bytes, new short[] { 0, 3, 5, 7 });
        return bytes;
    }

    public static byte[] RelativeJumpTableCallAtDecodedRangeEndToExternalTailPie()
    {
        var bytes = RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true,
            dispatchTargetFallsThroughFunctionEnd: true);
        PrepareRelativeJumpTableExternalTailTarget(bytes, 0x1260);

        var words = new uint[]
        {
            0x90000001, // ADRP X1, table page
            0x91096021, // ADD X1, X1, #0x258
            0x71000C1F, // CMP W0, #3
            0x54000049, // B.LS in-range table load
            0x14000005, // B to the in-range no-op block at 0x1224
            0x78605822, // load: LDRH W2, [X1, W0, UXTW #1]
            0x10000063, // ADR X3, case0
            0x8B22A861, // ADD X1, X3, W2, SXTH #2
            0xD61F0020, // BR X1
            0xD503201F, // dispatch destination with ordinary fallthrough
            0xD503201F,
            0xD503201F,
            0xD503201F,
            0xD503201F,
            0xD503201F,
            0xD503201F,
            0xD503201F,
            0x14000007, // helper: tail branch to owned external function at 0x1260
            0xD503201F, // table destination falls through to the final BL
            0x97FFFFFE, // final decoded instruction: BL helper at 0x1244
        };
        WriteWords(bytes, words);
        WriteUInt32(bytes.AsSpan(), 0x260, 0xD65F03C0); // tail_target: RET X30
        WriteSignedHalfwordJumpTable(bytes, new short[] { 0, 9, 8, 7 });
        return bytes;
    }

    private static void PrepareRelativeJumpTableExternalTailTarget(byte[] bytes, ulong targetAddress)
    {
        const int codeOffset = 0x200;
        const int functionSize = 0x50;
        const int originalTableOffset = codeOffset + functionSize;
        const int tableOffset = originalTableOffset + (2 * sizeof(uint));
        const int tableSize = 4 * sizeof(short);
        const int symbolTableOffset = 0x500;
        const int sectionHeaderOffset = 0x300;
        const int targetSymbolIndex = 3;

        bytes.AsSpan(originalTableOffset, tableSize).CopyTo(bytes.AsSpan(tableOffset));
        bytes.AsSpan(originalTableOffset, 2 * sizeof(uint)).Clear();
        WriteUInt32(bytes.AsSpan(), originalTableOffset + sizeof(uint), 0xD503201F);

        var targetFileOffset = checked(codeOffset + (int)(targetAddress - 0x1200));
        var loadEndOffset = Math.Max(tableOffset + tableSize, targetFileOffset + sizeof(uint));
        var loadSize = checked((ulong)(loadEndOffset - codeOffset));
        WriteUInt64(bytes.AsSpan(), SecondProgramHeaderOffset + ElfProgramHeaderOffsets.FileSize, loadSize);
        WriteUInt64(bytes.AsSpan(), SecondProgramHeaderOffset + ElfProgramHeaderOffsets.MemorySize, loadSize);
        WriteUInt64(
            bytes.AsSpan(),
            sectionHeaderOffset + (4 * ElfConstants.SectionHeaderSize64) + 32,
            checked((ulong)(targetFileOffset + sizeof(uint) - codeOffset)));

        var strings = Encoding.ASCII.GetBytes("\0tls_value\0tail_selected\0tail_target\0");
        var targetNameOffset = checked((uint)strings.Length - (uint)"tail_target\0".Length);
        strings.CopyTo(bytes.AsSpan(0x580));
        WriteUInt64(bytes.AsSpan(), sectionHeaderOffset + ElfConstants.SectionHeaderSize64 + 24, 0x580);
        WriteUInt64(bytes.AsSpan(), sectionHeaderOffset + ElfConstants.SectionHeaderSize64 + 32, checked((ulong)strings.Length));
        WriteUInt64(
            bytes.AsSpan(),
            sectionHeaderOffset + (2 * ElfConstants.SectionHeaderSize64) + 32,
            checked((ulong)((targetSymbolIndex + 1) * ElfConstants.SymbolEntrySize64)));

        var targetSymbolOffset = symbolTableOffset + (targetSymbolIndex * ElfConstants.SymbolEntrySize64);
        WriteUInt32(bytes.AsSpan(), targetSymbolOffset, targetNameOffset);
        bytes[targetSymbolOffset + 4] = (byte)((1 << 4) | ElfConstants.SttFunc);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(targetSymbolOffset + 6), 4);
        WriteUInt64(bytes.AsSpan(), targetSymbolOffset + 8, targetAddress);
        WriteUInt64(bytes.AsSpan(), targetSymbolOffset + 16, sizeof(uint));
    }

    private static void WriteWords(byte[] bytes, IReadOnlyList<uint> words)
    {
        for (var index = 0; index < words.Count; index++)
        {
            WriteUInt32(bytes.AsSpan(), 0x200 + (index * sizeof(uint)), words[index]);
        }
    }

    private static void WriteSignedHalfwordJumpTable(byte[] bytes, IReadOnlyList<short> entries)
    {
        for (var index = 0; index < entries.Count; index++)
        {
            BinaryPrimitives.WriteInt16LittleEndian(bytes.AsSpan(0x258 + (index * sizeof(short))), entries[index]);
        }
    }

    public static byte[] DirectTailTransferToSymbolPie()
    {
        var bytes = ExactIndirectBranchFunctionPie();
        const int codeOffset = 0x200;
        const int sectionHeadersOffset = 0x300;
        const int symbolTableOffset = 0x500;
        const int stringTableOffset = 0x580;
        const int targetOffset = 0x240;
        const ulong targetAddress = 0x1240;

        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(SecondProgramHeaderOffset + ElfProgramHeaderOffsets.FileSize),
            targetOffset + sizeof(uint) - codeOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(SecondProgramHeaderOffset + ElfProgramHeaderOffsets.MemorySize),
            targetOffset + sizeof(uint) - codeOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(sectionHeadersOffset + (4 * ElfConstants.SectionHeaderSize64) + 32),
            targetOffset + sizeof(uint) - codeOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(sectionHeadersOffset + (2 * ElfConstants.SectionHeaderSize64) + 32),
            4 * ElfConstants.SymbolEntrySize64);

        var symbolStrings = Encoding.ASCII.GetBytes("\0tls_value\0tail_selected\0tail_target\0");
        var targetNameOffset = checked((uint)symbolStrings.Length - (uint)"tail_target\0".Length);
        symbolStrings.CopyTo(bytes.AsSpan(stringTableOffset));
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(sectionHeadersOffset + ElfConstants.SectionHeaderSize64 + 32),
            (ulong)symbolStrings.Length);

        // The selected function consists only of an unconditional tail branch.
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(symbolTableOffset + (2 * ElfConstants.SymbolEntrySize64) + 16),
            sizeof(uint));
        var targetSymbol = bytes.AsSpan(symbolTableOffset + (3 * ElfConstants.SymbolEntrySize64), ElfConstants.SymbolEntrySize64);
        BinaryPrimitives.WriteUInt32LittleEndian(targetSymbol, targetNameOffset);
        targetSymbol[4] = (byte)((1 << 4) | ElfConstants.SttFunc);
        BinaryPrimitives.WriteUInt16LittleEndian(targetSymbol[6..], 4);
        BinaryPrimitives.WriteUInt64LittleEndian(targetSymbol[8..], targetAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(targetSymbol[16..], sizeof(uint));

        var branch = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Branch26,
            0x1200,
            targetAddress));
        if (!branch.IsSuccess)
        {
            throw new InvalidOperationException(branch.Diagnostic);
        }

        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(codeOffset), branch.Encoding);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(targetOffset), 0xD65F03C0);
        return bytes;
    }

    public static byte[] DirectTailTransferToAmbiguousSymbolPie()
    {
        var bytes = DirectTailTransferToSymbolPie();
        const int sectionHeadersOffset = 0x300;
        const int symbolTableOffset = 0x500;
        var ambiguousSymbol = bytes.AsSpan(symbolTableOffset + (3 * ElfConstants.SymbolEntrySize64), ElfConstants.SymbolEntrySize64)
            .ToArray();
        BinaryPrimitives.WriteUInt64LittleEndian(ambiguousSymbol.AsSpan(16), 2 * sizeof(uint));
        ambiguousSymbol.CopyTo(bytes.AsSpan(symbolTableOffset + (4 * ElfConstants.SymbolEntrySize64)));
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(sectionHeadersOffset + (2 * ElfConstants.SectionHeaderSize64) + 32),
            5 * ElfConstants.SymbolEntrySize64);
        return bytes;
    }

    public static byte[] DirectTailTransferToFdeOwnedRangePie()
    {
        var bytes = UnwindMetadata.UnwindMetadataParserTests.UnwindFixture.GccShapedElf();
        Array.Resize(ref bytes, 0xA00);

        const int shstrtabOffset = 0x500;
        const int strtabOffset = 0x540;
        const int symtabOffset = 0x560;
        const int sectionTableOffset = 0x700;
        const int targetOffset = 0x400;
        const ulong targetAddress = 0x1400;

        // Keep the selected code and FDE target inside one executable load range.
        var branch = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Branch26,
            0x1200,
            targetAddress));
        if (!branch.IsSuccess)
        {
            throw new InvalidOperationException(branch.Diagnostic);
        }

        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(EntryInstructionOffset), branch.Encoding);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(targetOffset), 0xD65F03C0);

        var sectionNames = Encoding.ASCII.GetBytes("\0.shstrtab\0.eh_frame_hdr\0.eh_frame\0.text\0.strtab\0.symtab\0");
        var sectionNameOffsets = new Dictionary<string, uint>(StringComparer.Ordinal)
        {
            [".shstrtab"] = 1,
            [".eh_frame_hdr"] = checked((uint)"\0.shstrtab\0".Length),
            [".eh_frame"] = checked((uint)"\0.shstrtab\0.eh_frame_hdr\0".Length),
            [".text"] = checked((uint)"\0.shstrtab\0.eh_frame_hdr\0.eh_frame\0".Length),
            [".strtab"] = checked((uint)"\0.shstrtab\0.eh_frame_hdr\0.eh_frame\0.text\0".Length),
            [".symtab"] = checked((uint)"\0.shstrtab\0.eh_frame_hdr\0.eh_frame\0.text\0.strtab\0".Length),
        };
        sectionNames.CopyTo(bytes.AsSpan(shstrtabOffset));

        var symbolNames = "\0selected\0"u8.ToArray();
        symbolNames.CopyTo(bytes.AsSpan(strtabOffset));
        var selectedSymbol = bytes.AsSpan(symtabOffset + ElfConstants.SymbolEntrySize64, ElfConstants.SymbolEntrySize64);
        BinaryPrimitives.WriteUInt32LittleEndian(selectedSymbol, 1);
        selectedSymbol[4] = (byte)((1 << 4) | ElfConstants.SttFunc);
        BinaryPrimitives.WriteUInt16LittleEndian(selectedSymbol[6..], 4);
        BinaryPrimitives.WriteUInt64LittleEndian(selectedSymbol[8..], 0x1200);
        BinaryPrimitives.WriteUInt64LittleEndian(selectedSymbol[16..], sizeof(uint));

        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(ElfHeaderOffsets.SectionHeaderOffset), sectionTableOffset);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(ElfHeaderOffsets.SectionHeaderCount), 7);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(ElfHeaderOffsets.SectionNameIndex), 1);

        WriteNamedSection(bytes, sectionTableOffset + ElfConstants.SectionHeaderSize64,
            sectionNameOffsets[".shstrtab"], ElfConstants.ShtStrTab, 0, 0, shstrtabOffset, (ulong)sectionNames.Length, 0, 0, 1, 0);
        WriteNamedSection(bytes, sectionTableOffset + (2 * ElfConstants.SectionHeaderSize64),
            sectionNameOffsets[".eh_frame_hdr"], 1, 2, 0x12C0, UnwindMetadata.UnwindMetadataParserTests.UnwindFixture.EhFrameHeaderOffset, 20, 0, 0, 4, 0);
        WriteNamedSection(bytes, sectionTableOffset + (3 * ElfConstants.SectionHeaderSize64),
            sectionNameOffsets[".eh_frame"], 1, 2, 0x1300, UnwindMetadata.UnwindMetadataParserTests.UnwindFixture.EhFrameOffset, 44, 0, 0, 8, 0);
        WriteNamedSection(bytes, sectionTableOffset + (4 * ElfConstants.SectionHeaderSize64),
            sectionNameOffsets[".text"], 1, 6, 0x1200, 0x200, 0x300, 0, 0, 4, 0);
        WriteNamedSection(bytes, sectionTableOffset + (5 * ElfConstants.SectionHeaderSize64),
            sectionNameOffsets[".strtab"], ElfConstants.ShtStrTab, 0, 0, strtabOffset, (ulong)symbolNames.Length, 0, 0, 1, 0);
        WriteNamedSection(bytes, sectionTableOffset + (6 * ElfConstants.SectionHeaderSize64),
            sectionNameOffsets[".symtab"], ElfConstants.ShtSymTab, 0, 0, symtabOffset, 2 * ElfConstants.SymbolEntrySize64, 5, 1, 8, ElfConstants.SymbolEntrySize64);
        return bytes;
    }

    private static void WriteNamedSection(
        Span<byte> destination,
        int offset,
        uint name,
        uint type,
        ulong flags,
        ulong address,
        ulong fileOffset,
        ulong size,
        uint link,
        uint info,
        ulong alignment,
        ulong entrySize)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(destination[offset..], name);
        WriteSectionHeader(destination, offset, type, flags, address, fileOffset, size, link, info, alignment, entrySize);
    }
}
