using System.Buffers.Binary;
using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Tests.Structural;

internal static partial class ElfFixture
{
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
