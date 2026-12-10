using System.Buffers.Binary;
using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Tests.Structural;

internal static partial class ElfFixture
{
    public static byte[] RelativeGotAddressReferencePie(
        ulong relativeAddend = 0x2100,
        bool duplicateRelocation = false,
        bool writableGotSection = true,
        bool bssTarget = false,
        bool relroCovered = true)
    {
        var bytes = TlsLocalExecFunctionPie("relative_got_owner");
        Array.Resize(ref bytes, 0x2000);

        const int relativeTableOffset = 0x800;
        const int dynamicTableOffset = 0x880;
        const ulong relativeTableAddress = 0x1800;
        const ulong dynamicTableAddress = 0x1880;
        const int dynamicEntryCount = 4;
        const int gotFileOffset = 0x1000;
        const int dataFileOffset = 0x1100;
        const int sectionTableOffset = 0x300;
        const int gotSectionIndex = 6;
        const int dataSectionIndex = 7;

        BinaryPrimitives.WriteUInt16LittleEndian(
            bytes.AsSpan(ElfHeaderOffsets.ProgramHeaderCount),
            8);
        BinaryPrimitives.WriteUInt16LittleEndian(
            bytes.AsSpan(ElfHeaderOffsets.SectionHeaderCount),
            8);

        // The first read-only load ends where the function load begins. A separate
        // aligned load owns the dynamic table and dynamic RELA table.
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(FirstProgramHeaderOffset + ElfProgramHeaderOffsets.FileSize),
            0x200);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(FirstProgramHeaderOffset + ElfProgramHeaderOffsets.MemorySize),
            0x200);

        // Keep the selected function to ADRP; LDR through the GOT slot; RET.
        const int codeFileOffset = 0x200;
        const ulong functionAddress = 0x1200;
        const ulong gotAddress = 0x2000;
        var adrp = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelPgHi21,
            functionAddress,
            gotAddress,
            DestinationRegister: 0));
        if (!adrp.IsSuccess)
        {
            throw new InvalidOperationException(adrp.Diagnostic);
        }

        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(codeFileOffset), adrp.Encoding);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(codeFileOffset + sizeof(uint)), 0xF9400000); // LDR x0, [x0]
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(codeFileOffset + (2 * sizeof(uint))), 0xD65F03C0); // RET

        var selectedFunction = bytes.AsSpan(0x500 + (2 * ElfConstants.SymbolEntrySize64), ElfConstants.SymbolEntrySize64);
        BinaryPrimitives.WriteUInt64LittleEndian(selectedFunction[16..], 3 * sizeof(uint));
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(sectionTableOffset + (4 * ElfConstants.SectionHeaderSize64) + 32),
            3 * sizeof(uint));
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(sectionTableOffset + (4 * ElfConstants.SectionHeaderSize64) + 24),
            codeFileOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(SecondProgramHeaderOffset + ElfProgramHeaderOffsets.FileSize),
            3 * sizeof(uint));
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(SecondProgramHeaderOffset + ElfProgramHeaderOffsets.FileOffset),
            codeFileOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(SecondProgramHeaderOffset + ElfProgramHeaderOffsets.MemorySize),
            3 * sizeof(uint));

        var interpreterProgramHeader = InterpreterProgramHeaderOffset;
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(interpreterProgramHeader + ElfProgramHeaderOffsets.FileOffset),
            0x220);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(interpreterProgramHeader + ElfProgramHeaderOffsets.VirtualAddress),
            0x220);
        Encoding.ASCII.GetBytes("/lib/ld-linux-aarch64.so.1\0").CopyTo(bytes.AsSpan(0x220));

        WriteProgramHeader(
            bytes.AsSpan(),
            FirstProgramHeaderOffset + (4 * ElfConstants.ProgramHeaderSize64),
            ElfConstants.PtNull,
            0,
            0,
            0,
            0,
            0,
            0);
        WriteSectionHeader(
            bytes.AsSpan(),
            sectionTableOffset + (3 * ElfConstants.SectionHeaderSize64),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0);

        // The RELA table has one exact loader-owned B+A slot, or a duplicate for the fail-closed case.
        var dynamicProgramHeader = DynamicProgramHeaderOffset;
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(dynamicProgramHeader + ElfProgramHeaderOffsets.FileOffset),
            dynamicTableOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(dynamicProgramHeader + ElfProgramHeaderOffsets.VirtualAddress),
            dynamicTableAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(dynamicProgramHeader + ElfProgramHeaderOffsets.FileSize),
            (ulong)(dynamicEntryCount * ElfConstants.DynamicEntrySize64));
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(dynamicProgramHeader + ElfProgramHeaderOffsets.MemorySize),
            (ulong)(dynamicEntryCount * ElfConstants.DynamicEntrySize64));
        WriteDynamicEntry(bytes.AsSpan(), dynamicTableOffset, ElfConstants.DtRela, relativeTableAddress);
        WriteDynamicEntry(bytes.AsSpan(), dynamicTableOffset + ElfConstants.DynamicEntrySize64, ElfConstants.DtRelaSz,
            (duplicateRelocation ? 2UL : 1UL) * ElfConstants.RelaEntrySize64);
        WriteDynamicEntry(bytes.AsSpan(), dynamicTableOffset + (2 * ElfConstants.DynamicEntrySize64), ElfConstants.DtRelaEnt,
            ElfConstants.RelaEntrySize64);
        WriteDynamicEntry(bytes.AsSpan(), dynamicTableOffset + (3 * ElfConstants.DynamicEntrySize64), ElfConstants.DtNull, 0);

        WriteSectionHeader(
            bytes.AsSpan(),
            sectionTableOffset + (5 * ElfConstants.SectionHeaderSize64),
            ElfConstants.ShtRela,
            0,
            relativeTableAddress,
            relativeTableOffset,
            (duplicateRelocation ? 2UL : 1UL) * ElfConstants.RelaEntrySize64,
            2,
            gotSectionIndex,
            sizeof(ulong),
            ElfConstants.RelaEntrySize64);

        for (var index = 0; index < (duplicateRelocation ? 2 : 1); index++)
        {
            var relocationOffset = relativeTableOffset + (index * ElfConstants.RelaEntrySize64);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(relocationOffset), gotAddress);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(relocationOffset + 8), ElfConstants.RArm64Relative);
            BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(relocationOffset + 16), checked((long)relativeAddend));
        }

        // One exact read-only PT_LOAD owns both dynamic tables, followed by one
        // writable PT_LOAD for the GOT slot and target storage.
        WriteProgramHeader(
            bytes.AsSpan(),
            FirstProgramHeaderOffset + (5 * ElfConstants.ProgramHeaderSize64),
            ElfConstants.PtLoad,
            ElfConstants.PfR,
            0x800,
            relativeTableAddress,
            dynamicTableAddress - relativeTableAddress + (ulong)(dynamicEntryCount * ElfConstants.DynamicEntrySize64),
            dynamicTableAddress - relativeTableAddress + (ulong)(dynamicEntryCount * ElfConstants.DynamicEntrySize64),
            0x1000);
        var writableLoadHeader = FirstProgramHeaderOffset + (6 * ElfConstants.ProgramHeaderSize64);
        WriteProgramHeader(
            bytes.AsSpan(),
            writableLoadHeader,
            ElfConstants.PtLoad,
            ElfConstants.PfR | ElfConstants.PfW,
            0x1000,
            0x2000,
            bssTarget ? 0x100UL : 0x200UL,
            0x1000,
            0x1000);
        WriteProgramHeader(
            bytes.AsSpan(),
            FirstProgramHeaderOffset + (7 * ElfConstants.ProgramHeaderSize64),
            relroCovered ? ElfConstants.PtGnuRelro : ElfConstants.PtNull,
            relroCovered ? ElfConstants.PfR : 0,
            relroCovered ? 0x1000UL : 0,
            relroCovered ? 0x2000UL : 0,
            relroCovered ? 0x100UL : 0,
            relroCovered ? 0x100UL : 0,
            relroCovered ? 0x1000UL : 0);

        var gotFlags = writableGotSection ? 0x3UL : 0x2UL;
        WriteSectionHeader(
            bytes.AsSpan(),
            sectionTableOffset + (gotSectionIndex * ElfConstants.SectionHeaderSize64),
            ElfConstants.ShtProgbits,
            gotFlags,
            gotAddress,
            gotFileOffset,
            sizeof(ulong),
            0,
            0,
            sizeof(ulong),
            0);
        WriteSectionHeader(
            bytes.AsSpan(),
            sectionTableOffset + (dataSectionIndex * ElfConstants.SectionHeaderSize64),
            bssTarget ? ElfConstants.ShtNobits : ElfConstants.ShtProgbits,
            0x3,
            0x2100,
            dataFileOffset,
            sizeof(ulong),
            0,
            0,
            sizeof(ulong),
            0);

        // The allocated section headers are the exact slot and B+A target owners.
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(gotFileOffset), 0);
        if (!bssTarget)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(dataFileOffset), 0x1122334455667788);
        }
        return bytes;
    }
}
