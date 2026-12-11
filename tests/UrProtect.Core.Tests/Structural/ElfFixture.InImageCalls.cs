using System.Buffers.Binary;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Tests.Structural;

internal static partial class ElfFixture
{
    private static readonly uint[] DefaultRelativeFunctionPointerCallSuffix =
        [0xD63F0040, 0xD65F03C0];

    public static byte[] RelativeGotFunctionPointerCallPie(ulong relativeAddend = 0x1280)
        => RelativeGotFunctionPointerCallPieWithSuffix(
            DefaultRelativeFunctionPointerCallSuffix,
            relativeAddend);

    public static byte[] RelativeGotFunctionPointerCallPieWithSuffix(
        IReadOnlyList<uint> suffix,
        ulong relativeAddend = 0x1280,
        byte targetRegister = 2)
    {
        ArgumentNullException.ThrowIfNull(suffix);
        var bytes = RelativeGotAddressReferencePie(relativeAddend);
        const int codeFileOffset = 0x200;
        var selectedFunctionSize = checked((2 + suffix.Count) * sizeof(uint));
        const ulong callbackAddress = 0x1280;
        const int callbackFileOffset = checked(codeFileOffset + (int)(callbackAddress - 0x1200));
        const ulong executableExtentSize = callbackAddress + sizeof(uint) - 0x1200;
        const int sectionHeadersOffset = 0x300;
        const int symbolTableOffset = 0x500;

        var adrp = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.AdrPrelPgHi21,
            Address: 0x1200,
            TargetOrImmediate: 0x2000,
            DestinationRegister: 10));
        if (!adrp.IsSuccess)
        {
            throw new InvalidOperationException(adrp.Diagnostic);
        }

        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(codeFileOffset), adrp.Encoding);
        BinaryPrimitives.WriteUInt32LittleEndian(
            bytes.AsSpan(codeFileOffset + sizeof(uint)),
            checked((uint)(0xF9400140 | targetRegister))); // LDR Xt, [X10]
        for (var index = 0; index < suffix.Count; index++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                bytes.AsSpan(codeFileOffset + ((index + 2) * sizeof(uint))),
                suffix[index]);
        }

        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(callbackFileOffset), 0xD65F03C0); // callback RET
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(symbolTableOffset + (3 * ElfConstants.SymbolEntrySize64) + 8),
            callbackAddress);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(symbolTableOffset + (3 * ElfConstants.SymbolEntrySize64) + 16),
            sizeof(uint));
        bytes[symbolTableOffset + (3 * ElfConstants.SymbolEntrySize64) + 4] = (byte)((1 << 4) | 2);
        BinaryPrimitives.WriteUInt16LittleEndian(
            bytes.AsSpan(symbolTableOffset + (3 * ElfConstants.SymbolEntrySize64) + 6),
            4);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(sectionHeadersOffset + (2 * ElfConstants.SectionHeaderSize64) + 32),
            4 * ElfConstants.SymbolEntrySize64);

        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(symbolTableOffset + (2 * ElfConstants.SymbolEntrySize64) + 16),
            checked((ulong)selectedFunctionSize));
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(sectionHeadersOffset + (4 * ElfConstants.SectionHeaderSize64) + 32),
            executableExtentSize);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(ElfFixture.SecondProgramHeaderOffset + ElfProgramHeaderOffsets.FileSize),
            executableExtentSize);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(ElfFixture.SecondProgramHeaderOffset + ElfProgramHeaderOffsets.MemorySize),
            executableExtentSize);
        return bytes;
    }
}
