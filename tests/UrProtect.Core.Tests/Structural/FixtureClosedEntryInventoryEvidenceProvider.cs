using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.StructuralElf;
using UrProtect.Core.UnwindMetadata;

namespace UrProtect.Core.Tests.Structural;

/// <summary>
/// Builds test-only closed-entry evidence for the small ELF fixtures whose full
/// executable section inventory is scanned below. Production never consumes
/// this provider; it exists so workflow tests can exercise owner revalidation
/// without bypassing the same entry proof required from production evidence.
/// </summary>
internal sealed class FixtureClosedEntryInventoryEvidenceProvider : IAarch64IndirectCallFunctionOwnerEvidenceProvider
{
    private const int MaximumFixtureCodeBytes = 1_000_000;
    private const ulong DtGnuEhFrame = 0x6FFFFEF8;
    private const uint ShtArmExidx = 0x70000001;
    private const ulong ShfAlloc = 0x2;
    private const ulong ShfExecInstr = 0x4;
    private const uint Aarch64IndirectBranchRelocationFirst = 280;
    private const uint Aarch64IndirectBranchRelocationLast = 283;
    private readonly ElfFile source;
    private readonly IndirectCallFunctionOwnerEvidenceProvider ownerEvidence;
    private readonly AsmStoneAdapter decoder = new();

    public string? LastFailure { get; private set; }

    private FixtureClosedEntryInventoryEvidenceProvider(ElfFile source)
    {
        this.source = source;
        ownerEvidence = new IndirectCallFunctionOwnerEvidenceProvider(
            new UnwindFdeOwnerEvidenceProvider(source));
    }

    public static Func<ElfFile, IAarch64IndirectCallFunctionOwnerEvidenceProvider> CreateFactory() =>
        file => new FixtureClosedEntryInventoryEvidenceProvider(file);

    public static Aarch64FunctionAnalyzer CreateAnalyzer(ElfFile file)
    {
        var unwindProvider = new UnwindFdeOwnerEvidenceProvider(file);
        return new Aarch64FunctionAnalyzer(
            new AsmStoneAdapter(),
            unwindProvider,
            new FixtureClosedEntryInventoryEvidenceProvider(file));
    }

    public static byte[] CreateStaticFunctionPointerClosedEntryVariant(byte[] fixtureBytes)
    {
        ArgumentNullException.ThrowIfNull(fixtureBytes);
        var parsed = ElfParser.Parse(fixtureBytes);
        if (!parsed.IsSuccess || parsed.File is null)
        {
            throw new InvalidOperationException("The static function-pointer fixture did not parse.");
        }

        var file = parsed.File;
        var selected = file.FunctionSymbols.Single(symbol =>
            symbol.IsDynamic && symbol.Name == "urp_entry");
        if (!file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(checked(selected.Value + sizeof(uint))),
                sizeof(uint),
                out var framePointerSetupOffset))
        {
            throw new InvalidOperationException("The selected callback fixture frame-pointer setup is not file-backed.");
        }

        const uint moveStackPointerToFramePointer = 0x910003FDu; // ADD X29, SP, #0.
        var framePointerSetup = BinaryPrimitives.ReadUInt32LittleEndian(
            fixtureBytes.AsSpan(checked((int)framePointerSetupOffset.Value), sizeof(uint)));
        if (framePointerSetup != moveStackPointerToFramePointer)
        {
            throw new InvalidOperationException(
                "The selected callback fixture no longer has the reviewed ADD X29, SP, #0 setup at entry + 4.");
        }

        var observer = file.FunctionSymbols.Single(symbol =>
            symbol.IsDynamic && symbol.Name == "urp_observer");
        if (!file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(observer.Value),
                observer.Size,
                out var observerOffset))
        {
            throw new InvalidOperationException("The static function-pointer observer is not file-backed.");
        }

        var bytes = fixtureBytes.ToArray();
        // This synthetic positive variant proves the call using its exact
        // static-owner evidence. Keeping SP in X29 across the opaque callback
        // also exposes the saved-X30 frame slot to that callee, so remove that
        // unrelated frame-pointer alias from the fixture rather than asking
        // the inventory to assume the slot is immutable.
        BinaryPrimitives.WriteUInt32LittleEndian(
            bytes.AsSpan(checked((int)framePointerSetupOffset.Value), sizeof(uint)),
            0xD503201Fu);

        var decoder = new AsmStoneAdapter();
        var indirectCalls = new List<ulong>();
        for (ulong relative = 0; relative + sizeof(uint) <= observer.Size; relative += sizeof(uint))
        {
            var address = checked(observer.Value + relative);
            var offset = checked((int)(observerOffset.Value + relative));
            var word = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(offset, sizeof(uint)));
            var decoded = decoder.Decode(word, address);
            if (!decoded.IsSuccess || decoded.Instruction is null)
            {
                throw new InvalidOperationException($"The observer instruction at 0x{address:X} did not decode.");
            }

            if (decoded.Instruction.Mnemonic.Equals("BLR", StringComparison.OrdinalIgnoreCase))
            {
                indirectCalls.Add(relative);
            }
        }

        if (indirectCalls.Count != 1)
        {
            throw new InvalidOperationException("The fixture's unselected observer must have exactly one indirect callback call.");
        }

        BinaryPrimitives.WriteUInt32LittleEndian(
            bytes.AsSpan(checked((int)(observerOffset.Value + indirectCalls[0])), sizeof(uint)),
            0xD503201Fu);

        // The checked-in synthetic ELF packs .gnu.hash and .text into one
        // executable load. The production inventory correctly probes allocated
        // non-code bytes in PF_X loads, so its positive variant separates the
        // read-only metadata prefix from the code range at the program-header
        // level while preserving every section, relocation offset, GNU_STACK,
        // and GNU_RELRO program header.
        var textSections = file.SectionHeaders
            .Select((section, index) => (Section: section, Index: index))
            .Where(row => TryReadSectionName(file, row.Section, out var name)
                && string.Equals(name, ".text", StringComparison.Ordinal))
            .ToArray();
        var executableLoads = file.ProgramHeaders
            .Select((header, index) => (Header: header, Index: index))
            .Where(row => row.Header.Type == ElfConstants.PtLoad
                && (row.Header.Flags & ElfConstants.PfX) != 0)
            .ToArray();
        var stackHeaders = file.ProgramHeaders
            .Select((header, index) => (Header: header, Index: index))
            .Where(row => row.Header.Type == ElfConstants.PtGnuStack)
            .ToArray();
        if (textSections.Length != 1
            || executableLoads.Length != 1
            || stackHeaders.Length != 1)
        {
            throw new InvalidOperationException("The static callback fixture no longer has its reviewed text/load layout.");
        }

        var text = textSections[0].Section;
        var executableLoad = executableLoads[0];
        if (!ContainsRange(
                executableLoad.Header.VirtualAddress,
                executableLoad.Header.FileSize,
                text.Address,
                text.Size)
            || !ContainsRange(
                executableLoad.Header.Offset,
                executableLoad.Header.FileSize,
                text.Offset,
                text.Size)
            || text.Address - executableLoad.Header.VirtualAddress
                != text.Offset - executableLoad.Header.Offset)
        {
            throw new InvalidOperationException("The static callback text is not consistently mapped by its executable load.");
        }

        var programHeaderTableSize = checked((int)(file.Header.ProgramHeaderCount
            * file.Header.ProgramHeaderEntrySize));
        var programHeaderOffset = checked(((ulong)bytes.Length + sizeof(ulong) - 1)
            & ~(ulong)(sizeof(ulong) - 1));
        var expandedProgramHeaderCount = checked((ushort)(file.Header.ProgramHeaderCount + 1));
        var expandedProgramHeaderEnd = checked(programHeaderOffset
            + ((ulong)expandedProgramHeaderCount * file.Header.ProgramHeaderEntrySize));
        Array.Resize(ref bytes, checked((int)expandedProgramHeaderEnd));
        fixtureBytes.AsSpan(checked((int)file.Header.ProgramHeaderOffset), programHeaderTableSize)
            .CopyTo(bytes.AsSpan(checked((int)programHeaderOffset), programHeaderTableSize));
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(ElfHeaderOffsets.ProgramHeaderOffset),
            programHeaderOffset);
        BinaryPrimitives.WriteUInt16LittleEndian(
            bytes.AsSpan(ElfHeaderOffsets.ProgramHeaderCount),
            expandedProgramHeaderCount);

        WriteProgramHeader(
            bytes,
            programHeaderOffset,
            file,
            executableLoad.Index,
            ElfConstants.PtLoad,
            executableLoad.Header.Flags & ~ElfConstants.PfX,
            executableLoad.Header.Offset,
            executableLoad.Header.VirtualAddress,
            text.Offset - executableLoad.Header.Offset,
            text.Address - executableLoad.Header.VirtualAddress,
            executableLoad.Header.Alignment);
        WriteProgramHeader(
            bytes,
            programHeaderOffset,
            file,
            file.Header.ProgramHeaderCount,
            ElfConstants.PtLoad,
            ElfConstants.PfR | ElfConstants.PfX,
            text.Offset,
            text.Address,
            text.Size,
            text.Size,
            sizeof(uint));
        return bytes;
    }

    private static void WriteProgramHeader(
        byte[] bytes,
        ulong programHeaderOffset,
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
        var start = checked((int)(programHeaderOffset
            + ((ulong)index * file.Header.ProgramHeaderEntrySize)));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(start), type);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(start + 4), flags);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(start + 8), offset);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(start + 16), address);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(start + 24), address);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(start + 32), fileSize);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(start + 40), memorySize);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(start + 48), alignment);
    }

    public bool TryResolveFunctionOwner(
        ElfFile file,
        ulong targetAddress,
        out Aarch64IndirectCallFunctionOwnerEvidence? evidence) =>
        ownerEvidence.TryResolveFunctionOwner(file, targetAddress, out evidence);

    public bool TryResolveRelativeFunctionPointerOwner(
        ElfFile file,
        ulong slotAddress,
        RelaRelocation relocation,
        out Aarch64RelativeFunctionPointerOwnerEvidence? evidence) =>
        ownerEvidence.TryResolveRelativeFunctionPointerOwner(file, slotAddress, relocation, out evidence);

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
            || file.FunctionSymbols.Count(candidate => candidate == selectedFunction) != 1)
        {
            LastFailure = "The selected function row or exact range is not unique in this fixture source.";
            return false;
        }

        if (!TryBuildInventory(file, functionStart, functionEnd, out var inventoryIdentity, out var inventoryFailure))
        {
            LastFailure = inventoryFailure;
            return false;
        }

        evidence = new Aarch64IndirectCallClosedEntryEvidence(
            functionStart,
            functionEnd,
            Convert.ToHexString(SHA256.HashData(file.Bytes.Span)),
            inventoryIdentity);
        return true;
    }

    private bool TryBuildInventory(
        ElfFile file,
        ulong functionStart,
        ulong functionEnd,
        out string inventoryIdentity,
        out string failure)
    {
        inventoryIdentity = string.Empty;
        failure = string.Empty;
        if (functionEnd <= functionStart
            || file.Bytes.Length > MaximumFixtureCodeBytes
            || file.ProgramHeaders.Any(header => header.Type == ElfConstants.PtGnuEhFrame)
            || file.DynamicEntries.Any(entry => entry.Tag == DtGnuEhFrame))
        {
            failure = "The fixture range is invalid, oversized, or advertises unwind lookup metadata.";
            return false;
        }

        var sectionNames = new string[file.SectionHeaders.Count];
        for (var index = 0; index < file.SectionHeaders.Count; index++)
        {
            if (!TryReadSectionName(file, file.SectionHeaders[index], out sectionNames[index])
                || sectionNames[index] is ".eh_frame" or ".eh_frame_hdr" or ".gcc_except_table" or ".ARM.exidx" or ".ARM.extab"
                || file.SectionHeaders[index].Type == ShtArmExidx)
            {
                failure = "The fixture has missing section-name data or exception/unwind metadata.";
                return false;
            }
        }

        var executableSections = file.SectionHeaders
            .Select((section, index) => (Section: section, Name: sectionNames[index], Index: index))
            .Where(row => (row.Section.Flags & ShfExecInstr) != 0)
            .ToArray();
        if (executableSections.Length == 0
            || executableSections.Any(row => (row.Section.Flags & ShfAlloc) == 0
                || row.Section.Type != ElfConstants.ShtProgbits
                || row.Section.Size == 0
                || row.Section.Size % sizeof(uint) != 0
                || row.Section.Address % sizeof(uint) != 0
                || row.Section.Offset % sizeof(uint) != 0
                || row.Section.Size > MaximumFixtureCodeBytes
                || !IsFileBackedByExecutableLoad(file, row.Section)))
        {
            failure = "The fixture executable sections are not a bounded, aligned, file-backed code inventory.";
            return false;
        }

        if (!executableSections.Any(row => ContainsRange(
                row.Section.Address,
                row.Section.Size,
                functionStart,
                functionEnd - functionStart)))
        {
            failure = "The selected function extent is outside the declared executable-section inventory.";
            return false;
        }

        if (!AllExecutableSegmentBytesAreAccountedFor(file))
        {
            failure = "Bytes in an executable load range are not accounted for by ELF structure/sections or zero padding.";
            return false;
        }

        var material = new StringBuilder("test-fixture-executable-inventory-v1\n");
        material.Append("function=").Append(functionStart.ToString("X", CultureInfo.InvariantCulture)).Append(':')
            .Append(functionEnd.ToString("X", CultureInfo.InvariantCulture)).Append('\n');
        var sourceDigest = Convert.ToHexString(SHA256.HashData(file.Bytes.Span)).ToLowerInvariant();
        material.Append("source=").Append(sourceDigest).Append('\n');
        var hasAnyExternalDirectEntry = false;

        foreach (var row in executableSections.OrderBy(row => row.Section.Address))
        {
            var section = row.Section;
            material.Append("code=").Append(row.Index).Append(':').Append(row.Name).Append(':')
                .Append(section.Address.ToString("X", CultureInfo.InvariantCulture)).Append(':')
                .Append(section.Offset.ToString("X", CultureInfo.InvariantCulture)).Append(':')
                .Append(section.Size.ToString("X", CultureInfo.InvariantCulture)).Append('\n');
            var fileOffset = checked((int)section.Offset);
            var size = checked((int)section.Size);
            for (var relativeOffset = 0; relativeOffset < size; relativeOffset += sizeof(uint))
            {
                var address = checked(section.Address + (ulong)relativeOffset);
                var word = BinaryPrimitives.ReadUInt32LittleEndian(file.Bytes.Span.Slice(fileOffset + relativeOffset, sizeof(uint)));
                var decoded = decoder.Decode(word, address);
                if (!decoded.IsSuccess || decoded.Instruction is null)
                {
                    failure = $"Executable fixture bytes at 0x{address:X} do not decode as AArch64 instructions.";
                    return false;
                }

                var instruction = decoded.Instruction;
                var isSelectedInstruction = address >= functionStart && address < functionEnd;
                if (instruction.ControlFlow is Aarch64ControlFlowKind.DirectBranch
                    or Aarch64ControlFlowKind.ConditionalBranch
                    or Aarch64ControlFlowKind.DirectCall)
                {
                    if (instruction.DirectTarget is not { } target
                        || HasRelocationAt(file, address)
                        || (!isSelectedInstruction
                            && target > functionStart
                            && target < functionEnd))
                    {
                        failure = $"Control-flow instruction at 0x{address:X} has unresolved relocation/target evidence or enters the selected extent interior.";
                        return false;
                    }

                    material.Append("flow=").Append(address.ToString("X", CultureInfo.InvariantCulture)).Append(':')
                        .Append(instruction.Mnemonic).Append(':')
                        .Append(target.ToString("X", CultureInfo.InvariantCulture)).Append('\n');
                    if (!isSelectedInstruction && target == functionStart)
                    {
                        hasAnyExternalDirectEntry = true;
                    }
                }
                else if (!isSelectedInstruction
                    && instruction.ControlFlow == Aarch64ControlFlowKind.IndirectBranch)
                {
                    // An external indirect transfer has no bounded destination set
                    // in these fixture inventories, so it could enter the selected
                    // function after its local producer.
                    failure = $"External indirect control flow at 0x{address:X} has no bounded destination set.";
                    return false;
                }
            }
        }

        material.Append("external-entry-at-function-start=").Append(hasAnyExternalDirectEntry ? '1' : '0');
        inventoryIdentity = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material.ToString())))
            .ToLowerInvariant();
        return true;
    }

    private static bool TryReadSectionName(ElfFile file, SectionHeader section, out string name)
    {
        name = string.Empty;
        if (file.Header.SectionNameIndex >= file.SectionHeaders.Count)
        {
            return false;
        }

        var names = file.SectionHeaders[file.Header.SectionNameIndex];
        if (names.Type != ElfConstants.ShtStrTab
            || names.Offset > (ulong)file.Bytes.Length
            || names.Size > (ulong)file.Bytes.Length - names.Offset)
        {
            return false;
        }

        return ElfParserUtilities.TryReadString(
            file.Bytes.Slice(checked((int)names.Offset), checked((int)names.Size)),
            section.Name,
            out name);
    }

    private static bool IsFileBackedByExecutableLoad(ElfFile file, SectionHeader section)
    {
        if (!file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(section.Address),
                section.Size,
                out var mappedOffset)
            || mappedOffset.Value != section.Offset)
        {
            return false;
        }

        return file.ProgramHeaders.Any(header => header.Type == ElfConstants.PtLoad
            && (header.Flags & ElfConstants.PfX) != 0
            && ContainsRange(header.VirtualAddress, header.FileSize, section.Address, section.Size)
            && ContainsRange(header.Offset, header.FileSize, section.Offset, section.Size)
            && section.Address - header.VirtualAddress == section.Offset - header.Offset);
    }

    private static bool AllExecutableSegmentBytesAreAccountedFor(ElfFile file)
    {
        var covered = new bool[file.Bytes.Length];
        if (!TryMarkRange(covered, 0, file.Header.HeaderSize)
            || !TryMarkRange(
                covered,
                file.Header.ProgramHeaderOffset,
                checked((ulong)file.Header.ProgramHeaderCount * file.Header.ProgramHeaderEntrySize))
            || !TryMarkRange(
                covered,
                file.Header.SectionHeaderOffset,
                checked((ulong)file.Header.SectionHeaderCount * file.Header.SectionHeaderEntrySize)))
        {
            return false;
        }

        foreach (var section in file.SectionHeaders.Where(section => section.Type != ElfConstants.ShtNobits && section.Size > 0))
        {
            if (!TryMarkRange(covered, section.Offset, section.Size))
            {
                return false;
            }
        }

        foreach (var segment in file.ProgramHeaders.Where(header => header.Type == ElfConstants.PtLoad
                     && (header.Flags & ElfConstants.PfX) != 0
                     && header.FileSize > 0))
        {
            if (segment.Offset > (ulong)file.Bytes.Length
                || segment.FileSize > (ulong)file.Bytes.Length - segment.Offset)
            {
                return false;
            }

            var start = checked((int)segment.Offset);
            var end = checked((int)(segment.Offset + segment.FileSize));
            for (var offset = start; offset < end; offset++)
            {
                if (!covered[offset] && file.Bytes.Span[offset] != 0)
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static bool TryMarkRange(bool[] covered, ulong offset, ulong size)
    {
        if (offset > (ulong)covered.Length || size > (ulong)covered.Length - offset)
        {
            return false;
        }

        Array.Fill(covered, true, checked((int)offset), checked((int)size));
        return true;
    }

    private static bool HasRelocationAt(ElfFile file, ulong address) =>
        file.RelaRelocations.Any(relocation => relocation.Offset == address
            && relocation.Type >= Aarch64IndirectBranchRelocationFirst
            && relocation.Type <= Aarch64IndirectBranchRelocationLast)
        || file.SectionRelocations.Any(relocation => relocation.Relocation.Offset == address
            && relocation.Relocation.Type >= Aarch64IndirectBranchRelocationFirst
            && relocation.Relocation.Type <= Aarch64IndirectBranchRelocationLast);

    private static bool ContainsRange(ulong outerStart, ulong outerSize, ulong innerStart, ulong innerSize) =>
        innerStart >= outerStart
        && innerStart - outerStart <= outerSize
        && innerSize <= outerSize - (innerStart - outerStart);
}
