using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.StructuralElf;
using UrProtect.Core.UnwindMetadata;

namespace UrProtect.Core.Application.Protection;

/// <summary>
/// Derives a bounded closed-entry inventory for the exact HostContext entry
/// from the source ELF. This is deliberately stricter than ordinary symbol/FDE
/// ownership: it decodes every byte in every executable PT_LOAD and rejects
/// transfers or metadata that could introduce an unbounded entry route.
/// </summary>
internal static class HostContextClosedEntryInventory
{
    private const int MaximumSourceBytes = 16 * 1024 * 1024;
    private const ulong MaximumExecutableBytes = 1024 * 1024;
    private const ulong DtGnuEhFrame = 0x6FFFFEF8;
    private const uint ShtArmExidx = 0x70000001;
    private const ulong ShfAlloc = 0x2;
    private const ulong ShfExecInstr = 0x4;
    private const ushort ShnUndefined = 0;

    public static Aarch64IndirectCallClosedEntryEvidence? TryCreate(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        out Diagnostic? closedEntryFailureDiagnostic)
    {
        closedEntryFailureDiagnostic = null;
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(selectedFunction);
        if (file.Header.Machine != ElfConstants.MachineAarch64
            || file.Bytes.Length == 0
            || file.Bytes.Length > MaximumSourceBytes
            || selectedFunction.Size == 0
            || selectedFunction.Value > ulong.MaxValue - selectedFunction.Size
            || file.FunctionSymbols.Count(candidate => candidate == selectedFunction) != 1
            || !TryReadSectionNames(file, out var sectionNames))
        {
            return null;
        }

        var executableSections = file.SectionHeaders
            .Select((section, index) => (Section: section, Name: sectionNames[index], Index: index))
            .Where(row => (row.Section.Flags & ShfExecInstr) != 0)
            .ToArray();
        if (executableSections.Length == 0
            || !TryGetExecutableLoadSegments(file, out var executableSegments)
            || HasLoaderResolverEntryIntoRange(file, selectedFunction.Value, selectedFunction.Size))
        {
            return null;
        }

        foreach (var row in executableSections)
        {
            if (row.Section.Type != ElfConstants.ShtProgbits
                || (row.Section.Flags & ShfAlloc) == 0
                || row.Section.Size == 0
                || row.Section.Address % sizeof(uint) != 0
                || row.Section.Offset % sizeof(uint) != 0
                || row.Section.Size % sizeof(uint) != 0
                || !IsFileBackedByExecutableLoad(file, row.Section))
            {
                return null;
            }
        }

        if (!executableSections.Any(row => ContainsRange(
                row.Section.Address,
                row.Section.Size,
                selectedFunction.Value,
                selectedFunction.Size)))
        {
            return null;
        }

        if (!TryValidateUnwindEntryInventory(
                file,
                sectionNames,
                selectedFunction,
                out var unwindIdentity,
                out closedEntryFailureDiagnostic))
        {
            return null;
        }

        var sourceSha256 = Convert.ToHexString(SHA256.HashData(file.Bytes.Span));
        var material = new StringBuilder("host-context-closed-entry-inventory-v1\n");
        material.Append("function=")
            .Append(selectedFunction.Value.ToString("X", CultureInfo.InvariantCulture)).Append(':')
            .Append((selectedFunction.Value + selectedFunction.Size).ToString("X", CultureInfo.InvariantCulture)).Append('\n')
            .Append("source=").Append(sourceSha256).Append('\n')
            .Append("unwind=").Append(unwindIdentity).Append('\n');

        var decoder = new AsmStoneAdapter();
        foreach (var segmentRow in executableSegments)
        {
            var segment = segmentRow.Segment;
            material.Append("executable-load=").Append(segmentRow.Index).Append(':')
                .Append(segment.VirtualAddress.ToString("X", CultureInfo.InvariantCulture)).Append(':')
                .Append(segment.Offset.ToString("X", CultureInfo.InvariantCulture)).Append(':')
                .Append(segment.FileSize.ToString("X", CultureInfo.InvariantCulture)).Append('\n');
            var fileOffset = checked((int)segment.Offset);
            var size = checked((int)segment.FileSize);
            for (var relativeOffset = 0; relativeOffset < size; relativeOffset += sizeof(uint))
            {
                var address = checked(segment.VirtualAddress + (ulong)relativeOffset);
                var word = BinaryPrimitives.ReadUInt32LittleEndian(
                    file.Bytes.Span.Slice(fileOffset + relativeOffset, sizeof(uint)));
                var decoded = decoder.Decode(word, address);
                if (!decoded.IsSuccess || decoded.Instruction is null)
                {
                    return null;
                }

                var instruction = decoded.Instruction;
                var isSelectedInstruction = address >= selectedFunction.Value
                    && address - selectedFunction.Value < selectedFunction.Size;
                if (instruction.Mnemonic.Equals("SVC", StringComparison.OrdinalIgnoreCase))
                {
                    // An in-image SVC may perform rt_sigreturn. Its signal frame can
                    // restore a PC/register set that enters the selected extent, so
                    // source-only inventory cannot model this route.
                    return null;
                }

                if (instruction.ControlFlow == Aarch64ControlFlowKind.Return
                    && !IsOrdinaryLinkRegisterReturn(instruction))
                {
                    // A non-link-register RET is an unresolved transfer. A RET X30
                    // is the ordinary return edge: every way its link register can
                    // be set into the selected extent is covered by the direct-call,
                    // indirect-call, and preceding-instruction checks below.
                    return null;
                }

                if (instruction.ControlFlow == Aarch64ControlFlowKind.IndirectBranch
                    && (!isSelectedInstruction
                        || !instruction.Properties.HasFlag(Aarch64InstructionProperties.Call)))
                {
                    // Only selected-function calls are handled by the per-call
                    // provenance proof. Any other computed transfer can enter the
                    // selected extent without a bounded destination set.
                    return null;
                }

                if (!isSelectedInstruction
                    && address <= ulong.MaxValue - sizeof(uint)
                    && address + sizeof(uint) == selectedFunction.Value
                    && CanFallThrough(instruction))
                {
                    return null;
                }

                if (instruction.ControlFlow is Aarch64ControlFlowKind.DirectBranch
                        or Aarch64ControlFlowKind.ConditionalBranch
                        or Aarch64ControlFlowKind.DirectCall)
                {
                    var targetIsInSelectedExtent = instruction.DirectTarget is { } directTarget
                        && directTarget >= selectedFunction.Value
                        && directTarget - selectedFunction.Value < selectedFunction.Size;
                    if (instruction.DirectTarget is not { } target
                        || HasRelocationAt(file, address)
                        || (!isSelectedInstruction
                            && targetIsInSelectedExtent)
                        || (isSelectedInstruction
                            && instruction.ControlFlow == Aarch64ControlFlowKind.DirectCall
                            && targetIsInSelectedExtent))
                    {
                        return null;
                    }

                    material.Append("flow=").Append(address.ToString("X", CultureInfo.InvariantCulture)).Append(':')
                        .Append(instruction.Mnemonic).Append(':')
                        .Append(target.ToString("X", CultureInfo.InvariantCulture)).Append('\n');
                }
            }
        }

        return new Aarch64IndirectCallClosedEntryEvidence(
            selectedFunction.Value,
            checked(selectedFunction.Value + selectedFunction.Size),
            sourceSha256,
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material.ToString())))
                .ToLowerInvariant());
    }

    private static bool TryValidateUnwindEntryInventory(
        ElfFile file,
        IReadOnlyList<string> sectionNames,
        ElfFunctionSymbol selectedFunction,
        out string identity,
        out Diagnostic? malformedMetadataDiagnostic)
    {
        identity = string.Empty;
        malformedMetadataDiagnostic = null;
        if (sectionNames.Any(name => name is ".gcc_except_table" or ".ARM.exidx" or ".ARM.extab")
            || file.SectionHeaders.Any(section => section.Type == ShtArmExidx))
        {
            return false;
        }

        var ehFrames = sectionNames.Select((name, index) => (name, index))
            .Where(row => row.name == ".eh_frame")
            .ToArray();
        var ehFrameHeaders = sectionNames.Select((name, index) => (name, index))
            .Where(row => row.name == ".eh_frame_hdr")
            .ToArray();
        var advertisedEhFrame = file.ProgramHeaders.Any(header => header.Type == ElfConstants.PtGnuEhFrame)
            || file.DynamicEntries.Any(entry => entry.Tag == DtGnuEhFrame);
        if (ehFrames.Length == 0)
        {
            if (ehFrameHeaders.Length != 0 || advertisedEhFrame)
            {
                return false;
            }

            identity = "absent";
            return true;
        }

        if (ehFrames.Length != 1 || ehFrameHeaders.Length > 1
            || (advertisedEhFrame && ehFrameHeaders.Length != 1))
        {
            return false;
        }

        var parsed = UnwindMetadataParser.Parse(file);
        if (!parsed.IsSuccess || parsed.Model is not { } model
            || model.Cies.Count == 0
            || model.Cies.Any(cie => cie.Augmentation is not ("" or "zR")))
        {
            var parserFailure = parsed.Diagnostics.FirstOrDefault(diagnostic =>
                diagnostic.IsError && diagnostic.Code == DiagnosticCode.UnwindMetadataMalformed);
            if (parserFailure.Code == DiagnosticCode.UnwindMetadataMalformed)
            {
                malformedMetadataDiagnostic = parserFailure;
            }

            return false;
        }

        var coveringFdes = model.Fdes.Where(fde => fde.AddressRange > 0
            && fde.InitialLocation <= ulong.MaxValue - fde.AddressRange
            && fde.InitialLocation < selectedFunction.Value + selectedFunction.Size
            && selectedFunction.Value < fde.InitialLocation + fde.AddressRange)
            .ToArray();
        if (coveringFdes.Length != 1
            || coveringFdes[0].InitialLocation != selectedFunction.Value
            || coveringFdes[0].AddressRange != selectedFunction.Size
            || model.Fdes.Any(fde => fde.AugmentationData.Length != 0))
        {
            return false;
        }

        var material = new StringBuilder("eh-frame-no-landing-pad-targets-v1\n");
        foreach (var cie in model.Cies.OrderBy(cie => cie.EntryOffset.Value))
        {
            material.Append("cie=").Append(cie.EntryOffset.Value.ToString("X", CultureInfo.InvariantCulture))
                .Append(':').Append(cie.Augmentation).Append('\n');
        }

        foreach (var fde in model.Fdes.OrderBy(fde => fde.InitialLocation))
        {
            material.Append("fde=").Append(fde.InitialLocation.ToString("X", CultureInfo.InvariantCulture)).Append(':')
                .Append(fde.AddressRange.ToString("X", CultureInfo.InvariantCulture)).Append(':')
                .Append(fde.CieEntryOffset.Value.ToString("X", CultureInfo.InvariantCulture)).Append('\n');
        }

        identity = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material.ToString())))
            .ToLowerInvariant();
        return true;
    }

    private static bool TryReadSectionNames(ElfFile file, out string[] names)
    {
        names = Array.Empty<string>();
        if (file.Header.SectionNameIndex >= file.SectionHeaders.Count)
        {
            return false;
        }

        var nameTable = file.SectionHeaders[file.Header.SectionNameIndex];
        if (nameTable.Type != ElfConstants.ShtStrTab
            || nameTable.Offset > (ulong)file.Bytes.Length
            || nameTable.Size > (ulong)file.Bytes.Length - nameTable.Offset)
        {
            return false;
        }

        var nameBytes = file.Bytes.Slice(checked((int)nameTable.Offset), checked((int)nameTable.Size));
        names = new string[file.SectionHeaders.Count];
        for (var index = 0; index < names.Length; index++)
        {
            if (!ElfParserUtilities.TryReadString(nameBytes, file.SectionHeaders[index].Name, out names[index]))
            {
                names = Array.Empty<string>();
                return false;
            }
        }

        return true;
    }

    private static bool IsFileBackedByExecutableLoad(ElfFile file, SectionHeader section) =>
        file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(section.Address), section.Size, out var mappedOffset)
        && mappedOffset.Value == section.Offset
        && file.ProgramHeaders.Any(header => header.Type == ElfConstants.PtLoad
            && (header.Flags & ElfConstants.PfX) != 0
            && ContainsRange(header.VirtualAddress, header.FileSize, section.Address, section.Size)
            && ContainsRange(header.Offset, header.FileSize, section.Offset, section.Size)
            && section.Address - header.VirtualAddress == section.Offset - header.Offset);

    private static bool TryGetExecutableLoadSegments(
        ElfFile file,
        out (ProgramHeader Segment, int Index)[] executableSegments)
    {
        executableSegments = Array.Empty<(ProgramHeader Segment, int Index)>();
        var candidates = file.ProgramHeaders
            .Select((segment, index) => (Segment: segment, Index: index))
            .Where(row => row.Segment.Type == ElfConstants.PtLoad
                && (row.Segment.Flags & ElfConstants.PfX) != 0)
            .OrderBy(row => row.Segment.VirtualAddress)
            .ToArray();
        if (candidates.Length == 0)
        {
            return false;
        }

        var totalBytes = 0UL;
        for (var index = 0; index < candidates.Length; index++)
        {
            var segment = candidates[index].Segment;
            if (segment.FileSize == 0
                || segment.MemorySize != segment.FileSize
                || segment.VirtualAddress % sizeof(uint) != 0
                || segment.Offset % sizeof(uint) != 0
                || segment.FileSize % sizeof(uint) != 0
                || segment.FileSize > MaximumExecutableBytes - totalBytes
                || segment.Offset > (ulong)file.Bytes.Length
                || segment.FileSize > (ulong)file.Bytes.Length - segment.Offset
                || segment.VirtualAddress > ulong.MaxValue - segment.FileSize
                || (index > 0
                    && candidates[index - 1].Segment.VirtualAddress
                        + candidates[index - 1].Segment.MemorySize > segment.VirtualAddress))
            {
                return false;
            }

            totalBytes += segment.FileSize;
        }

        executableSegments = candidates;
        return true;
    }

    private static bool HasLoaderResolverEntryIntoRange(ElfFile file, ulong rangeStart, ulong rangeSize)
    {
        if (file.RelaRelocations.Any(relocation => relocation.Type == ElfConstants.RArm64IRelative
                && relocation.Addend >= 0
                && ContainsPoint(rangeStart, rangeSize, checked((ulong)relocation.Addend)))
            || file.SectionRelocations.Any(row => row.Relocation.Type == ElfConstants.RArm64IRelative
                && row.Relocation.Addend >= 0
                && ContainsPoint(rangeStart, rangeSize, checked((ulong)row.Relocation.Addend)))
            || file.DynamicSymbols.Any(symbol => (symbol.Info & 0x0F) == ElfConstants.SttGnuIfunc
                && symbol.SectionIndex != ShnUndefined
                && ContainsPoint(rangeStart, rangeSize, symbol.Value)))
        {
            return true;
        }

        foreach (var table in file.SectionHeaders.Where(section => section.Type == ElfConstants.ShtSymTab))
        {
            if (table.EntrySize != ElfConstants.SymbolEntrySize64
                || table.Size % table.EntrySize != 0
                || table.Offset > (ulong)file.Bytes.Length
                || table.Size > (ulong)file.Bytes.Length - table.Offset)
            {
                // An unreadable static symbol table cannot establish that no
                // image-local GNU IFUNC resolver entry targets this extent.
                return true;
            }

            var bytes = file.Bytes.Span;
            var start = checked((int)table.Offset);
            var count = checked((int)(table.Size / table.EntrySize));
            for (var index = 0; index < count; index++)
            {
                var offset = checked(start + (index * (int)table.EntrySize));
                var symbolType = (byte)(bytes[offset + 4] & 0x0F);
                if (symbolType != ElfConstants.SttGnuIfunc)
                {
                    continue;
                }

                var sectionIndex = BinaryPrimitives.ReadUInt16LittleEndian(bytes.Slice(offset + 6, sizeof(ushort)));
                var value = BinaryPrimitives.ReadUInt64LittleEndian(bytes.Slice(offset + 8, sizeof(ulong)));
                if (sectionIndex != ShnUndefined && ContainsPoint(rangeStart, rangeSize, value))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool IsOrdinaryLinkRegisterReturn(Aarch64Instruction instruction)
    {
        if (!instruction.Mnemonic.Equals("RET", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var registers = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register && operand.Register is not null)
            .Select(operand => operand.Register!.Value)
            .ToArray();
        return registers.Length == 0
            || (registers.Length == 1
                && registers[0].Class == Aarch64RegisterClass.General
                && registers[0].Index == 30
                && registers[0].Width == 64);
    }

    private static bool CanFallThrough(Aarch64Instruction instruction) =>
        instruction.ControlFlow is Aarch64ControlFlowKind.None
            or Aarch64ControlFlowKind.ConditionalBranch
            or Aarch64ControlFlowKind.DirectCall
        || (instruction.ControlFlow == Aarch64ControlFlowKind.IndirectBranch
            && instruction.Properties.HasFlag(Aarch64InstructionProperties.Call));

    private static bool ContainsPoint(ulong rangeStart, ulong rangeSize, ulong point) =>
        rangeSize > 0
        && point >= rangeStart
        && point - rangeStart < rangeSize;

    private static bool HasRelocationAt(ElfFile file, ulong address) =>
        file.RelaRelocations.Any(relocation => relocation.Offset == address)
        || file.SectionRelocations.Any(relocation => relocation.Relocation.Offset == address);

    private static bool ContainsRange(ulong outerStart, ulong outerSize, ulong innerStart, ulong innerSize) =>
        innerStart >= outerStart
        && innerStart - outerStart <= outerSize
        && innerSize <= outerSize - (innerStart - outerStart);
}
