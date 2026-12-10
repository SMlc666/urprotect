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
/// ownership: it scans every executable section and rejects unbounded indirect
/// transfers or exception metadata that can encode landing-pad destinations.
/// </summary>
internal static class HostContextClosedEntryInventory
{
    private const int MaximumSourceBytes = 16 * 1024 * 1024;
    private const ulong MaximumExecutableBytes = 1024 * 1024;
    private const ulong DtGnuEhFrame = 0x6FFFFEF8;
    private const uint ShtArmExidx = 0x70000001;
    private const ulong ShfAlloc = 0x2;
    private const ulong ShfExecInstr = 0x4;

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
        if (executableSections.Length == 0)
        {
            return null;
        }

        var executableByteCount = 0UL;
        foreach (var row in executableSections)
        {
            if (row.Section.Type != ElfConstants.ShtProgbits
                || (row.Section.Flags & ShfAlloc) == 0
                || row.Section.Size == 0
                || row.Section.Address % sizeof(uint) != 0
                || row.Section.Offset % sizeof(uint) != 0
                || row.Section.Size % sizeof(uint) != 0
                || row.Section.Size > MaximumExecutableBytes - executableByteCount
                || !IsFileBackedByExecutableLoad(file, row.Section))
            {
                return null;
            }

            executableByteCount += row.Section.Size;
        }

        if (!executableSections.Any(row => ContainsRange(
                row.Section.Address,
                row.Section.Size,
                selectedFunction.Value,
                selectedFunction.Size))
            || !AllExecutableSegmentBytesAreAccountedFor(file))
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
                if (instruction.ControlFlow is Aarch64ControlFlowKind.DirectBranch
                        or Aarch64ControlFlowKind.ConditionalBranch
                        or Aarch64ControlFlowKind.DirectCall)
                {
                    if (instruction.DirectTarget is not { } target
                        || HasRelocationAt(file, address)
                        || (!isSelectedInstruction
                            && target > selectedFunction.Value
                            && target - selectedFunction.Value < selectedFunction.Size))
                    {
                        return null;
                    }

                    material.Append("flow=").Append(address.ToString("X", CultureInfo.InvariantCulture)).Append(':')
                        .Append(instruction.Mnemonic).Append(':')
                        .Append(target.ToString("X", CultureInfo.InvariantCulture)).Append('\n');
                }
                else if (!isSelectedInstruction
                    && instruction.ControlFlow == Aarch64ControlFlowKind.IndirectBranch)
                {
                    // The image has no bounded target inventory for external
                    // indirect transfers, so any could enter this function
                    // after a local producer.
                    return null;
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

        foreach (var section in file.SectionHeaders.Where(section =>
                     section.Type != ElfConstants.ShtNobits && section.Size > 0))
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
        file.RelaRelocations.Any(relocation => relocation.Offset == address)
        || file.SectionRelocations.Any(relocation => relocation.Relocation.Offset == address);

    private static bool ContainsRange(ulong outerStart, ulong outerSize, ulong innerStart, ulong innerSize) =>
        innerStart >= outerStart
        && innerStart - outerStart <= outerSize
        && innerSize <= outerSize - (innerStart - outerStart);
}
