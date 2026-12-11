using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.StructuralElf;
using UrProtect.Core.UnwindMetadata;

namespace UrProtect.Core.Application.Protection;

internal sealed class LifecycleArrayWorkBudget
{
    private const ulong MaximumAggregateBytes = 1024 * 1024;
    private const ulong MaximumAggregateSlots = MaximumAggregateBytes / sizeof(ulong);
    private readonly HashSet<(ulong Address, ulong Size)> scannedRanges = new();
    private ulong scannedBytes;
    private ulong scannedSlots;

    public bool TryReserve(ulong address, ulong size, out bool alreadyScanned)
    {
        alreadyScanned = false;
        if (size == 0)
        {
            return true;
        }

        if (size > MaximumAggregateBytes || size % sizeof(ulong) != 0)
        {
            return false;
        }

        var range = (address, size);
        if (!scannedRanges.Add(range))
        {
            alreadyScanned = true;
            return true;
        }

        var slots = size / sizeof(ulong);
        if (size > MaximumAggregateBytes - scannedBytes
            || slots > MaximumAggregateSlots - scannedSlots)
        {
            scannedRanges.Remove(range);
            return false;
        }

        scannedBytes += size;
        scannedSlots += slots;
        return true;
    }
}

/// <summary>
/// Derives a bounded closed-entry inventory for the exact HostContext entry
/// from the source ELF. This is deliberately stricter than ordinary symbol/FDE
/// ownership: it decodes every byte in every executable PT_LOAD and rejects
/// transfers or metadata that could introduce an unbounded entry route.
/// </summary>
internal static class HostContextClosedEntryInventory
{
    internal const int MaximumSourceBytes = 16 * 1024 * 1024;
    internal const ulong MaximumExecutableBytes = 1024 * 1024;
    private const ulong DtGnuEhFrame = 0x6FFFFEF8;
    private const uint ShtArmExidx = 0x70000001;
    private const ulong ShfAlloc = 0x2;
    private const ulong ShfExecInstr = 0x4;
    private const ushort ShnUndefined = 0;
    private const int MaximumRelrRelocationSlots = 1_048_576;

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
            || ContainsPoint(selectedFunction.Value, selectedFunction.Size, file.Header.Entry)
            || HasInteriorSymbolEntry(file, selectedFunction)
            || HasUnmodeledLoaderResolver(file)
            || HasLoaderLifecycleEntryIntoRange(
                file,
                sectionNames,
                selectedFunction.Value,
                selectedFunction.Size))
        {
            return null;
        }

        if (!TryGetRelrRelocationSlots(file, out var relrRelocationSlots)
            || HasRelocatedDataPointerIntoRange(
                file,
                selectedFunction.Value,
                selectedFunction.Size,
                relrRelocationSlots)
            || HasRawDataPointerIntoInterior(file, selectedFunction.Value, selectedFunction.Size)
            || HasUnmodeledLoaderMutationOrInterposition(file, relrRelocationSlots))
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
        var decodedInstructions = new List<(ulong Address, Aarch64Instruction Instruction)>();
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
                decodedInstructions.Add((address, instruction));
                var isSelectedInstruction = address >= selectedFunction.Value
                    && address - selectedFunction.Value < selectedFunction.Size;
                if (IsUnmodeledExceptionControlTransfer(instruction.Mnemonic))
                {
                    // An in-image SVC may perform rt_sigreturn. Its signal frame can
                    // or other synchronous exception transfer can install an
                    // execution context not represented in this source-only graph.
                    return null;
                }

                if (instruction.ControlFlow == Aarch64ControlFlowKind.Return
                    && !IsOrdinaryLinkRegisterReturn(instruction))
                {
                    // Only RET X30 is an ordinary ABI form. Its value is checked
                    // in the image-wide LR provenance graph below.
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

        if (!HostContextLinkRegisterRouteInventory.IsClosed(
                file,
                sectionNames,
                selectedFunction,
                decodedInstructions))
        {
            return null;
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

    private static bool HasUnmodeledLoaderResolver(ElfFile file)
    {
        // Scanning a resolver body does not prove what function pointer it
        // returns. Until resolver results are modeled, an in-image IFUNC or
        // IRELATIVE loader entry makes the closed-entry claim incomplete.
        if (file.RelaRelocations.Any(relocation => relocation.Type == ElfConstants.RArm64IRelative)
            || file.SectionRelocations.Any(row => row.Relocation.Type == ElfConstants.RArm64IRelative)
            || file.DynamicSymbols.Any(symbol => (symbol.Info & 0x0F) == ElfConstants.SttGnuIfunc
                && symbol.SectionIndex != ShnUndefined))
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
                // An unreadable static symbol table cannot establish the
                // absence of image-local GNU IFUNC resolver behavior.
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
                if (sectionIndex != ShnUndefined)
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool HasInteriorSymbolEntry(ElfFile file, ElfFunctionSymbol selectedFunction)
    {
        var rangeStart = selectedFunction.Value;
        var rangeSize = selectedFunction.Size;
        var rangeEnd = checked(rangeStart + rangeSize);
        if (file.FunctionSymbols.Any(symbol => symbol.Value > rangeStart && symbol.Value < rangeEnd))
        {
            return true;
        }

        // Any defined non-local dynamic symbol can be found by another object
        // or by dlsym, even if the producer labels it as NOTYPE or OBJECT.
        // Only the selected dynamic table entry supplies the HostContext ABI
        // seed. A second exported name at the same address is another external
        // entry whose calling convention is not established by this proof.
        return file.DynamicSymbols.Select((symbol, index) => (Symbol: symbol, Index: index))
            .Any(row => row.Symbol.SectionIndex != ShnUndefined
                && (row.Symbol.Info >> 4) != 0
                && (row.Symbol.Value > rangeStart && row.Symbol.Value < rangeEnd
                    || row.Symbol.Value == rangeStart
                        && (!selectedFunction.IsDynamic || row.Index != selectedFunction.TableIndex)));
    }

    private static bool HasRawDataPointerIntoInterior(ElfFile file, ulong rangeStart, ulong rangeSize)
    {
        var bytes = file.Bytes.Span;
        var examinedBytes = 0UL;
        foreach (var segment in file.ProgramHeaders.Where(header => header.Type == ElfConstants.PtLoad
            && (header.Flags & ElfConstants.PfX) == 0))
        {
            if (segment.Offset > (ulong)bytes.Length
                || segment.FileSize > (ulong)bytes.Length - segment.Offset
                || segment.FileSize > MaximumSourceBytes - examinedBytes)
            {
                return true;
            }

            examinedBytes += segment.FileSize;

            if (segment.FileSize < sizeof(ulong))
            {
                continue;
            }

            var start = checked((int)segment.Offset);
            var length = checked((int)segment.FileSize);
            var firstAlignedWord = checked((int)((sizeof(ulong)
                - (segment.VirtualAddress % sizeof(ulong))) % sizeof(ulong)));
            for (var relative = firstAlignedWord; relative <= length - sizeof(ulong); relative += sizeof(ulong))
            {
                var candidate = BinaryPrimitives.ReadUInt64LittleEndian(
                    bytes.Slice(start + relative, sizeof(ulong)));
                if (candidate > rangeStart && candidate - rangeStart < rangeSize)
                {
                    // This includes unrelocated ET_EXEC function pointers and
                    // vtable words that can expose a second, interior entry.
                    // Integer coincidences are conservatively treated as an
                    // unproven image-local entry route. A pointer to the exact
                    // declared ABI entry is not itself a transfer; all in-image
                    // indirect consumers are independently rejected or proven.
                    return true;
                }
            }
        }

        return false;
    }

    private static bool HasUnmodeledLoaderMutationOrInterposition(
        ElfFile file,
        IReadOnlyList<ulong> relrRelocationSlots)
    {
        var unmodeledTags = new HashSet<ulong>
        {
            ElfConstants.DtAudit,
            ElfConstants.DtDepAudit,
            ElfConstants.DtConfig,
            ElfConstants.DtAuxiliary,
            ElfConstants.DtFilter,
            ElfConstants.DtTextRel,
            ElfConstants.DtRel,
            ElfConstants.DtRelSz,
            ElfConstants.DtRelEnt,
            ElfConstants.DtAndroidRel,
            ElfConstants.DtAndroidRelsz,
            ElfConstants.DtAndroidRela,
            ElfConstants.DtAndroidRelasz,
            ElfConstants.DtAndroidRelr,
            ElfConstants.DtAndroidRelrsz,
            ElfConstants.DtAndroidRelrent,
        };
        if (file.DynamicEntries.Any(entry => unmodeledTags.Contains(entry.Tag)
                || entry.Tag == ElfConstants.DtFlags && (entry.Value & ElfConstants.DfTextRel) != 0)
            || file.AndroidPackedRelocations.Count != 0)
        {
            return true;
        }

        if (file.RelaRelocations.Any(relocation => IsExecutableLoadAddress(file, relocation.Offset))
            || relrRelocationSlots.Any(address => IsExecutableLoadAddress(file, address)))
        {
            return true;
        }

        return file.SectionHeaders.Any(section => section.Size != 0
            && section.Type is ElfConstants.ShtRel or ElfConstants.ShtAndroidRel or ElfConstants.ShtAndroidRela
                or ElfConstants.ShtAndroidRelr);
    }

    private static bool TryGetRelrRelocationSlots(ElfFile file, out ulong[] slots)
    {
        slots = Array.Empty<ulong>();
        if (file.RelrWords.Count == 0)
        {
            return !file.DynamicEntries.Any(entry => entry.Tag is ElfConstants.DtRelr
                or ElfConstants.DtRelrSz
                or ElfConstants.DtRelrEnt);
        }

        var result = new List<ulong>();
        var seen = new HashSet<ulong>();
        var cursor = 0UL;
        var hasCursor = false;
        foreach (var word in file.RelrWords)
        {
            if ((word.Value & 1) == 0)
            {
                if (word.Value % sizeof(ulong) != 0
                    || !AddSlot(word.Value)
                    || word.Value > ulong.MaxValue - sizeof(ulong))
                {
                    return false;
                }

                cursor = word.Value + sizeof(ulong);
                hasCursor = true;
                continue;
            }

            if (!hasCursor || cursor > ulong.MaxValue - (63 * sizeof(ulong)))
            {
                return false;
            }

            var bitmap = word.Value >> 1;
            for (var bit = 0; bit < 63; bit++)
            {
                if ((bitmap & (1UL << bit)) == 0)
                {
                    continue;
                }

                var address = cursor + checked((ulong)bit * sizeof(ulong));
                if (!AddSlot(address))
                {
                    return false;
                }
            }

            cursor += 63 * sizeof(ulong);
        }

        slots = result.ToArray();
        return true;

        bool AddSlot(ulong address)
        {
            if (result.Count >= MaximumRelrRelocationSlots
                || !seen.Add(address)
                || !file.LoadMap.TryVirtualAddressToFileOffset(
                    new VirtualAddress(address),
                    sizeof(ulong),
                    out var fileOffset)
                || fileOffset.Value > (ulong)file.Bytes.Length
                || sizeof(ulong) > (ulong)file.Bytes.Length - fileOffset.Value)
            {
                return false;
            }

            result.Add(address);
            return true;
        }
    }

    private static bool IsExecutableLoadAddress(ElfFile file, ulong address) =>
        file.ProgramHeaders.Any(header => header.Type == ElfConstants.PtLoad
            && (header.Flags & ElfConstants.PfX) != 0
            && ContainsPoint(header.VirtualAddress, header.MemorySize, address));

    private static bool HasLoaderLifecycleEntryIntoRange(
        ElfFile file,
        IReadOnlyList<string> sectionNames,
        ulong rangeStart,
        ulong rangeSize)
    {
        var lifecycleArrayBudget = new LifecycleArrayWorkBudget();
        var lifecycleTags = new HashSet<ulong>
        {
            ElfConstants.DtInit,
            ElfConstants.DtFini,
            ElfConstants.DtPreinitArray,
            ElfConstants.DtPreinitArraySz,
            ElfConstants.DtInitArray,
            ElfConstants.DtInitArraySz,
            ElfConstants.DtFiniArray,
            ElfConstants.DtFiniArraySz,
        };
        if (file.DynamicEntries.Any(entry => lifecycleTags.Contains(entry.Tag)))
        {
            if (!TryGetDynamicTable(file, out var dynamicAddress, out var dynamicSize)
                || !IsLoaderStableFileBackedRange(file, dynamicAddress, dynamicSize))
            {
                return true;
            }
        }

        foreach (var tag in new[] { ElfConstants.DtInit, ElfConstants.DtFini })
        {
            var entries = file.DynamicEntries.Where(entry => entry.Tag == tag).ToArray();
            if (entries.Length > 1)
            {
                return true;
            }

            if (entries.Length == 1 && entries[0].Value != 0)
            {
                if (!IsExecutableAddress(file, entries[0].Value))
                {
                    return true;
                }

                if (ContainsPoint(rangeStart, rangeSize, entries[0].Value))
                {
                    return true;
                }
            }
        }

        foreach (var pair in new[]
        {
            (Address: ElfConstants.DtPreinitArray, Size: ElfConstants.DtPreinitArraySz),
            (Address: ElfConstants.DtInitArray, Size: ElfConstants.DtInitArraySz),
            (Address: ElfConstants.DtFiniArray, Size: ElfConstants.DtFiniArraySz),
        })
        {
            var addressRows = file.DynamicEntries.Where(entry => entry.Tag == pair.Address).ToArray();
            var sizeRows = file.DynamicEntries.Where(entry => entry.Tag == pair.Size).ToArray();
            if (addressRows.Length == 0 && sizeRows.Length == 0)
            {
                continue;
            }

            if (addressRows.Length != 1 || sizeRows.Length != 1
                || !TryInspectLifecycleArray(
                    file,
                    addressRows[0].Value,
                    sizeRows[0].Value,
                    rangeStart,
                    rangeSize,
                    lifecycleArrayBudget))
            {
                return true;
            }
        }

        for (var index = 0; index < file.SectionHeaders.Count; index++)
        {
            var section = file.SectionHeaders[index];
            var name = sectionNames[index];
            var isArray = section.Type is ElfConstants.ShtPreinitArray
                    or ElfConstants.ShtInitArray
                    or ElfConstants.ShtFiniArray
                || name.StartsWith(".preinit_array", StringComparison.Ordinal)
                || name.StartsWith(".init_array", StringComparison.Ordinal)
                || name.StartsWith(".fini_array", StringComparison.Ordinal)
                || name.StartsWith(".ctors", StringComparison.Ordinal)
                || name.StartsWith(".dtors", StringComparison.Ordinal);
            if (!isArray || (section.Flags & ShfAlloc) == 0)
            {
                continue;
            }

            if (section.Type == ElfConstants.ShtNobits
                || !TryInspectLifecycleArray(
                    file,
                    section.Address,
                    section.Size,
                    rangeStart,
                    rangeSize,
                    lifecycleArrayBudget))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryInspectLifecycleArray(
        ElfFile file,
        ulong arrayAddress,
        ulong arraySize,
        ulong rangeStart,
        ulong rangeSize,
        LifecycleArrayWorkBudget lifecycleArrayBudget)
    {
        if (arraySize == 0)
        {
            return arrayAddress == 0 || file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(arrayAddress),
                0,
                out _);
        }

        if (arrayAddress % sizeof(ulong) != 0
            || arraySize % sizeof(ulong) != 0
            || arraySize > MaximumExecutableBytes
            || arrayAddress > ulong.MaxValue - arraySize
            || !file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(arrayAddress),
                arraySize,
                out var fileOffset)
            || fileOffset.Value > (ulong)file.Bytes.Length
            || arraySize > (ulong)file.Bytes.Length - fileOffset.Value)
        {
            return false;
        }

        if (!lifecycleArrayBudget.TryReserve(arrayAddress, arraySize, out var alreadyScanned))
        {
            return false;
        }

        if (alreadyScanned)
        {
            return true;
        }

        if (!IsLoaderStableFileBackedRange(file, arrayAddress, arraySize))
        {
            return false;
        }

        for (ulong relative = 0; relative < arraySize; relative += sizeof(ulong))
        {
            var slotAddress = checked(arrayAddress + relative);
            var slotOffset = checked((int)(fileOffset.Value + relative));
            var rawTarget = BinaryPrimitives.ReadUInt64LittleEndian(file.Bytes.Span.Slice(slotOffset, sizeof(ulong)));
            if (!TryResolveLifecycleArrayTarget(file, slotAddress, rawTarget, out var target))
            {
                return false;
            }

            if (target is 0 or ulong.MaxValue)
            {
                continue;
            }

            if (!IsExecutableAddress(file, target))
            {
                // A loader callback whose destination cannot be mapped to the
                // source image is outside this bounded image-local inventory.
                return false;
            }

            if (ContainsPoint(rangeStart, rangeSize, target))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryResolveLifecycleArrayTarget(
        ElfFile file,
        ulong slotAddress,
        ulong rawTarget,
        out ulong target)
    {
        target = rawTarget;
        var relocations = file.RelaRelocations
            .Concat(file.SectionRelocations.Select(row => row.Relocation))
            .Where(relocation => relocation.Offset == slotAddress)
            .DistinctBy(relocation => (
                relocation.Offset,
                relocation.Info,
                relocation.Addend,
                relocation.SourceAddress,
                relocation.IsPlt))
            .ToArray();
        if (relocations.Length == 0)
        {
            return true;
        }

        if (relocations.Length != 1
            || relocations[0].Type != ElfConstants.RArm64Relative
            || relocations[0].Addend < 0)
        {
            return false;
        }

        target = checked((ulong)relocations[0].Addend);
        return true;
    }

    private static bool IsExecutableAddress(ElfFile file, ulong address) =>
        file.ProgramHeaders.Any(header => header.Type == ElfConstants.PtLoad
            && (header.Flags & ElfConstants.PfX) != 0
            && ContainsPoint(header.VirtualAddress, header.FileSize, address));

    private static bool TryGetDynamicTable(ElfFile file, out ulong address, out ulong size)
    {
        address = default;
        size = default;
        var dynamicSegments = file.ProgramHeaders
            .Where(header => header.Type == ElfConstants.PtDynamic)
            .ToArray();
        if (dynamicSegments.Length != 1 || dynamicSegments[0].FileSize == 0)
        {
            return false;
        }

        address = dynamicSegments[0].VirtualAddress;
        size = dynamicSegments[0].FileSize;
        return true;
    }

    private static bool IsLoaderStableFileBackedRange(ElfFile file, ulong address, ulong size)
    {
        if (size == 0
            || !file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(address), size, out var mappedOffset))
        {
            return false;
        }

        var loads = file.ProgramHeaders
            .Where(header => header.Type == ElfConstants.PtLoad
                && ContainsRange(header.VirtualAddress, header.FileSize, address, size)
                && ContainsRange(header.Offset, header.FileSize, mappedOffset.Value, size)
                && address - header.VirtualAddress == mappedOffset.Value - header.Offset)
            .ToArray();
        if (loads.Length != 1)
        {
            return false;
        }

        if ((loads[0].Flags & ElfConstants.PfW) == 0)
        {
            return true;
        }

        var hasDynamicLoader = file.Header.Type == ElfConstants.TypeDyn
            || file.ProgramHeaders.Count(header => header.Type == ElfConstants.PtInterp) == 1;
        if (!hasDynamicLoader)
        {
            return false;
        }

        var relroSegments = file.ProgramHeaders
            .Where(header => header.Type == ElfConstants.PtGnuRelro
                && ContainsRange(header.VirtualAddress, header.FileSize, address, size)
                && ContainsRange(header.VirtualAddress, header.MemorySize, address, size)
                && header.Offset <= (ulong)file.Bytes.Length
                && size <= (ulong)file.Bytes.Length - header.Offset
                && address - header.VirtualAddress <= ulong.MaxValue - header.Offset
                && header.Offset + (address - header.VirtualAddress) == mappedOffset.Value)
            .ToArray();
        return relroSegments.Length == 1;
    }

    private static bool HasRelocatedDataPointerIntoRange(
        ElfFile file,
        ulong rangeStart,
        ulong rangeSize,
        IReadOnlyList<ulong> relrRelocationSlots)
    {
        foreach (var relocation in file.RelaRelocations)
        {
            if (TryGetRelocationTarget(file, relocation, null, out var target)
                && ContainsPoint(rangeStart, rangeSize, target))
            {
                return true;
            }
        }

        foreach (var row in file.SectionRelocations)
        {
            if (TryGetRelocationTarget(file, row.Relocation, row.Symbol, out var target)
                && ContainsPoint(rangeStart, rangeSize, target))
            {
                return true;
            }
        }

        foreach (var slotAddress in relrRelocationSlots)
        {
            if (file.LoadMap.TryVirtualAddressToFileOffset(
                    new VirtualAddress(slotAddress),
                    sizeof(ulong),
                    out var offset)
                && offset.Value <= (ulong)file.Bytes.Length
                && sizeof(ulong) <= (ulong)file.Bytes.Length - offset.Value)
            {
                var target = BinaryPrimitives.ReadUInt64LittleEndian(file.Bytes.Span.Slice(
                    checked((int)offset.Value), sizeof(ulong)));
                if (ContainsPoint(rangeStart, rangeSize, target))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool TryGetRelocationTarget(
        ElfFile file,
        RelaRelocation relocation,
        ElfSectionSymbolIdentity? sectionSymbol,
        out ulong target)
    {
        target = default;
        if (relocation.Type is ElfConstants.RArm64Relative or ElfConstants.RArm64IRelative)
        {
            if (relocation.Addend < 0)
            {
                return false;
            }

            target = checked((ulong)relocation.Addend);
            return true;
        }

        ulong symbolValue;
        if (sectionSymbol is { SectionIndex: not ShnUndefined } linkedSymbol)
        {
            symbolValue = linkedSymbol.Value;
        }
        else if (relocation.SymbolIndex > 0
            && relocation.SymbolIndex < file.DynamicSymbols.Count
            && file.DynamicSymbols[checked((int)relocation.SymbolIndex)].SectionIndex != ShnUndefined)
        {
            symbolValue = file.DynamicSymbols[checked((int)relocation.SymbolIndex)].Value;
        }
        else
        {
            return false;
        }

        var addend = relocation.Type == ElfConstants.RArm64GlobDat
            || relocation.Type == ElfConstants.RArm64JumpSlot
            ? 0L
            : relocation.Addend;
        if (addend < 0)
        {
            var magnitude = checked((ulong)-addend);
            if (symbolValue < magnitude)
            {
                return false;
            }

            target = symbolValue - magnitude;
            return true;
        }

        if (symbolValue > ulong.MaxValue - checked((ulong)addend))
        {
            return false;
        }

        target = symbolValue + checked((ulong)addend);
        return true;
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

    private static bool IsUnmodeledExceptionControlTransfer(string mnemonic) =>
        mnemonic.Equals("SVC", StringComparison.OrdinalIgnoreCase)
        || mnemonic.Equals("HVC", StringComparison.OrdinalIgnoreCase)
        || mnemonic.Equals("SMC", StringComparison.OrdinalIgnoreCase)
        || mnemonic.Equals("BRK", StringComparison.OrdinalIgnoreCase)
        || mnemonic.Equals("HLT", StringComparison.OrdinalIgnoreCase)
        || mnemonic.Equals("ERET", StringComparison.OrdinalIgnoreCase)
        || mnemonic.Equals("DRPS", StringComparison.OrdinalIgnoreCase);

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
