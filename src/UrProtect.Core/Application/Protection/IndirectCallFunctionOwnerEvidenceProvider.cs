using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.SemanticPlanning;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Application.Protection;

/// <summary>
/// Composes parsed ELF function symbols and exact FDE starts into one
/// same-image callable-owner query. The architecture analyzer receives only
/// the bounded owner identity and extent.
/// </summary>
internal sealed class IndirectCallFunctionOwnerEvidenceProvider : IAarch64IndirectCallFunctionOwnerEvidenceProvider
{
    private const ulong MaximumGoPclntabBytes = 64UL * 1024 * 1024;
    private const uint MaximumGoFunctionCount = 2_000_000;
    private readonly IAarch64UnwindFdeOwnerEvidenceProvider unwindEvidenceProvider;
    private ElfFile? relocationIndexFile;
    private BoundedRelocationOffsetIndex? relocationIndex;
    private bool relocationIndexBuildAttempted;
    private ElfFile? goTableFile;
    private GoPclntabFunctionTable? goTable;
    private bool goTableParseAttempted;
    private ElfFile? closedEntryFile;
    private readonly Dictionary<(ulong Start, ulong Size), Aarch64IndirectCallClosedEntryEvidence?> closedEntryEvidence = new();
    private readonly Dictionary<(ulong Start, ulong Size), Aarch64IndirectCallClosedEntryFailureEvidence?> closedEntryFailures = new();
    private readonly HashSet<(ulong Start, ulong Size)> closedEntryAttempts = new();

    public IndirectCallFunctionOwnerEvidenceProvider(
        IAarch64UnwindFdeOwnerEvidenceProvider unwindEvidenceProvider)
    {
        this.unwindEvidenceProvider = unwindEvidenceProvider
            ?? throw new ArgumentNullException(nameof(unwindEvidenceProvider));
    }

    public bool TryResolveFunctionOwner(
        ElfFile file,
        ulong targetAddress,
        out Aarch64IndirectCallFunctionOwnerEvidence? evidence)
    {
        ArgumentNullException.ThrowIfNull(file);
        evidence = null;
        var candidates = new List<(ulong Start, ulong Size, string Identity, Aarch64IndirectCallCalleeAbi CalleeAbi)>();

        foreach (var symbol in file.FunctionSymbols.Where(candidate =>
                     candidate.Value == targetAddress
                     && candidate.Size > 0
                     && candidate.Size % sizeof(uint) == 0))
        {
            if (!IsExactExecutableRange(file, symbol.Value, symbol.Size, out _))
            {
                continue;
            }

            candidates.Add((
                symbol.Value,
                symbol.Size,
                $"elf-function:{(byte)symbol.Table}:{symbol.TableIndex}:{symbol.Value:X}:{symbol.Size:X}",
                Aarch64IndirectCallCalleeAbi.Unknown));
        }

        if (unwindEvidenceProvider.TryResolve(targetAddress, out var fde)
            && fde is not null
            && IsExactExecutableRange(file, fde.InitialLocation, fde.AddressRange, out _))
        {
            candidates.Add((
                fde.InitialLocation,
                fde.AddressRange,
                $"elf-fde:{fde.InitialLocation:X}:{fde.AddressRange:X}",
                Aarch64IndirectCallCalleeAbi.Unknown));
        }

        if (TryGetGoTable(file, out var parsedGoTable)
            && parsedGoTable.TryResolve(targetAddress, out var goOwner)
            && goOwner is not null
            && goOwner.FunctionAddress % sizeof(uint) == 0
            && goOwner.FunctionSize % sizeof(uint) == 0
            && IsExactExecutableRange(file, goOwner.FunctionAddress, goOwner.FunctionSize, out _))
        {
            candidates.Add((
                goOwner.FunctionAddress,
                goOwner.FunctionSize,
                goOwner.OwnerIdentity,
                Aarch64IndirectCallCalleeAbi.GoAbiInternal));
        }

        if (candidates.Count == 0
            || candidates.Select(candidate => (candidate.Start, candidate.Size)).Distinct().Count() != 1)
        {
            return false;
        }

        var owner = candidates[0];
        if (file.FunctionSymbols.Any(symbol =>
                symbol.Size > 0
                && symbol.Value != owner.Start
                && RangesOverlap(symbol.Value, symbol.Size, owner.Start, owner.Size)))
        {
            return false;
        }

        evidence = new Aarch64IndirectCallFunctionOwnerEvidence(
            owner.Start,
            owner.Size,
            string.Join('+', candidates.Select(candidate => candidate.Identity).Distinct().OrderBy(value => value, StringComparer.Ordinal)),
            candidates.Any(candidate => candidate.CalleeAbi == Aarch64IndirectCallCalleeAbi.GoAbiInternal)
                ? Aarch64IndirectCallCalleeAbi.GoAbiInternal
                : Aarch64IndirectCallCalleeAbi.Unknown);
        return true;
    }

    public bool TryResolveRelativeFunctionPointerOwner(
        ElfFile file,
        ulong slotAddress,
        RelaRelocation relocation,
        out Aarch64RelativeFunctionPointerOwnerEvidence? evidence)
    {
        ArgumentNullException.ThrowIfNull(file);
        evidence = null;
        if (!TryGetRelocationIndex(file, out var indexedRelocations)
            || !indexedRelocations.TryGetUniqueForRange(file, slotAddress, sizeof(ulong), out var indexedRelocation)
            || indexedRelocation is null
            || !indexedRelocation.IsDynamic
            || indexedRelocation.Relocation != relocation
            || relocation.Type != ElfConstants.RArm64Relative
            || relocation.SymbolIndex != 0
            || relocation.IsPlt
            || relocation.Addend < 0
            || slotAddress % sizeof(ulong) != 0
            || !TlsStructuralAdapter.HasExclusiveRelocationWriteRange(
                file,
                relocation,
                sizeof(ulong),
                indexedRelocations.DynamicRelocations,
                indexedRelocations.DynamicNonPltCount,
                indexedRelocations.DynamicPltCount)
            || !IsExactWritableFileBackedRange(file, slotAddress, sizeof(ulong))
            || !IsLoaderRelroProtectedRange(file, slotAddress, sizeof(ulong)))
        {
            return false;
        }

        var targetAddress = checked((ulong)relocation.Addend);
        if (!TryResolveFunctionOwner(file, targetAddress, out var owner)
            || owner is null)
        {
            return false;
        }

        evidence = new Aarch64RelativeFunctionPointerOwnerEvidence(
            slotAddress,
            relocation,
            owner);
        return true;
    }

    public bool TryProveClosedFunctionEntry(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        ulong functionStart,
        ulong functionEnd,
        out Aarch64IndirectCallClosedEntryEvidence? evidence)
    {
        ArgumentNullException.ThrowIfNull(file);
        evidence = null;
        if (selectedFunction.Value != functionStart
            || selectedFunction.Size == 0
            || selectedFunction.Size > ulong.MaxValue - selectedFunction.Value
            || selectedFunction.Value + selectedFunction.Size != functionEnd
            || file.FunctionSymbols.Count(candidate => candidate == selectedFunction) != 1)
        {
            return false;
        }

        if (!ReferenceEquals(closedEntryFile, file))
        {
            closedEntryFile = file;
            closedEntryEvidence.Clear();
            closedEntryFailures.Clear();
            closedEntryAttempts.Clear();
        }

        var key = (functionStart, selectedFunction.Size);
        if (!TryGetRelocationIndex(file, out var indexedRelocations))
        {
            closedEntryEvidence[key] = null;
            closedEntryFailures[key] = CreateClosedEntryFailure(
                file,
                functionStart,
                functionEnd,
                "function-owner-relocation-index-unavailable");
            closedEntryAttempts.Add(key);
            return false;
        }

        if (closedEntryAttempts.Add(key))
        {
            var generatedEvidence = HostContextClosedEntryInventory.TryCreateForFunctionOwner(
                file,
                selectedFunction,
                indexedRelocations,
                out _,
                out var failureReason,
                this);
            closedEntryEvidence[key] = generatedEvidence;
            closedEntryFailures[key] = generatedEvidence is null
                ? CreateClosedEntryFailure(
                    file,
                    functionStart,
                    functionEnd,
                    failureReason ?? "function-owner-inventory-unavailable")
                : null;
        }

        evidence = closedEntryEvidence.GetValueOrDefault(key);
        return evidence is not null
            && evidence.FunctionStart == functionStart
            && evidence.FunctionEnd == functionEnd
            && string.Equals(
                evidence.SourceSha256,
                Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)),
                StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(evidence.EntryInventoryIdentity);
    }

    public bool TryGetClosedEntryFailure(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        ulong functionStart,
        ulong functionEnd,
        out Aarch64IndirectCallClosedEntryFailureEvidence? evidence)
    {
        ArgumentNullException.ThrowIfNull(file);
        evidence = null;
        if (selectedFunction.Value != functionStart
            || selectedFunction.Size == 0
            || selectedFunction.Size > ulong.MaxValue - selectedFunction.Value
            || selectedFunction.Value + selectedFunction.Size != functionEnd
            || file.FunctionSymbols.Count(candidate => candidate == selectedFunction) != 1)
        {
            return false;
        }

        _ = TryProveClosedFunctionEntry(
            file,
            selectedFunction,
            functionStart,
            functionEnd,
            out _);
        if (!ReferenceEquals(closedEntryFile, file)
            || !closedEntryFailures.TryGetValue((functionStart, selectedFunction.Size), out var failure)
            || failure is null
            || failure.FunctionStart != functionStart
            || failure.FunctionEnd != functionEnd
            || !string.Equals(
                failure.SourceSha256,
                Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)),
                StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(failure.Disposition))
        {
            return false;
        }

        evidence = failure;
        return true;
    }

    private static Aarch64IndirectCallClosedEntryFailureEvidence CreateClosedEntryFailure(
        ElfFile file,
        ulong functionStart,
        ulong functionEnd,
        string disposition) =>
        new(
            functionStart,
            functionEnd,
            Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file.Bytes.Span)),
            disposition);

    private bool TryGetRelocationIndex(
        ElfFile file,
        out BoundedRelocationOffsetIndex index)
    {
        if (!ReferenceEquals(relocationIndexFile, file))
        {
            relocationIndexFile = file;
            relocationIndex = null;
            relocationIndexBuildAttempted = false;
        }

        if (!relocationIndexBuildAttempted)
        {
            relocationIndexBuildAttempted = true;
            if (BoundedRelocationOffsetIndex.TryCreate(
                    file.RelaRelocations,
                    file.SectionRelocations,
                    out var parsedIndex))
            {
                relocationIndex = parsedIndex;
            }
        }

        index = relocationIndex!;
        return index is not null;
    }

    private bool TryGetGoTable(ElfFile file, out GoPclntabFunctionTable table)
    {
        if (!ReferenceEquals(goTableFile, file))
        {
            goTableFile = file;
            goTable = null;
            goTableParseAttempted = false;
        }

        if (!goTableParseAttempted)
        {
            goTable = GoPclntabFunctionTable.TryParse(file, MaximumGoPclntabBytes, MaximumGoFunctionCount);
            goTableParseAttempted = true;
        }

        table = goTable!;
        return table is not null;
    }

    private static bool IsExactExecutableRange(
        ElfFile file,
        ulong address,
        ulong size,
        out FileOffset fileOffset)
    {
        fileOffset = default;
        if (!TryGetFileBackedSectionRange(file, address, size, executable: true, writable: false, out var sectionOffset)
            || !TryGetSegmentRange(file, address, size, executable: true, writable: false, out var segmentOffset)
            || sectionOffset != segmentOffset
            || !file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(address), size, out fileOffset)
            || fileOffset != sectionOffset)
        {
            return false;
        }

        return true;
    }

    private static bool IsExactWritableFileBackedRange(ElfFile file, ulong address, ulong size) =>
        TryGetFileBackedSectionRange(file, address, size, executable: false, writable: true, out var sectionOffset)
        && TryGetSegmentRange(file, address, size, executable: false, writable: true, out var segmentOffset)
        && sectionOffset == segmentOffset;

    private static bool IsLoaderRelroProtectedRange(ElfFile file, ulong address, ulong size)
    {
        // A non-PLT R_AARCH64_RELATIVE relocation is applied eagerly by the
        // PT_INTERP ELF loader before control reaches the program.  The loader
        // then seals PT_GNU_RELRO read-only.  Require one unique, file-backed
        // RELRO interval over the exact slot; a writable PT_LOAD alone is not
        // evidence that the relocation value remains constant after startup.
        if (!HostContextClosedEntryInventory.HasExactlyOneLoaderRelroSegment(file)
            || file.ProgramHeaders.Count(header => header.Type == ElfConstants.PtInterp) != 1
            || !TryGetSegmentRange(file, address, size, executable: false, writable: true, out var slotFileOffset))
        {
            return false;
        }

        var overlappingRelro = file.ProgramHeaders
            .Where(header => header.Type == ElfConstants.PtGnuRelro
                && RangesOverlap(header.VirtualAddress, header.MemorySize, address, size))
            .ToArray();
        if (overlappingRelro.Length != 1)
        {
            return false;
        }

        var relro = overlappingRelro[0];
        return ContainsRange(relro.VirtualAddress, relro.MemorySize, address, size)
            && ContainsRange(relro.VirtualAddress, relro.FileSize, address, size)
            && relro.Offset <= (ulong)file.Bytes.Length
            && size <= (ulong)file.Bytes.Length - relro.Offset
            && address - relro.VirtualAddress <= ulong.MaxValue - relro.Offset
            && relro.Offset + (address - relro.VirtualAddress) == slotFileOffset.Value;
    }

    private static bool TryGetFileBackedSectionRange(
        ElfFile file,
        ulong address,
        ulong size,
        bool executable,
        bool writable,
        out FileOffset fileOffset)
    {
        fileOffset = default;
        var matches = file.SectionHeaders
            .Where(section => section.Type == ElfConstants.ShtProgbits
                && (section.Flags & ElfConstants.ShfAlloc) != 0
                && (((section.Flags & ElfConstants.ShfExecInstr) != 0) == executable)
                && (((section.Flags & ElfConstants.ShfWrite) != 0) == writable)
                && ContainsRange(section.Address, section.Size, address, size)
                && section.Offset <= (ulong)file.Bytes.Length
                && size <= (ulong)file.Bytes.Length - section.Offset
                && address - section.Address <= ulong.MaxValue - section.Offset)
            .Select(section => new FileOffset(section.Offset + (address - section.Address)))
            .ToArray();
        if (matches.Length != 1)
        {
            return false;
        }

        fileOffset = matches[0];
        return true;
    }

    private static bool TryGetSegmentRange(
        ElfFile file,
        ulong address,
        ulong size,
        bool executable,
        bool writable,
        out FileOffset fileOffset)
    {
        fileOffset = default;
        var matches = file.LoadMap.Segments
            .Where(segment => (((segment.Flags & ElfConstants.PfX) != 0) == executable)
                && (((segment.Flags & ElfConstants.PfW) != 0) == writable)
                && ContainsRange(segment.VirtualAddress, segment.FileSize, address, size)
                && segment.FileOffset <= ulong.MaxValue - (address - segment.VirtualAddress))
            .Select(segment => new FileOffset(segment.FileOffset + (address - segment.VirtualAddress)))
            .ToArray();
        if (matches.Length != 1)
        {
            return false;
        }

        fileOffset = matches[0];
        return true;
    }

    private static bool ContainsRange(ulong rangeStart, ulong rangeSize, ulong address, ulong size) =>
        size > 0
        && rangeSize > 0
        && address >= rangeStart
        && size <= rangeSize
        && address - rangeStart <= rangeSize - size;

    private static bool RangesOverlap(ulong leftStart, ulong leftSize, ulong rightStart, ulong rightSize) =>
        leftSize > 0
        && rightSize > 0
        && leftStart <= ulong.MaxValue - leftSize
        && rightStart <= ulong.MaxValue - rightSize
        && leftStart < rightStart + rightSize
        && rightStart < leftStart + leftSize;
}

/// <summary>
/// Bounded reader for the Go 1.18/1.19 .gopclntab function table. It parses
/// owner metadata only; it never scans instruction bytes to infer boundaries.
/// </summary>
internal sealed class GoPclntabFunctionTable
{
    private readonly GoPclntabFunctionEntry[] functions;

    private GoPclntabFunctionTable(ulong textStart, GoPclntabFunctionEntry[] functions)
    {
        TextStart = textStart;
        this.functions = functions;
    }

    internal ulong TextStart { get; }

    internal IReadOnlyList<GoPclntabFunctionEntry> Functions => functions;

    public bool TryResolve(ulong targetAddress, out Aarch64IndirectCallFunctionOwnerEvidence? evidence)
    {
        var low = 0;
        var high = functions.Length - 1;
        while (low <= high)
        {
            var middle = low + ((high - low) / 2);
            var function = functions[middle];
            if (function.FunctionAddress == targetAddress)
            {
                evidence = new Aarch64IndirectCallFunctionOwnerEvidence(
                    function.FunctionAddress,
                    function.FunctionSize,
                    $"go-pclntab:{function.Index}:{function.FunctionAddress:X}:{function.FunctionSize:X}",
                    Aarch64IndirectCallCalleeAbi.GoAbiInternal);
                return true;
            }

            if (function.FunctionAddress < targetAddress)
            {
                low = middle + 1;
            }
            else
            {
                high = middle - 1;
            }
        }

        evidence = null;
        return false;
    }

    internal bool TryResolveContaining(ulong address, out GoPclntabFunctionEntry function)
    {
        var low = 0;
        var high = functions.Length - 1;
        while (low <= high)
        {
            var middle = low + ((high - low) / 2);
            var candidate = functions[middle];
            if (address < candidate.FunctionAddress)
            {
                high = middle - 1;
                continue;
            }

            if (address - candidate.FunctionAddress < candidate.FunctionSize)
            {
                function = candidate;
                return true;
            }

            low = middle + 1;
        }

        function = default;
        return false;
    }

    public static GoPclntabFunctionTable? TryParse(ElfFile file, ulong maximumBytes, uint maximumFunctions)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (file.Header.Machine != ElfConstants.MachineAarch64
            || file.Header.SectionNameIndex == 0
            || file.Header.SectionNameIndex >= file.SectionHeaders.Count)
        {
            return null;
        }

        var sectionNames = file.SectionHeaders[checked((int)file.Header.SectionNameIndex)];
        if (sectionNames.Type != ElfConstants.ShtStrTab
            || sectionNames.Size == 0
            || sectionNames.Size > 1024 * 1024
            || !ContainsFileRange(file.Bytes.Length, sectionNames.Offset, sectionNames.Size))
        {
            return null;
        }

        var namesMemory = file.Bytes.Slice(checked((int)sectionNames.Offset), checked((int)sectionNames.Size));
        var pclnSections = file.SectionHeaders
            .Where(section => section.Type == ElfConstants.ShtProgbits
                && section.Name != 0
                && ElfParserUtilities.TryReadString(namesMemory, section.Name, out var sectionName)
                && string.Equals(sectionName, ".gopclntab", StringComparison.Ordinal))
            .ToArray();
        if (pclnSections.Length != 1)
        {
            return null;
        }

        var section = pclnSections[0];
        if ((section.Flags & ElfConstants.ShfAlloc) == 0
            || (section.Flags & ElfConstants.ShfExecInstr) != 0
            || section.Address % sizeof(uint) != 0
            || section.Offset % sizeof(uint) != 0
            || section.Size < 72
            || section.Size > maximumBytes
            || !ContainsFileRange(file.Bytes.Length, section.Offset, section.Size)
            || !file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(section.Address), section.Size, out var mappedOffset)
            || mappedOffset.Value != section.Offset)
        {
            return null;
        }

        var reader = new UrProtect.Core.Binary.BoundedReader(file.Bytes);
        var baseOffset = section.Offset;
        if (!reader.TryReadUInt32(baseOffset, out var magic)
            || magic != 0xFFFFFFF0
            || !reader.TryReadByte(baseOffset + 4, out var pad1)
            || !reader.TryReadByte(baseOffset + 5, out var pad2)
            || !reader.TryReadByte(baseOffset + 6, out var quantum)
            || !reader.TryReadByte(baseOffset + 7, out var pointerSize)
            || pad1 != 0
            || pad2 != 0
            || quantum != sizeof(uint)
            || pointerSize != sizeof(ulong)
            || !reader.TryReadUInt64(baseOffset + 8, out var functionCountRaw)
            || !reader.TryReadUInt64(baseOffset + 16, out var fileCountRaw)
            || !reader.TryReadUInt64(baseOffset + 24, out var textStart)
            || textStart % sizeof(uint) != 0
            || functionCountRaw == 0
            || functionCountRaw > maximumFunctions
            || fileCountRaw > maximumFunctions)
        {
            return null;
        }

        var functionCount = checked((uint)functionCountRaw);
        var offsets = new ulong[5];
        for (var index = 0; index < offsets.Length; index++)
        {
            if (!reader.TryReadUInt64(baseOffset + 32UL + checked((ulong)index * sizeof(ulong)), out offsets[index])
                || offsets[index] < 72
                || offsets[index] > section.Size)
            {
                return null;
            }
        }

        if (!offsets.SequenceEqual(offsets.OrderBy(offset => offset))
            || offsets[0] == offsets[1]
            || offsets[3] == offsets[4])
        {
            return null;
        }

        var functionNameStart = offsets[0];
        var functionNameEnd = offsets[1];
        var functionTableOffset = offsets[4];
        if (functionNameEnd - functionNameStart == 0
            || functionTableOffset >= section.Size)
        {
            return null;
        }

        var functionTableLength = checked(((ulong)functionCount * 2 + 1) * sizeof(uint));
        var functionDataLength = section.Size - functionTableOffset;
        if (functionTableLength > functionDataLength)
        {
            return null;
        }

        var functionNameLength = functionNameEnd - functionNameStart;
        var functions = new List<GoPclntabFunctionEntry>(checked((int)functionCount));
        var priorPcOffset = 0U;
        var priorEnd = 0UL;
        var seenFunctionDataOffsets = new HashSet<uint>();
        for (uint index = 0; index < functionCount; index++)
        {
            var entryOffset = functionTableOffset + checked((ulong)index * 2 * sizeof(uint));
            var nextEntryOffset = entryOffset + 2 * sizeof(uint);
            if (!reader.TryReadUInt32(baseOffset + entryOffset, out var pcOffset)
                || !reader.TryReadUInt32(baseOffset + entryOffset + sizeof(uint), out var functionDataOffset)
                || !reader.TryReadUInt32(baseOffset + nextEntryOffset, out var nextPcOffset)
                || pcOffset % sizeof(uint) != 0
                || nextPcOffset % sizeof(uint) != 0
                || index > 0 && pcOffset <= priorPcOffset
                || nextPcOffset <= pcOffset
                || functionDataOffset < functionTableLength
                || functionDataOffset > functionDataLength - 8
                || !seenFunctionDataOffsets.Add(functionDataOffset)
                || !reader.TryReadUInt32(baseOffset + functionTableOffset + functionDataOffset, out var entryPcOffset)
                || entryPcOffset != pcOffset
                || !reader.TryReadUInt32(baseOffset + functionTableOffset + functionDataOffset + sizeof(uint), out var nameOffset)
                || nameOffset >= functionNameLength
                || !reader.TryReadUtf8Z(
                    baseOffset + functionNameStart + nameOffset,
                    functionNameLength - nameOffset,
                    out var functionName))
            {
                return null;
            }

            var functionAddress = textStart + pcOffset;
            var functionEnd = textStart + nextPcOffset;
            if (functionAddress < textStart
                || functionEnd < functionAddress
                || functionAddress % sizeof(uint) != 0
                || functionEnd % sizeof(uint) != 0
                || index > 0 && functionAddress < priorEnd)
            {
                return null;
            }

            functions.Add(new GoPclntabFunctionEntry(
                functionAddress,
                functionEnd - functionAddress,
                index,
                functionName));
            priorPcOffset = pcOffset;
            priorEnd = functionEnd;
        }

        if (!reader.TryReadUInt32(
                baseOffset + functionTableOffset + checked((ulong)functionCount * 2 * sizeof(uint)),
                out var finalPcOffset)
            || finalPcOffset <= priorPcOffset
            || finalPcOffset % sizeof(uint) != 0)
        {
            return null;
        }

        return new GoPclntabFunctionTable(textStart, functions.ToArray());
    }

    private static bool ContainsFileRange(int fileLength, ulong offset, ulong size) =>
        offset <= (ulong)fileLength
        && size <= (ulong)fileLength - offset;

    internal readonly record struct GoPclntabFunctionEntry(
        ulong FunctionAddress,
        ulong FunctionSize,
        uint Index,
        string Name);
}
