using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.SemanticPlanning;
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
/// ownership: it decodes bounded allocated executable sections mapped by
/// executable PT_LOADs and rejects uncovered roots, routes, or metadata that
/// could introduce an unbounded entry route. PT_LOAD permissions remain
/// authoritative; section metadata never becomes a computed-target owner set.
/// </summary>
internal static class HostContextClosedEntryInventory
{
    internal const int MaximumSourceBytes = 16 * 1024 * 1024;
    internal const ulong MaximumExecutableBytes = 4 * 1024 * 1024;
    private const ulong MaximumExecutableDataRouteProbeBytes = 4 * 1024 * 1024;
    private const int MaximumGoSourceBytes = 64 * 1024 * 1024;
    private const ulong MaximumGoExecutableSectionBytes = 32 * 1024 * 1024;
    private const ulong MaximumGoExecutableDataRouteProbeBytes = 32 * 1024 * 1024;
    private const ulong MaximumGoPclntabBytes = 64 * 1024 * 1024;
    private const uint MaximumGoFunctionCount = 2_000_000;
    private const int MaximumGoRouteFacts = 1_000_000;
    private const int MaximumClosedEntryRouteFacts = 1_000_000;
    private const int MaximumClosedEntryRouteMaterialCharacters = 8 * 1024 * 1024;
    private const ulong MaximumGoFunctionTailOffsetTableBytes = 1024;
    private const int MaximumIndexedJumpTableEntries = 4096;
    private const ulong DtGnuEhFrame = 0x6FFFFEF8;
    private const uint ShtArmExidx = 0x70000001;
    private const ulong ShfAlloc = 0x2;
    private const ulong ShfExecInstr = 0x4;
    private const ushort ShnUndefined = ElfConstants.ShnUndefined;

    public static Aarch64IndirectCallClosedEntryEvidence? TryCreate(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        out Diagnostic? closedEntryFailureDiagnostic)
    {
        closedEntryFailureDiagnostic = null;
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(selectedFunction);
        if (!BoundedRelocationOffsetIndex.TryCreate(
                file.RelaRelocations,
                file.SectionRelocations,
                out var relocationIndex)
            || relocationIndex is null)
        {
            return null;
        }

        return TryCreate(file, selectedFunction, relocationIndex, out closedEntryFailureDiagnostic);
    }

    internal static Aarch64IndirectCallClosedEntryEvidence? TryCreate(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        BoundedRelocationOffsetIndex relocationIndex,
        out Diagnostic? closedEntryFailureDiagnostic)
        => TryCreateCore(
            file,
            selectedFunction,
            relocationIndex,
            allowExactExternalEntry: false,
            out closedEntryFailureDiagnostic,
            out _);

    internal static Aarch64IndirectCallClosedEntryEvidence? TryCreateForHostContext(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        Aarch64HostContextProofContext provisionalProofContext,
        out Diagnostic? closedEntryFailureDiagnostic)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(selectedFunction);
        ArgumentNullException.ThrowIfNull(provisionalProofContext);
        closedEntryFailureDiagnostic = null;
        if (!provisionalProofContext.MatchesEntry(selectedFunction)
            || !provisionalProofContext.MatchesSource(file)
            || !BoundedRelocationOffsetIndex.TryCreate(
                file.RelaRelocations,
                file.SectionRelocations,
                out var relocationIndex)
            || relocationIndex is null)
        {
            return null;
        }

        return TryCreateCore(
            file,
            selectedFunction,
            relocationIndex,
            allowExactExternalEntry: false,
            out closedEntryFailureDiagnostic,
            out _,
            provisionalProofContext);
    }

    internal static Aarch64IndirectCallClosedEntryEvidence? TryCreateForFunctionOwner(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        BoundedRelocationOffsetIndex relocationIndex,
        out Diagnostic? closedEntryFailureDiagnostic,
        out string? closedEntryFailureReason,
        IAarch64IndirectCallFunctionOwnerEvidenceProvider? functionOwnerEvidenceProvider = null)
        => TryCreateCore(
            file,
            selectedFunction,
            relocationIndex,
            allowExactExternalEntry: true,
            out closedEntryFailureDiagnostic,
            out closedEntryFailureReason,
            provisionalProofContext: null,
            functionOwnerEvidenceProvider: functionOwnerEvidenceProvider);

    private static Aarch64IndirectCallClosedEntryEvidence? TryCreateCore(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        BoundedRelocationOffsetIndex relocationIndex,
        bool allowExactExternalEntry,
        out Diagnostic? closedEntryFailureDiagnostic) =>
        TryCreateCore(
            file,
            selectedFunction,
            relocationIndex,
            allowExactExternalEntry,
            out closedEntryFailureDiagnostic,
            out _);

    private static Aarch64IndirectCallClosedEntryEvidence? TryCreateCore(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        BoundedRelocationOffsetIndex relocationIndex,
        bool allowExactExternalEntry,
        out Diagnostic? closedEntryFailureDiagnostic,
        out string? closedEntryFailureReason,
        Aarch64HostContextProofContext? provisionalProofContext = null,
        IAarch64IndirectCallFunctionOwnerEvidenceProvider? functionOwnerEvidenceProvider = null)
    {
        closedEntryFailureDiagnostic = null;
        closedEntryFailureReason = null;
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(selectedFunction);
        ArgumentNullException.ThrowIfNull(relocationIndex);
        if (allowExactExternalEntry
            && TryCreateGoFunctionOwnerInventory(
                file,
                selectedFunction,
                relocationIndex,
                out var goInventoryApplicable,
                out var goInventoryEvidence,
                out var goFailureReason))
        {
            closedEntryFailureReason = goFailureReason;
            return goInventoryApplicable ? goInventoryEvidence : null;
        }

        if (file.Header.Machine != ElfConstants.MachineAarch64
            || file.Bytes.Length == 0
            || file.Bytes.Length > MaximumSourceBytes
            || selectedFunction.Size == 0
            || selectedFunction.Value > ulong.MaxValue - selectedFunction.Size
            || file.FunctionSymbols.Count(candidate => candidate == selectedFunction) != 1
            || !TryReadSectionNames(file, out var sectionNames))
        {
            closedEntryFailureReason = "function-owner-structural-preflight";
            return null;
        }

        var executableSections = file.SectionHeaders
            .Select((section, index) => (Section: section, Name: sectionNames[index], Index: index))
            .Where(row => (row.Section.Flags & ShfExecInstr) != 0)
            .OrderBy(row => row.Section.Address)
            .ToArray();
        if (executableSections.Length == 0
            || !TryGetExecutableLoadSegments(file, MaximumExecutableBytes, out var executableSegments)
            || ContainsPoint(selectedFunction.Value, selectedFunction.Size, file.Header.Entry)
            || HasInteriorSymbolEntry(file, selectedFunction)
            || HasUnmodeledLoaderResolver(file, relocationIndex)
            || HasLoaderLifecycleEntryIntoRange(
                file,
                sectionNames,
                selectedFunction.Value,
                selectedFunction.Size,
                relocationIndex))
        {
            closedEntryFailureReason = "function-owner-entry-or-loader-preflight";
            return null;
        }

        if (!TryGetRelrRelocationSlots(file, out var relrRelocationSlots)
            || HasRelocatedDataPointerIntoRange(
                file,
                selectedFunction.Value,
                selectedFunction.Size,
                relrRelocationSlots,
                relocationIndex)
            || HasRawDataPointerIntoInterior(file, selectedFunction.Value, selectedFunction.Size)
            || HasUnmodeledLoaderMutationOrInterposition(file, relrRelocationSlots, relocationIndex))
        {
            closedEntryFailureReason = "function-owner-data-pointer-or-loader-mutation";
            return null;
        }

        var executableSectionBytes = 0UL;
        for (var index = 0; index < executableSections.Length; index++)
        {
            var row = executableSections[index];
            if (row.Section.Type != ElfConstants.ShtProgbits
                || (row.Section.Flags & ShfAlloc) == 0
                || row.Section.Size == 0
                || row.Section.Address % sizeof(uint) != 0
                || row.Section.Offset % sizeof(uint) != 0
                || row.Section.Size % sizeof(uint) != 0
                || row.Section.Size > MaximumExecutableBytes - executableSectionBytes
                || (index > 0
                    && RangesOverlap(
                        executableSections[index - 1].Section.Address,
                        executableSections[index - 1].Section.Size,
                        row.Section.Address,
                        row.Section.Size))
                || !IsFileBackedByExecutableLoad(file, row.Section))
            {
                closedEntryFailureReason = $"function-owner-executable-section:{row.Index}";
                return null;
            }

            executableSectionBytes += row.Section.Size;
        }

        if (!executableSections.Any(row => ContainsRange(
                row.Section.Address,
                row.Section.Size,
                selectedFunction.Value,
                selectedFunction.Size)))
        {
            closedEntryFailureReason = "function-owner-selected-range-not-in-executable-section";
            return null;
        }

        var unmodeledUnwindSection = sectionNames.FirstOrDefault(name => name is ".gcc_except_table" or ".ARM.exidx" or ".ARM.extab");
        if (unmodeledUnwindSection is not null)
        {
            closedEntryFailureReason = $"function-owner-unmodeled-unwind-section:{unmodeledUnwindSection}";
            return null;
        }

        if (!TryValidateUnwindEntryInventory(
                file,
                sectionNames,
                selectedFunction,
                out var unwindIdentity,
                out closedEntryFailureDiagnostic,
                out var ehFrameFdeRanges))
        {
            closedEntryFailureReason = "function-owner-unwind-preflight";
            return null;
        }

        if (!TryCreateGoPltRouteInventory(file, sectionNames, relocationIndex, relrRelocationSlots, out var pltRoutes))
        {
            closedEntryFailureReason = "function-owner-plt-route-preflight";
            return null;
        }

        if (!TryCreateWeakGotRouteInventory(file, relocationIndex, relrRelocationSlots, out var weakGotRoutes))
        {
            closedEntryFailureReason = "function-owner-weak-got-route-preflight";
            return null;
        }

        var sourceSha256 = Convert.ToHexString(SHA256.HashData(file.Bytes.Span));
        var material = new StringBuilder(allowExactExternalEntry
            ? "function-owner-closed-entry-inventory-v1\n"
            : "host-context-closed-entry-inventory-v1\n");
        material.Append("function=")
            .Append(selectedFunction.Value.ToString("X", CultureInfo.InvariantCulture)).Append(':')
            .Append((selectedFunction.Value + selectedFunction.Size).ToString("X", CultureInfo.InvariantCulture)).Append('\n')
            .Append("source=").Append(sourceSha256).Append('\n')
            .Append("unwind=").Append(unwindIdentity).Append('\n');

        var decoder = new AsmStoneAdapter();
        var decodedInstructions = new List<(ulong Address, Aarch64Instruction Instruction)>();
        var weakGotRouteRanges = new List<(ulong Start, ulong End)>();
        foreach (var segmentRow in executableSegments)
        {
            var segment = segmentRow.Segment;
            material.Append("executable-load=").Append(segmentRow.Index).Append(':')
                .Append(segment.VirtualAddress.ToString("X", CultureInfo.InvariantCulture)).Append(':')
                .Append(segment.Offset.ToString("X", CultureInfo.InvariantCulture)).Append(':')
                .Append(segment.FileSize.ToString("X", CultureInfo.InvariantCulture)).Append('\n');
        }

        var routeFacts = 0;
        if (!TryRecordExecutableDataRouteProbe(
                file,
                selectedFunction.Value,
                selectedFunction.Size,
                MaximumExecutableDataRouteProbeBytes,
                material,
                out var dataRouteProbeFailure))
        {
            closedEntryFailureReason = dataRouteProbeFailure ?? "function-owner-executable-data-route-probe";
            return null;
        }

        foreach (var sectionRow in executableSections)
        {
            var section = sectionRow.Section;
            material.Append("executable-section=").Append(sectionRow.Index).Append(':')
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
                    closedEntryFailureReason = $"function-owner-undecodable-executable-word:{address:X}";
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
                    closedEntryFailureReason = $"function-owner-unmodeled-exception-transfer:{address:X}:{instruction.Mnemonic}";
                    return null;
                }

                if (instruction.ControlFlow == Aarch64ControlFlowKind.Return
                    && !IsOrdinaryLinkRegisterReturn(instruction))
                {
                    // Only RET X30 is an ordinary ABI form. Its value is checked
                    // in the image-wide LR provenance graph below.
                    closedEntryFailureReason = $"function-owner-nonstandard-return:{address:X}:{instruction.Mnemonic}";
                    return null;
                }

                if (instruction.ControlFlow == Aarch64ControlFlowKind.IndirectBranch
                    && (!isSelectedInstruction || !instruction.IsIndirectCall))
                {
                    if (!instruction.IsIndirectCall
                        && pltRoutes.TryGetDisposition(address, out var pltDisposition)
                        && IsIndirectBranchRegister(instruction, 17)
                        && !HasRelocationAt(file, relocationIndex, address))
                    {
                        if (!AppendClosedEntryRouteFact(material, ref routeFacts, address, pltDisposition))
                        {
                            closedEntryFailureReason = "function-owner-route-fact-budget";
                            return null;
                        }
                    }
                    else if (!isSelectedInstruction
                        && !instruction.IsIndirectCall
                        && IsIndirectBranchRegister(instruction, 16)
                        && TryResolveWeakGotLoad(
                            file,
                            address,
                            16,
                            decoder,
                            weakGotRoutes,
                            relocationIndex,
                            out var weakHookSymbol,
                            out var weakGotRange))
                    {
                        weakGotRouteRanges.Add(weakGotRange);
                        if (!AppendClosedEntryRouteFact(material, ref routeFacts, address, $"weak-dynamic-hook:{weakHookSymbol}"))
                        {
                            closedEntryFailureReason = "function-owner-route-fact-budget";
                            return null;
                        }
                    }
                    else
                    {
                        // FDE membership identifies the call site's source
                        // function, not its destination. Unknown computed
                        // transfers remain closed failures; no image-wide BLR
                        // target-owner set is collected.
                        closedEntryFailureReason = $"function-owner-unbounded-computed-transfer:{address:X}:{instruction.Mnemonic}";
                        return null;
                    }
                }

                if (!isSelectedInstruction
                    && address <= ulong.MaxValue - sizeof(uint)
                    && address + sizeof(uint) == selectedFunction.Value
                    && CanFallThrough(instruction))
                {
                    closedEntryFailureReason = $"function-owner-fallthrough-entry:{address:X}";
                    return null;
                }

                if (instruction.ControlFlow is Aarch64ControlFlowKind.DirectBranch
                        or Aarch64ControlFlowKind.ConditionalBranch
                        or Aarch64ControlFlowKind.DirectCall)
                {
                    var targetIsInSelectedExtent = instruction.DirectTarget is { } directTarget
                        && directTarget >= selectedFunction.Value
                        && directTarget - selectedFunction.Value < selectedFunction.Size;
                    var isExactExternalEntry = allowExactExternalEntry
                        && !isSelectedInstruction
                        && instruction.DirectTarget == selectedFunction.Value;
                    if (instruction.DirectTarget is not { } target
                        || HasRelocationAt(file, relocationIndex, address)
                        || (!isSelectedInstruction
                            && targetIsInSelectedExtent
                            && !isExactExternalEntry)
                        || (isSelectedInstruction
                            && instruction.ControlFlow == Aarch64ControlFlowKind.DirectCall
                            && targetIsInSelectedExtent))
                    {
                        closedEntryFailureReason = $"function-owner-unmodeled-direct-route:{address:X}";
                        return null;
                    }

                    if (pltRoutes.IsInCodeRange(target)
                        && (instruction.ControlFlow != Aarch64ControlFlowKind.DirectCall
                            || !pltRoutes.IsExactStubEntry(target)))
                    {
                        closedEntryFailureReason = $"function-owner-nonentry-plt-transfer:{address:X}:{target:X}";
                        return null;
                    }

                    if (IsExecutableAddress(file, target)
                        && !executableSections.Any(row => ContainsPoint(row.Section.Address, row.Section.Size, target)))
                    {
                        closedEntryFailureReason = $"function-owner-direct-route-outside-executable-section:{address:X}:{target:X}";
                        return null;
                    }

                    if (!AppendClosedEntryRouteFact(
                        material,
                        ref routeFacts,
                        address,
                        $"{instruction.Mnemonic}:{target.ToString("X", CultureInfo.InvariantCulture)}"))
                    {
                        closedEntryFailureReason = "function-owner-route-fact-budget";
                        return null;
                    }
                }
            }
        }

        var validatedAapcsCallSites = TryGetValidatedAapcsCallSites(
            file,
            selectedFunction,
            decodedInstructions,
            relocationIndex,
            provisionalProofContext,
            functionOwnerEvidenceProvider);
        foreach (var callSite in validatedAapcsCallSites.Order())
        {
            if (!AppendClosedEntryRouteFact(
                    material,
                    ref routeFacts,
                    callSite,
                    "selected-call-owner-aapcs64"))
            {
                closedEntryFailureReason = "function-owner-route-fact-budget";
                return null;
            }
        }

        if (!HostContextLinkRegisterRouteInventory.IsClosed(
                file,
                sectionNames,
                selectedFunction,
                decodedInstructions,
                relocationIndex,
                out var linkRouteFailure,
                ehFrameFdeRanges,
                noInteriorEntryRanges: weakGotRouteRanges
                    .Concat(pltRoutes.EntryRootForbiddenRanges)
                    .ToArray(),
                entryRootForbiddenRanges: pltRoutes.EntryRootForbiddenRanges,
                validatedAapcsCallTargets: pltRoutes.ExactStubEntries,
                validatedAapcsCallSites: validatedAapcsCallSites))
        {
            closedEntryFailureReason = $"function-owner-link-register-route-inventory:{linkRouteFailure}";
            return null;
        }

        return new Aarch64IndirectCallClosedEntryEvidence(
            selectedFunction.Value,
            checked(selectedFunction.Value + selectedFunction.Size),
            sourceSha256,
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material.ToString())))
                .ToLowerInvariant());
    }

    private static IReadOnlySet<ulong> TryGetValidatedAapcsCallSites(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        IReadOnlyList<(ulong Address, Aarch64Instruction Instruction)> decodedInstructions,
        BoundedRelocationOffsetIndex relocationIndex,
        Aarch64HostContextProofContext? provisionalProofContext,
        IAarch64IndirectCallFunctionOwnerEvidenceProvider? functionOwnerEvidenceProvider)
    {
        if (selectedFunction.Size == 0
            || selectedFunction.Size % sizeof(uint) != 0
            || selectedFunction.Size / sizeof(uint) > Aarch64IndirectCallProofAnalyzer.MaximumProofInstructions)
        {
            return new HashSet<ulong>();
        }

        var selectedCount = checked((int)(selectedFunction.Size / sizeof(uint)));
        var selectedByAddress = decodedInstructions
            .Where(row => row.Address >= selectedFunction.Value
                && row.Address - selectedFunction.Value < selectedFunction.Size)
            .ToDictionary(row => row.Address, row => row.Instruction);
        if (!selectedByAddress.Values.Any(instruction => instruction.IsIndirectCall))
        {
            return new HashSet<ulong>();
        }

        var selectedRows = new List<Aarch64FunctionInstruction>(selectedCount);
        var bytes = file.Bytes.Span;
        for (var index = 0; index < selectedCount; index++)
        {
            var address = checked(selectedFunction.Value + checked((ulong)index * sizeof(uint)));
            if (!selectedByAddress.TryGetValue(address, out var instruction)
                || !file.LoadMap.TryVirtualAddressToFileOffset(
                    new VirtualAddress(address),
                    sizeof(uint),
                    out var fileOffset)
                || fileOffset.Value > (ulong)bytes.Length
                || sizeof(uint) > (ulong)bytes.Length - fileOffset.Value)
            {
                return new HashSet<ulong>();
            }

            var encoding = BinaryPrimitives.ReadUInt32LittleEndian(
                bytes.Slice(checked((int)fileOffset.Value), sizeof(uint)));
            selectedRows.Add(new Aarch64FunctionInstruction(
                fileOffset.Value,
                address,
                encoding,
                new Aarch64DecodeResult(Aarch64DecodeStatus.Decoded, instruction, string.Empty)));
        }

        return Aarch64IndirectCallProofAnalyzer.AnalyzeForClosedEntryCallEffects(
                file,
                selectedRows,
                selectedFunction,
                selectedFunction.Value,
                checked(selectedFunction.Value + selectedFunction.Size),
                provisionalProofContext,
                functionOwnerEvidenceProvider,
                relocationIndex.DynamicRelocations,
                relocationIndex.SectionRelocations,
                relocationIndex.DynamicNonPltCount,
                relocationIndex.DynamicPltCount)
            .ValidatedAapcsCallSites;
    }

    private static bool TryCreateGoFunctionOwnerInventory(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        BoundedRelocationOffsetIndex relocationIndex,
        out bool applicable,
        out Aarch64IndirectCallClosedEntryEvidence? evidence,
        out string? failureReason)
    {
        applicable = false;
        evidence = null;
        failureReason = null;
        if (file.Header.Machine != ElfConstants.MachineAarch64
            || file.Bytes.Length == 0
            || file.Bytes.Length > MaximumGoSourceBytes
            || selectedFunction.Size == 0
            || selectedFunction.Value > ulong.MaxValue - selectedFunction.Size
            || file.FunctionSymbols.Count(candidate => candidate == selectedFunction) != 1)
        {
            return false;
        }

        var goTable = GoPclntabFunctionTable.TryParse(
            file,
            MaximumGoPclntabBytes,
            MaximumGoFunctionCount);
        if (goTable is null
            || !goTable.TryResolve(selectedFunction.Value, out var selectedGoOwner)
            || selectedGoOwner is null
            || selectedGoOwner.FunctionSize != selectedFunction.Size)
        {
            return false;
        }

        applicable = true;
        if (!TryReadSectionNames(file, out var sectionNames))
        {
            return true;
        }

        var executableSections = file.SectionHeaders
            .Select((section, index) => (Section: section, Name: sectionNames[index], Index: index))
            .Where(row => (row.Section.Flags & ShfExecInstr) != 0)
            .OrderBy(row => row.Section.Address)
            .ToArray();
        if (!TryGetExecutableLoadSegments(file, MaximumGoSourceBytes, out _)
            || !TryValidateGoExecutableSections(file, executableSections)
            || !executableSections.Any(row => ContainsRange(
                row.Section.Address,
                row.Section.Size,
                selectedFunction.Value,
                selectedFunction.Size))
            || ContainsPoint(selectedFunction.Value, selectedFunction.Size, file.Header.Entry)
            || HasInteriorSymbolEntry(file, selectedFunction)
            || HasUnmodeledLoaderResolver(file, relocationIndex)
            || HasLoaderLifecycleEntryIntoRange(
                file,
                sectionNames,
                selectedFunction.Value,
                selectedFunction.Size,
                relocationIndex)
            || !TryGetRelrRelocationSlots(file, out var relrRelocationSlots)
            || HasRelocatedDataPointerIntoRange(
                file,
                selectedFunction.Value,
                selectedFunction.Size,
                relrRelocationSlots,
                relocationIndex)
            || HasRawDataPointerIntoInterior(
                file,
                selectedFunction.Value,
                selectedFunction.Size)
            || HasUnmodeledLoaderMutationOrInterposition(file, relrRelocationSlots, relocationIndex)
            || !TryCreateGoPltRouteInventory(
                file,
                sectionNames,
                relocationIndex,
                relrRelocationSlots,
                out var goPltRoutes)
            || !TryCreateWeakGotRouteInventory(
                file,
                relocationIndex,
                relrRelocationSlots,
                out var goWeakGotRoutes)
            || !TryValidateUnwindEntryInventory(
                file,
                sectionNames,
                selectedFunction,
                out var unwindIdentity,
                out _,
                out var ehFrameFdeRanges,
                allowGoPclntabExtent: true))
        {
            failureReason = "go-structural-preflight";
            return true;
        }

        foreach (var function in goTable.Functions)
        {
            if (function.FunctionSize == 0
                || function.FunctionAddress > ulong.MaxValue - function.FunctionSize
                || !executableSections.Any(row => ContainsRange(
                    row.Section.Address,
                    row.Section.Size,
                    function.FunctionAddress,
                    function.FunctionSize)))
            {
                failureReason = $"go-function-extent:{function.FunctionAddress:X}";
                return true;
            }
        }

        var sourceSha256 = Convert.ToHexString(SHA256.HashData(file.Bytes.Span));
        var routeMaterial = new StringBuilder();
        var decodedInstructions = new List<(ulong Address, Aarch64Instruction Instruction)>();
        var selectedInstructions = new List<(ulong Address, Aarch64Instruction Instruction)>();
        var directBranchTargets = new List<(ulong SourceAddress, ulong TargetAddress)>();
        var goWeakGotRouteRanges = new List<(ulong Start, ulong End)>();
        var goTextDataIslands = new List<(ulong Start, ulong End)>();
        var goTextTerminalUndefinedRanges = new List<(ulong Start, ulong End)>();
        var goTextGuardedTransferRanges = new List<(ulong Start, ulong End)>();
        var goTextIntraFunctionGuardedRanges = new List<(ulong OwnerStart, ulong OwnerEnd)>();
        var goValidatedJumpTableRanges = new List<(ulong TableStart, ulong TableEnd, ulong OwnerStart, ulong OwnerEnd)>();
        var goTextOffsetTargets = new List<ulong>();
        var goTextOffsetTargetsExamined = 0;
        var boundedGoBranchTargets = new List<(ulong SourceAddress, ulong TargetAddress)>();
        var decoder = new AsmStoneAdapter();
        ulong priorAddress = ulong.MaxValue;
        Aarch64Instruction? priorInstruction = null;
        var routeFacts = 0;
        if (!TryRecordExecutableDataRouteProbe(
                file,
                selectedFunction.Value,
                selectedFunction.Size,
                MaximumGoExecutableDataRouteProbeBytes,
                routeMaterial,
                out failureReason))
        {
            failureReason ??= "go-executable-data-route-probe";
            return true;
        }

        foreach (var sectionRow in executableSections)
        {
            var section = sectionRow.Section;
            routeMaterial.Append("code-section=")
                .Append(sectionRow.Index.ToString(CultureInfo.InvariantCulture)).Append(':')
                .Append(section.Address.ToString("X", CultureInfo.InvariantCulture)).Append(':')
                .Append(section.Offset.ToString("X", CultureInfo.InvariantCulture)).Append(':')
                .Append(section.Size.ToString("X", CultureInfo.InvariantCulture)).Append('\n');
            var sectionOffset = checked((int)section.Offset);
            var sectionSize = checked((int)section.Size);
            for (var relativeOffset = 0; relativeOffset < sectionSize; relativeOffset += sizeof(uint))
            {
                var address = checked(section.Address + (ulong)relativeOffset);
                var word = BinaryPrimitives.ReadUInt32LittleEndian(
                    file.Bytes.Span.Slice(sectionOffset + relativeOffset, sizeof(uint)));
                var decoded = decoder.Decode(word, address);
                if (!decoded.IsSuccess || decoded.Instruction is not { } instruction)
                {
                    if (TryReadGoSystemstackSwitchTerminalUndefined(
                            file,
                            goTable,
                            relocationIndex,
                            sectionRow.Section,
                            address,
                            word,
                            out var terminalSuffixStart,
                            out var terminalSuffixEnd,
                            out var terminalUndefinedDisposition))
                    {
                        if (!AppendGoRouteFact(
                                routeMaterial,
                                ref routeFacts,
                                address,
                                terminalUndefinedDisposition))
                        {
                            return true;
                        }

                        goTextTerminalUndefinedRanges.Add((terminalSuffixStart, terminalSuffixEnd));
                        relativeOffset = checked((int)(terminalSuffixEnd - section.Address) - sizeof(uint));
                        priorAddress = terminalSuffixEnd - sizeof(uint);
                        priorInstruction = null;
                        continue;
                    }

                    if (TryReadGoMorestackUndefinedReturnGuard(
                            file,
                            goTable,
                            relocationIndex,
                            sectionRow.Section,
                            address,
                            priorAddress,
                            priorInstruction,
                            word,
                            out var morestackSuffixStart,
                            out var morestackSuffixEnd,
                            out var morestackGuardDisposition))
                    {
                        if (!AppendGoRouteFact(
                                routeMaterial,
                                ref routeFacts,
                                address,
                                morestackGuardDisposition))
                        {
                            return true;
                        }

                        goTextTerminalUndefinedRanges.Add((morestackSuffixStart, morestackSuffixEnd));
                        relativeOffset = checked((int)(morestackSuffixEnd - section.Address) - sizeof(uint));
                        priorAddress = morestackSuffixEnd - sizeof(uint);
                        priorInstruction = null;
                        continue;
                    }

                    if (TryReadGoAbortNullDereferenceUndefinedTail(
                            file,
                            goTable,
                            relocationIndex,
                            sectionRow.Section,
                            address,
                            word,
                            out var runtimeAbortSuffixStart,
                            out var runtimeAbortSuffixEnd,
                            out var runtimeAbortDisposition))
                    {
                        if (!AppendGoRouteFact(
                                routeMaterial,
                                ref routeFacts,
                                address,
                                runtimeAbortDisposition))
                        {
                            return true;
                        }

                        goTextTerminalUndefinedRanges.Add((runtimeAbortSuffixStart, runtimeAbortSuffixEnd));
                        relativeOffset = checked((int)(runtimeAbortSuffixEnd - section.Address) - sizeof(uint));
                        priorAddress = runtimeAbortSuffixEnd - sizeof(uint);
                        priorInstruction = null;
                        continue;
                    }

                    if (TryReadGoRuntimeAbortTrap(
                            file,
                            goTable,
                            sectionRow.Section,
                            address,
                            priorAddress,
                            priorInstruction,
                            word,
                            out var abortTrapEnd,
                            out var abortTrapDisposition))
                    {
                        if (!AppendGoRouteFact(
                                routeMaterial,
                                ref routeFacts,
                                address,
                                abortTrapDisposition))
                        {
                            return true;
                        }

                        relativeOffset = checked((int)(abortTrapEnd - section.Address) - sizeof(uint));
                        priorAddress = abortTrapEnd - sizeof(uint);
                        priorInstruction = null;
                        continue;
                    }

                    if (TryReadGoAsyncPreemptTailPadding(
                            file,
                            goTable,
                            relocationIndex,
                            sectionRow.Section,
                            address,
                            priorAddress,
                            priorInstruction,
                            word,
                            out var asyncPreemptSuffixEnd,
                            out var asyncPreemptPaddingDisposition))
                    {
                        if (!AppendGoRouteFact(
                                routeMaterial,
                                ref routeFacts,
                                address,
                                asyncPreemptPaddingDisposition))
                        {
                            return true;
                        }

                        goTextDataIslands.Add((address, asyncPreemptSuffixEnd));
                        relativeOffset = checked((int)(asyncPreemptSuffixEnd - section.Address) - sizeof(uint));
                        priorAddress = asyncPreemptSuffixEnd - sizeof(uint);
                        priorInstruction = null;
                        continue;
                    }

                    if (IsGoReflectCallFrameSizeTableCandidate(
                            goTable,
                            address,
                            priorAddress,
                            priorInstruction))
                    {
                        if (!TryReadGoReflectCallFrameSizeTailTable(
                                file,
                                goTable,
                                relocationIndex,
                                sectionRow.Section,
                                address,
                                priorAddress,
                                priorInstruction,
                                out var frameTableEnd,
                                out var frameTableDisposition)
                            || !AppendGoRouteFact(
                                routeMaterial,
                                ref routeFacts,
                                address,
                                frameTableDisposition))
                        {
                            return true;
                        }

                        goTextDataIslands.Add((address, frameTableEnd));
                        relativeOffset = checked((int)(frameTableEnd - section.Address) - sizeof(uint));
                        priorAddress = frameTableEnd - sizeof(uint);
                        priorInstruction = null;
                        continue;
                    }

                    if (TryReadGoFunctionTailOffsetTable(
                            file,
                            goTable,
                            sectionRow.Section,
                            selectedFunction,
                            address,
                            priorAddress,
                            priorInstruction,
                            goTextOffsetTargets,
                            ref goTextOffsetTargetsExamined,
                            out var tableEnd,
                            out var tableDisposition)
                        || TryReadGoFunctionLiteralPoolTail(
                            file,
                            goTable,
                            relocationIndex,
                            relrRelocationSlots,
                            sectionRow.Section,
                            selectedFunction,
                            address,
                            address - sizeof(uint),
                            decoder,
                            out tableEnd,
                            out tableDisposition))
                    {
                        if (!AppendGoRouteFact(routeMaterial, ref routeFacts, address, tableDisposition))
                        {
                            return true;
                        }
                    }
                    else
                    {
                        failureReason = $"go-undecoded:{address:X}:{word:X8}:{(goTable.TryResolveContaining(address, out var uOwner) ? uOwner.Name : "outside")}";
                        return true;
                    }

                    goTextDataIslands.Add((address, tableEnd));
                    relativeOffset = checked((int)(tableEnd - section.Address) - sizeof(uint));
                    priorAddress = tableEnd - sizeof(uint);
                    priorInstruction = null;
                    continue;
                }

                var isSelectedInstruction = ContainsPoint(selectedFunction.Value, selectedFunction.Size, address);
                if (decodedInstructions.Count >= HostContextLinkRegisterRouteInventory.MaximumInstructions)
                {
                    failureReason = $"go-link-register-instruction-cap:{address:X}";
                    return true;
                }

                decodedInstructions.Add((address, instruction));
                if (isSelectedInstruction)
                {
                    if (selectedInstructions.Count >= HostContextLinkRegisterRouteInventory.MaximumInstructions)
                    {
                        return true;
                    }

                    selectedInstructions.Add((address, instruction));
                }

                if (priorAddress != ulong.MaxValue
                    && priorAddress <= ulong.MaxValue - sizeof(uint)
                    && priorAddress + sizeof(uint) == address
                    && address == selectedFunction.Value
                    && !ContainsPoint(selectedFunction.Value, selectedFunction.Size, priorAddress)
                    && priorInstruction is not null
                    && CanFallThrough(priorInstruction))
                {
                    return true;
                }

                if (IsUnmodeledExceptionControlTransfer(instruction.Mnemonic))
                {
                    var hasGoOwner = goTable.TryResolveContaining(address, out var exceptionOwner);
                    failureReason = $"go-exception:{address:X}:{instruction.Mnemonic}:{(hasGoOwner ? exceptionOwner!.Name : "outside")}";
                    return true;
                }

                if (instruction.ControlFlow == Aarch64ControlFlowKind.Return
                    && !IsOrdinaryLinkRegisterReturn(instruction))
                {
                    return true;
                }

                string? goX27FailureReason = null;
                if (instruction.ControlFlow == Aarch64ControlFlowKind.IndirectBranch)
                {
                    if (!isSelectedInstruction || !instruction.IsIndirectCall)
                    {
                        if (!isSelectedInstruction
                            && !instruction.IsIndirectCall
                            && goPltRoutes.TryGetDisposition(address, out var pltDisposition)
                            && IsIndirectBranchRegister(instruction, 17)
                            && !HasRelocationAt(file, relocationIndex, address))
                        {
                            if (!AppendGoRouteFact(routeMaterial, ref routeFacts, address, pltDisposition))
                            {
                                failureReason = $"go-route-cap:{address:X}";
                                return true;
                            }
                        }
                        else if (!isSelectedInstruction
                            && !instruction.IsIndirectCall
                            && IsIndirectBranchRegister(instruction, 16)
                            && TryResolveWeakGotLoad(
                                file,
                                address,
                                16,
                                decoder,
                                goWeakGotRoutes,
                                relocationIndex,
                                out var weakHookSymbol,
                                out var weakGotRange))
                        {
                            goWeakGotRouteRanges.Add(weakGotRange);
                            if (!AppendGoRouteFact(routeMaterial, ref routeFacts, address, $"weak-dynamic-hook:{weakHookSymbol}"))
                            {
                                failureReason = $"go-route-cap:{address:X}";
                                return true;
                            }
                        }
                        else if (!isSelectedInstruction
                            && !instruction.IsIndirectCall
                            && IsIndirectBranchRegister(instruction, 27)
                            && goTable.TryResolveContaining(address, out var tableOwner)
                            && TryClassifyGoGuardedIndexedX27Table(
                                file,
                                goTable,
                                tableOwner,
                                relocationIndex,
                                relrRelocationSlots,
                                goPltRoutes,
                                selectedFunction,
                                decoder,
                                address,
                                instruction,
                                out var tableDisposition,
                                out var tableTargets,
                                out var guardedRange,
                                out var ownerGuardedRange,
                                out var validatedTableRange,
                                out goX27FailureReason))
                        {
                            if (!AppendGoRouteFact(routeMaterial, ref routeFacts, address, tableDisposition))
                            {
                                failureReason = $"go-route-cap:{address:X}";
                                return true;
                            }

                            foreach (var branchTarget in tableTargets)
                            {
                                boundedGoBranchTargets.Add((address, branchTarget));
                            }

                            if (guardedRange is { } transferRange)
                            {
                                goTextGuardedTransferRanges.Add(transferRange);
                            }

                            if (ownerGuardedRange is { } intraFunctionRange)
                            {
                                goTextIntraFunctionGuardedRanges.Add(intraFunctionRange);
                            }

                            if (validatedTableRange is { } tableRange)
                            {
                                goValidatedJumpTableRanges.Add(tableRange);
                            }
                        }
                        else
                        {
                            // Pclntab and FDE ranges bound the call site's source,
                            // not a computed destination. Only exact PLT, weak
                            // hook, and validated read-only indexed-table routes
                            // are admitted; runtime resume/callback branches stay
                            // unresolved.
                            failureReason = goX27FailureReason is { } routeFailure
                                ? $"go-intra-function-cfg:{routeFailure}"
                                : $"go-unbounded-computed-transfer:{address:X}:{instruction.Mnemonic}";
                            return true;
                        }
                    }
                }

                if (instruction.ControlFlow is Aarch64ControlFlowKind.DirectBranch
                        or Aarch64ControlFlowKind.ConditionalBranch
                        or Aarch64ControlFlowKind.DirectCall)
                {
                    var target = instruction.DirectTarget;
                    var targetIsInSelectedExtent = target is { } directTarget
                        && ContainsPoint(selectedFunction.Value, selectedFunction.Size, directTarget);
                    var isExactExternalEntry = !isSelectedInstruction
                        && target == selectedFunction.Value;
                    if (target is null
                        || HasRelocationAt(file, relocationIndex, address)
                        || (!isSelectedInstruction && targetIsInSelectedExtent && !isExactExternalEntry)
                        || (isSelectedInstruction
                            && instruction.ControlFlow == Aarch64ControlFlowKind.DirectCall
                            && targetIsInSelectedExtent))
                    {
                        return true;
                    }

                    if (goPltRoutes.IsInCodeRange(target.Value)
                        && (instruction.ControlFlow != Aarch64ControlFlowKind.DirectCall
                            || !goPltRoutes.IsExactStubEntry(target.Value)))
                    {
                        failureReason = $"go-nonentry-plt-transfer:{address:X}:{target.Value:X}";
                        return true;
                    }

                    if (!AppendGoRouteFact(
                        routeMaterial,
                        ref routeFacts,
                        address,
                        $"{instruction.Mnemonic}:{target.Value.ToString("X", CultureInfo.InvariantCulture)}"))
                    {
                        return true;
                    }

                    directBranchTargets.Add((address, target.Value));
                }

                if (word == 0x14000000u
                    && address <= ulong.MaxValue - sizeof(uint)
                    && TryGetGoLiteralPoolCandidateAfterSelfLoop(
                        file,
                        goTable,
                        relocationIndex,
                        relrRelocationSlots,
                        sectionRow.Section,
                        selectedFunction,
                        address,
                        decoder,
                        out var poolEnd,
                        out var poolDisposition))
                {
                    if (!AppendGoRouteFact(routeMaterial, ref routeFacts, address + sizeof(uint), poolDisposition))
                    {
                        return true;
                    }

                    goTextDataIslands.Add((address + sizeof(uint), poolEnd));
                    relativeOffset = checked((int)(poolEnd - section.Address) - sizeof(uint));
                    priorAddress = poolEnd - sizeof(uint);
                    priorInstruction = null;
                    continue;
                }

                priorAddress = address;
                priorInstruction = instruction;
            }
        }

        if (HasGoProtectedRangeIngress(
                file,
                sectionNames,
                goTable,
                relocationIndex,
                relrRelocationSlots,
                directBranchTargets,
                boundedGoBranchTargets,
                goTextOffsetTargets,
                goTextDataIslands,
                goTextTerminalUndefinedRanges,
                goTextGuardedTransferRanges,
                goTextIntraFunctionGuardedRanges,
                goValidatedJumpTableRanges,
                ehFrameFdeRanges,
                goWeakGotRouteRanges))
        {
            failureReason = "go-protected-range-ingress";
            return true;
        }

        var goFunctionEntryRanges = goTable.Functions
            .Select(function => (
                Start: function.FunctionAddress,
                End: checked(function.FunctionAddress + function.FunctionSize)))
            .Concat(ehFrameFdeRanges.Select(range => (Start: range.Start, End: range.End)))
            .ToArray();
        var directCallSites = decodedInstructions
            .Where(row => row.Instruction.ControlFlow == Aarch64ControlFlowKind.DirectCall)
            .Select(row => row.Address)
            .ToHashSet();
        var directCallTargets = directBranchTargets
            .Where(edge => directCallSites.Contains(edge.SourceAddress))
            .Select(edge => edge.TargetAddress)
            .ToHashSet();
        var linkRegisterInstructions = decodedInstructions
            .Where(row => goPltRoutes.ShouldIncludeInLinkRegisterInventory(row.Address, directCallTargets))
            .ToArray();
        if (!TryGetReachableSelectedInstructions(
                selectedFunction,
                selectedInstructions,
                out var reachableSelectedInstructions)
            || reachableSelectedInstructions.Count == 0)
        {
            failureReason = "go-selected-function-closure";
            return true;
        }

        if (!HostContextLinkRegisterRouteInventory.IsClosed(
                file,
                sectionNames,
                selectedFunction,
                linkRegisterInstructions,
                relocationIndex,
                out var linkRouteFailure,
                goFunctionEntryRanges,
                requireKnownRootInstructions: true,
                noInteriorEntryRanges: goWeakGotRouteRanges
                    .Concat(goPltRoutes.EntryRootForbiddenRanges)
                    .ToArray(),
                validatedIndirectBranchTargets: boundedGoBranchTargets,
                recognizedTerminalRanges: goTextTerminalUndefinedRanges,
                entryRootForbiddenRanges: goPltRoutes.EntryRootForbiddenRanges,
                linkRegisterGuardedTransferRanges: goTextGuardedTransferRanges,
                linkRegisterIntraFunctionOwnerRanges: goTextIntraFunctionGuardedRanges,
                validatedAapcsCallTargets: goPltRoutes.ExactStubEntries))
        {
            failureReason = $"go-image-link-register-route-closure:{linkRouteFailure}";
            return true;
        }

        var routeDigest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(routeMaterial.ToString())))
            .ToLowerInvariant();
        var identityMaterial = new StringBuilder("go-function-owner-closed-entry-inventory-v1\n")
            .Append("function=").Append(selectedFunction.Value.ToString("X", CultureInfo.InvariantCulture)).Append(':')
            .Append((selectedFunction.Value + selectedFunction.Size).ToString("X", CultureInfo.InvariantCulture)).Append('\n')
            .Append("source=").Append(sourceSha256).Append('\n')
            .Append("go-text-start=").Append(goTable.TextStart.ToString("X", CultureInfo.InvariantCulture)).Append('\n')
            .Append("go-function-count=").Append(goTable.Functions.Count.ToString(CultureInfo.InvariantCulture)).Append('\n')
            .Append("go-owner=").Append(selectedGoOwner.OwnerIdentity).Append('\n')
            .Append("unwind=").Append(unwindIdentity).Append('\n')
            .Append("route-count=").Append(routeFacts.ToString(CultureInfo.InvariantCulture)).Append('\n')
            .Append("route-digest=").Append(routeDigest).Append('\n');
        evidence = new Aarch64IndirectCallClosedEntryEvidence(
            selectedFunction.Value,
            checked(selectedFunction.Value + selectedFunction.Size),
            sourceSha256,
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identityMaterial.ToString())))
                .ToLowerInvariant());
        return true;
    }

    private static bool TryReadGoFunctionTailOffsetTable(
        ElfFile file,
        GoPclntabFunctionTable goTable,
        SectionHeader section,
        ElfFunctionSymbol selectedFunction,
        ulong tableStart,
        ulong precedingAddress,
        Aarch64Instruction? precedingInstruction,
        List<ulong> textOffsetTargets,
        ref int textOffsetTargetsExamined,
        out ulong tableEnd,
        out string disposition)
    {
        tableEnd = default;
        disposition = string.Empty;
        if (precedingInstruction is null
            || precedingAddress > ulong.MaxValue - sizeof(uint)
            || precedingAddress + sizeof(uint) != tableStart
            || precedingInstruction.ControlFlow != Aarch64ControlFlowKind.DirectBranch
            || precedingInstruction.DirectTarget != precedingAddress
            || !goTable.TryResolveContaining(precedingAddress, out var owner)
            || owner.FunctionSize > ulong.MaxValue - owner.FunctionAddress)
        {
            return false;
        }

        tableEnd = owner.FunctionAddress + owner.FunctionSize;
        var tableSize = tableEnd >= tableStart ? tableEnd - tableStart : 0;
        if (tableSize < 2 * sizeof(uint)
            || tableSize > MaximumGoFunctionTailOffsetTableBytes
            || tableSize % sizeof(uint) != 0
            || !ContainsRange(section.Address, section.Size, tableStart, tableSize))
        {
            return false;
        }

        var count = checked((int)(tableSize / sizeof(uint)));
        if (!TryReadCodeWord(file, tableEnd - sizeof(uint), out var finalWord))
        {
            return false;
        }

        var hasZeroTerminator = finalWord == 0;
        var targetCount = count - (hasZeroTerminator ? 1 : 0);
        if (targetCount == 0)
        {
            return false;
        }

        for (var index = 0; index < targetCount; index++)
        {
            var address = checked(tableStart + ((ulong)index * sizeof(uint)));
            if (!TryReadCodeWord(file, address, out var textOffset))
            {
                return false;
            }

            if (textOffset % sizeof(uint) != 0
                || goTable.TextStart > ulong.MaxValue - textOffset)
            {
                return false;
            }

            var target = goTable.TextStart + textOffset;
            var hasTargetOwner = goTable.TryResolveContaining(target, out var targetOwner);
            if (!hasTargetOwner
                || (ContainsPoint(selectedFunction.Value, selectedFunction.Size, target)
                    && target != selectedFunction.Value)
                || textOffsetTargetsExamined >= MaximumGoRouteFacts)
            {
                return false;
            }

            textOffsetTargetsExamined++;
            textOffsetTargets.Add(target);
        }

        if (!file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(tableStart),
                tableSize,
                out var tableFileOffset)
            || tableFileOffset.Value > (ulong)file.Bytes.Length
            || tableSize > (ulong)file.Bytes.Length - tableFileOffset.Value)
        {
            return false;
        }

        var digest = Convert.ToHexString(SHA256.HashData(file.Bytes.Span.Slice(
                checked((int)tableFileOffset.Value),
                checked((int)tableSize))))
            .ToLowerInvariant();
        disposition = $"go-pclntab-text-offset-table:{targetCount}:{digest}";
        return true;
    }

    private static bool TryGetGoLiteralPoolCandidateAfterSelfLoop(
        ElfFile file,
        GoPclntabFunctionTable goTable,
        BoundedRelocationOffsetIndex relocations,
        IReadOnlyList<ulong> relrRelocationSlots,
        SectionHeader section,
        ElfFunctionSymbol selectedFunction,
        ulong selfLoopAddress,
        AsmStoneAdapter decoder,
        out ulong tailEnd,
        out string disposition)
    {
        tailEnd = default;
        disposition = string.Empty;
        var tailStart = checked(selfLoopAddress + sizeof(uint));
        if (!goTable.TryResolveContaining(selfLoopAddress, out var owner)
            || string.Equals(owner.Name, "runtime.asyncPreempt", StringComparison.Ordinal)
            || owner.FunctionSize > ulong.MaxValue - owner.FunctionAddress
            || tailStart >= owner.FunctionAddress + owner.FunctionSize
            || !goTable.TryResolveContaining(tailStart, out var tailOwner)
            || tailOwner != owner)
        {
            return false;
        }

        tailEnd = owner.FunctionAddress + owner.FunctionSize;
        var tailSize = tailEnd - tailStart;
        if (tailSize > MaximumGoFunctionTailOffsetTableBytes
            || tailSize % sizeof(uint) != 0
            || !ContainsRange(section.Address, section.Size, tailStart, tailSize))
        {
            return false;
        }

        // Preserve strict reflect.call frame-table contract and tail-offset table checks.
        if (TryParseGoReflectCallFrameMaximum(owner.Name, out _))
        {
            return TryReadGoReflectCallFrameSizeTailTable(
                file,
                goTable,
                relocations,
                section,
                tailStart,
                selfLoopAddress,
                decoder.Decode(0x14000000u, selfLoopAddress).Instruction,
                out tailEnd,
                out disposition);
        }

        var hasUndecodedOrLiteralPoolNeed = false;
        for (var addr = tailStart; addr < tailEnd; addr += sizeof(uint))
        {
            if (TryReadCodeWord(file, addr, out var tailWord)
                && (!decoder.Decode(tailWord, addr).IsSuccess || (tailWord != 0 && tailWord <= 0x0FFFFFFFu)))
            {
                hasUndecodedOrLiteralPoolNeed = true;
                break;
            }
        }

        if (!hasUndecodedOrLiteralPoolNeed)
        {
            return false;
        }

        var dummyTargets = new List<ulong>();
        var dummyExamined = 0;
        var selfLoopInstruction = decoder.Decode(0x14000000u, selfLoopAddress).Instruction;
        if (TryReadGoFunctionTailOffsetTable(
                file,
                goTable,
                section,
                selectedFunction,
                tailStart,
                selfLoopAddress,
                selfLoopInstruction,
                dummyTargets,
                ref dummyExamined,
                out var offsetEnd,
                out var offsetDisposition))
        {
            if (HasAnySelectedInteriorTextOffset(file, goTable, selectedFunction, tailStart, offsetEnd))
            {
                return false;
            }

            tailEnd = offsetEnd;
            disposition = offsetDisposition;
            return true;
        }

        return TryReadGoFunctionLiteralPoolTail(
            file,
            goTable,
            relocations,
            relrRelocationSlots,
            section,
            selectedFunction,
            tailStart,
            selfLoopAddress,
            decoder,
            out tailEnd,
            out disposition);
    }

    private static bool TryReadGoFunctionLiteralPoolTail(
        ElfFile file,
        GoPclntabFunctionTable goTable,
        BoundedRelocationOffsetIndex relocations,
        IReadOnlyList<ulong> relrRelocationSlots,
        SectionHeader section,
        ElfFunctionSymbol selectedFunction,
        ulong tableStart,
        ulong selfLoopAddress,
        AsmStoneAdapter decoder,
        out ulong tableEnd,
        out string disposition)
    {
        tableEnd = default;
        disposition = string.Empty;
        if (tableStart < sizeof(uint)
            || selfLoopAddress + sizeof(uint) != tableStart
            || !TryReadCodeWord(file, selfLoopAddress, out var selfLoopWord)
            || selfLoopWord != 0x14000000u
            || !goTable.TryResolveContaining(selfLoopAddress, out var owner)
            || string.Equals(owner.Name, "runtime.asyncPreempt", StringComparison.Ordinal)
            || TryParseGoReflectCallFrameMaximum(owner.Name, out _)
            || owner.FunctionSize > ulong.MaxValue - owner.FunctionAddress)
        {
            return false;
        }

        tableEnd = owner.FunctionAddress + owner.FunctionSize;
        var tableSize = tableEnd >= tableStart ? tableEnd - tableStart : 0;
        if (tableSize < sizeof(uint)
            || tableSize > MaximumGoFunctionTailOffsetTableBytes
            || tableSize % sizeof(uint) != 0
            || !ContainsRange(section.Address, section.Size, tableStart, tableSize)
            || relocations.HasAnyInRange(file, tableStart, tableSize)
            || HasRelrRelocationInRange(relrRelocationSlots, tableStart, tableSize))
        {
            return false;
        }

        var wordCount = checked((int)(tableSize / sizeof(uint)));
        var words = new uint[wordCount];
        for (var index = 0; index < wordCount; index++)
        {
            if (!TryReadCodeWord(file, tableStart + ((ulong)index * sizeof(uint)), out words[index]))
            {
                return false;
            }
        }

        var nonZeroCount = wordCount;
        while (nonZeroCount > 0 && words[nonZeroCount - 1] == 0)
        {
            nonZeroCount--;
        }

        if (nonZeroCount == 0
            || HasAnySelectedInteriorTextOffset(
                file,
                goTable,
                selectedFunction,
                tableStart,
                tableStart + ((ulong)nonZeroCount * sizeof(uint))))
        {
            return false;
        }

        CollectGoOwnerLiteralReferences(
            file,
            owner.FunctionAddress,
            selfLoopAddress,
            decoder,
            out var literalTargets,
            out var splitImmediates);
        for (var index = 0; index < nonZeroCount; index++)
        {
            var entryAddress = tableStart + ((ulong)index * sizeof(uint));
            if (!literalTargets.Contains(entryAddress) && !splitImmediates.Contains(words[index]))
            {
                return false;
            }
        }

        if (!file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(tableStart),
                tableSize,
                out var tableFileOffset)
            || tableFileOffset.Value > (ulong)file.Bytes.Length
            || tableSize > (ulong)file.Bytes.Length - tableFileOffset.Value)
        {
            return false;
        }

        var digest = Convert.ToHexString(SHA256.HashData(file.Bytes.Span.Slice(
                checked((int)tableFileOffset.Value),
                checked((int)tableSize))))
            .ToLowerInvariant();
        disposition = $"go-function-literal-pool-tail:{nonZeroCount}:{digest}";
        return true;
    }

    private static bool HasAnySelectedInteriorTextOffset(
        ElfFile file,
        GoPclntabFunctionTable goTable,
        ElfFunctionSymbol selectedFunction,
        ulong tableStart,
        ulong tableEnd)
    {
        for (var address = tableStart; address < tableEnd; address += sizeof(uint))
        {
            if (!TryReadCodeWord(file, address, out var word)
                || word == 0
                || word % sizeof(uint) != 0
                || goTable.TextStart > ulong.MaxValue - word)
            {
                continue;
            }

            var target = goTable.TextStart + word;
            if (ContainsPoint(selectedFunction.Value, selectedFunction.Size, target)
                && target != selectedFunction.Value)
            {
                return true;
            }
        }

        return false;
    }

    private static void CollectGoOwnerLiteralReferences(
        ElfFile file,
        ulong functionStart,
        ulong selfLoopAddress,
        AsmStoneAdapter decoder,
        out HashSet<ulong> literalTargets,
        out HashSet<uint> splitImmediates)
    {
        literalTargets = new HashSet<ulong>();
        splitImmediates = new HashSet<uint>();
        var activeHi12 = new Dictionary<int, uint>();
        for (var address = functionStart; address < selfLoopAddress; address += sizeof(uint))
        {
            if (!TryReadCodeWord(file, address, out var word))
            {
                continue;
            }

            var top = word & 0xFF000000u;
            if (top is 0x18000000u or 0x58000000u or 0x98000000u or 0x1C000000u or 0x5C000000u or 0x9C000000u)
            {
                var rawImm19 = (word >> 5) & 0x7FFFFu;
                var signedImm19 = unchecked((int)(rawImm19 << 13)) >> 13;
                var delta = (long)signedImm19 * sizeof(uint);
                var target = delta >= 0
                    ? address + (ulong)delta
                    : (address >= (ulong)(-delta) ? address - (ulong)(-delta) : 0UL);
                var widthBytes = top == 0x9C000000u ? 16UL : top is 0x58000000u or 0x5C000000u ? 8UL : 4UL;
                for (ulong offset = 0; offset < widthBytes; offset += sizeof(uint))
                {
                    if (target > 0)
                    {
                        literalTargets.Add(target + offset);
                    }
                }
            }

            if ((word & 0xFFC00000u) is 0x91400000u or 0xD1400000u)
            {
                var rd = (int)(word & 31);
                var hi12 = ((word >> 10) & 0xFFFu) << 12;
                activeHi12[rd] = hi12;
                continue;
            }

            var rn = (int)((word >> 5) & 31);
            if (activeHi12.TryGetValue(rn, out var baseHi12))
            {
                uint? lo = (word & 0xFFC00000u) switch
                {
                    0xF9000000u or 0xF9400000u or 0xFD000000u or 0xFD400000u => ((word >> 10) & 0xFFFu) * 8u,
                    0xB9000000u or 0xB9400000u or 0xBD000000u or 0xBD400000u or 0xB9800000u => ((word >> 10) & 0xFFFu) * 4u,
                    0x79000000u or 0x79400000u or 0x7D000000u or 0x7D400000u or 0x79800000u => ((word >> 10) & 0xFFFu) * 2u,
                    0x39000000u or 0x39400000u or 0x39800000u or 0x39C00000u => (word >> 10) & 0xFFFu,
                    0x91000000u or 0xD1000000u => (word >> 10) & 0xFFFu,
                    _ => null,
                };
                if ((word & 0xFFF00000u) is 0x3D800000u or 0x3DC00000u)
                {
                    lo = ((word >> 10) & 0xFFFu) * 16u;
                }

                if (lo is { } lowOffset)
                {
                    splitImmediates.Add(baseHi12 + lowOffset);
                }
            }

            var decodedInstruction = decoder.Decode(word, address).Instruction;
            if (decodedInstruction is { ControlFlow: not Aarch64ControlFlowKind.None })
            {
                activeHi12.Clear();
            }
            else if (decodedInstruction is not null)
            {
                foreach (var destination in GetGeneralDestinationRegisters(decodedInstruction))
                {
                    activeHi12.Remove(destination);
                }
            }
        }
    }

    private static bool TryReadGoRuntimeAbortTrap(
        ElfFile file,
        GoPclntabFunctionTable goTable,
        SectionHeader section,
        ulong address,
        ulong precedingAddress,
        Aarch64Instruction? precedingInstruction,
        uint undefinedWord,
        out ulong trapPrefixEnd,
        out string disposition)
    {
        trapPrefixEnd = default;
        disposition = string.Empty;
        if (address < 2 * sizeof(uint)
            || precedingInstruction is null
            || precedingAddress > ulong.MaxValue - sizeof(uint)
            || precedingAddress + sizeof(uint) != address
            || precedingInstruction.Encoding != 0xF9000000
            || address > ulong.MaxValue - (2 * sizeof(uint)))
        {
            return false;
        }

        var haveMove = TryReadCodeWord(file, address - (2 * sizeof(uint)), out var zeroRegisterMove);
        var haveUndefined = TryReadCodeWord(file, address + sizeof(uint), out var undefinedInstruction);
        var haveMoveOwner = goTable.TryResolveContaining(address - (2 * sizeof(uint)), out var moveOwner);
        var haveStoreOwner = goTable.TryResolveContaining(precedingAddress, out var storeOwner);
        var haveTrapOwner = goTable.TryResolveContaining(address, out var trapOwner);
        var haveUndefinedOwner = goTable.TryResolveContaining(address + sizeof(uint), out var undefinedOwner);
        var ownersMatch = haveMoveOwner
            && haveStoreOwner
            && haveTrapOwner
            && haveUndefinedOwner
            && moveOwner == storeOwner
            && moveOwner == trapOwner
            && moveOwner == undefinedOwner;
        var rangeIsBounded = ContainsRange(
            section.Address,
            section.Size,
            address - (2 * sizeof(uint)),
            4 * sizeof(uint));
        var sequenceMatches = ownersMatch
            && haveMove
            && haveUndefined
            && TryClassifyGoRuntimeAbortTrapWords(
                trapOwner.Name,
                trapOwner.FunctionAddress,
                trapOwner.FunctionSize,
                address,
                zeroRegisterMove,
                precedingInstruction.Encoding,
                undefinedWord,
                undefinedInstruction,
                out disposition);
        if (!rangeIsBounded || !sequenceMatches)
        {
            return false;
        }

        trapPrefixEnd = checked(address + (2 * sizeof(uint)));
        return true;
    }


    private static bool TryResolveAarch64AdrpAddTarget(
        ulong adrpAddress,
        uint adrpWord,
        uint addWord,
        int register,
        out ulong target)
    {
        target = default;
        if (register is < 0 or > 30
            || (adrpWord & 0x9F00001F) != (0x90000000u | (uint)register)
            || (addWord & 0xFFC003FF) != (0x91000000u | ((uint)register << 5) | (uint)register))
        {
            return false;
        }

        var immediate = ((adrpWord >> 29) & 0x3) | (((adrpWord >> 5) & 0x7FFFF) << 2);
        var signedPageDelta = unchecked((int)(immediate << 11)) >> 11;
        var scaledPageDelta = (long)signedPageDelta << 12;
        var pageAddress = adrpAddress & ~0xFFFUL;
        if (scaledPageDelta < 0)
        {
            var magnitude = checked((ulong)-scaledPageDelta);
            if (pageAddress < magnitude)
            {
                return false;
            }

            pageAddress -= magnitude;
        }
        else
        {
            var magnitude = checked((ulong)scaledPageDelta);
            if (pageAddress > ulong.MaxValue - magnitude)
            {
                return false;
            }

            pageAddress += magnitude;
        }

        var addImmediate = (ulong)((addWord >> 10) & 0xFFF);
        if (pageAddress > ulong.MaxValue - addImmediate)
        {
            return false;
        }

        target = pageAddress + addImmediate;
        return true;
    }



    private static bool TryReadGoAsyncPreemptTailPadding(
        ElfFile file,
        GoPclntabFunctionTable goTable,
        BoundedRelocationOffsetIndex relocations,
        SectionHeader section,
        ulong address,
        ulong precedingAddress,
        Aarch64Instruction? precedingInstruction,
        uint paddingWord,
        out ulong suffixEnd,
        out string disposition)
    {
        suffixEnd = default;
        disposition = string.Empty;
        if (paddingWord != 0xFFFFFE10
            || precedingInstruction is null
            || precedingAddress > ulong.MaxValue - sizeof(uint)
            || precedingAddress + sizeof(uint) != address
            || precedingInstruction.Encoding != 0x14000000
            || precedingInstruction.DirectTarget != precedingAddress
            || !goTable.TryResolveContaining(address, out var owner)
            || !string.Equals(owner.Name, "runtime.asyncPreempt", StringComparison.Ordinal)
            || owner.FunctionAddress > ulong.MaxValue - owner.FunctionSize
            || address != owner.FunctionAddress + owner.FunctionSize - (2 * sizeof(uint))
            || !ContainsRange(section.Address, section.Size, address, 2 * sizeof(uint))
            || relocations.HasAnyInRange(file, address, 2 * sizeof(uint))
            || !goTable.TryResolveContaining(address - (2 * sizeof(uint)), out var branchOwner)
            || branchOwner != owner
            || !TryReadCodeWord(file, address - (2 * sizeof(uint)), out var restorePcBranch)
            || restorePcBranch != 0xD61F0360
            || !TryReadCodeWord(file, address + sizeof(uint), out var finalPadding)
            || finalPadding != 0xFFFFFFFF
            || !file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(address),
                2 * sizeof(uint),
                out var fileOffset)
            || fileOffset.Value > (ulong)file.Bytes.Length
            || 2 * sizeof(uint) > (ulong)file.Bytes.Length - fileOffset.Value)
        {
            return false;
        }

        suffixEnd = address + (2 * sizeof(uint));
        var digest = Convert.ToHexString(SHA256.HashData(file.Bytes.Span.Slice(
                checked((int)fileOffset.Value),
                2 * sizeof(uint))))
            .ToLowerInvariant();
        disposition = $"go-runtime-async-preempt-tail-padding:{digest}";
        return true;
    }


    private static bool TryClassifyGoGuardedIndexedX27Table(
        ElfFile file,
        GoPclntabFunctionTable goTable,
        GoPclntabFunctionTable.GoPclntabFunctionEntry owner,
        BoundedRelocationOffsetIndex relocations,
        IReadOnlyList<ulong> relrRelocationSlots,
        GoPltRouteInventory goPltRoutes,
        ElfFunctionSymbol selectedFunction,
        AsmStoneAdapter decoder,
        ulong branchAddress,
        Aarch64Instruction branch,
        out string disposition,
        out IReadOnlyList<ulong> branchTargets,
        out (ulong Start, ulong End)? guardedTransferRange,
        out (ulong OwnerStart, ulong OwnerEnd)? intraFunctionOwnerGuardedRange,
        out (ulong TableStart, ulong TableEnd, ulong OwnerStart, ulong OwnerEnd)? validatedJumpTableRange,
        out string? failureReason)
    {
        disposition = string.Empty;
        branchTargets = Array.Empty<ulong>();
        guardedTransferRange = null;
        intraFunctionOwnerGuardedRange = null;
        validatedJumpTableRange = null;
        failureReason = null;
        if (branchAddress < 16
            || branchAddress > ulong.MaxValue - sizeof(uint)
            || owner.FunctionSize > ulong.MaxValue - owner.FunctionAddress
            || branchAddress + sizeof(uint) > owner.FunctionAddress + owner.FunctionSize
            || branch.Encoding != 0xD61F0360u
            || !branch.Mnemonic.Equals("BR", StringComparison.OrdinalIgnoreCase)
            || !TryReadCodeWord(file, branchAddress - sizeof(uint), out var loadWord)
            || (loadWord & 0xFFE0FC1Fu) != 0xF860781Bu
            || !TryReadCodeWord(file, branchAddress - (2 * sizeof(uint)), out var addWord)
            || !TryReadCodeWord(file, branchAddress - (3 * sizeof(uint)), out var adrpWord))
        {
            return false;
        }

        var indexRegister = (int)((loadWord >> 16) & 31);
        var baseRegister = (int)((loadWord >> 5) & 31);
        var adrpAddress = branchAddress - (3 * sizeof(uint));
        if (baseRegister == indexRegister
            || baseRegister is 27 or 31
            || indexRegister is 27 or 31
            || adrpAddress < owner.FunctionAddress
            || !TryResolveAarch64AdrpAddTarget(adrpAddress, adrpWord, addWord, baseRegister, out var tableAddress)
            || tableAddress % sizeof(ulong) != 0)
        {
            return false;
        }

        if (TryClassifyStraightLineBhiIndexedX27Table(
                file,
                owner,
                decoder,
                adrpAddress,
                branchAddress,
                indexRegister,
                out var sequenceStart,
                out var tableEntryCount,
                out var guardIdentity)
            && ValidateGoReadOnlyIndexedJumpTable(
                file,
                relocations,
                relrRelocationSlots,
                goPltRoutes,
                selectedFunction,
                sequenceStart,
                guardedStart: sequenceStart + sizeof(uint),
                branchAddress,
                tableAddress,
                tableEntryCount,
                singleConstIndex: null,
                guardIdentity,
                out disposition,
                out branchTargets,
                out guardedTransferRange))
        {
            validatedJumpTableRange = (
                tableAddress,
                checked(tableAddress + ((ulong)tableEntryCount * sizeof(ulong))),
                owner.FunctionAddress,
                checked(owner.FunctionAddress + owner.FunctionSize));
            return true;
        }

        if (TryClassifyConstantIndexX27Table(
                file,
                owner,
                adrpAddress,
                indexRegister,
                out var movAddress,
                out var constIndex)
            && ValidateGoReadOnlyIndexedJumpTable(
                file,
                relocations,
                relrRelocationSlots,
                goPltRoutes,
                selectedFunction,
                movAddress,
                guardedStart: movAddress + sizeof(uint),
                branchAddress,
                tableAddress,
                tableEntryCount: constIndex + 1,
                singleConstIndex: constIndex,
                $"const-idx-{constIndex}-x{indexRegister}-x{baseRegister}",
                out disposition,
                out branchTargets,
                out guardedTransferRange))
        {
            validatedJumpTableRange = (
                checked(tableAddress + ((ulong)constIndex * sizeof(ulong))),
                checked(tableAddress + (((ulong)constIndex + 1) * sizeof(ulong))),
                owner.FunctionAddress,
                checked(owner.FunctionAddress + owner.FunctionSize));
            return true;
        }

        if (!TryProveGoIntraFunctionCfgIndexedX27Bound(
                file,
                goTable,
                owner,
                relocations,
                relrRelocationSlots,
                goPltRoutes,
                selectedFunction,
                decoder,
                adrpAddress,
                tableAddress,
                indexRegister,
                out var cfgMaxIndex,
                out failureReason))
        {
            return false;
        }

        if (ValidateGoReadOnlyIndexedJumpTable(
                file,
                relocations,
                relrRelocationSlots,
                goPltRoutes,
                selectedFunction,
                sequenceStart: adrpAddress,
                guardedStart: adrpAddress + sizeof(uint),
                branchAddress,
                tableAddress,
                tableEntryCount: cfgMaxIndex + 1,
                singleConstIndex: null,
                $"cfg-range-0-{cfgMaxIndex}-x{indexRegister}-x{baseRegister}",
                out disposition,
                out branchTargets,
                out guardedTransferRange))
        {
            intraFunctionOwnerGuardedRange = (
                checked(owner.FunctionAddress + sizeof(uint)),
                checked(owner.FunctionAddress + owner.FunctionSize));
            validatedJumpTableRange = (
                tableAddress,
                checked(tableAddress + (((ulong)cfgMaxIndex + 1) * sizeof(ulong))),
                owner.FunctionAddress,
                checked(owner.FunctionAddress + owner.FunctionSize));
            return true;
        }

        return false;
    }

    private static bool TryClassifyStraightLineBhiIndexedX27Table(
        ElfFile file,
        GoPclntabFunctionTable.GoPclntabFunctionEntry owner,
        AsmStoneAdapter decoder,
        ulong adrpAddress,
        ulong branchAddress,
        int indexRegister,
        out ulong cmpAddress,
        out int tableEntryCount,
        out string guardIdentity)
    {
        cmpAddress = 0;
        tableEntryCount = 0;
        guardIdentity = string.Empty;
        const int maxInstructionsBeforeAdrp = 16;
        var minSearchAddress = adrpAddress > (ulong)(maxInstructionsBeforeAdrp * sizeof(uint))
            ? Math.Max(owner.FunctionAddress, adrpAddress - ((ulong)maxInstructionsBeforeAdrp * sizeof(uint)))
            : owner.FunctionAddress;

        ulong? bhiAddress = null;
        uint bhiWord = 0;
        for (var cursor = adrpAddress - sizeof(uint); cursor >= minSearchAddress; cursor -= sizeof(uint))
        {
            if (!TryReadCodeWord(file, cursor, out var word))
            {
                return false;
            }

            if ((word & 0xFF00001Fu) == 0x54000008u)
            {
                bhiAddress = cursor;
                bhiWord = word;
                break;
            }

            if (cursor < sizeof(uint))
            {
                break;
            }
        }

        if (bhiAddress is not { } guardBranchAddress
            || !decoder.Decode(bhiWord, guardBranchAddress).IsSuccess
            || decoder.Decode(bhiWord, guardBranchAddress).Instruction is not { } guardBranch
            || guardBranch.ControlFlow != Aarch64ControlFlowKind.ConditionalBranch
            || guardBranch.DirectTarget is not { } fallbackTarget)
        {
            return false;
        }

        var cmpMinAddress = guardBranchAddress > (5 * sizeof(uint))
            ? Math.Max(owner.FunctionAddress, guardBranchAddress - (5 * sizeof(uint)))
            : owner.FunctionAddress;
        ulong? foundCmpAddress = null;
        uint foundCmpWord = 0;
        var expectedCmpFixed = 0xF100001Fu | ((uint)indexRegister << 5);
        for (var cursor = guardBranchAddress - sizeof(uint); cursor >= cmpMinAddress; cursor -= sizeof(uint))
        {
            if (!TryReadCodeWord(file, cursor, out var word))
            {
                return false;
            }

            if ((word & 0xFFC003FFu) == expectedCmpFixed)
            {
                foundCmpAddress = cursor;
                foundCmpWord = word;
                break;
            }

            if (cursor < sizeof(uint))
            {
                break;
            }
        }

        if (foundCmpAddress is not { } resolvedCmpAddress)
        {
            return false;
        }

        var maxIndex = (int)((foundCmpWord >> 10) & 0xFFFu);
        if (maxIndex + 1 > MaximumIndexedJumpTableEntries)
        {
            return false;
        }

        var guardedStart = resolvedCmpAddress + sizeof(uint);
        var guardedEnd = branchAddress + sizeof(uint);
        if (ContainsPoint(guardedStart, guardedEnd - guardedStart, fallbackTarget))
        {
            return false;
        }

        for (var cursor = guardedStart; cursor < guardBranchAddress; cursor += sizeof(uint))
        {
            if (!TryReadCodeWord(file, cursor, out var word)
                || !IsInstructionPreservingFlagsAndIndex(word, cursor, guardedStart, guardedEnd, indexRegister, decoder))
            {
                return false;
            }
        }

        for (var cursor = guardBranchAddress + sizeof(uint); cursor < adrpAddress; cursor += sizeof(uint))
        {
            if (!TryReadCodeWord(file, cursor, out var word)
                || !IsNonControlFlowInstructionPreservingRegister(word, cursor, indexRegister, decoder))
            {
                return false;
            }
        }

        if (owner.FunctionSize <= 16_384
            && owner.FunctionSize % sizeof(uint) == 0
            && HasIntraFunctionBranchIntoRange(
                file,
                owner,
                decoder,
                rangeStart: guardedStart,
                rangeEnd: adrpAddress + sizeof(uint)))
        {
            return false;
        }

        cmpAddress = resolvedCmpAddress;
        tableEntryCount = maxIndex + 1;
        guardIdentity = $"range-0-{maxIndex}-x{indexRegister}";
        return true;
    }

    private static bool HasIntraFunctionBranchIntoRange(
        ElfFile file,
        GoPclntabFunctionTable.GoPclntabFunctionEntry owner,
        AsmStoneAdapter decoder,
        ulong rangeStart,
        ulong rangeEnd)
    {
        if (rangeStart >= rangeEnd || owner.FunctionSize > ulong.MaxValue - owner.FunctionAddress)
        {
            return false;
        }

        var ownerEnd = owner.FunctionAddress + owner.FunctionSize;
        for (var cursor = owner.FunctionAddress; cursor < ownerEnd; cursor += sizeof(uint))
        {
            if (!TryReadCodeWord(file, cursor, out var word))
            {
                return true;
            }

            var decoded = decoder.Decode(word, cursor);
            if (!decoded.IsSuccess || decoded.Instruction is not { } insn)
            {
                continue;
            }

            if (insn.ControlFlow is Aarch64ControlFlowKind.DirectBranch or Aarch64ControlFlowKind.ConditionalBranch
                && insn.DirectTarget is { } target
                && target >= rangeStart
                && target < rangeEnd)
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryClassifyConstantIndexX27Table(
        ElfFile file,
        GoPclntabFunctionTable.GoPclntabFunctionEntry owner,
        ulong adrpAddress,
        int indexRegister,
        out ulong movAddress,
        out int constantIndex)
    {
        movAddress = 0;
        constantIndex = 0;
        if (adrpAddress < owner.FunctionAddress + sizeof(uint))
        {
            return false;
        }

        movAddress = adrpAddress - sizeof(uint);
        if (!TryReadCodeWord(file, movAddress, out var movWord)
            || (movWord & 0xFFE0001Fu) != (0xD2800000u | (uint)indexRegister))
        {
            return false;
        }

        constantIndex = (int)((movWord >> 5) & 0xFFFFu);
        return constantIndex < MaximumIndexedJumpTableEntries;
    }

    private static bool ValidateGoReadOnlyIndexedJumpTable(
        ElfFile file,
        BoundedRelocationOffsetIndex relocations,
        IReadOnlyList<ulong> relrRelocationSlots,
        GoPltRouteInventory goPltRoutes,
        ElfFunctionSymbol selectedFunction,
        ulong sequenceStart,
        ulong guardedStart,
        ulong branchAddress,
        ulong tableAddress,
        int tableEntryCount,
        int? singleConstIndex,
        string guardIdentity,
        out string disposition,
        out IReadOnlyList<ulong> branchTargets,
        out (ulong Start, ulong End)? guardedTransferRange)
    {
        disposition = string.Empty;
        branchTargets = Array.Empty<ulong>();
        guardedTransferRange = null;
        var guardedEnd = branchAddress + sizeof(uint);
        var sequenceLength = guardedEnd - sequenceStart;
        var tableSize = checked((ulong)tableEntryCount * sizeof(ulong));
        if (tableEntryCount <= 0
            || tableEntryCount > MaximumIndexedJumpTableEntries
            || relocations.HasAnyInRange(file, sequenceStart, sequenceLength)
            || HasRelrRelocationInRange(relrRelocationSlots, sequenceStart, sequenceLength)
            || !TryValidateReadOnlyProgramRange(
                file,
                relocations,
                relrRelocationSlots,
                tableAddress,
                tableSize,
                out var tableFileOffset)
            || !file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(sequenceStart),
                sequenceLength,
                out var sequenceFileOffset)
            || sequenceFileOffset.Value > (ulong)file.Bytes.Length
            || sequenceLength > (ulong)file.Bytes.Length - sequenceFileOffset.Value)
        {
            return false;
        }

        var startIdx = singleConstIndex ?? 0;
        var endIdx = singleConstIndex is { } exactIdx ? exactIdx + 1 : tableEntryCount;
        var targets = new ulong[endIdx - startIdx];
        for (var index = startIdx; index < endIdx; index++)
        {
            var target = BinaryPrimitives.ReadUInt64LittleEndian(file.Bytes.Span.Slice(
                checked((int)(tableFileOffset.Value + ((ulong)index * sizeof(ulong)))),
                sizeof(ulong)));
            if (!IsValidGoJumpTableTarget(
                    file,
                    goPltRoutes,
                    selectedFunction,
                    guardedStart,
                    guardedEnd,
                    target))
            {
                return false;
            }

            targets[index - startIdx] = target;
        }

        byte[]? heapHashBuffer = sequenceLength + tableSize <= 1024 ? null : new byte[checked((int)(sequenceLength + tableSize))];
        Span<byte> routeBytes = heapHashBuffer is not null
            ? heapHashBuffer
            : stackalloc byte[checked((int)(sequenceLength + tableSize))];
        file.Bytes.Span.Slice(checked((int)sequenceFileOffset.Value), checked((int)sequenceLength))
            .CopyTo(routeBytes);
        file.Bytes.Span.Slice(checked((int)tableFileOffset.Value), checked((int)tableSize))
            .CopyTo(routeBytes[checked((int)sequenceLength)..]);
        var routeSha256 = Convert.ToHexString(SHA256.HashData(routeBytes)).ToLowerInvariant();
        disposition = $"go-readonly-indexed-dispatch-x27:{guardIdentity}:{tableAddress.ToString("X", CultureInfo.InvariantCulture)}:{tableEntryCount.ToString(CultureInfo.InvariantCulture)}:{routeSha256}";
        branchTargets = targets;
        guardedTransferRange = (guardedStart, guardedEnd);
        return true;
    }



    private static bool TryProveGoIntraFunctionCfgIndexedX27Bound(
        ElfFile file,
        GoPclntabFunctionTable goTable,
        GoPclntabFunctionTable.GoPclntabFunctionEntry owner,
        BoundedRelocationOffsetIndex relocations,
        IReadOnlyList<ulong> relrRelocationSlots,
        GoPltRouteInventory goPltRoutes,
        ElfFunctionSymbol selectedFunction,
        AsmStoneAdapter decoder,
        ulong targetAdrpAddress,
        ulong targetTableAddress,
        int targetIndexRegister,
        out int maxIndex,
        out string? failureReason)
    {
        maxIndex = -1;
        failureReason = null;
        if (owner.FunctionSize == 0
            || owner.FunctionSize > 16_384
            || owner.FunctionSize % sizeof(uint) != 0
            || owner.FunctionAddress > ulong.MaxValue - owner.FunctionSize
            || relocations.HasAnyInRange(file, owner.FunctionAddress, owner.FunctionSize)
            || HasRelrRelocationInRange(relrRelocationSlots, owner.FunctionAddress, owner.FunctionSize))
        {
            return false;
        }

        var count = checked((int)(owner.FunctionSize / sizeof(uint)));
        var words = new uint[count];
        var decoded = new Aarch64Instruction?[count];
        var minEscapedSpOffset = ulong.MaxValue;
        var hasUnmodeledSpEscape = false;
        var thresholdSet = new SortedSet<int>();
        for (var i = 0; i < count; i++)
        {
            var addr = owner.FunctionAddress + ((ulong)i * sizeof(uint));
            if (!TryReadCodeWord(file, addr, out words[i]))
            {
                return false;
            }

            var d = decoder.Decode(words[i], addr);
            decoded[i] = d.IsSuccess ? d.Instruction : null;
            if ((words[i] & 0xFFC0001Fu) == 0xF100001Fu)
            {
                var cmpImm = (int)((words[i] >> 10) & 0xFFFu);
                if (cmpImm > 0 && cmpImm < MaximumIndexedJumpTableEntries)
                {
                    if (cmpImm - 1 > 0)
                    {
                        thresholdSet.Add(cmpImm - 1);
                    }

                    thresholdSet.Add(cmpImm);
                }
            }

            TryObserveStackPointerEscape(
                words[i],
                decoded[i],
                ref minEscapedSpOffset,
                ref hasUnmodeledSpEscape);
        }

        if (targetAdrpAddress < owner.FunctionAddress
            || targetAdrpAddress >= owner.FunctionAddress + owner.FunctionSize
            || (targetAdrpAddress - owner.FunctionAddress) % sizeof(uint) != 0)
        {
            return false;
        }

        var targetIndex = checked((int)((targetAdrpAddress - owner.FunctionAddress) / sizeof(uint)));
        var targetBranchIndex = targetIndex + 3;
        if (targetBranchIndex >= count)
        {
            return false;
        }

        var intraBrTargets = new Dictionary<int, ulong[]>();
        for (var i = 3; i < count; i++)
        {
            var branchAddress = owner.FunctionAddress + ((ulong)i * sizeof(uint));
            if (i == targetBranchIndex
                || words[i] != 0xD61F0360u
                || (words[i - 1] & 0xFFE0FC1Fu) != 0xF860781Bu)
            {
                continue;
            }

            var adrpAddress = branchAddress - (3 * sizeof(uint));
            var baseRegister = (int)((words[i - 1] >> 5) & 31);
            var indexRegister = (int)((words[i - 1] >> 16) & 31);
            if (baseRegister == indexRegister
                || baseRegister is 27 or 31
                || indexRegister is 27 or 31
                || !TryResolveAarch64AdrpAddTarget(
                    adrpAddress,
                    words[i - 3],
                    words[i - 2],
                    baseRegister,
                    out var siblingTableAddress)
                || siblingTableAddress % sizeof(ulong) != 0)
            {
                continue;
            }

            IReadOnlyList<ulong>? siblingTargets = null;
            if (TryClassifyStraightLineBhiIndexedX27Table(
                    file,
                    owner,
                    decoder,
                    adrpAddress,
                    branchAddress,
                    indexRegister,
                    out var sequenceStart,
                    out var entryCount,
                    out _)
                && ValidateGoReadOnlyIndexedJumpTable(
                    file,
                    relocations,
                    relrRelocationSlots,
                    goPltRoutes,
                    selectedFunction,
                    sequenceStart,
                    sequenceStart + sizeof(uint),
                    branchAddress,
                    siblingTableAddress,
                    entryCount,
                    singleConstIndex: null,
                    "intra-sibling-bhi",
                    out _,
                    out var guardedTargets,
                    out _))
            {
                siblingTargets = guardedTargets;
            }
            else if (TryClassifyConstantIndexX27Table(
                         file,
                         owner,
                         adrpAddress,
                         indexRegister,
                         out var movAddress,
                         out var constantIndex)
                     && ValidateGoReadOnlyIndexedJumpTable(
                         file,
                         relocations,
                         relrRelocationSlots,
                         goPltRoutes,
                         selectedFunction,
                         movAddress,
                         movAddress + sizeof(uint),
                         branchAddress,
                         siblingTableAddress,
                         constantIndex + 1,
                         singleConstIndex: constantIndex,
                         $"intra-sibling-const-{constantIndex}",
                         out _,
                         out var constantTargets,
                         out _))
            {
                siblingTargets = constantTargets;
            }

            if (siblingTargets is not null)
            {
                intraBrTargets[i] = siblingTargets.Distinct().ToArray();
            }
        }

        var wideningThresholds = thresholdSet.ToArray();
        var validatedTargetTable = new List<ulong>();
        var nonReturningCallees = new Dictionary<ulong, bool>();
        var inStates = new CfgRangeState?[count];
        inStates[0] = CfgRangeState.Empty;
        var work = new Queue<int>();
        work.Enqueue(0);
        var iterations = 0;
        const int maxIterations = 250_000;

        while (work.Count > 0 && iterations++ < maxIterations)
        {
            var idx = work.Dequeue();
            var state = inStates[idx];
            if (state is null)
            {
                continue;
            }

            var w = words[idx];
            var insn = decoded[idx];

            void EnqueueSuccessor(int nextIdx, CfgRangeState nextState)
            {
                if (nextIdx < 0 || nextIdx >= count)
                {
                    return;
                }

                CfgRangeState merged;
                if (inStates[nextIdx] is { } existing)
                {
                    merged = existing.Join(nextState);
                    if (nextIdx <= idx)
                    {
                        merged = existing.WidenToward(merged, wideningThresholds);
                    }
                }
                else
                {
                    merged = nextState;
                }

                if (inStates[nextIdx] is null || !merged.Equals(inStates[nextIdx]))
                {
                    inStates[nextIdx] = merged;
                    work.Enqueue(nextIdx);
                }
            }

            if (insn is null)
            {
                continue;
            }

            if (idx == targetBranchIndex)
            {
                if (w != 0xD61F0360u)
                {
                    return false;
                }

                var curIdx = state.GetReg(targetIndexRegister);
                if (!curIdx.IsBounded || curIdx.Min < 0 || curIdx.Max >= MaximumIndexedJumpTableEntries)
                {
                    failureReason = $"cfg-index-out-of-range:{owner.FunctionAddress + ((ulong)idx * sizeof(uint)):X}:x{targetIndexRegister}";
                    return false;
                }

                while (validatedTargetTable.Count <= curIdx.Max)
                {
                    if (!TryReadValidatedGoJumpTableTarget(
                            file,
                            relocations,
                            relrRelocationSlots,
                            goPltRoutes,
                            selectedFunction,
                            guardedStart: targetAdrpAddress + sizeof(uint),
                            guardedEnd: targetAdrpAddress + (4 * sizeof(uint)),
                            targetTableAddress,
                            validatedTargetTable.Count,
                            out var tableEntryTarget))
                    {
                        return false;
                    }

                    validatedTargetTable.Add(tableEntryTarget);
                }

                for (var k = curIdx.Min; k <= curIdx.Max; k++)
                {
                    var bt = validatedTargetTable[k];
                    if (bt >= owner.FunctionAddress && bt < owner.FunctionAddress + owner.FunctionSize)
                    {
                        EnqueueSuccessor(
                            checked((int)((bt - owner.FunctionAddress) / sizeof(uint))),
                            state.WithoutCmp().WithReg(targetIndexRegister, k, k));
                    }
                }

                continue;
            }

            if (intraBrTargets.TryGetValue(idx, out var brTableTargets))
            {
                foreach (var bt in brTableTargets)
                {
                    if (bt >= owner.FunctionAddress && bt < owner.FunctionAddress + owner.FunctionSize)
                    {
                        EnqueueSuccessor(checked((int)((bt - owner.FunctionAddress) / sizeof(uint))), state);
                    }
                }

                continue;
            }

            if (insn.ControlFlow == Aarch64ControlFlowKind.DirectBranch)
            {
                if (insn.DirectTarget is { } dt && dt >= owner.FunctionAddress && dt < owner.FunctionAddress + owner.FunctionSize)
                {
                    EnqueueSuccessor(checked((int)((dt - owner.FunctionAddress) / sizeof(uint))), state);
                }

                continue;
            }

            if (insn.ControlFlow == Aarch64ControlFlowKind.Return)
            {
                continue;
            }

            if (insn.ControlFlow == Aarch64ControlFlowKind.IndirectBranch)
            {
                // Every reachable sibling X27 table must have a separately
                // validated edge set above. Stopping here would drop its CFG
                // successors and could hide a back-edge into this table.
                failureReason = $"unmodeled-sibling-branch:{owner.FunctionAddress + ((ulong)idx * sizeof(uint)):X}";
                return false;
            }

            if (insn.ControlFlow == Aarch64ControlFlowKind.ConditionalBranch)
            {
                var preservesCmpFlags = (w & 0x7E000000u) is 0x34000000u or 0x36000000u;
                var isCondBranch = preservesCmpFlags || (w & 0xFF000010u) == 0x54000000u;
                var baseCondState = isCondBranch ? state : state.WithoutCmp();
                CfgRangeState? fallthrough = baseCondState;
                CfgRangeState? taken = baseCondState;
                var condCode = (int)(w & 0xFu);
                if (!preservesCmpFlags && state.CmpReg is { } cmpReg && state.CmpImm is { } cmpK && (w & 0xFF000010u) == 0x54000000u)
                {
                    var cur = state.GetReg(cmpReg);
                    if (condCode == 8)
                    {
                        var ftMax = cur.IsBounded && cur.Min >= 0 ? Math.Min(cur.Max, cmpK) : cmpK;
                        var ftMin = cur.IsBounded && cur.Min >= 0 ? cur.Min : 0;
                        fallthrough = ftMin <= ftMax ? baseCondState.WithReg(cmpReg, ftMin, ftMax) : null;
                        if (cur.IsBounded && cur.Min >= 0)
                        {
                            taken = cur.Max > cmpK
                                ? baseCondState.WithReg(cmpReg, Math.Max(cur.Min, cmpK + 1), cur.Max)
                                : null;
                        }
                    }
                    else if (condCode == 9)
                    {
                        var tkMax = cur.IsBounded && cur.Min >= 0 ? Math.Min(cur.Max, cmpK) : cmpK;
                        var tkMin = cur.IsBounded && cur.Min >= 0 ? cur.Min : 0;
                        taken = tkMin <= tkMax ? baseCondState.WithReg(cmpReg, tkMin, tkMax) : null;
                        if (cur.IsBounded && cur.Min >= 0)
                        {
                            fallthrough = cur.Max > cmpK
                                ? baseCondState.WithReg(cmpReg, Math.Max(cur.Min, cmpK + 1), cur.Max)
                                : null;
                        }
                    }
                    else if (condCode == 10 && cur.IsBounded && cur.Min >= 0 && cmpK >= 0)
                    {
                        fallthrough = cur.Min < cmpK
                            ? baseCondState.WithReg(cmpReg, cur.Min, Math.Min(cur.Max, cmpK - 1))
                            : null;
                        taken = cur.Max >= cmpK
                            ? baseCondState.WithReg(cmpReg, Math.Max(cur.Min, cmpK), cur.Max)
                            : null;
                    }
                    else if (condCode == 11 && cur.IsBounded && cur.Min >= 0 && cmpK >= 0)
                    {
                        taken = cur.Min < cmpK
                            ? baseCondState.WithReg(cmpReg, cur.Min, Math.Min(cur.Max, cmpK - 1))
                            : null;
                        fallthrough = cur.Max >= cmpK
                            ? baseCondState.WithReg(cmpReg, Math.Max(cur.Min, cmpK), cur.Max)
                            : null;
                    }
                }

                if (taken is not null
                    && insn.DirectTarget is { } cdt
                    && cdt >= owner.FunctionAddress
                    && cdt < owner.FunctionAddress + owner.FunctionSize)
                {
                    EnqueueSuccessor(checked((int)((cdt - owner.FunctionAddress) / sizeof(uint))), taken);
                }

                if (fallthrough is not null)
                {
                    EnqueueSuccessor(idx + 1, fallthrough);
                }

                continue;
            }

            var next = state;
            if (insn.ControlFlow == Aarch64ControlFlowKind.DirectCall)
            {
                if (insn.DirectTarget is { } intraFunctionCallTarget
                    && intraFunctionCallTarget >= owner.FunctionAddress
                    && intraFunctionCallTarget < owner.FunctionAddress + owner.FunctionSize)
                {
                    var calleeEntryState = state.ClearReg(30).WithoutCmp();
                    EnqueueSuccessor(
                        checked((int)((intraFunctionCallTarget - owner.FunctionAddress) / sizeof(uint))),
                        calleeEntryState);
                }

                if (insn.DirectTarget is { } directCallTarget
                    && IsGoProvablyNonReturningDirectCall(
                        file,
                        goTable,
                        relocations,
                        relrRelocationSlots,
                        decoder,
                        directCallTarget,
                        nonReturningCallees))
                {
                    continue;
                }

                next = next.AfterCall(hasUnmodeledSpEscape, minEscapedSpOffset);
            }
            else if ((w & 0xFFC0001Fu) == 0xF100001Fu)
            {
                var rn = (int)((w >> 5) & 31);
                var imm12 = (int)((w >> 10) & 0xFFFu);
                next = rn < 31 ? next.WithCmp(rn, imm12) : next.WithoutCmp();
            }
            else if ((w & 0xFF800000u) == 0xD2800000u)
            {
                var rd = (int)(w & 31);
                var imm16 = (int)((w >> 5) & 0xFFFFu);
                var shift = checked((int)((w >> 21) & 3u) * 16);
                var value = (ulong)imm16 << shift;
                next = (value <= MaximumIndexedJumpTableEntries
                    ? next.WithReg(rd, checked((int)value), checked((int)value))
                    : next.ClearReg(rd)).WithoutCmpIfReg(rd);
            }
            else if ((w & 0xFFE0FFE0u) == 0xAA0003E0u)
            {
                var rd = (int)(w & 31);
                var rm = (int)((w >> 16) & 31);
                next = next.CopyReg(rd, rm).WithoutCmpIfReg(rd);
            }
            else if ((w & 0xFFC00000u) == 0x91000000u && (w & 31) != 31 && ((w >> 5) & 31) != 31)
            {
                var rd = (int)(w & 31);
                var rn = (int)((w >> 5) & 31);
                var imm12 = (int)((w >> 10) & 0xFFFu);
                var src = next.GetReg(rn);
                next = (src.IsBounded && src.Max + imm12 <= MaximumIndexedJumpTableEntries
                    ? next.WithReg(rd, src.Min + imm12, src.Max + imm12)
                    : next.ClearReg(rd)).WithoutCmpIfReg(rd);
            }
            else if ((w & 0xFFC003E0u) == 0xF90003E0u)
            {
                var rt = (int)(w & 31);
                var off = (int)(((w >> 10) & 0xFFFu) * 8u);
                next = next.StoreSp(off, rt);
            }
            else if ((w & 0xFFC003E0u) == 0xF94003E0u)
            {
                var rt = (int)(w & 31);
                var off = (int)(((w >> 10) & 0xFFFu) * 8u);
                next = next.LoadSp(rt, off).WithoutCmpIfReg(rt);
            }
            else
            {
                if (IsPotentialMemoryWrite(insn))
                {
                    next = next.ClearSpSlots();
                }

                foreach (var destReg in GetGeneralDestinationRegisters(insn))
                {
                    next = next.ClearReg(destReg).WithoutCmpIfReg(destReg);
                }

                if (SetsConditionFlags(insn))
                {
                    next = next.WithoutCmp();
                }
            }

            if (InstructionWritesStackPointer(insn))
            {
                next = next.ClearSpSlots();
            }

            EnqueueSuccessor(idx + 1, next);
        }

        if (iterations >= maxIterations
            || inStates[targetIndex] is not { } finalState
            || inStates[targetBranchIndex] is not { } branchState)
        {
            return false;
        }

        var idxInterval = finalState.GetReg(targetIndexRegister);
        var brInterval = branchState.GetReg(targetIndexRegister);
        if (!idxInterval.IsBounded
            || idxInterval.Min < 0
            || idxInterval.Max >= MaximumIndexedJumpTableEntries
            || brInterval != idxInterval)
        {
            failureReason = $"cfg-index-state-unproven:{targetAdrpAddress:X}:x{targetIndexRegister}";
            return false;
        }

        maxIndex = idxInterval.Max;
        return true;
    }

    private static bool TryValidateReadOnlyProgramRange(
        ElfFile file,
        BoundedRelocationOffsetIndex relocations,
        IReadOnlyList<ulong> relrRelocationSlots,
        ulong address,
        ulong size,
        out FileOffset fileOffset)
    {
        fileOffset = default;
        return !relocations.HasAnyInRange(file, address, size)
            && !HasRelrRelocationInRange(relrRelocationSlots, address, size)
            && TryGetReadOnlyFileBackedRange(file, address, size, out fileOffset)
            && fileOffset.Value <= (ulong)file.Bytes.Length
            && size <= (ulong)file.Bytes.Length - fileOffset.Value
            && file.SectionHeaders.Count(section => section.Type == ElfConstants.ShtProgbits
                && (section.Flags & ShfAlloc) != 0
                && (section.Flags & ElfConstants.ShfWrite) == 0
                && ContainsRange(section.Address, section.Size, address, size)) == 1;
    }

    private static bool IsValidGoJumpTableTarget(
        ElfFile file,
        GoPltRouteInventory goPltRoutes,
        ElfFunctionSymbol selectedFunction,
        ulong guardedStart,
        ulong guardedEnd,
        ulong target) =>
        target % sizeof(uint) == 0
        && IsExecutableAddress(file, target)
        && IsAllocatedExecutableSectionAddress(file, target)
        && !goPltRoutes.IsInCodeRange(target)
        && (!ContainsPoint(selectedFunction.Value, selectedFunction.Size, target)
            || target == selectedFunction.Value)
        && !ContainsPoint(guardedStart, guardedEnd - guardedStart, target);

    private static bool IsAllocatedExecutableSectionAddress(ElfFile file, ulong address) =>
        file.SectionHeaders.Any(section =>
            section.Type == ElfConstants.ShtProgbits
            && (section.Flags & (ShfAlloc | ShfExecInstr)) == (ShfAlloc | ShfExecInstr)
            && ContainsPoint(section.Address, section.Size, address));

    private static bool TryReadValidatedGoJumpTableTarget(
        ElfFile file,
        BoundedRelocationOffsetIndex relocations,
        IReadOnlyList<ulong> relrRelocationSlots,
        GoPltRouteInventory goPltRoutes,
        ElfFunctionSymbol selectedFunction,
        ulong guardedStart,
        ulong guardedEnd,
        ulong tableAddress,
        int index,
        out ulong target)
    {
        target = 0;
        var entryOffset = checked((ulong)index * sizeof(ulong));
        if (entryOffset > ulong.MaxValue - tableAddress
            || !TryValidateReadOnlyProgramRange(
                file,
                relocations,
                relrRelocationSlots,
                checked(tableAddress + entryOffset),
                sizeof(ulong),
                out var entryFileOffset))
        {
            return false;
        }

        target = BinaryPrimitives.ReadUInt64LittleEndian(file.Bytes.Span.Slice(
            checked((int)entryFileOffset.Value),
            sizeof(ulong)));
        return IsValidGoJumpTableTarget(
            file,
            goPltRoutes,
            selectedFunction,
            guardedStart,
            guardedEnd,
            target);
    }

    private static bool IsGoProvablyNonReturningDirectCall(
        ElfFile file,
        GoPclntabFunctionTable goTable,
        BoundedRelocationOffsetIndex relocations,
        IReadOnlyList<ulong> relrRelocationSlots,
        AsmStoneAdapter decoder,
        ulong calleeEntryAddress,
        Dictionary<ulong, bool> memo)
    {
        if (memo.TryGetValue(calleeEntryAddress, out var cached))
        {
            return cached;
        }

        const ulong maxInspectFunctionSize = 2_048;
        const int maxFunctionsInClosure = 8;
        if (!goTable.TryResolveContaining(calleeEntryAddress, out var root)
            || root.FunctionAddress != calleeEntryAddress)
        {
            memo[calleeEntryAddress] = false;
            return false;
        }

        var toInspect = new Queue<GoPclntabFunctionTable.GoPclntabFunctionEntry>();
        var visitedEntries = new HashSet<ulong> { root.FunctionAddress };
        toInspect.Enqueue(root);

        while (toInspect.Count > 0)
        {
            var current = toInspect.Dequeue();
            if (current.FunctionSize == 0
                || current.FunctionSize > maxInspectFunctionSize
                || current.FunctionSize % sizeof(uint) != 0
                || current.FunctionAddress > ulong.MaxValue - current.FunctionSize
                || relocations.HasAnyInRange(file, current.FunctionAddress, current.FunctionSize)
                || HasRelrRelocationInRange(relrRelocationSlots, current.FunctionAddress, current.FunctionSize))
            {
                memo[calleeEntryAddress] = false;
                return false;
            }

            var count = checked((int)(current.FunctionSize / sizeof(uint)));
            var visitedInsns = new bool[count];
            var work = new Queue<int>();
            visitedInsns[0] = true;
            work.Enqueue(0);

            while (work.Count > 0)
            {
                var idx = work.Dequeue();
                var addr = current.FunctionAddress + ((ulong)idx * sizeof(uint));
                if (!TryReadCodeWord(file, addr, out var w))
                {
                    memo[calleeEntryAddress] = false;
                    return false;
                }

                var d = decoder.Decode(w, addr);
                if (!d.IsSuccess
                    || d.Instruction is not { } insn
                    || insn.Mnemonic.Equals("UDF", StringComparison.OrdinalIgnoreCase))
                {
                    memo[calleeEntryAddress] = false;
                    return false;
                }

                if (insn.ControlFlow is Aarch64ControlFlowKind.Return
                    or Aarch64ControlFlowKind.IndirectBranch)
                {
                    memo[calleeEntryAddress] = false;
                    return false;
                }

                if (insn.ControlFlow == Aarch64ControlFlowKind.DirectBranch)
                {
                    if (insn.DirectTarget is not { } dt)
                    {
                        memo[calleeEntryAddress] = false;
                        return false;
                    }

                    if (dt >= current.FunctionAddress
                        && dt < current.FunctionAddress + current.FunctionSize
                        && (dt - current.FunctionAddress) % sizeof(uint) == 0)
                    {
                        var nextIdx = checked((int)((dt - current.FunctionAddress) / sizeof(uint)));
                        if (!visitedInsns[nextIdx])
                        {
                            visitedInsns[nextIdx] = true;
                            work.Enqueue(nextIdx);
                        }
                    }
                    else if (goTable.TryResolveContaining(dt, out var tailEntry)
                        && tailEntry.FunctionAddress == dt)
                    {
                        if (visitedEntries.Add(tailEntry.FunctionAddress))
                        {
                            if (visitedEntries.Count > maxFunctionsInClosure)
                            {
                                memo[calleeEntryAddress] = false;
                                return false;
                            }

                            toInspect.Enqueue(tailEntry);
                        }
                    }
                    else
                    {
                        memo[calleeEntryAddress] = false;
                        return false;
                    }

                    continue;
                }

                if (insn.ControlFlow == Aarch64ControlFlowKind.ConditionalBranch)
                {
                    if (insn.DirectTarget is not { } cdt
                        || cdt < current.FunctionAddress
                        || cdt >= current.FunctionAddress + current.FunctionSize
                        || (cdt - current.FunctionAddress) % sizeof(uint) != 0)
                    {
                        memo[calleeEntryAddress] = false;
                        return false;
                    }

                    var takenIdx = checked((int)((cdt - current.FunctionAddress) / sizeof(uint)));
                    if (!visitedInsns[takenIdx])
                    {
                        visitedInsns[takenIdx] = true;
                        work.Enqueue(takenIdx);
                    }

                    if (idx + 1 >= count || visitedInsns[idx + 1])
                    {
                        if (idx + 1 >= count)
                        {
                            memo[calleeEntryAddress] = false;
                            return false;
                        }
                    }
                    else
                    {
                        visitedInsns[idx + 1] = true;
                        work.Enqueue(idx + 1);
                    }

                    continue;
                }

                if (insn.ControlFlow == Aarch64ControlFlowKind.DirectCall
                    && (insn.DirectTarget is not { } calTgt
                        || !goTable.TryResolveContaining(calTgt, out var callEntry)
                        || callEntry.FunctionAddress != calTgt))
                {
                    memo[calleeEntryAddress] = false;
                    return false;
                }

                if (idx + 1 >= count)
                {
                    memo[calleeEntryAddress] = false;
                    return false;
                }

                if (!visitedInsns[idx + 1])
                {
                    visitedInsns[idx + 1] = true;
                    work.Enqueue(idx + 1);
                }
            }
        }

        memo[calleeEntryAddress] = true;
        return true;
    }

    private static bool TryGetReadOnlyFileBackedRange(
        ElfFile file,
        ulong address,
        ulong size,
        out FileOffset fileOffset)
    {
        fileOffset = default;
        if (size == 0
            || size > ulong.MaxValue - address
            || !file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(address), size, out fileOffset)
            || fileOffset.Value > (ulong)file.Bytes.Length
            || size > (ulong)file.Bytes.Length - fileOffset.Value)
        {
            return false;
        }

        var mappedFileOffset = fileOffset.Value;
        return file.LoadMap.Segments.Count(segment =>
            segment.ContainsVirtualAddress(address, size)
            && segment.ContainsFileOffset(mappedFileOffset, size)
            && (segment.Flags & ElfConstants.PfR) != 0
            && (segment.Flags & ElfConstants.PfW) == 0) == 1;
    }

    private static bool HasRelrRelocationInRange(
        IReadOnlyList<ulong> relrRelocationSlots,
        ulong address,
        ulong size)
    {
        if (size == 0 || size > ulong.MaxValue - address)
        {
            return true;
        }

        return relrRelocationSlots.Any(slot => RangesOverlap(address, size, slot, sizeof(ulong)));
    }

    private static bool TryReadGoSystemstackSwitchTerminalUndefined(
        ElfFile file,
        GoPclntabFunctionTable goTable,
        BoundedRelocationOffsetIndex relocations,
        SectionHeader section,
        ulong undefinedAddress,
        uint undefinedWord,
        out ulong suffixStart,
        out ulong suffixEnd,
        out string disposition)
    {
        suffixStart = default;
        suffixEnd = default;
        disposition = string.Empty;
        const ulong functionSize = 8 * sizeof(uint);
        const ulong undefinedOffset = 3 * sizeof(uint);
        if (undefinedWord != 0xBEA71700
            || !goTable.TryResolveContaining(undefinedAddress, out var owner)
            || !ContainsRange(section.Address, section.Size, owner.FunctionAddress, functionSize)
            || relocations.HasAnyInRange(file, owner.FunctionAddress, functionSize))
        {
            return false;
        }

        Span<uint> body = stackalloc uint[8];
        for (var index = 0; index < body.Length; index++)
        {
            if (!TryReadCodeWord(file, owner.FunctionAddress + ((ulong)index * sizeof(uint)), out body[index]))
            {
                return false;
            }
        }

        if (!TryClassifyGoSystemstackSwitchTerminalUndefined(
                owner.Name,
                owner.FunctionAddress,
                owner.FunctionSize,
                undefinedAddress,
                body,
                out disposition))
        {
            return false;
        }

        suffixStart = undefinedAddress;
        suffixEnd = checked(owner.FunctionAddress + owner.FunctionSize);
        return suffixStart == owner.FunctionAddress + undefinedOffset
            && suffixEnd == owner.FunctionAddress + functionSize;
    }

    private static bool TryReadGoMorestackUndefinedReturnGuard(
        ElfFile file,
        GoPclntabFunctionTable goTable,
        BoundedRelocationOffsetIndex relocations,
        SectionHeader section,
        ulong undefinedAddress,
        ulong precedingAddress,
        Aarch64Instruction? precedingInstruction,
        uint undefinedWord,
        out ulong suffixStart,
        out ulong suffixEnd,
        out string disposition)
    {
        suffixStart = default;
        suffixEnd = default;
        disposition = string.Empty;
        const ulong functionSize = 0x80;
        const ulong suffixOffset = 0x70;
        const ulong suffixSize = 4 * sizeof(uint);
        if (undefinedWord != 0xBEA71700
            || precedingInstruction is null
            || precedingInstruction.ControlFlow != Aarch64ControlFlowKind.DirectCall
            || !precedingInstruction.Mnemonic.Equals("BL", StringComparison.OrdinalIgnoreCase)
            || precedingAddress > ulong.MaxValue - sizeof(uint)
            || precedingAddress + sizeof(uint) != undefinedAddress
            || !goTable.TryResolveContaining(undefinedAddress, out var owner)
            || !string.Equals(owner.Name, "runtime.morestack", StringComparison.Ordinal)
            || owner.FunctionSize != functionSize
            || owner.FunctionAddress > ulong.MaxValue - functionSize
            || undefinedAddress != owner.FunctionAddress + suffixOffset
            || !goTable.TryResolveContaining(precedingAddress, out var callOwner)
            || callOwner != owner
            || !ContainsRange(section.Address, section.Size, owner.FunctionAddress, functionSize)
            || relocations.HasAnyInRange(file, undefinedAddress, suffixSize)
            || !TryReadCodeWord(file, undefinedAddress, out var marker)
            || marker != 0xBEA71700
            || !TryReadCodeWord(file, undefinedAddress + sizeof(uint), out var padding0)
            || padding0 != 0
            || !TryReadCodeWord(file, undefinedAddress + (2 * sizeof(uint)), out var padding1)
            || padding1 != 0
            || !TryReadCodeWord(file, undefinedAddress + (3 * sizeof(uint)), out var padding2)
            || padding2 != 0)
        {
            return false;
        }

        suffixStart = undefinedAddress;
        suffixEnd = checked(owner.FunctionAddress + functionSize);
        disposition = "go-runtime-morestack-undefined-return-guard";
        return suffixEnd == undefinedAddress + suffixSize;
    }

    private static bool TryReadGoAbortNullDereferenceUndefinedTail(
        ElfFile file,
        GoPclntabFunctionTable goTable,
        BoundedRelocationOffsetIndex relocations,
        SectionHeader section,
        ulong undefinedAddress,
        uint undefinedWord,
        out ulong suffixStart,
        out ulong suffixEnd,
        out string disposition)
    {
        suffixStart = default;
        suffixEnd = default;
        disposition = string.Empty;
        const ulong functionSize = 4 * sizeof(uint);
        const ulong undefinedOffset = 2 * sizeof(uint);
        if (undefinedWord != 0xBEA71700
            || !goTable.TryResolveContaining(undefinedAddress, out var owner)
            || !string.Equals(owner.Name, "runtime.abort", StringComparison.Ordinal)
            || owner.FunctionSize != functionSize
            || owner.FunctionAddress > ulong.MaxValue - functionSize
            || undefinedAddress != owner.FunctionAddress + undefinedOffset
            || !ContainsRange(section.Address, section.Size, owner.FunctionAddress, functionSize)
            || relocations.HasAnyInRange(file, owner.FunctionAddress, functionSize)
            || !TryReadCodeWord(file, owner.FunctionAddress, out var zeroRegisterMove)
            || zeroRegisterMove != 0xD2800000
            || !TryReadCodeWord(file, owner.FunctionAddress + sizeof(uint), out var nullDereference)
            || nullDereference != 0xF9400000
            || !TryReadCodeWord(file, undefinedAddress, out var marker)
            || marker != 0xBEA71700
            || !TryReadCodeWord(file, undefinedAddress + sizeof(uint), out var finalUndefined)
            || finalUndefined != 0)
        {
            return false;
        }

        suffixStart = undefinedAddress;
        suffixEnd = checked(owner.FunctionAddress + functionSize);
        disposition = "go-runtime-abort-null-dereference-undefined-tail";
        return suffixEnd == undefinedAddress + (2 * sizeof(uint));
    }

    private static bool IsGoReflectCallFrameSizeTableCandidate(
        GoPclntabFunctionTable goTable,
        ulong tableStart,
        ulong precedingAddress,
        Aarch64Instruction? precedingInstruction) =>
        precedingInstruction is { } instruction
        && precedingAddress <= ulong.MaxValue - sizeof(uint)
        && precedingAddress + sizeof(uint) == tableStart
        && instruction.ControlFlow == Aarch64ControlFlowKind.DirectBranch
        && instruction.DirectTarget == precedingAddress
        && goTable.TryResolveContaining(tableStart, out var owner)
        && TryParseGoReflectCallFrameMaximum(owner.Name, out _);

    private static bool TryReadGoReflectCallFrameSizeTailTable(
        ElfFile file,
        GoPclntabFunctionTable goTable,
        BoundedRelocationOffsetIndex relocations,
        SectionHeader section,
        ulong tableStart,
        ulong precedingAddress,
        Aarch64Instruction? precedingInstruction,
        out ulong tableEnd,
        out string disposition)
    {
        tableEnd = default;
        disposition = string.Empty;
        if (precedingInstruction is not { } instruction
            || precedingAddress > ulong.MaxValue - sizeof(uint)
            || precedingAddress + sizeof(uint) != tableStart
            || instruction.ControlFlow != Aarch64ControlFlowKind.DirectBranch
            || instruction.DirectTarget != precedingAddress
            || !goTable.TryResolveContaining(tableStart, out var owner)
            || !TryParseGoReflectCallFrameMaximum(owner.Name, out var maximumFrameBytes)
            || owner.FunctionSize > ulong.MaxValue - owner.FunctionAddress)
        {
            return false;
        }

        tableEnd = owner.FunctionAddress + owner.FunctionSize;
        var tableSize = tableEnd >= tableStart ? tableEnd - tableStart : 0;
        if (tableSize is not (8 * sizeof(uint)) and not (9 * sizeof(uint))
            || !ContainsRange(section.Address, section.Size, tableStart, tableSize)
            || relocations.HasAnyInRange(file, tableStart, tableSize)
            || !TryReadCodeWord(file, tableEnd - sizeof(uint), out var terminator)
            || terminator != 0)
        {
            return false;
        }

        var targetWordCount = checked((int)(tableSize / sizeof(uint))) - 1;
        if (targetWordCount is not (7 or 8))
        {
            return false;
        }

        ReadOnlySpan<uint> frameOffsets =
        [
            maximumFrameBytes + 0x28,
            maximumFrameBytes + 0x30,
            maximumFrameBytes + 0x40,
            maximumFrameBytes + 0x20,
            maximumFrameBytes + 0x18,
            maximumFrameBytes + 0x34,
        ];
        for (var index = 0; index < targetWordCount; index++)
        {
            if (!TryReadCodeWord(file, tableStart + ((ulong)index * sizeof(uint)), out var word)
                || (index < frameOffsets.Length
                    ? word != frameOffsets[index]
                    : word != 0))
            {
                return false;
            }
        }

        if (!file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(tableStart),
                tableSize,
                out var tableFileOffset)
            || tableFileOffset.Value > (ulong)file.Bytes.Length
            || tableSize > (ulong)file.Bytes.Length - tableFileOffset.Value)
        {
            return false;
        }

        var digest = Convert.ToHexString(SHA256.HashData(file.Bytes.Span.Slice(
                checked((int)tableFileOffset.Value),
                checked((int)tableSize))))
            .ToLowerInvariant();
        disposition = $"go-runtime-reflect-call-frame-size-table:{maximumFrameBytes}:{digest}";
        return true;
    }

    private static bool TryParseGoReflectCallFrameMaximum(string functionName, out uint maximumFrameBytes)
    {
        const string prefix = "runtime.call";
        maximumFrameBytes = default;
        if (!functionName.StartsWith(prefix, StringComparison.Ordinal)
            || !uint.TryParse(
                functionName.AsSpan(prefix.Length),
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out maximumFrameBytes)
            || maximumFrameBytes < 65_536
            || maximumFrameBytes > 1_073_741_824
            || (maximumFrameBytes & (maximumFrameBytes - 1)) != 0)
        {
            maximumFrameBytes = default;
            return false;
        }

        return true;
    }

    private static bool HasGoTextRouteIntoRanges(
        IReadOnlyList<(ulong Start, ulong End)> islands,
        IReadOnlySet<ulong> directTargets,
        IReadOnlyList<ulong> textOffsetTargets)
    {
        if (islands.Count == 0 || directTargets.Count == 0 && textOffsetTargets.Count == 0)
        {
            return false;
        }

        var orderedIslands = islands.OrderBy(island => island.Start).ToArray();
        foreach (var target in directTargets.Concat(textOffsetTargets))
        {
            var low = 0;
            var high = orderedIslands.Length - 1;
            while (low <= high)
            {
                var middle = low + ((high - low) / 2);
                var island = orderedIslands[middle];
                if (target < island.Start)
                {
                    high = middle - 1;
                }
                else if (target >= island.End)
                {
                    low = middle + 1;
                }
                else
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool TryGetReachableSelectedInstructions(
        ElfFunctionSymbol selectedFunction,
        IReadOnlyList<(ulong Address, Aarch64Instruction Instruction)> instructions,
        out List<(ulong Address, Aarch64Instruction Instruction)> reachableInstructions)
    {
        reachableInstructions = new List<(ulong Address, Aarch64Instruction Instruction)>();
        if (instructions.Count == 0)
        {
            return false;
        }

        var indexByAddress = instructions
            .Select((row, index) => (row.Address, index))
            .ToDictionary(row => row.Address, row => row.index);
        if (!indexByAddress.TryGetValue(selectedFunction.Value, out var startIndex))
        {
            return false;
        }

        var reached = new bool[instructions.Count];
        var pending = new Queue<int>();
        pending.Enqueue(startIndex);
        while (pending.Count > 0)
        {
            var index = pending.Dequeue();
            if (reached[index])
            {
                continue;
            }

            reached[index] = true;
            var row = instructions[index];
            var instruction = row.Instruction;
            var nextAddress = row.Address <= ulong.MaxValue - sizeof(uint)
                ? row.Address + sizeof(uint)
                : ulong.MaxValue;
            var nextIndex = -1;
            var hasFallthrough = nextAddress < ulong.MaxValue
                && indexByAddress.TryGetValue(nextAddress, out nextIndex);

            if (instruction.ControlFlow is (Aarch64ControlFlowKind.DirectBranch
                    or Aarch64ControlFlowKind.ConditionalBranch
                    or Aarch64ControlFlowKind.DirectCall)
                && instruction.DirectTarget is { } target
                && indexByAddress.TryGetValue(target, out var targetIndex))
            {
                pending.Enqueue(targetIndex);
            }

            if (instruction.ControlFlow is Aarch64ControlFlowKind.Return or Aarch64ControlFlowKind.DirectBranch)
            {
                continue;
            }

            if (instruction.ControlFlow == Aarch64ControlFlowKind.IndirectBranch
                && !instruction.IsIndirectCall)
            {
                continue;
            }

            if (hasFallthrough)
            {
                pending.Enqueue(nextIndex);
            }
        }

        for (var index = 0; index < instructions.Count; index++)
        {
            if (reached[index])
            {
                reachableInstructions.Add(instructions[index]);
            }
        }

        return true;
    }

    private static bool TryValidateGoExecutableSections(
        ElfFile file,
        IReadOnlyList<(SectionHeader Section, string Name, int Index)> executableSections)
    {
        if (executableSections.Count == 0)
        {
            return false;
        }

        var totalBytes = 0UL;
        for (var index = 0; index < executableSections.Count; index++)
        {
            var section = executableSections[index].Section;
            if (section.Type != ElfConstants.ShtProgbits
                || (section.Flags & ShfAlloc) == 0
                || section.Size == 0
                || section.Address % sizeof(uint) != 0
                || section.Offset % sizeof(uint) != 0
                || section.Size % sizeof(uint) != 0
                || section.Size > MaximumGoExecutableSectionBytes - totalBytes
                || !IsFileBackedByExecutableLoad(file, section)
                || (index > 0
                    && RangesOverlap(
                        executableSections[index - 1].Section.Address,
                        executableSections[index - 1].Section.Size,
                        section.Address,
                        section.Size)))
            {
                return false;
            }

            totalBytes += section.Size;
        }

        return true;
    }

    private static bool HasRawAllocatedDataPointerIntoInterior(
        ElfFile file,
        ulong rangeStart,
        ulong rangeSize) =>
        HasRawAllocatedDataPointerMatch(
            file,
            (_, candidate) => candidate > rangeStart && candidate - rangeStart < rangeSize);

    private static bool HasRawAllocatedDataPointerMatch(
        ElfFile file,
        Func<ulong, ulong, bool> isForbiddenSlotTarget) =>
        HasRawDataPointerMatch(file, isForbiddenSlotTarget, MaximumGoSourceBytes);









    private static bool TryCreateGoPltRouteInventory(
        ElfFile file,
        IReadOnlyList<string> sectionNames,
        BoundedRelocationOffsetIndex relocations,
        IReadOnlyList<ulong> relrRelocationSlots,
        out GoPltRouteInventory inventory)
    {
        inventory = GoPltRouteInventory.Empty;
        var pltSections = file.SectionHeaders
            .Select((section, index) => (Section: section, Name: sectionNames[index]))
            .Where(row => row.Name.StartsWith(".plt", StringComparison.Ordinal))
            .ToArray();
        var hasPltMetadata = file.DynamicEntries.Any(entry => entry.Tag is
            ElfConstants.DtPltGot or ElfConstants.DtJmpRel or ElfConstants.DtPltRelSz or ElfConstants.DtPltRel);
        var pltRelocations = relocations.DynamicRelocations
            .Where(relocation => relocation.IsPlt)
            .ToArray();
        if (pltSections.Length == 0 && pltRelocations.Length == 0 && !hasPltMetadata)
        {
            return true;
        }

        if (pltSections.Length != 1
            || !string.Equals(pltSections[0].Name, ".plt", StringComparison.Ordinal)
            || pltRelocations.Length == 0
            || pltRelocations.Length > BoundedRelocationOffsetIndex.MaximumRows
            || (ulong)pltRelocations.Length != relocations.DynamicPltCount
            || (pltSections[0].Section.Flags & (ShfAlloc | ShfExecInstr)) != (ShfAlloc | ShfExecInstr)
            || pltSections[0].Section.Address % 16 != 0
            || pltSections[0].Section.Offset % sizeof(uint) != 0
            || pltSections[0].Section.Size != 32 + ((ulong)pltRelocations.Length * 16)
            || !IsFileBackedByExecutableLoad(file, pltSections[0].Section)
            || relocations.HasAnyInRange(
                file,
                pltSections[0].Section.Address,
                pltSections[0].Section.Size))
        {
            return false;
        }

        if (!ElfParserUtilities.TryGetUniqueDynamicValue(
                file.DynamicEntries,
                ElfConstants.DtPltGot,
                out var pltGot)
            || !ElfParserUtilities.TryGetUniqueDynamicValue(
                file.DynamicEntries,
                ElfConstants.DtJmpRel,
                out var jmpRelAddress)
            || !ElfParserUtilities.TryGetUniqueDynamicValue(
                file.DynamicEntries,
                ElfConstants.DtPltRelSz,
                out var pltRelocationBytes)
            || !ElfParserUtilities.TryGetUniqueDynamicValue(
                file.DynamicEntries,
                ElfConstants.DtPltRel,
                out var pltRelocationFormat)
            || pltRelocationFormat != ElfConstants.DtRela
            || pltGot % sizeof(ulong) != 0
            || pltGot > ulong.MaxValue - (3 * sizeof(ulong))
            || pltRelocationBytes == 0
            || pltRelocationBytes % ElfConstants.RelaEntrySize64 != 0
            || pltRelocationBytes / ElfConstants.RelaEntrySize64 != (ulong)pltRelocations.Length
            || pltRelocationBytes > (ulong)MaximumGoSourceBytes
            || !TryGetWritableFileBackedRange(file, pltGot, 3 * sizeof(ulong), out _)
            || jmpRelAddress > ulong.MaxValue - pltRelocationBytes
            || !file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(jmpRelAddress),
                pltRelocationBytes,
                out var jmpRelFileOffset)
            || jmpRelFileOffset.Value > (ulong)file.Bytes.Length
            || pltRelocationBytes > (ulong)file.Bytes.Length - jmpRelFileOffset.Value)
        {
            return false;
        }

        var section = pltSections[0].Section;
        if (!TryValidateGoPltResolverEntry(file, section, pltGot))
        {
            return false;
        }

        var branchDispositions = new Dictionary<ulong, string>(checked(pltRelocations.Length + 1));
        var codeRanges = new List<(ulong Start, ulong End)>(checked(pltRelocations.Length + 1))
        {
            (section.Address, checked(section.Address + 32)),
        };
        var exactStubEntries = new HashSet<ulong>();
        branchDispositions.Add(
            checked(section.Address + 16),
            "go-plt0-lazy-resolver");
        var protectedRanges = new List<GoProtectedRelocationRange>(checked(pltRelocations.Length + 1))
        {
            new(pltGot, 3 * sizeof(ulong), null),
        };
        var seenSlots = new HashSet<ulong>();
        for (var index = 0; index < pltRelocations.Length; index++)
        {
            var relocation = pltRelocations[index];
            var expectedSourceAddress = checked(jmpRelAddress + ((ulong)index * ElfConstants.RelaEntrySize64));
            var relocationFileOffset = checked(jmpRelFileOffset.Value + ((ulong)index * ElfConstants.RelaEntrySize64));
            var rawOffset = BinaryPrimitives.ReadUInt64LittleEndian(
                file.Bytes.Span.Slice(checked((int)relocationFileOffset), sizeof(ulong)));
            var rawInfo = BinaryPrimitives.ReadUInt64LittleEndian(
                file.Bytes.Span.Slice(checked((int)(relocationFileOffset + sizeof(ulong))), sizeof(ulong)));
            var rawAddend = BinaryPrimitives.ReadInt64LittleEndian(
                file.Bytes.Span.Slice(checked((int)(relocationFileOffset + (2 * sizeof(ulong)))), sizeof(long)));
            if (relocation.Type != ElfConstants.RArm64JumpSlot
                || relocation.Addend != 0
                || relocation.SourceAddress != expectedSourceAddress
                || relocation.SymbolIndex == 0
                || relocation.SymbolIndex >= file.DynamicSymbols.Count
                || file.DynamicSymbols[checked((int)relocation.SymbolIndex)].SectionIndex != ShnUndefined
                || (file.DynamicSymbols[checked((int)relocation.SymbolIndex)].Info & 0x0Fu) != ElfConstants.SttFunc
                || !ElfParserUtilities.TryReadString(
                    file.DynamicMetadata.StringTable,
                    file.DynamicSymbols[checked((int)relocation.SymbolIndex)].Name,
                    out var pltSymbolName)
                || !ElfParserUtilities.TryFindDefinedLoaderVisibleDynamicSymbol(
                    file,
                    pltSymbolName,
                    out var hasDefinedPltSymbol)
                || hasDefinedPltSymbol
                || relocation.Offset % sizeof(ulong) != 0
                || !seenSlots.Add(relocation.Offset)
                || rawOffset != relocation.Offset
                || rawInfo != relocation.Info
                || rawAddend != relocation.Addend
                || !TryGetWritableFileBackedRange(file, relocation.Offset, sizeof(ulong), out _)
                || RangesOverlap(pltGot, 3 * sizeof(ulong), relocation.Offset, sizeof(ulong)))
            {
                return false;
            }

            var stubAddress = checked(section.Address + 32 + ((ulong)index * 16));
            var branchAddress = checked(stubAddress + 12);
            if (!TlsStructuralAdapter.IsExactAarch64PltStub(file, stubAddress, relocation.Offset))
            {
                return false;
            }

            branchDispositions.Add(
                branchAddress,
                $"go-plt-jump-slot:{index.ToString(CultureInfo.InvariantCulture)}:{relocation.SymbolIndex.ToString(CultureInfo.InvariantCulture)}");
            exactStubEntries.Add(stubAddress);
            codeRanges.Add((stubAddress, checked(stubAddress + 16)));
            protectedRanges.Add(new GoProtectedRelocationRange(relocation.Offset, sizeof(ulong), relocation));
        }

        if (!TryValidateGoProtectedRelocationWriters(file, relocations, relrRelocationSlots, protectedRanges))
        {
            return false;
        }

        inventory = new GoPltRouteInventory(branchDispositions, codeRanges, exactStubEntries);
        return true;
    }

    internal static bool TryCreateWeakGotRouteInventory(
        ElfFile file,
        BoundedRelocationOffsetIndex relocations,
        out WeakGotRouteInventory inventory) =>
        TryCreateWeakGotRouteInventory(file, relocations, Array.Empty<ulong>(), out inventory);

    internal static bool TryCreateWeakGotRouteInventory(
        ElfFile file,
        BoundedRelocationOffsetIndex relocations,
        IReadOnlyList<ulong> relrRelocationSlots,
        out WeakGotRouteInventory inventory)
    {
        inventory = WeakGotRouteInventory.Empty;
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(relocations);
        var weakFunctionImports = new List<(RelaRelocation Relocation, string Name)>();
        foreach (var relocation in relocations.DynamicRelocations)
        {
            if (relocation.IsPlt || relocation.Type != ElfConstants.RArm64GlobDat)
            {
                continue;
            }

            if (relocation.SymbolIndex == 0)
            {
                continue;
            }

            if (relocation.SymbolIndex >= file.DynamicSymbols.Count)
            {
                return false;
            }

            var symbol = file.DynamicSymbols[checked((int)relocation.SymbolIndex)];
            if (symbol.SectionIndex != ShnUndefined
                || (symbol.Info >> 4) != 2
                || (symbol.Info & 0x0Fu) != ElfConstants.SttFunc)
            {
                continue;
            }

            if (!ElfParserUtilities.TryReadString(file.DynamicMetadata.StringTable, symbol.Name, out var symbolName)
                || string.IsNullOrEmpty(symbolName))
            {
                return false;
            }

            weakFunctionImports.Add((relocation, symbolName));
        }

        if (weakFunctionImports.Count == 0)
        {
            return true;
        }

        if (!ElfParserUtilities.TryGetDefinedLoaderVisibleSymbolNames(file, out var definedSymbolNames))
        {
            return false;
        }

        var symbolBySlot = new Dictionary<ulong, string>();
        var protectedRanges = new List<GoProtectedRelocationRange>();
        foreach (var (relocation, symbolName) in weakFunctionImports)
        {
            if (definedSymbolNames.Contains(symbolName))
            {
                return false;
            }

            if (relocation.Addend != 0
                || relocation.Offset % sizeof(ulong) != 0
                || !TryGetWritableFileBackedRange(file, relocation.Offset, sizeof(ulong), out _)
                || !IsLoaderRelroProtectedRange(file, relocation.Offset, sizeof(ulong))
                || !symbolBySlot.TryAdd(
                    relocation.Offset,
                    $"dynsym:{relocation.SymbolIndex.ToString(CultureInfo.InvariantCulture)}"))
            {
                return false;
            }

            protectedRanges.Add(new GoProtectedRelocationRange(
                relocation.Offset,
                sizeof(ulong),
                relocation));
        }

        if (protectedRanges.Count > 0
            && !TryValidateGoProtectedRelocationWriters(file, relocations, relrRelocationSlots, protectedRanges))
        {
            return false;
        }

        inventory = new WeakGotRouteInventory(symbolBySlot);
        return true;
    }

    private static bool TryValidateGoPltResolverEntry(
        ElfFile file,
        SectionHeader section,
        ulong pltGot)
    {
        if (section.Size < 32
            || pltGot > ulong.MaxValue - (2 * sizeof(ulong)))
        {
            return false;
        }

        var baseAddress = section.Address;
        var branchAddress = checked(baseAddress + 16);
        if (!TryReadCodeWord(file, baseAddress, out var stp)
            || stp != 0xa9bf7bf0
            || !TryReadCodeWord(file, baseAddress + 4, out var adrp)
            || (adrp & 0x9f00001fu) != 0x90000010u
            || !TryReadCodeWord(file, baseAddress + 8, out var load)
            || (load & 0xffc003ffu) != 0xf9400211u
            || !TryReadCodeWord(file, baseAddress + 12, out var add)
            || (add & 0xffc003ffu) != 0x91000210u
            || !TryReadCodeWord(file, branchAddress, out var branch)
            || branch != 0xd61f0220u
            || !TryReadCodeWord(file, baseAddress + 20, out var padding0)
            || padding0 != 0xd503201fu
            || !TryReadCodeWord(file, baseAddress + 24, out var padding1)
            || padding1 != 0xd503201fu
            || !TryReadCodeWord(file, baseAddress + 28, out var padding2)
            || padding2 != 0xd503201fu
            || !TryGetAdrpPage(adrp, baseAddress + 4, 16, out var page))
        {
            return false;
        }

        var loadOffset = (ulong)((load >> 10) & 0xFFFu) * sizeof(ulong);
        var addOffset = (ulong)((add >> 10) & 0xFFFu);
        var expectedResolverSlot = pltGot + (2 * sizeof(ulong));
        return page <= ulong.MaxValue - loadOffset
            && page + loadOffset == expectedResolverSlot
            && page <= ulong.MaxValue - addOffset
            && page + addOffset == expectedResolverSlot;
    }

    private static bool TryGetWritableFileBackedRange(
        ElfFile file,
        ulong address,
        ulong size,
        out FileOffset fileOffset)
    {
        fileOffset = default;
        if (size == 0
            || size > ulong.MaxValue - address
            || !file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(address), size, out fileOffset)
            || fileOffset.Value > (ulong)file.Bytes.Length
            || size > (ulong)file.Bytes.Length - fileOffset.Value)
        {
            return false;
        }

        var mappedFileOffset = fileOffset.Value;
        return file.LoadMap.Segments.Count(segment =>
            segment.ContainsVirtualAddress(address, size)
            && segment.ContainsFileOffset(mappedFileOffset, size)
            && (segment.Flags & ElfConstants.PfW) != 0) == 1;
    }

    internal static bool IsLoaderRelroProtectedRange(ElfFile file, ulong address, ulong size)
    {
        // The dynamic loader applies GLOB_DAT before transferring control and
        // seals PT_GNU_RELRO afterward. A uniquely owned writable relocation
        // slot without that seal remains mutable and cannot define a closed
        // external-hook route.
        if (!HasExactlyOneLoaderRelroSegment(file)
            || file.ProgramHeaders.Count(header => header.Type == ElfConstants.PtInterp) != 1
            || !TryGetWritableFileBackedRange(file, address, size, out var slotFileOffset))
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

    internal static bool HasExactlyOneLoaderRelroSegment(ElfFile file) =>
        file.ProgramHeaders.Count(header => header.Type == ElfConstants.PtGnuRelro) == 1;

    private static bool TryValidateGoProtectedRelocationWriters(
        ElfFile file,
        BoundedRelocationOffsetIndex relocations,
        IReadOnlyList<ulong> relrRelocationSlots,
        IReadOnlyList<GoProtectedRelocationRange> protectedRanges)
    {
        var orderedProtectedRanges = protectedRanges
            .OrderBy(range => range.Address)
            .ThenBy(range => range.Size)
            .ToArray();
        foreach (var slot in relrRelocationSlots)
        {
            if (slot > ulong.MaxValue - sizeof(ulong)
                || orderedProtectedRanges.Any(range =>
                    RangesOverlap(slot, sizeof(ulong), range.Address, range.Size)))
            {
                // RELR writes are loader writes too. A relative writer that
                // overlaps a protected slot invalidates the unique RELA owner.
                return false;
            }
        }

        var ownerCounts = new int[orderedProtectedRanges.Length];
        var writeRanges = new List<(ulong Start, ulong End, BoundedRelocationOffsetIndex.IndexedRelocation Row)>();
        var dynamicBySource = new Dictionary<ulong, RelaRelocation>();
        foreach (var dynamicRelocation in relocations.DynamicRelocations)
        {
            if (!dynamicBySource.TryAdd(dynamicRelocation.SourceAddress, dynamicRelocation))
            {
                return false;
            }
        }

        foreach (var row in relocations.Rows)
        {
            if (!row.IsDynamic
                && dynamicBySource.TryGetValue(row.Relocation.SourceAddress, out var representedDynamic)
                && row.Relocation.Offset == representedDynamic.Offset
                && row.Relocation.Info == representedDynamic.Info
                && row.Relocation.Addend == representedDynamic.Addend)
            {
                // A section-owned relocation row describes the same file bytes
                // as its dynamic-table row. It is not a second loader write.
                continue;
            }

            if (row.Relocation.Kind == Aarch64RelocationKind.None)
            {
                continue;
            }

            if (!ElfParserUtilities.TryGetRelocationWriteSize(file, row.Relocation, out var writeSize)
                || writeSize == 0
                || writeSize > ulong.MaxValue - row.Relocation.Offset)
            {
                return false;
            }

            writeRanges.Add((row.Relocation.Offset, row.Relocation.Offset + writeSize, row));
        }

        writeRanges.Sort((left, right) => left.Start.CompareTo(right.Start));
        var firstPossibleProtectedRange = 0;
        foreach (var write in writeRanges)
        {
            while (firstPossibleProtectedRange < orderedProtectedRanges.Length
                && orderedProtectedRanges[firstPossibleProtectedRange].Address
                    + orderedProtectedRanges[firstPossibleProtectedRange].Size <= write.Start)
            {
                firstPossibleProtectedRange++;
            }

            for (var index = firstPossibleProtectedRange; index < orderedProtectedRanges.Length; index++)
            {
                var protectedRange = orderedProtectedRanges[index];
                if (protectedRange.Address >= write.End)
                {
                    break;
                }

                if (!RangesOverlap(write.Start, write.End - write.Start, protectedRange.Address, protectedRange.Size))
                {
                    continue;
                }

                if (protectedRange.ApprovedRelocation is not { } approved
                    || !write.Row.IsDynamic
                    || write.Row.Relocation != approved
                    || write.End - write.Start != protectedRange.Size)
                {
                    return false;
                }

                ownerCounts[index]++;
            }
        }

        for (var index = 0; index < orderedProtectedRanges.Length; index++)
        {
            if (ownerCounts[index] != (orderedProtectedRanges[index].ApprovedRelocation is null ? 0 : 1))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryResolveWeakGotLoad(
        ElfFile file,
        ulong branchAddress,
        int branchRegister,
        AsmStoneAdapter decoder,
        WeakGotRouteInventory weakGotRoutes,
        BoundedRelocationOffsetIndex relocations,
        out string symbolName,
        out (ulong Start, ulong End) routeRange)
    {
        symbolName = string.Empty;
        routeRange = default;
        if (branchAddress < 4 * sizeof(uint)
            || branchAddress > ulong.MaxValue - sizeof(uint))
        {
            return false;
        }

        var copyAddress = branchAddress - sizeof(uint);
        var guardAddress = branchAddress - (2 * sizeof(uint));
        var loadAddress = branchAddress - (3 * sizeof(uint));
        var adrpAddress = branchAddress - (4 * sizeof(uint));
        uint copyEncoding = default;
        var copy = default(Aarch64Instruction)!;
        var valueRegister = -1;
        var haveCopy = TryReadCodeWord(file, copyAddress, out copyEncoding)
            && TryDecodeCodeWord(decoder, copyEncoding, copyAddress, out copy)
            && TryGetRegisterCopySource(copy, branchRegister, out valueRegister);
        uint guardEncoding = default;
        var guard = default(Aarch64Instruction)!;
        var haveGuard = TryReadCodeWord(file, guardAddress, out guardEncoding)
            && TryDecodeCodeWord(decoder, guardEncoding, guardAddress, out guard);
        uint loadEncoding = default;
        var loadTarget = -1;
        var loadBase = -1;
        ulong loadOffset = 0;
        var haveLoad = TryReadCodeWord(file, loadAddress, out loadEncoding)
            && TryDecodeCodeWord(decoder, loadEncoding, loadAddress, out _)
            && TryGetUnsignedPointerLoad(loadEncoding, out loadTarget, out loadBase, out loadOffset);
        ulong pageBase = 0;
        var havePage = haveLoad
            && TryResolveAdrpForRegister(file, adrpAddress, loadBase, out pageBase);
        if (!haveCopy
            || !haveGuard
            || !haveLoad
            || !havePage
            || loadTarget != valueRegister
            || (guardEncoding & 0xFF00001Fu) != (0xB4000000u | checked((uint)valueRegister))
            || guard.ControlFlow != Aarch64ControlFlowKind.ConditionalBranch
            || guard.DirectTarget != branchAddress + sizeof(uint)
            || pageBase > ulong.MaxValue - loadOffset)
        {
            return false;
        }

        if (HasRelocationAt(file, relocations, adrpAddress)
            || HasRelocationAt(file, relocations, loadAddress)
            || HasRelocationAt(file, relocations, guardAddress)
            || HasRelocationAt(file, relocations, copyAddress)
            || HasRelocationAt(file, relocations, branchAddress))
        {
            return false;
        }

        var slotAddress = pageBase + loadOffset;
        if (!weakGotRoutes.TryGetSymbol(slotAddress, out symbolName))
        {
            return false;
        }

        routeRange = (adrpAddress, branchAddress + sizeof(uint));
        return true;
    }

    internal static bool TryGetRegisterCopySource(
        Aarch64Instruction instruction,
        int destinationRegister,
        out int sourceRegister)
    {
        sourceRegister = -1;
        var encoding = instruction.Encoding;
        if ((encoding & 0xFFE0FFE0u) == 0xAA0003E0u
            && (int)(encoding & 0x1Fu) == destinationRegister
            && ((encoding >> 5) & 0x1Fu) == 0x1Fu)
        {
            sourceRegister = (int)((encoding >> 16) & 0x1Fu);
            return sourceRegister < 31;
        }

        var destination = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput
                && operand.Register is { Class: Aarch64RegisterClass.General, Width: 64, Role: not Aarch64RegisterRole.Zero })
            .Select(operand => operand.Register!.Value.Index)
            .Distinct()
            .Take(2)
            .ToArray();
        var inputs = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Input or Aarch64OperandDirection.InputOutput
                && operand.Register is { Class: Aarch64RegisterClass.General, Width: 64, Role: not Aarch64RegisterRole.Zero })
            .Select(operand => operand.Register!.Value.Index)
            .Distinct()
            .Take(2)
            .ToArray();
        if (!instruction.Mnemonic.Equals("MOV", StringComparison.OrdinalIgnoreCase)
            || destination.Length != 1
            || destination[0] != destinationRegister
            || inputs.Length != 1)
        {
            return false;
        }

        sourceRegister = inputs[0];
        return true;
    }

    private static bool TryGetUnsignedPointerLoad(
        uint encoding,
        out int targetRegister,
        out int baseRegister,
        out ulong byteOffset)
    {
        targetRegister = (int)(encoding & 0x1Fu);
        baseRegister = (int)((encoding >> 5) & 0x1Fu);
        byteOffset = ((encoding >> 10) & 0xFFFu) * sizeof(ulong);
        return (encoding & 0xFFC00000u) == 0xF9400000u
            && targetRegister < 31
            && baseRegister < 31;
    }

    private static bool TryResolvePageRelativeAdd(
        ElfFile file,
        ulong branchAddress,
        int register,
        out ulong target)
    {
        target = default;
        if (branchAddress < 2 * sizeof(uint)
            || !TryReadCodeWord(file, branchAddress - sizeof(uint), out var add)
            || !TryReadCodeWord(file, branchAddress - (2 * sizeof(uint)), out var adrp)
            || (add & 0xFF000000u) != 0x91000000u
            || (int)(add & 0x1Fu) != register
            || (int)((add >> 5) & 0x1Fu) != register
            || !TryGetAdrpPage(adrp, branchAddress - (2 * sizeof(uint)), register, out var page))
        {
            return false;
        }

        var immediate = ((add >> 10) & 0xFFFu) << (((add >> 22) & 1u) == 0 ? 0 : 12);
        if (page > ulong.MaxValue - immediate)
        {
            return false;
        }

        target = page + immediate;
        return true;
    }

    private static bool TryResolveAdrpForRegister(
        ElfFile file,
        ulong instructionAddress,
        int register,
        out ulong page)
    {
        page = default;
        return TryReadCodeWord(file, instructionAddress, out var encoding)
            && TryGetAdrpPage(encoding, instructionAddress, register, out page);
    }

    private static bool TryGetAdrpPage(uint encoding, ulong instructionAddress, int register, out ulong page)
    {
        page = default;
        if (register is < 0 or >= 31
            || (encoding & 0x9F000000u) != 0x90000000u
            || (int)(encoding & 0x1Fu) != register)
        {
            return false;
        }

        var immediate = (long)((((encoding >> 5) & 0x7FFFFu) << 2) | ((encoding >> 29) & 3u));
        if ((immediate & (1L << 20)) != 0)
        {
            immediate |= ~((1L << 21) - 1);
        }

        var basePage = instructionAddress & ~0xFFFUL;
        var delta = checked(immediate << 12);
        if (delta < 0)
        {
            var magnitude = checked((ulong)-delta);
            if (basePage < magnitude)
            {
                return false;
            }

            page = basePage - magnitude;
            return true;
        }

        if (basePage > ulong.MaxValue - (ulong)delta)
        {
            return false;
        }

        page = basePage + (ulong)delta;
        return true;
    }

    private static bool AppendClosedEntryRouteFact(
        StringBuilder material,
        ref int routeFacts,
        ulong address,
        string disposition)
    {
        if (routeFacts >= MaximumClosedEntryRouteFacts)
        {
            return false;
        }

        var addressText = address.ToString("X", CultureInfo.InvariantCulture);
        var lineLength = "route=".Length + addressText.Length + 1 + disposition.Length + 1;
        if (lineLength > MaximumClosedEntryRouteMaterialCharacters
            || material.Length > MaximumClosedEntryRouteMaterialCharacters - lineLength)
        {
            return false;
        }

        routeFacts++;
        material.Append("route=").Append(addressText).Append(':').Append(disposition).Append('\n');
        return true;
    }

    private static bool IsIndirectBranchRegister(Aarch64Instruction instruction, int register) =>
        instruction.Mnemonic.Equals("BR", StringComparison.OrdinalIgnoreCase)
        && instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Input or Aarch64OperandDirection.InputOutput
                && operand.Register is
                {
                    Class: Aarch64RegisterClass.General,
                    Width: 64,
                    Role: Aarch64RegisterRole.None,
                })
            .Select(operand => (int)operand.Register!.Value.Index)
            .Where(index => index < 31)
            .Distinct()
            .Take(2)
            .SequenceEqual(new[] { register });

    private static bool AppendGoRouteFact(
        StringBuilder material,
        ref int routeFacts,
        ulong address,
        string disposition)
    {
        if (routeFacts >= MaximumGoRouteFacts || (ulong)material.Length > MaximumGoExecutableSectionBytes)
        {
            return false;
        }

        routeFacts++;
        material.Append("route=")
            .Append(address.ToString("X", CultureInfo.InvariantCulture)).Append(':')
            .Append(disposition).Append('\n');
        return (ulong)material.Length <= MaximumGoExecutableSectionBytes;
    }

    private static bool TryReadCodeWord(ElfFile file, ulong address, out uint word)
    {
        word = default;
        if (!file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(address), sizeof(uint), out var offset)
            || offset.Value > (ulong)file.Bytes.Length
            || sizeof(uint) > (ulong)file.Bytes.Length - offset.Value)
        {
            return false;
        }

        word = BinaryPrimitives.ReadUInt32LittleEndian(
            file.Bytes.Span.Slice(checked((int)offset.Value), sizeof(uint)));
        return true;
    }

    private static bool TryDecodeCodeWord(
        AsmStoneAdapter decoder,
        uint encoding,
        ulong address,
        out Aarch64Instruction instruction)
    {
        var decoded = decoder.Decode(encoding, address);
        instruction = decoded.Instruction!;
        return decoded.IsSuccess && decoded.Instruction is not null;
    }

    private static bool TryValidateUnwindEntryInventory(
        ElfFile file,
        IReadOnlyList<string> sectionNames,
        ElfFunctionSymbol selectedFunction,
        out string identity,
        out Diagnostic? malformedMetadataDiagnostic,
        bool allowGoPclntabExtent = false) =>
        TryValidateUnwindEntryInventory(
            file,
            sectionNames,
            selectedFunction,
            out identity,
            out malformedMetadataDiagnostic,
            out _,
            allowGoPclntabExtent);

    private static bool TryValidateUnwindEntryInventory(
        ElfFile file,
        IReadOnlyList<string> sectionNames,
        ElfFunctionSymbol selectedFunction,
        out string identity,
        out Diagnostic? malformedMetadataDiagnostic,
        out (ulong Start, ulong End)[] ehFrameFdeRanges,
        bool allowGoPclntabExtent = false)
    {
        identity = string.Empty;
        malformedMetadataDiagnostic = null;
        ehFrameFdeRanges = Array.Empty<(ulong Start, ulong End)>();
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
        var hasExactSelectedFde = coveringFdes.Length == 1
            && coveringFdes[0].InitialLocation == selectedFunction.Value
            && coveringFdes[0].AddressRange == selectedFunction.Size;
        if ((!allowGoPclntabExtent && !hasExactSelectedFde)
            || (allowGoPclntabExtent && coveringFdes.Length != 0 && !hasExactSelectedFde)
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

        ehFrameFdeRanges = model.Fdes
            .Where(fde => fde.AddressRange > 0 && fde.InitialLocation <= ulong.MaxValue - fde.AddressRange)
            .Select(fde => (fde.InitialLocation, fde.InitialLocation + fde.AddressRange))
            .OrderBy(range => range.Item1)
            .ToArray();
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

    private static bool TryRecordExecutableDataRouteProbe(
        ElfFile file,
        ulong selectedStart,
        ulong selectedSize,
        ulong maximumBytes,
        StringBuilder material,
        out string? failureReason)
    {
        // A file-backed executable load must contain a bounded executable code
        // section. An isolated executable load with only non-code sections has
        // no source-derived instruction inventory and remains unavailable.
        for (var programHeaderIndex = 0; programHeaderIndex < file.ProgramHeaders.Count; programHeaderIndex++)
        {
            var load = file.ProgramHeaders[programHeaderIndex];
            if (load.Type != ElfConstants.PtLoad
                || (load.Flags & ElfConstants.PfX) == 0
                || load.FileSize == 0)
            {
                continue;
            }

            var hasExecutableSection = file.SectionHeaders.Any(section =>
                section.Type == ElfConstants.ShtProgbits
                && (section.Flags & (ShfAlloc | ShfExecInstr)) == (ShfAlloc | ShfExecInstr)
                && section.Size > 0
                && section.Address >= load.VirtualAddress
                && section.Offset >= load.Offset
                && ContainsRange(load.VirtualAddress, load.FileSize, section.Address, section.Size)
                && ContainsRange(load.Offset, load.FileSize, section.Offset, section.Size)
                && section.Address - load.VirtualAddress == section.Offset - load.Offset);
            if (!hasExecutableSection)
            {
                failureReason = $"function-owner-executable-load-without-code-section:{programHeaderIndex}";
                return false;
            }
        }

        // Some data or metadata shares a code-bearing executable
        // load. Probe its bounded raw words only for direct branches into the
        // selected extent; this check does not build a CFG or owner set.
        failureReason = null;
        if (selectedSize == 0 || selectedSize > ulong.MaxValue - selectedStart)
        {
            failureReason = "function-owner-executable-data-route-range";
            return false;
        }

        var selectedEnd = selectedStart + selectedSize;
        var probedBytes = 0UL;
        var dataDecoder = new AsmStoneAdapter();
        for (var index = 0; index < file.SectionHeaders.Count; index++)
        {
            var section = file.SectionHeaders[index];
            // Non-allocated metadata (for example .shstrtab) is not mapped at
            // runtime, even when a synthetic or unusual PT_LOAD happens to
            // cover the same file offsets. Only allocated non-code sections
            // share the executable-load memory-effect surface.
            if ((section.Flags & ShfAlloc) == 0
                || (section.Flags & ShfExecInstr) != 0
                || section.Size == 0)
            {
                continue;
            }

            var executableLoadOverlaps = file.ProgramHeaders.Any(header =>
                header.Type == ElfConstants.PtLoad
                && (header.Flags & ElfConstants.PfX) != 0
                && RangesOverlap(header.VirtualAddress, header.MemorySize, section.Address, section.Size));
            if (!executableLoadOverlaps)
            {
                continue;
            }

            var exactExecutableLoadMatches = file.ProgramHeaders.Count(header =>
                header.Type == ElfConstants.PtLoad
                && (header.Flags & ElfConstants.PfX) != 0
                && ContainsRange(header.VirtualAddress, header.FileSize, section.Address, section.Size)
                && ContainsRange(header.Offset, header.FileSize, section.Offset, section.Size)
                && section.Address >= header.VirtualAddress
                && section.Offset >= header.Offset
                && section.Address - header.VirtualAddress == section.Offset - header.Offset);
            if (section.Type == ElfConstants.ShtNobits
                || section.Address > ulong.MaxValue - section.Size
                || exactExecutableLoadMatches != 1
                || !file.LoadMap.TryVirtualAddressToFileOffset(
                    new VirtualAddress(section.Address),
                    section.Size,
                    out var mappedOffset)
                || mappedOffset.Value != section.Offset
                || section.Offset > (ulong)file.Bytes.Length
                || section.Size > (ulong)file.Bytes.Length - section.Offset)
            {
                failureReason = $"function-owner-executable-data-section:{index}";
                return false;
            }

            if (section.Size > maximumBytes - probedBytes)
            {
                failureReason = "function-owner-executable-data-route-probe-budget";
                return false;
            }

            probedBytes += section.Size;
            var sectionLine = $"executable-data-route-probe={index.ToString(CultureInfo.InvariantCulture)}:{section.Address.ToString("X", CultureInfo.InvariantCulture)}:{section.Offset.ToString("X", CultureInfo.InvariantCulture)}:{section.Size.ToString("X", CultureInfo.InvariantCulture)}\n";
            if (sectionLine.Length > MaximumClosedEntryRouteMaterialCharacters
                || material.Length > MaximumClosedEntryRouteMaterialCharacters - sectionLine.Length)
            {
                failureReason = "function-owner-executable-data-route-material-budget";
                return false;
            }

            material.Append(sectionLine);
            var firstAddress = section.Address + ((sizeof(uint) - (section.Address % sizeof(uint))) % sizeof(uint));
            var sectionEnd = section.Address + section.Size;
            for (var address = firstAddress;
                address <= sectionEnd && sectionEnd - address >= sizeof(uint);
                address += sizeof(uint))
            {
                var fileOffset = checked(section.Offset + (address - section.Address));
                var word = BinaryPrimitives.ReadUInt32LittleEndian(
                    file.Bytes.Span.Slice(checked((int)fileOffset), sizeof(uint)));
                var decoded = dataDecoder.Decode(word, address);
                if (decoded.Instruction is { } dataInstruction
                    && (dataInstruction.ControlFlow != Aarch64ControlFlowKind.None
                        || IsUnmodeledExceptionControlTransfer(dataInstruction.Mnemonic)))
                {
                    failureReason = $"function-owner-control-transfer-in-executable-data:{address:X}:{dataInstruction.Mnemonic}";
                    return false;
                }

                if (!TryGetDirectBranchTarget(word, address, out var target)
                    || target < selectedStart
                    || target >= selectedEnd)
                {
                    continue;
                }

                failureReason = $"function-owner-unmodeled-executable-data-transfer:{address:X}:{target:X}";
                return false;
            }
        }

        return true;
    }

    private static bool TryGetDirectBranchTarget(uint word, ulong address, out ulong target)
    {
        target = default;
        if ((word & 0x7C000000u) == 0x14000000u)
        {
            return TryApplySignedBranchOffset(address, SignExtend((long)(word & 0x03FFFFFFu), 26) << 2, out target);
        }

        if ((word & 0xFF000010u) == 0x54000000u
            || (word & 0x7E000000u) == 0x34000000u)
        {
            var immediate = (long)((word >> 5) & 0x7FFFFu);
            return TryApplySignedBranchOffset(address, SignExtend(immediate, 19) << 2, out target);
        }

        if ((word & 0x7E000000u) == 0x36000000u)
        {
            var immediate = (long)((word >> 5) & 0x3FFFu);
            return TryApplySignedBranchOffset(address, SignExtend(immediate, 14) << 2, out target);
        }

        return false;
    }

    private static long SignExtend(long value, int width)
    {
        var signBit = 1L << (width - 1);
        return (value ^ signBit) - signBit;
    }

    private static bool TryApplySignedBranchOffset(ulong address, long offset, out ulong target)
    {
        if (offset >= 0)
        {
            var unsignedOffset = checked((ulong)offset);
            if (address <= ulong.MaxValue - unsignedOffset)
            {
                target = address + unsignedOffset;
                return true;
            }
        }
        else
        {
            var unsignedOffset = checked((ulong)-offset);
            if (address >= unsignedOffset)
            {
                target = address - unsignedOffset;
                return true;
            }
        }

        target = default;
        return false;
    }

    private static bool TryGetExecutableLoadSegments(
        ElfFile file,
        ulong maximumBytes,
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
                || segment.FileSize > maximumBytes - totalBytes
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

    private static bool HasUnmodeledLoaderResolver(
        ElfFile file,
        BoundedRelocationOffsetIndex relocations)
    {
        // Scanning a resolver body does not prove what function pointer it
        // returns. Until resolver results are modeled, an in-image IFUNC or
        // IRELATIVE loader entry makes the closed-entry claim incomplete.
        if (relocations.Rows.Any(row => row.Relocation.Type == ElfConstants.RArm64IRelative)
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

    private static bool HasRawDataPointerIntoInterior(ElfFile file, ulong rangeStart, ulong rangeSize) =>
        HasRawDataPointerMatch(
            file,
            (_, candidate) => candidate > rangeStart && candidate - rangeStart < rangeSize,
            MaximumSourceBytes);

    private static bool HasRawDataPointerMatch(
        ElfFile file,
        Func<ulong, ulong, bool> isForbiddenSlotTarget,
        ulong maximumBytes)
    {
        var examinedBytes = 0UL;
        foreach (var segment in file.ProgramHeaders.Where(header =>
                     header.Type == ElfConstants.PtLoad
                     && (header.Flags & ElfConstants.PfX) == 0))
        {
            if (segment.Offset > (ulong)file.Bytes.Length
                || segment.FileSize > (ulong)file.Bytes.Length - segment.Offset
                || segment.FileSize > maximumBytes - examinedBytes
                || HasRawPointerRange(
                    file,
                    ref examinedBytes,
                    maximumBytes,
                    segment.Offset,
                    segment.VirtualAddress,
                    segment.FileSize,
                    isForbiddenSlotTarget))
            {
                return true;
            }
        }

        var executableSections = file.SectionHeaders
            .Where(section => section.Type == ElfConstants.ShtProgbits
                && (section.Flags & (ShfAlloc | ShfExecInstr)) == (ShfAlloc | ShfExecInstr)
                && section.Size > 0)
            .OrderBy(section => section.Address)
            .ToArray();
        foreach (var segment in file.ProgramHeaders.Where(header =>
                     header.Type == ElfConstants.PtLoad
                     && (header.Flags & ElfConstants.PfX) != 0))
        {
            if (segment.Offset > (ulong)file.Bytes.Length
                || segment.FileSize > (ulong)file.Bytes.Length - segment.Offset
                || segment.VirtualAddress > ulong.MaxValue - segment.FileSize)
            {
                return true;
            }

            var cursor = segment.VirtualAddress;
            var end = segment.VirtualAddress + segment.FileSize;
            foreach (var section in executableSections)
            {
                if (!RangesOverlap(segment.VirtualAddress, segment.FileSize, section.Address, section.Size))
                {
                    continue;
                }

                var matchingLoads = file.ProgramHeaders.Count(header => header.Type == ElfConstants.PtLoad
                    && (header.Flags & ElfConstants.PfX) != 0
                    && ContainsRange(header.VirtualAddress, header.FileSize, section.Address, section.Size)
                    && ContainsRange(header.Offset, header.FileSize, section.Offset, section.Size)
                    && section.Address >= header.VirtualAddress
                    && section.Offset >= header.Offset
                    && section.Address - header.VirtualAddress == section.Offset - header.Offset);
                if (matchingLoads != 1
                    || section.Address > ulong.MaxValue - section.Size
                    || section.Offset > (ulong)file.Bytes.Length
                    || section.Size > (ulong)file.Bytes.Length - section.Offset
                    || cursor > section.Address)
                {
                    return true;
                }

                if (cursor < section.Address)
                {
                    var gapSize = section.Address - cursor;
                    if (gapSize > maximumBytes - examinedBytes
                        || HasRawPointerRange(
                            file,
                            ref examinedBytes,
                            maximumBytes,
                            segment.Offset + (cursor - segment.VirtualAddress),
                            cursor,
                            gapSize,
                            isForbiddenSlotTarget))
                    {
                        return true;
                    }
                }

                var sectionEnd = section.Address + section.Size;
                if (sectionEnd > end)
                {
                    return true;
                }

                cursor = sectionEnd;
            }

            if (cursor < end)
            {
                var gapSize = end - cursor;
                if (gapSize > maximumBytes - examinedBytes
                    || HasRawPointerRange(
                        file,
                        ref examinedBytes,
                        maximumBytes,
                        segment.Offset + (cursor - segment.VirtualAddress),
                        cursor,
                        gapSize,
                        isForbiddenSlotTarget))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool HasRawPointerRange(
        ElfFile file,
        ref ulong examinedBytes,
        ulong maximumBytes,
        ulong fileOffset,
        ulong virtualAddress,
        ulong size,
        Func<ulong, ulong, bool> isForbiddenSlotTarget)
    {
        if (fileOffset > (ulong)file.Bytes.Length
            || size > (ulong)file.Bytes.Length - fileOffset
            || size > maximumBytes - examinedBytes)
        {
            return true;
        }

        examinedBytes += size;
        if (size < sizeof(ulong))
        {
            return false;
        }

        var bytes = file.Bytes.Span;
        var start = checked((int)fileOffset);
        var length = checked((int)size);
        var firstAlignedWord = checked((int)((sizeof(ulong)
            - (virtualAddress % sizeof(ulong))) % sizeof(ulong)));
        for (var relative = firstAlignedWord; relative <= length - sizeof(ulong); relative += sizeof(ulong))
        {
            var slotAddress = checked(virtualAddress + (ulong)relative);
            var candidate = BinaryPrimitives.ReadUInt64LittleEndian(
                bytes.Slice(start + relative, sizeof(ulong)));
            if (isForbiddenSlotTarget(slotAddress, candidate))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasUnmodeledLoaderMutationOrInterposition(
        ElfFile file,
        IReadOnlyList<ulong> relrRelocationSlots,
        BoundedRelocationOffsetIndex relocations)
    {
        var unmodeledTags = new HashSet<ulong>
        {
            ElfConstants.DtAudit,
            ElfConstants.DtDepAudit,
            ElfConstants.DtConfig,
            ElfConstants.DtAuxiliary,
            ElfConstants.DtFilter,
            ElfConstants.DtTextRel,
        };
        if (ElfParserUtilities.HasUnsupportedDynamicRelocationMetadata(
                file,
                relocations.DynamicNonPltCount,
                relocations.DynamicPltCount,
                relocations.DynamicRelocations)
            || file.DynamicEntries.Any(entry => unmodeledTags.Contains(entry.Tag)
                || entry.Tag == ElfConstants.DtFlags && (entry.Value & ElfConstants.DfTextRel) != 0))
        {
            return true;
        }

        if (relocations.Rows.Any(row => row.IsDynamic
                && HasDynamicWriteIntoExecutableLoad(file, row.Relocation))
            || relrRelocationSlots.Any(address => IsExecutableLoadRange(file, address, sizeof(ulong))))
        {
            return true;
        }

        return file.SectionHeaders.Any(section => section.Size != 0
            && section.Type is ElfConstants.ShtRel or ElfConstants.ShtAndroidRel or ElfConstants.ShtAndroidRela
                or ElfConstants.ShtAndroidRelr);
    }

    internal static bool TryGetRelrRelocationSlots(ElfFile file, out ulong[] slots) =>
        ElfParserUtilities.TryGetRelrRelocationSlots(file, out slots);

    private static bool HasDynamicWriteIntoExecutableLoad(ElfFile file, RelaRelocation relocation)
    {
        if (!ElfParserUtilities.TryGetRelocationWriteSize(file, relocation, out var writeSize))
        {
            return true;
        }

        return writeSize != 0 && IsExecutableLoadRange(file, relocation.Offset, writeSize);
    }

    private static bool IsExecutableLoadRange(ElfFile file, ulong address, ulong size)
    {
        if (size == 0)
        {
            return false;
        }

        if (size > ulong.MaxValue - address)
        {
            return true;
        }

        return file.ProgramHeaders.Any(header => header.Type == ElfConstants.PtLoad
            && (header.Flags & ElfConstants.PfX) != 0
            && RangesOverlap(address, size, header.VirtualAddress, header.MemorySize));
    }

    private static bool HasLoaderLifecycleEntryIntoRange(
        ElfFile file,
        IReadOnlyList<string> sectionNames,
        ulong rangeStart,
        ulong rangeSize,
        BoundedRelocationOffsetIndex lifecycleRelocations) =>
        HasLoaderLifecycleEntryIntoRange(
            file,
            sectionNames,
            lifecycleRelocations,
            candidate => ContainsPoint(rangeStart, rangeSize, candidate));

    private static bool HasLoaderLifecycleEntryIntoRange(
        ElfFile file,
        IReadOnlyList<string> sectionNames,
        BoundedRelocationOffsetIndex lifecycleRelocations,
        Func<ulong, bool> isForbiddenTarget)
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

                if (isForbiddenTarget(entries[0].Value))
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
                    isForbiddenTarget,
                    lifecycleArrayBudget,
                    lifecycleRelocations))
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
                    isForbiddenTarget,
                    lifecycleArrayBudget,
                    lifecycleRelocations))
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
        Func<ulong, bool> isForbiddenTarget,
        LifecycleArrayWorkBudget lifecycleArrayBudget,
        BoundedRelocationOffsetIndex lifecycleRelocations)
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
            if (!lifecycleRelocations.TryResolve(file, slotAddress, rawTarget, out var target))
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

            if (isForbiddenTarget(target))
            {
                return false;
            }
        }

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

    internal static bool IsLoaderStableFileBackedRange(ElfFile file, ulong address, ulong size)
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

        var hasInterpreter = file.ProgramHeaders.Count(header => header.Type == ElfConstants.PtInterp) == 1;
        var isRuntimeLoadedSharedObject = file.Header.Type == ElfConstants.TypeDyn
            && file.Kind == ElfFileKind.SharedObject;
        var hasDynamicLoader = hasInterpreter || isRuntimeLoadedSharedObject;
        if (!hasDynamicLoader || !HasExactlyOneLoaderRelroSegment(file))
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
        IReadOnlyList<ulong> relrRelocationSlots,
        BoundedRelocationOffsetIndex relocations) =>
        HasRelocatedDataPointerMatch(
            file,
            relrRelocationSlots,
            relocations,
            target => ContainsPoint(rangeStart, rangeSize, target));

    private static bool HasRelocatedDataPointerMatch(
        ElfFile file,
        IReadOnlyList<ulong> relrRelocationSlots,
        BoundedRelocationOffsetIndex relocations,
        Func<ulong, bool> isForbiddenTarget)
    {
        foreach (var row in relocations.Rows)
        {
            var targetKind = TryGetRelocationTarget(
                file,
                row.Relocation,
                row.SectionSymbol,
                row.IsDynamic,
                out var target);
            if (targetKind == RelocationTargetDisposition.Unsupported
                || targetKind == RelocationTargetDisposition.Pointer && isForbiddenTarget(target))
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
                if (isForbiddenTarget(target))
                {
                    return true;
                }
            }
        }

        return false;
    }

    internal static RelocationTargetDisposition TryGetRelocationTarget(
        ElfFile file,
        RelaRelocation relocation,
        ElfSectionSymbolIdentity? sectionSymbol,
        bool isDynamic,
        out ulong target)
    {
        target = default;
        if (relocation.Kind == Aarch64RelocationKind.Relative)
        {
            if (!isDynamic || relocation.SymbolIndex != 0 || relocation.Addend < 0)
            {
                return RelocationTargetDisposition.Unsupported;
            }

            target = checked((ulong)relocation.Addend);
            return RelocationTargetDisposition.Pointer;
        }

        if (relocation.Kind is Aarch64RelocationKind.None
            or Aarch64RelocationKind.Prel64
            or Aarch64RelocationKind.Prel32
            or Aarch64RelocationKind.Call26
            or Aarch64RelocationKind.Jump26
            or Aarch64RelocationKind.ConditionalBranch19
            or Aarch64RelocationKind.AdrPrelLo21
            or Aarch64RelocationKind.AdrPrelPgHi21
            or Aarch64RelocationKind.TestBranch14
            or Aarch64RelocationKind.Literal19
            or Aarch64RelocationKind.AddAbsLo12
            or Aarch64RelocationKind.LoadStore
            or Aarch64RelocationKind.ThreadLocal)
        {
            return RelocationTargetDisposition.NotPointer;
        }

        if (relocation.Kind is not (Aarch64RelocationKind.Absolute64
                or Aarch64RelocationKind.GlobalData
                or Aarch64RelocationKind.JumpSlot))
        {
            // Unknown relocations and known writes whose full pointer result
            // is not modeled (ABS32, COPY, IRELATIVE) cannot be silently
            // discarded by the owner scan.
            return RelocationTargetDisposition.Unsupported;
        }

        ulong symbolValue;
        if (!isDynamic && sectionSymbol is { } linkedSymbol)
        {
            if (linkedSymbol.SectionIndex == ShnUndefined
                || !IsSupportedDefinedSymbolSectionIndex(file, linkedSymbol.SectionIndex))
            {
                return RelocationTargetDisposition.Unsupported;
            }

            symbolValue = linkedSymbol.Value;
        }
        else if (isDynamic
            && relocation.SymbolIndex > 0
            && relocation.SymbolIndex < file.DynamicSymbols.Count)
        {
            var dynamicSymbol = file.DynamicSymbols[checked((int)relocation.SymbolIndex)];
            if (dynamicSymbol.SectionIndex == ShnUndefined)
            {
                if ((relocation.Kind is Aarch64RelocationKind.GlobalData or Aarch64RelocationKind.JumpSlot)
                    && ElfParserUtilities.TryReadString(
                        file.DynamicMetadata.StringTable,
                        dynamicSymbol.Name,
                        out var undefinedName)
                    && ElfParserUtilities.TryFindDefinedLoaderVisibleDynamicSymbol(
                        file,
                        undefinedName,
                        out var sameNameDefinition)
                    && !sameNameDefinition)
                {
                    // A valid unresolved import with no loader-visible definition in
                    // this image cannot name an image-local selected entry.
                    return RelocationTargetDisposition.NotPointer;
                }

                return RelocationTargetDisposition.Unsupported;
            }

            if (!IsSupportedDefinedSymbolSectionIndex(file, dynamicSymbol.SectionIndex))
            {
                return RelocationTargetDisposition.Unsupported;
            }

            symbolValue = dynamicSymbol.Value;
        }
        else
        {
            return RelocationTargetDisposition.Unsupported;
        }

        if ((relocation.Kind is Aarch64RelocationKind.GlobalData or Aarch64RelocationKind.JumpSlot)
            && relocation.Addend != 0)
        {
            return RelocationTargetDisposition.Unsupported;
        }

        var addend = relocation.Kind is Aarch64RelocationKind.GlobalData or Aarch64RelocationKind.JumpSlot
            ? 0L
            : relocation.Addend;

        if (addend < 0)
        {
            // Avoid negating long.MinValue directly. ELF64 Sxword permits that
            // addend, which cannot resolve to an in-image unsigned address
            // unless the symbol value covers its full magnitude.
            var magnitude = (ulong)(-(addend + 1)) + 1UL;
            if (symbolValue < magnitude)
            {
                return RelocationTargetDisposition.Unsupported;
            }

            target = symbolValue - magnitude;
            return RelocationTargetDisposition.Pointer;
        }

        if (symbolValue > ulong.MaxValue - checked((ulong)addend))
        {
            return RelocationTargetDisposition.Unsupported;
        }

        target = symbolValue + checked((ulong)addend);
        return RelocationTargetDisposition.Pointer;
    }

    private static bool IsSupportedDefinedSymbolSectionIndex(ElfFile file, ushort sectionIndex) =>
        sectionIndex == ElfConstants.ShnAbs
        || sectionIndex > ShnUndefined
            && sectionIndex < ElfConstants.ShnLoReserve
            && sectionIndex < file.SectionHeaders.Count;

    internal enum RelocationTargetDisposition
    {
        NotPointer,
        Pointer,
        Unsupported,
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

    internal static bool TryClassifyGoSystemstackSwitchTerminalUndefined(
        string functionName,
        ulong functionAddress,
        ulong functionSize,
        ulong undefinedAddress,
        ReadOnlySpan<uint> body,
        out string disposition)
    {
        disposition = string.Empty;
        if (!string.Equals(functionName, "runtime.systemstack_switch", StringComparison.Ordinal)
            || functionSize != 8 * sizeof(uint)
            || functionAddress > ulong.MaxValue - functionSize
            || undefinedAddress != functionAddress + (3 * sizeof(uint))
            || body.Length != 8
            || body[0] != 0xF81F0FFE
            || body[1] != 0xF81F83FD
            || body[2] != 0xD10023FD
            || body[3] != 0xBEA71700
            || body[4] != 0xD63F03C0
            || body[5] != 0xA97FFBFD
            || body[6] != 0x910043FF
            || body[7] != 0xD65F03C0)
        {
            return false;
        }

        disposition = "go-runtime-systemstack-switch-terminal-undefined";
        return true;
    }

    internal static bool TryClassifyGoRuntimeAbortTrapWords(
        string functionName,
        ulong functionAddress,
        ulong functionSize,
        ulong trapAddress,
        uint zeroRegisterMove,
        uint nullPointerStore,
        uint undefinedWord,
        uint undefinedInstruction,
        out string disposition)
    {
        disposition = string.Empty;
        if (!string.Equals(functionName, "runtime.rt0_go", StringComparison.Ordinal)
            || functionAddress > ulong.MaxValue - functionSize
            || functionSize < 4 * sizeof(uint)
            || trapAddress < functionAddress + (2 * sizeof(uint))
            || trapAddress > ulong.MaxValue - (2 * sizeof(uint))
            || functionAddress + functionSize != trapAddress + (2 * sizeof(uint))
            || zeroRegisterMove != 0xD2800000
            || nullPointerStore != 0xF9000000
            || undefinedWord != 0xBEA71700
            || undefinedInstruction != 0x00000000)
        {
            return false;
        }

        disposition = "go-runtime-rt0-abort-trap-suffix";
        return true;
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

    private static bool HasRelocationAt(
        ElfFile file,
        BoundedRelocationOffsetIndex relocations,
        ulong address) =>
        relocations.HasAnyInRange(file, address, sizeof(uint));

    private static bool ContainsRange(ulong outerStart, ulong outerSize, ulong innerStart, ulong innerSize) =>
        innerStart >= outerStart
        && innerStart - outerStart <= outerSize
        && innerSize <= outerSize - (innerStart - outerStart);

    private static bool RangesOverlap(ulong leftStart, ulong leftSize, ulong rightStart, ulong rightSize) =>
        leftSize > ulong.MaxValue - leftStart
        || rightSize > ulong.MaxValue - rightStart
        || leftStart < rightStart + rightSize && rightStart < leftStart + leftSize;

    private static bool HasGoProtectedRangeIngress(
        ElfFile file,
        IReadOnlyList<string> sectionNames,
        GoPclntabFunctionTable goTable,
        BoundedRelocationOffsetIndex relocationIndex,
        IReadOnlyList<ulong> relrRelocationSlots,
        IReadOnlyList<(ulong SourceAddress, ulong TargetAddress)> directBranchTargets,
        IReadOnlyList<(ulong SourceAddress, ulong TargetAddress)> boundedGoBranchTargets,
        IReadOnlyList<ulong> goTextOffsetTargets,
        IReadOnlyList<(ulong Start, ulong End)> goTextDataIslands,
        IReadOnlyList<(ulong Start, ulong End)> goTextTerminalUndefinedRanges,
        IReadOnlyList<(ulong Start, ulong End)> goTextGuardedTransferRanges,
        IReadOnlyList<(ulong OwnerStart, ulong OwnerEnd)> goTextIntraFunctionGuardedRanges,
        IReadOnlyList<(ulong TableStart, ulong TableEnd, ulong OwnerStart, ulong OwnerEnd)> goValidatedJumpTableRanges,
        IReadOnlyList<(ulong Start, ulong End)> ehFrameFdeRanges,
        IReadOnlyList<(ulong Start, ulong End)> weakGotRouteRanges)
    {
        var strictProtected = MergeSortedRanges(
            goTextDataIslands
                .Concat(goTextTerminalUndefinedRanges)
                .Concat(goTextGuardedTransferRanges)
                .ToArray());
        var intraProtected = MergeSortedRanges(goTextIntraFunctionGuardedRanges.ToArray());
        var allEntryProtected = MergeSortedRanges(strictProtected.Concat(intraProtected).ToArray());

        bool IsWeakGotInteriorTarget(ulong target) => weakGotRouteRanges.Any(range =>
            target > range.Start && target < range.End);

        foreach (var edge in directBranchTargets)
        {
            if (ContainsPointInSortedRanges(strictProtected, edge.TargetAddress)
                || IsWeakGotInteriorTarget(edge.TargetAddress))
            {
                return true;
            }

            if (ContainsContainingIntraRange(intraProtected, edge.TargetAddress, out var ownerStart, out var ownerEnd)
                && (edge.SourceAddress < ownerStart - sizeof(uint) || edge.SourceAddress >= ownerEnd))
            {
                return true;
            }
        }

        foreach (var edge in boundedGoBranchTargets)
        {
            if (ContainsPointInSortedRanges(strictProtected, edge.TargetAddress)
                || IsWeakGotInteriorTarget(edge.TargetAddress))
            {
                return true;
            }

            if (ContainsContainingIntraRange(intraProtected, edge.TargetAddress, out var ownerStart, out var ownerEnd)
                && (edge.SourceAddress < ownerStart - sizeof(uint) || edge.SourceAddress >= ownerEnd))
            {
                return true;
            }
        }

        foreach (var offsetTarget in goTextOffsetTargets)
        {
            if (ContainsPointInSortedRanges(allEntryProtected, offsetTarget)
                || IsWeakGotInteriorTarget(offsetTarget))
            {
                return true;
            }
        }

        if (allEntryProtected.Length == 0)
        {
            return false;
        }

        var orderedJumpTables = goValidatedJumpTableRanges
            .OrderBy(row => row.TableStart)
            .ToArray();

        bool IsForbiddenRawDataPointer(ulong slotAddress, ulong candidate)
        {
            if (ContainsPointInSortedRanges(strictProtected, candidate))
            {
                return true;
            }

            if (!ContainsContainingIntraRange(intraProtected, candidate, out var intraStart, out var intraEnd))
            {
                return false;
            }

            return !IsSlotInsideJumpTableOwnedBy(
                orderedJumpTables,
                slotAddress,
                intraStart - sizeof(uint),
                intraEnd);
        }

        if (ContainsPointInSortedRanges(allEntryProtected, file.Header.Entry)
            || file.FunctionSymbols.Any(symbol => ContainsPointInSortedRanges(allEntryProtected, symbol.Value))
            || file.DynamicSymbols.Any(symbol => symbol.SectionIndex != ShnUndefined
                && (symbol.Info >> 4) != 0
                && ContainsPointInSortedRanges(allEntryProtected, symbol.Value))
            || goTable.Functions.Any(candidate => ContainsPointInSortedRanges(allEntryProtected, candidate.FunctionAddress))
            || ehFrameFdeRanges.Any(range => ContainsPointInSortedRanges(allEntryProtected, range.Start))
            || HasLoaderLifecycleEntryIntoRange(
                file,
                sectionNames,
                relocationIndex,
                target => ContainsPointInSortedRanges(allEntryProtected, target))
            || HasRelocatedDataPointerMatch(
                file,
                relrRelocationSlots,
                relocationIndex,
                target => ContainsPointInSortedRanges(allEntryProtected, target))
            || HasRawAllocatedDataPointerMatch(file, IsForbiddenRawDataPointer))
        {
            return true;
        }

        return false;
    }

    private static bool IsSlotInsideJumpTableOwnedBy(
        (ulong TableStart, ulong TableEnd, ulong OwnerStart, ulong OwnerEnd)[] orderedJumpTables,
        ulong slotAddress,
        ulong expectedOwnerStart,
        ulong expectedOwnerEnd)
    {
        var low = 0;
        var high = orderedJumpTables.Length - 1;
        while (low <= high)
        {
            var mid = low + ((high - low) / 2);
            var row = orderedJumpTables[mid];
            if (slotAddress < row.TableStart)
            {
                high = mid - 1;
            }
            else if (slotAddress >= row.TableEnd)
            {
                low = mid + 1;
            }
            else
            {
                return row.OwnerStart == expectedOwnerStart && row.OwnerEnd == expectedOwnerEnd;
            }
        }

        return false;
    }

    private static (ulong Start, ulong End)[] MergeSortedRanges((ulong Start, ulong End)[] ranges)
    {
        if (ranges.Length <= 1)
        {
            return ranges.Where(r => r.Start < r.End).ToArray();
        }

        Array.Sort(ranges, static (left, right) =>
        {
            var cmp = left.Start.CompareTo(right.Start);
            return cmp != 0 ? cmp : left.End.CompareTo(right.End);
        });
        var merged = new List<(ulong Start, ulong End)>(ranges.Length);
        foreach (var r in ranges)
        {
            if (r.Start >= r.End)
            {
                continue;
            }

            if (merged.Count == 0 || r.Start > merged[^1].End)
            {
                merged.Add(r);
            }
            else if (r.End > merged[^1].End)
            {
                merged[^1] = (merged[^1].Start, r.End);
            }
        }

        return merged.ToArray();
    }

    private static bool ContainsPointInSortedRanges((ulong Start, ulong End)[] ranges, ulong point)
    {
        var low = 0;
        var high = ranges.Length - 1;
        while (low <= high)
        {
            var mid = low + ((high - low) / 2);
            var range = ranges[mid];
            if (point < range.Start)
            {
                high = mid - 1;
            }
            else if (point >= range.End)
            {
                low = mid + 1;
            }
            else
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsContainingIntraRange(
        (ulong Start, ulong End)[] ranges,
        ulong point,
        out ulong ownerStart,
        out ulong ownerEnd)
    {
        ownerStart = 0;
        ownerEnd = 0;
        var low = 0;
        var high = ranges.Length - 1;
        while (low <= high)
        {
            var mid = low + ((high - low) / 2);
            var range = ranges[mid];
            if (point < range.Start)
            {
                high = mid - 1;
            }
            else if (point >= range.End)
            {
                low = mid + 1;
            }
            else
            {
                ownerStart = range.Start;
                ownerEnd = range.End;
                return true;
            }
        }

        return false;
    }

    private static bool IsInstructionPreservingFlagsAndIndex(
        uint word,
        ulong address,
        ulong guardedStart,
        ulong guardedEnd,
        int indexRegister,
        AsmStoneAdapter decoder)
    {
        if (decoder.Decode(word, address).Instruction is not { } insn)
        {
            return false;
        }

        if (insn.ControlFlow == Aarch64ControlFlowKind.ConditionalBranch)
        {
            return ((word & 0x7E000000u) is 0x34000000u or 0x36000000u)
                && insn.DirectTarget is { } target
                && !ContainsPoint(guardedStart, guardedEnd - guardedStart, target);
        }

        if (insn.ControlFlow != Aarch64ControlFlowKind.None || SetsConditionFlags(insn))
        {
            return false;
        }

        return !GetGeneralDestinationRegisters(insn).Contains(indexRegister);
    }

    private static bool IsNonControlFlowInstructionPreservingRegister(
        uint word,
        ulong address,
        int preservedRegister,
        AsmStoneAdapter decoder)
    {
        if (decoder.Decode(word, address).Instruction is not { ControlFlow: Aarch64ControlFlowKind.None } instruction)
        {
            return false;
        }

        if ((word & 0xFFC003E0u) == (0x91000000u | ((uint)preservedRegister))
            || (word & 0xFFC003E0u) == (0xD1000000u | ((uint)preservedRegister)))
        {
            return false;
        }

        return !GetGeneralDestinationRegisters(instruction).Contains(preservedRegister);
    }

    private static bool IsPotentialMemoryWrite(Aarch64Instruction instruction) =>
        instruction.MemoryEffect is Aarch64MemoryEffect.PlainWrite
            or Aarch64MemoryEffect.ReadModifyWrite
            or Aarch64MemoryEffect.ConditionalWrite
            or Aarch64MemoryEffect.Unclassified
        || instruction.Properties.HasFlag(Aarch64InstructionProperties.Store);

    private static bool SetsConditionFlags(Aarch64Instruction instruction) =>
        instruction.Properties.HasFlag(Aarch64InstructionProperties.WritesNzcv);

    private static int[] GetGeneralDestinationRegisters(Aarch64Instruction instruction)
    {
        var destinations = new HashSet<int>();
        foreach (var operand in instruction.Operands.Where(operand =>
                     operand.Kind is Aarch64OperandKind.Register
                         or Aarch64OperandKind.RegisterPair
                         or Aarch64OperandKind.RegisterList
                     && operand.Direction is Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput))
        {
            var registers = operand.Register is { } register
                ? new[] { register }
                : operand.Registers;
            foreach (var destination in registers)
            {
                if (destination.Class == Aarch64RegisterClass.General
                    && destination.Role == Aarch64RegisterRole.None
                    && destination.Index < 31)
                {
                    destinations.Add(destination.Index);
                }
            }
        }

        foreach (var memory in instruction.Operands
                     .Where(operand => operand.Kind == Aarch64OperandKind.Memory && operand.Memory is { WritesBack: true })
                     .Select(operand => operand.Memory!))
        {
            if (memory.Base.Class == Aarch64RegisterClass.General
                && memory.Base.Role == Aarch64RegisterRole.None
                && memory.Base.Index < 31)
            {
                destinations.Add(memory.Base.Index);
            }
        }

        return destinations.OrderBy(register => register).ToArray();
    }

    private static bool InstructionWritesStackPointer(Aarch64Instruction instruction) =>
        instruction.Operands.Any(operand =>
            operand.Kind is Aarch64OperandKind.Register
                or Aarch64OperandKind.RegisterPair
                or Aarch64OperandKind.RegisterList
            && operand.Direction is Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput
            && (operand.Register is { Class: Aarch64RegisterClass.General, Role: Aarch64RegisterRole.StackPointer }
                || operand.Registers.Any(register => register.Class == Aarch64RegisterClass.General
                    && register.Role == Aarch64RegisterRole.StackPointer)))
        || instruction.Operands.Any(operand => operand.Kind == Aarch64OperandKind.Memory
            && operand.Memory is { WritesBack: true, Base: { Class: Aarch64RegisterClass.General, Role: Aarch64RegisterRole.StackPointer } });

    private static bool TryObserveStackPointerEscape(
        uint word,
        Aarch64Instruction? instruction,
        ref ulong minEscapedSpOffset,
        ref bool hasUnmodeledSpEscape)
    {
        // ADD/SUB (immediate) with SP as Rn has a precise stack-relative
        // interpretation. Positive ADD values bound the escaped address;
        // subtracts and SP writes are conservatively treated as unknown.
        if ((word & 0x1F000000u) == 0x11000000u
            && ((word >> 5) & 31) == 31
            && ((word >> 29) & 1u) == 0)
        {
            var destination = (int)(word & 31);
            if (destination == 31)
            {
                hasUnmodeledSpEscape = true;
                return true;
            }

            var immediate = (ulong)((word >> 10) & 0xFFFu)
                << (((word >> 22) & 1u) == 0 ? 0 : 12);
            if (((word >> 30) & 1u) != 0)
            {
                hasUnmodeledSpEscape = true;
            }
            else if (immediate < minEscapedSpOffset)
            {
                minEscapedSpOffset = immediate;
            }

            return true;
        }

        if (instruction is null)
        {
            return false;
        }

        if (InstructionWritesStackPointer(instruction))
        {
            hasUnmodeledSpEscape = true;
        }

        var readsSp = instruction.Operands.Any(operand =>
                operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Input or Aarch64OperandDirection.InputOutput
                && operand.Register is { Class: Aarch64RegisterClass.General, Role: Aarch64RegisterRole.StackPointer })
            || instruction.Operands.Any(operand => operand.Kind == Aarch64OperandKind.Memory
                && operand.Memory?.Base is { Class: Aarch64RegisterClass.General, Role: Aarch64RegisterRole.StackPointer });
        if (readsSp && GetGeneralDestinationRegisters(instruction).Length > 0)
        {
            hasUnmodeledSpEscape = true;
        }

        return false;
    }

    private sealed class CfgRangeState : IEquatable<CfgRangeState>
    {
        public static readonly CfgRangeState Empty = new(new (bool IsBounded, int Min, int Max)[31], new Dictionary<int, (int Min, int Max)>(), null, null);
        private readonly (bool IsBounded, int Min, int Max)[] regs;
        private readonly Dictionary<int, (int Min, int Max)> spSlots;

        public int? CmpReg { get; }
        public int? CmpImm { get; }

        private CfgRangeState(
            (bool IsBounded, int Min, int Max)[] regs,
            Dictionary<int, (int Min, int Max)> spSlots,
            int? cmpReg,
            int? cmpImm)
        {
            this.regs = regs;
            this.spSlots = spSlots;
            CmpReg = cmpReg;
            CmpImm = cmpImm;
        }

        public (bool IsBounded, int Min, int Max) GetReg(int reg) =>
            reg is >= 0 and < 31 ? regs[reg] : default;

        public CfgRangeState WithReg(int reg, int min, int max)
        {
            if (reg is < 0 or >= 31)
            {
                return this;
            }

            var next = ((bool, int, int)[])regs.Clone();
            next[reg] = (true, min, max);
            return new CfgRangeState(next, spSlots, CmpReg, CmpImm);
        }

        public CfgRangeState ClearReg(int reg)
        {
            if (reg is < 0 or >= 31 || !regs[reg].IsBounded)
            {
                return this;
            }

            var next = ((bool, int, int)[])regs.Clone();
            next[reg] = default;
            return new CfgRangeState(next, spSlots, CmpReg, CmpImm);
        }

        public CfgRangeState CopyReg(int dest, int src)
        {
            var v = GetReg(src);
            return v.IsBounded ? WithReg(dest, v.Min, v.Max) : ClearReg(dest);
        }

        public CfgRangeState WithCmp(int reg, int imm) =>
            new(regs, spSlots, reg, imm);

        public CfgRangeState WithoutCmp() =>
            CmpReg is null ? this : new CfgRangeState(regs, spSlots, null, null);

        public CfgRangeState WithoutCmpIfReg(int reg) =>
            CmpReg == reg ? WithoutCmp() : this;

        public CfgRangeState StoreSp(int offset, int srcReg)
        {
            var val = GetReg(srcReg);
            var nextSp = new Dictionary<int, (int Min, int Max)>(spSlots);
            foreach (var existingOffset in nextSp.Keys.Where(existingOffset =>
                         RangesOverlap((ulong)existingOffset, sizeof(ulong), (ulong)offset, sizeof(ulong))).ToArray())
            {
                nextSp.Remove(existingOffset);
            }

            if (val.IsBounded && nextSp.Count < 32)
            {
                nextSp[offset] = (val.Min, val.Max);
            }

            return new CfgRangeState(regs, nextSp, CmpReg, CmpImm);
        }

        public CfgRangeState LoadSp(int destReg, int offset) =>
            spSlots.TryGetValue(offset, out var val)
                ? WithReg(destReg, val.Min, val.Max)
                : ClearReg(destReg);

        public CfgRangeState AfterCall(bool hasUnmodeledSpEscape, ulong minEscapedSpOffset)
        {
            var nextRegs = ((bool, int, int)[])regs.Clone();
            for (var r = 0; r < nextRegs.Length; r++)
            {
                nextRegs[r] = default;
            }

            return new CfgRangeState(nextRegs, FilterSpSlots(hasUnmodeledSpEscape, minEscapedSpOffset), null, null);
        }

        public CfgRangeState ClearSpSlots() =>
            spSlots.Count == 0 ? this : new CfgRangeState(regs, new Dictionary<int, (int, int)>(), CmpReg, CmpImm);

        private Dictionary<int, (int Min, int Max)> FilterSpSlots(bool hasUnmodeledSpEscape, ulong minEscapedSpOffset)
        {
            if (hasUnmodeledSpEscape || spSlots.Count == 0)
            {
                return hasUnmodeledSpEscape ? new Dictionary<int, (int, int)>() : spSlots;
            }

            var filtered = new Dictionary<int, (int Min, int Max)>();
            foreach (var kv in spSlots)
            {
                if (kv.Key >= 0 && (ulong)kv.Key + sizeof(ulong) <= minEscapedSpOffset)
                {
                    filtered[kv.Key] = kv.Value;
                }
            }

            return filtered;
        }

        public CfgRangeState Join(CfgRangeState other)
        {
            var mergedRegs = new (bool IsBounded, int Min, int Max)[31];
            for (var i = 0; i < 31; i++)
            {
                var a = regs[i];
                var b = other.regs[i];
                if (a.IsBounded && b.IsBounded)
                {
                    mergedRegs[i] = (true, Math.Min(a.Min, b.Min), Math.Max(a.Max, b.Max));
                }
            }

            var mergedSp = new Dictionary<int, (int Min, int Max)>();
            foreach (var kv in spSlots)
            {
                if (other.spSlots.TryGetValue(kv.Key, out var b))
                {
                    mergedSp[kv.Key] = (Math.Min(kv.Value.Min, b.Min), Math.Max(kv.Value.Max, b.Max));
                }
            }

            var sameCmp = CmpReg == other.CmpReg && CmpImm == other.CmpImm;
            return new CfgRangeState(
                mergedRegs,
                mergedSp,
                sameCmp ? CmpReg : null,
                sameCmp ? CmpImm : null);
        }

        public CfgRangeState WidenToward(CfgRangeState merged, int[] thresholds)
        {
            static bool TryWidenInterval(
                (bool IsBounded, int Min, int Max) prev,
                (bool IsBounded, int Min, int Max) next,
                int[] sortedThresholds,
                out (bool IsBounded, int Min, int Max) result)
            {
                if (!prev.IsBounded || !next.IsBounded || next.Min < 0)
                {
                    result = default;
                    return false;
                }

                var min = next.Min < prev.Min ? 0 : next.Min;
                var max = next.Max;
                if (next.Max > prev.Max)
                {
                    var found = false;
                    for (var k = 0; k < sortedThresholds.Length; k++)
                    {
                        if (sortedThresholds[k] >= next.Max)
                        {
                            max = sortedThresholds[k];
                            found = true;
                            break;
                        }
                    }

                    if (!found)
                    {
                        result = default;
                        return false;
                    }
                }

                result = (true, min, max);
                return true;
            }

            var widenedRegs = new (bool IsBounded, int Min, int Max)[31];
            for (var i = 0; i < 31; i++)
            {
                var next = merged.regs[i];
                if (!next.IsBounded)
                {
                    continue;
                }

                var prev = regs[i];
                if (prev.IsBounded)
                {
                    if (TryWidenInterval(prev, next, thresholds, out var w))
                    {
                        widenedRegs[i] = w;
                    }
                }
                else
                {
                    widenedRegs[i] = next;
                }
            }

            var widenedSp = new Dictionary<int, (int Min, int Max)>();
            foreach (var kv in merged.spSlots)
            {
                if (spSlots.TryGetValue(kv.Key, out var prevSp))
                {
                    if (TryWidenInterval((true, prevSp.Min, prevSp.Max), (true, kv.Value.Min, kv.Value.Max), thresholds, out var wSp))
                    {
                        widenedSp[kv.Key] = (wSp.Min, wSp.Max);
                    }
                }
                else
                {
                    widenedSp[kv.Key] = kv.Value;
                }
            }

            return new CfgRangeState(widenedRegs, widenedSp, merged.CmpReg, merged.CmpImm);
        }

        public bool Equals(CfgRangeState? other)
        {
            if (other is null || CmpReg != other.CmpReg || CmpImm != other.CmpImm || spSlots.Count != other.spSlots.Count)
            {
                return false;
            }

            for (var i = 0; i < 31; i++)
            {
                if (regs[i] != other.regs[i])
                {
                    return false;
                }
            }

            foreach (var kv in spSlots)
            {
                if (!other.spSlots.TryGetValue(kv.Key, out var ov) || kv.Value != ov)
                {
                    return false;
                }
            }

            return true;
        }

        public override bool Equals(object? obj) => Equals(obj as CfgRangeState);
        public override int GetHashCode() => HashCode.Combine(CmpReg, CmpImm, spSlots.Count);
    }

    private sealed class GoPltRouteInventory(
        IReadOnlyDictionary<ulong, string> branchDispositions,
        IReadOnlyList<(ulong Start, ulong End)> codeRanges,
        IReadOnlySet<ulong> exactStubEntries)
    {
        public static GoPltRouteInventory Empty { get; } = new(
            new Dictionary<ulong, string>(),
            Array.Empty<(ulong Start, ulong End)>(),
            new HashSet<ulong>());

        public bool TryGetDisposition(ulong address, out string disposition) =>
            branchDispositions.TryGetValue(address, out disposition!);

        public bool ShouldIncludeInLinkRegisterInventory(
            ulong address,
            HashSet<ulong> directCallTargets)
        {
            foreach (var range in codeRanges)
            {
                if (address >= range.Start && address < range.End)
                {
                    return directCallTargets.Contains(range.Start);
                }
            }

            return true;
        }

        public bool IsInCodeRange(ulong address) =>
            codeRanges.Any(range => address >= range.Start && address < range.End);

        public bool IsExactStubEntry(ulong address) => exactStubEntries.Contains(address);

        public IReadOnlySet<ulong> ExactStubEntries => exactStubEntries;

        public IReadOnlyList<(ulong Start, ulong End)> EntryRootForbiddenRanges => codeRanges;
    }

    internal sealed class WeakGotRouteInventory(IReadOnlyDictionary<ulong, string> symbolBySlot)
    {
        internal static WeakGotRouteInventory Empty { get; } = new(new Dictionary<ulong, string>());

        internal bool TryGetSymbol(ulong slotAddress, out string symbolName) =>
            symbolBySlot.TryGetValue(slotAddress, out symbolName!);
    }

    private readonly record struct GoProtectedRelocationRange(
        ulong Address,
        ulong Size,
        RelaRelocation? ApprovedRelocation);
}
