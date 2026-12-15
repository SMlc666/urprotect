using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.SemanticPlanning;

/// <summary>
/// Re-derives same-image AArch64 RELATIVE owners from the source ELF at the
/// semantic-plan handoff boundary.
/// </summary>
internal static class SemanticRelativeRelocationOwnerContract
{
    private const ulong PointerSize = sizeof(ulong);
    private const string OwnerDiagnostic =
        "The unique non-PLT R_AARCH64_RELATIVE row owns a writable file-backed slot, and B+A resolves to one allocated section and load segment.";

    internal static bool TryCreateSourceOwner(
        ElfFile source,
        Aarch64AddressReferenceResolution reference,
        RelaRelocation relocation,
        out SemanticRelocationBindingExtension? extension,
        out AddressMapEntry? addressMapEntry,
        out string failure)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(reference);

        extension = null;
        addressMapEntry = null;
        failure = string.Empty;

        var slotAddress = reference.TargetAddress.Value;
        var rowsAtSlot = source.RelaRelocations
            .Where(candidate => candidate.Offset == slotAddress)
            .ToArray();
        if (rowsAtSlot.Length != 1 || rowsAtSlot[0] != relocation
            || reference.RelocationOwner != relocation)
        {
            failure = "The selected-function R_AARCH64_RELATIVE slot does not have exactly one matching dynamic RELA owner.";
            return false;
        }

        if (relocation.Type != ElfConstants.RArm64Relative
            || relocation.SymbolIndex != 0
            || relocation.IsPlt
            || relocation.Addend < 0
            || reference.AccessSize != PointerSize
            || slotAddress % PointerSize != 0
            || relocation.Offset != slotAddress
            || !TlsStructuralAdapter.HasExclusiveRelocationWriteRange(source, relocation, PointerSize))
        {
            failure = "The selected-function R_AARCH64_RELATIVE owner is not a symbol-free, aligned 64-bit dynamic relocation with an exclusive width-aware loader writer.";
            return false;
        }

        var slotSegments = source.LoadMap.Segments
            .Where(segment => ContainsMemoryRange(segment, slotAddress, PointerSize)
                && ContainsFileBackedRange(segment, slotAddress, PointerSize)
                && (segment.Flags & ElfConstants.PfW) != 0)
            .ToArray();
        if (slotSegments.Length != 1
            || !TryGetFileOffset(slotSegments[0], slotAddress, PointerSize, source.Bytes.Length, out var slotFileOffset))
        {
            failure = "The selected-function R_AARCH64_RELATIVE slot does not map to one writable file-backed load segment.";
            return false;
        }

        var slotSections = source.SectionHeaders
            .Where(section => (section.Flags & ElfConstants.ShfAlloc) != 0
                && ContainsSectionRange(section, slotAddress, PointerSize))
            .ToArray();
        if (slotSections.Length != 1
            || slotSections[0].Type != ElfConstants.ShtProgbits
            || (slotSections[0].Flags & ElfConstants.ShfWrite) == 0
            || !TryGetSectionFileOffset(slotSections[0], slotAddress, PointerSize, out var sectionFileOffset)
            || sectionFileOffset != slotFileOffset)
        {
            failure = "The selected-function R_AARCH64_RELATIVE slot does not have one writable allocated file-backed section owner.";
            return false;
        }

        var targetAddress = checked((ulong)relocation.Addend);
        var targetSections = source.SectionHeaders
            .Where(section => (section.Flags & ElfConstants.ShfAlloc) != 0
                && ContainsSectionRange(section, targetAddress, size: 1))
            .ToArray();
        var targetSegments = source.LoadMap.Segments
            .Where(segment => ContainsMemoryRange(segment, targetAddress, size: 1))
            .ToArray();
        if (targetSections.Length != 1 || targetSegments.Length != 1)
        {
            failure = "The selected-function R_AARCH64_RELATIVE B+A target does not resolve to one allocated section and load segment.";
            return false;
        }

        var range = new SemanticSourceRange(
            new FileOffset(slotFileOffset),
            new VirtualAddress(slotAddress),
            PointerSize);
        var siteIdentity = SemanticEntityId.RelocationSite(FormatAddress(slotAddress));
        var binding = RelocationBinding.FromRelocation(
            relocation,
            SemanticTarget.Exact(new VirtualAddress(targetAddress)));
        extension = new SemanticRelocationBindingExtension(siteIdentity, binding, OwnerDiagnostic);
        addressMapEntry = new AddressMapEntry(siteIdentity, range, range);
        return true;
    }

    internal static bool ValidateSourceElf(
        ElfFile source,
        SemanticPlanSnapshot snapshot,
        IAarch64UnwindFdeOwnerEvidenceProvider unwindFdeOwnerEvidenceProvider,
        DiagnosticBag diagnostics,
        IAarch64IndirectCallFunctionOwnerEvidenceProvider? indirectCallFunctionOwnerEvidenceProvider = null,
        IAarch64NonReturningCallEvidenceProvider? nonReturningCallEvidenceProvider = null,
        Aarch64HostContextProofContext? hostContextProofContext = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(unwindFdeOwnerEvidenceProvider);
        ArgumentNullException.ThrowIfNull(diagnostics);

        var relativeExtensions = snapshot.Extensions
            .OfType<SemanticRelocationBindingExtension>()
            .Where(extension => extension.Binding.RelocationType == ElfConstants.RArm64Relative)
            .ToArray();
        if (!source.RelaRelocations.Any(relocation => relocation.Type == ElfConstants.RArm64Relative))
        {
            if (relativeExtensions.Length > 0)
            {
                diagnostics.Error(
                    DiagnosticCode.SemanticPlanMalformed,
                    "The semantic plan claims R_AARCH64_RELATIVE owners, but the source ELF has no R_AARCH64_RELATIVE rows.");
                return false;
            }

            // No source relocation can have a selected-function RELATIVE owner.
            // Avoid reanalyzing unrelated function behavior (for example a
            // host-context callback BLR) when this owner contract has no work.
            return !diagnostics.HasErrors;
        }

        var expectedOwners = new Dictionary<ulong, (SemanticRelocationBindingExtension Extension, AddressMapEntry Map)>();
        var valid = true;
        var functionEntries = snapshot.AddressMap.Functions
            .DistinctBy(entry => (entry.SourceRange.VirtualAddress.Value, entry.SourceRange.Size))
            .ToArray();
        if (functionEntries.Length > SemanticPlanSnapshotLimits.MaximumInstructions)
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanSnapshotLimitExceeded,
                "The semantic plan contains too many selected function ranges for RELATIVE-owner revalidation.");
            return false;
        }

        var sourceFunctions = source.FunctionSymbols
            .GroupBy(function => (function.Value, function.Size))
            .ToDictionary(group => group.Key, group => group.First());
        var externalProviderProofsByFunction = snapshot.Extensions
            .OfType<SemanticExternalJumpTableConsumerExtension>()
            .GroupBy(extension => (
                extension.ConsumerProof.SelectedFunction.Value,
                extension.ConsumerProof.SelectedFunction.Size))
            .ToDictionary(group => group.Key, group => group.ToArray());
        long analyzedInstructions = 0;
        foreach (var functionEntry in functionEntries)
        {
            var key = (functionEntry.SourceRange.VirtualAddress.Value, functionEntry.SourceRange.Size);
            if (!sourceFunctions.TryGetValue(key, out var sourceFunction))
            {
                diagnostics.Error(
                    DiagnosticCode.SemanticPlanMalformed,
                    "A selected semantic function range has no exact source ELF function symbol.",
                    key.Value);
                valid = false;
                continue;
            }

            var analyzer = new Aarch64FunctionAnalyzer(
                new AsmStoneAdapter(),
                unwindFdeOwnerEvidenceProvider,
                indirectCallFunctionOwnerEvidenceProvider,
                nonReturningCallEvidenceProvider);
            Aarch64FunctionAnalysis analysis;
            if (externalProviderProofsByFunction.TryGetValue(key, out var externalProofs))
            {
                if (externalProofs.Length != 1)
                {
                    diagnostics.Error(
                        DiagnosticCode.SemanticPlanMalformed,
                        "A selected function has duplicate external-provider proofs during RELATIVE-owner revalidation.",
                        sourceFunction.Value);
                    valid = false;
                    continue;
                }

                analysis = analyzer.AnalyzeWithExternalProvider(
                    source,
                    sourceFunction,
                    externalProofs[0].ConsumerProof.ProviderFacts,
                    hostContextProofContext);
            }
            else
            {
                analysis = analyzer.Analyze(source, sourceFunction, hostContextProofContext);
            }
            if (!analysis.IsComplete)
            {
                diagnostics.AddRange(analysis.Diagnostics);
                diagnostics.Error(
                    DiagnosticCode.SemanticPlanMalformed,
                    "A selected source function could not be reanalyzed for RELATIVE relocation ownership.",
                    sourceFunction.Value);
                valid = false;
                continue;
            }

            analyzedInstructions += analysis.Instructions.Count;
            if (analyzedInstructions > SemanticPlanSnapshotLimits.MaximumInstructions)
            {
                diagnostics.Error(
                    DiagnosticCode.SemanticPlanSnapshotLimitExceeded,
                    "The aggregate selected-function instruction scan exceeds the RELATIVE-owner validation bound.",
                    sourceFunction.Value);
                return false;
            }

            foreach (var reference in analysis.AddressReferences)
            {
                if (reference.PageProducerAddress == reference.LoadProducerAddress)
                {
                    continue;
                }

                var rowsAtSlot = source.RelaRelocations
                    .Where(relocation => relocation.Offset == reference.TargetAddress.Value)
                    .ToArray();
                if (!rowsAtSlot.Any(relocation => relocation.Type == ElfConstants.RArm64Relative))
                {
                    continue;
                }

                if (rowsAtSlot.Length != 1
                    || reference.RelocationOwner is not { } relocation
                    || rowsAtSlot[0] != relocation)
                {
                    diagnostics.Error(
                        DiagnosticCode.SemanticPlanMalformed,
                        "A selected-function R_AARCH64_RELATIVE data reference does not have one unique parsed dynamic RELA owner.",
                        reference.TargetAddress.Value);
                    valid = false;
                    continue;
                }

                if (!TryCreateSourceOwner(source, reference, relocation, out var expectedExtension, out var expectedMap, out var failure)
                    || expectedExtension is null
                    || expectedMap is null)
                {
                    diagnostics.Error(
                        DiagnosticCode.SemanticPlanMalformed,
                        failure.Length == 0
                            ? "A selected-function R_AARCH64_RELATIVE owner could not be reconstructed from the source ELF."
                            : failure,
                        reference.TargetAddress.Value);
                    valid = false;
                    continue;
                }

                if (expectedOwners.TryGetValue(reference.TargetAddress.Value, out var prior)
                    && (!BindingsMatch(prior.Extension, expectedExtension)
                        || prior.Map.SourceRange != expectedMap.SourceRange))
                {
                    diagnostics.Error(
                        DiagnosticCode.SemanticPlanMalformed,
                        "Selected functions disagree about one R_AARCH64_RELATIVE source owner.",
                        reference.TargetAddress.Value);
                    valid = false;
                    continue;
                }

                expectedOwners[reference.TargetAddress.Value] = (expectedExtension, expectedMap);
            }
        }

        var actualBySite = relativeExtensions
            .GroupBy(extension => extension.Binding.RelocationAddress?.Value ?? ulong.MaxValue)
            .ToDictionary(group => group.Key, group => group.ToArray());
        if (actualBySite.Count != relativeExtensions.Length
            || actualBySite.Count != expectedOwners.Count)
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanMalformed,
                "The semantic plan's R_AARCH64_RELATIVE owner inventory does not match the selected source references.");
            valid = false;
        }

        foreach (var expected in expectedOwners)
        {
            var site = expected.Value.Extension.RelocationSite;
            if (!actualBySite.TryGetValue(expected.Key, out var matches)
                || matches.Length != 1
                || !BindingsMatch(matches[0], expected.Value.Extension)
                || !snapshot.AddressMap.TryGet(site, out var actualMap)
                || actualMap.SourceRange != expected.Value.Map.SourceRange
                || actualMap.OutputRange != expected.Value.Map.OutputRange)
            {
                diagnostics.Error(
                    DiagnosticCode.SemanticPlanMalformed,
                    "The semantic plan does not retain the exact source RELATIVE binding and relocation-site map.",
                    expected.Key);
                valid = false;
            }
        }

        return valid && !diagnostics.HasErrors;
    }

    private static bool BindingsMatch(
        SemanticRelocationBindingExtension actual,
        SemanticRelocationBindingExtension expected)
    {
        var left = actual.Binding;
        var right = expected.Binding;
        return actual.RelocationSite == expected.RelocationSite
            && left.Kind == right.Kind
            && left.Target.Resolution == SemanticTargetResolution.Exact
            && left.Target.SourceAddress == right.Target.SourceAddress
            && left.Target.Identity is null
            && left.Target.CandidateIdentities.Count == 0
            && left.Target.CandidateAddresses.Count == 0
            && left.Target.RuntimeBinding is null
            && left.Target.Diagnostic is null
            && left.Addend == right.Addend
            && left.SymbolIndex == right.SymbolIndex
            && left.IsPlt == right.IsPlt
            && left.SymbolName == right.SymbolName
            && left.RelocationType == right.RelocationType
            && left.RelocationAddress == right.RelocationAddress
            && left.RelocationTableAddress == right.RelocationTableAddress
            && left.RawInfo == right.RawInfo;
    }

    private static bool ContainsMemoryRange(LoadSegment segment, ulong address, ulong size) =>
        size > 0
        && address >= segment.VirtualAddress
        && size <= segment.MemorySize
        && address - segment.VirtualAddress <= segment.MemorySize - size;

    private static bool ContainsFileBackedRange(LoadSegment segment, ulong address, ulong size) =>
        size > 0
        && address >= segment.VirtualAddress
        && size <= segment.FileSize
        && address - segment.VirtualAddress <= segment.FileSize - size;

    private static bool ContainsSectionRange(SectionHeader section, ulong address, ulong size) =>
        size > 0
        && section.Size > 0
        && address >= section.Address
        && size <= section.Size
        && address - section.Address <= section.Size - size;

    private static bool TryGetFileOffset(
        LoadSegment segment,
        ulong address,
        ulong size,
        int sourceLength,
        out ulong fileOffset)
    {
        fileOffset = 0;
        if (!ContainsFileBackedRange(segment, address, size))
        {
            return false;
        }

        var delta = address - segment.VirtualAddress;
        if (segment.FileOffset > ulong.MaxValue - delta)
        {
            return false;
        }

        fileOffset = segment.FileOffset + delta;
        return fileOffset <= (ulong)sourceLength && size <= (ulong)sourceLength - fileOffset;
    }

    private static bool TryGetSectionFileOffset(
        SectionHeader section,
        ulong address,
        ulong size,
        out ulong fileOffset)
    {
        fileOffset = 0;
        if (!ContainsSectionRange(section, address, size))
        {
            return false;
        }

        var delta = address - section.Address;
        if (section.Offset > ulong.MaxValue - delta)
        {
            return false;
        }

        fileOffset = section.Offset + delta;
        return true;
    }

    private static string FormatAddress(ulong address) => $"0x{address:X}";
}
