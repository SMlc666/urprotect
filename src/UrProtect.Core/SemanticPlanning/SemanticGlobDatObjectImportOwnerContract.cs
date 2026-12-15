using System.Security.Cryptography;
using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.SemanticPlanning;

/// <summary>
/// Re-derives selected object-import GLOB_DAT owners from exact source
/// relocation, dynamic-symbol, version-need, section, and load-segment facts.
/// </summary>
internal static class SemanticGlobDatObjectImportOwnerContract
{
    private const ulong PointerSize = sizeof(ulong);
    private const byte GlobalBinding = 1;
    private const byte WeakBinding = 2;
    private const byte DefaultVisibility = 0;
    private const ushort UndefinedSectionIndex = 0;
    private const byte ObjectType = 1;
    private const string RuntimeBindingPrefix = "aarch64:elf-data-import:glob-dat";
    private const string OwnerDiagnostic =
        "The selected object import is bound to one writable file-backed GLOB_DAT slot and a unique exact DT_VERSYM/DT_VERNEED provider/version requirement.";

    internal static bool TryCreateSourceOwner(
        ElfFile source,
        Aarch64AddressReferenceResolution reference,
        RelaRelocation relocation,
        out SemanticRelocationBindingExtension? extension,
        out string failure)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(reference);

        extension = null;
        failure = string.Empty;
        var slotAddress = reference.TargetAddress.Value;
        var rowsAtSlot = source.RelaRelocations
            .Where(candidate => candidate.Offset == slotAddress)
            .ToArray();
        if (rowsAtSlot.Length != 1
            || rowsAtSlot[0] != relocation
            || reference.RelocationOwner != relocation)
        {
            failure = "The selected object-import slot does not have exactly one matching dynamic RELA owner.";
            return false;
        }

        if (relocation.Type != ElfConstants.RArm64GlobDat
            || relocation.IsPlt
            || relocation.SymbolIndex == 0
            || relocation.SymbolIndex >= (uint)source.DynamicSymbols.Count
            || relocation.Addend != 0
            || relocation.Offset != slotAddress
            || reference.AccessSize != PointerSize
            || reference.PageProducerAddress == reference.LoadProducerAddress
            || slotAddress % PointerSize != 0
            || !TlsStructuralAdapter.HasExclusiveRelocationWriteRange(source, relocation, PointerSize))
        {
            failure = "The selected object import is not one aligned 64-bit, non-PLT GLOB_DAT slot with an exclusive width-aware loader writer referenced by the selected function.";
            return false;
        }

        var symbol = source.DynamicSymbols[checked((int)relocation.SymbolIndex)];
        var binding = (byte)(symbol.Info >> 4);
        var type = (byte)(symbol.Info & 0x0F);
        var visibility = (byte)(symbol.Other & 0x03);
        if (symbol.SectionIndex != UndefinedSectionIndex
            || symbol.Value != 0
            || type != ObjectType
            || binding is not (GlobalBinding or WeakBinding)
            || visibility != DefaultVisibility
            || !ElfParserUtilities.TryReadString(source.DynamicMetadata.StringTable, symbol.Name, out var symbolName)
            || string.IsNullOrWhiteSpace(symbolName))
        {
            failure = "The GLOB_DAT owner is not one undefined global/weak default-visible STT_OBJECT dynamic symbol.";
            return false;
        }

        if (!SemanticDynamicImportCallContract.TryProjectVersionFacts(
                source,
                relocation.SymbolIndex,
                out var rawVersionIndex,
                out var versionRequirement,
                out var versionFailure)
            || rawVersionIndex is not { } rawVersion
            || new SymbolVersionIndex(rawVersion).Index <= 1
            || versionRequirement is null)
        {
            failure = versionFailure
                ?? "The object import lacks one exact non-global DT_VERSYM index and DT_VERNEED provider/version owner.";
            return false;
        }

        var slotSegments = source.LoadMap.Segments
            .Where(segment => ContainsRange(segment.VirtualAddress, segment.FileSize, slotAddress, PointerSize)
                && ContainsRange(segment.VirtualAddress, segment.MemorySize, slotAddress, PointerSize)
                && (segment.Flags & ElfConstants.PfW) != 0)
            .ToArray();
        if (slotSegments.Length != 1
            || !TryGetSegmentFileOffset(slotSegments[0], slotAddress, PointerSize, source.Bytes.Length, out var slotFileOffset))
        {
            failure = "The object-import GLOB_DAT slot is not owned by one writable file-backed PT_LOAD range.";
            return false;
        }

        var slotSections = source.SectionHeaders
            .Where(section => (section.Flags & ElfConstants.ShfAlloc) != 0
                && ContainsRange(section.Address, section.Size, slotAddress, PointerSize))
            .ToArray();
        if (slotSections.Length != 1
            || slotSections[0].Type != ElfConstants.ShtProgbits
            || (slotSections[0].Flags & ElfConstants.ShfWrite) == 0
            || !TryGetSectionFileOffset(slotSections[0], slotAddress, PointerSize, out var sectionFileOffset)
            || sectionFileOffset != slotFileOffset)
        {
            failure = "The object-import GLOB_DAT slot lacks one writable allocated file-backed section owner.";
            return false;
        }

        var siteIdentity = SemanticEntityId.RelocationSite(FormatAddress(slotAddress));
        var runtimeBinding = BuildRuntimeBinding(
            slotAddress,
            relocation.SymbolIndex,
            symbolName,
            rawVersion,
            versionRequirement);
        var bindingRecord = RelocationBinding.FromRelocation(
            relocation,
            SemanticTarget.RuntimeResolved(runtimeBinding),
            symbolName);
        extension = new SemanticRelocationBindingExtension(siteIdentity, bindingRecord, OwnerDiagnostic);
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

        var globDatExtensions = snapshot.Extensions
            .OfType<SemanticRelocationBindingExtension>()
            .Where(extension => extension.Binding.RelocationType == ElfConstants.RArm64GlobDat)
            .ToArray();
        var dynamicImportOwners = snapshot.Extensions
            .OfType<SemanticDynamicImportCallExtension>()
            .ToArray();
        var actualOwners = globDatExtensions
            .Where(extension => extension.Binding.Target.RuntimeBinding?.StartsWith(RuntimeBindingPrefix, StringComparison.Ordinal) == true)
            .ToArray();
        if (globDatExtensions.Any(extension =>
                !actualOwners.Contains(extension)
                && !IsBoundToDynamicImportOwner(extension, dynamicImportOwners)))
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanMalformed,
                "The semantic plan contains a GLOB_DAT claim not accounted for by an explicitly validated GLOB_DAT owner contract.");
            return false;
        }

        if (!source.RelaRelocations.Any(relocation => relocation.Type == ElfConstants.RArm64GlobDat))
        {
            if (globDatExtensions.Length > 0)
            {
                diagnostics.Error(
                    DiagnosticCode.SemanticPlanMalformed,
                    "The semantic plan claims GLOB_DAT relocation owners, but the source ELF has no R_AARCH64_GLOB_DAT rows.");
                return false;
            }

            // No source GLOB_DAT relocation can own a selected object import.
            // Keep this contract independent of unrelated selected-function
            // control-flow facts such as host-context callback BLRs.
            return !diagnostics.HasErrors;
        }

        var dynamicCallSlots = snapshot.Extensions
            .OfType<SemanticDynamicImportCallExtension>()
            .Select(extension => extension.RelocationOffset)
            .ToHashSet();
        var externalProviderReferences = snapshot.Extensions
            .OfType<SemanticExternalJumpTableConsumerExtension>()
            .Select(extension => (
                PageProducer: extension.ConsumerProof.GotPageProducerAddress,
                LoadProducer: extension.ConsumerProof.GotLoadProducerAddress,
                Slot: extension.ConsumerProof.GotSlotAddress.Value))
            .ToHashSet();
        var expectedOwners = new Dictionary<ulong, (SemanticRelocationBindingExtension Extension, SemanticSourceRange Range)>();
        var functions = snapshot.AddressMap.Functions
            .DistinctBy(entry => (entry.SourceRange.VirtualAddress.Value, entry.SourceRange.Size))
            .ToArray();
        if (functions.Length > SemanticPlanSnapshotLimits.MaximumInstructions)
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanSnapshotLimitExceeded,
                "The semantic plan contains too many selected function ranges for GLOB_DAT object-owner revalidation.");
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
        var valid = true;
        foreach (var function in functions)
        {
            var key = (function.SourceRange.VirtualAddress.Value, function.SourceRange.Size);
            if (!sourceFunctions.TryGetValue(key, out var sourceFunction))
            {
                diagnostics.Error(
                    DiagnosticCode.SemanticPlanMalformed,
                    "A selected semantic function range has no exact source ELF function symbol during GLOB_DAT object-owner revalidation.",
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
                        "A selected function has duplicate external-provider proofs during GLOB_DAT object-owner revalidation.",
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
                    "A selected source function could not be reanalyzed for GLOB_DAT object ownership.",
                    sourceFunction.Value);
                valid = false;
                continue;
            }

            analyzedInstructions += analysis.Instructions.Count;
            if (analyzedInstructions > SemanticPlanSnapshotLimits.MaximumInstructions)
            {
                diagnostics.Error(
                    DiagnosticCode.SemanticPlanSnapshotLimitExceeded,
                    "The aggregate selected-function instruction scan exceeds the GLOB_DAT object-owner validation bound.",
                    sourceFunction.Value);
                return false;
            }

            foreach (var reference in analysis.AddressReferences)
            {
                if (reference.PageProducerAddress == reference.LoadProducerAddress)
                {
                    continue;
                }

                if (externalProviderReferences.Contains((
                        reference.PageProducerAddress,
                        reference.LoadProducerAddress,
                        reference.TargetAddress.Value)))
                {
                    // The external-provider contract independently binds this
                    // GLOB_DAT object as its table base, not as an imported data
                    // access owned by this contract.
                    continue;
                }

                var rowsAtSlot = source.RelaRelocations
                    .Where(relocation => relocation.Offset == reference.TargetAddress.Value)
                    .ToArray();
                if (!rowsAtSlot.Any(relocation => relocation.Type == ElfConstants.RArm64GlobDat))
                {
                    continue;
                }

                if (rowsAtSlot.Length != 1 || reference.RelocationOwner is not { } relocation || rowsAtSlot[0] != relocation)
                {
                    diagnostics.Error(
                        DiagnosticCode.SemanticPlanMalformed,
                        "A selected object-import reference does not have one unique parsed dynamic GLOB_DAT owner.",
                        reference.TargetAddress.Value);
                    valid = false;
                    continue;
                }

                if (dynamicCallSlots.Contains(relocation.Offset)
                    || relocation.SymbolIndex >= (uint)source.DynamicSymbols.Count
                    || (byte)(source.DynamicSymbols[checked((int)relocation.SymbolIndex)].Info & 0x0F) != ObjectType)
                {
                    continue;
                }

                if (!TryCreateSourceOwner(source, reference, relocation, out var expected, out var failure)
                    || expected is null
                    || !TryGetUniqueWritableFileRange(source, relocation.Offset, PointerSize, out var range))
                {
                    diagnostics.Error(
                        DiagnosticCode.SemanticPlanMalformed,
                        failure.Length == 0
                            ? "A selected object-import owner could not be reconstructed from the exact source ELF facts."
                            : failure,
                        reference.TargetAddress.Value);
                    valid = false;
                    continue;
                }

                var site = relocation.Offset;
                var sourceRange = new SemanticSourceRange(
                    new FileOffset(range.FileOffset),
                    new VirtualAddress(site),
                    PointerSize);
                if (expectedOwners.TryGetValue(site, out var prior)
                    && (!BindingsMatch(prior.Extension, expected)
                        || prior.Range != sourceRange))
                {
                    diagnostics.Error(
                        DiagnosticCode.SemanticPlanMalformed,
                        "Selected functions disagree about one GLOB_DAT object-import owner.",
                        site);
                    valid = false;
                    continue;
                }

                expectedOwners[site] = (expected, sourceRange);
            }
        }

        var actualBySite = actualOwners
            .GroupBy(extension => extension.Binding.RelocationAddress?.Value ?? ulong.MaxValue)
            .ToDictionary(group => group.Key, group => group.ToArray());
        if (actualOwners.Length != actualBySite.Count || actualBySite.Count != expectedOwners.Count)
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanMalformed,
                "The semantic plan's GLOB_DAT object-import owner inventory does not match selected source references.");
            valid = false;
        }

        foreach (var expected in expectedOwners)
        {
            var identity = expected.Value.Extension.RelocationSite;
            if (!actualBySite.TryGetValue(expected.Key, out var matches)
                || matches.Length != 1
                || !BindingsMatch(matches[0], expected.Value.Extension)
                || !snapshot.AddressMap.TryGet(identity, out var actualMap)
                || actualMap.SourceRange != expected.Value.Range
                || actualMap.OutputRange != expected.Value.Range)
            {
                diagnostics.Error(
                    DiagnosticCode.SemanticPlanMalformed,
                    "The semantic plan does not retain the exact GLOB_DAT object-import binding and relocation-site map.",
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
            && left.Target.Resolution == SemanticTargetResolution.RuntimeResolved
            && left.Target.SourceAddress is null
            && left.Target.Identity is null
            && left.Target.CandidateIdentities.Count == 0
            && left.Target.CandidateAddresses.Count == 0
            && left.Target.RuntimeBinding == right.Target.RuntimeBinding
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

    private static bool IsBoundToDynamicImportOwner(
        SemanticRelocationBindingExtension extension,
        IReadOnlyList<SemanticDynamicImportCallExtension> dynamicImportOwners)
    {
        var binding = extension.Binding;
        return dynamicImportOwners.Any(import =>
            extension.RelocationSite == import.RelocationSiteIdentity
            && binding.Kind == Aarch64RelocationKind.GlobalData
            && binding.Target.Resolution == SemanticTargetResolution.RuntimeResolved
            && string.Equals(binding.Target.RuntimeBinding, import.RuntimeBinding, StringComparison.Ordinal)
            && binding.Addend == import.RelocationAddend
            && binding.SymbolIndex == import.SymbolIndex
            && !binding.IsPlt
            && string.Equals(binding.SymbolName, import.SymbolName, StringComparison.Ordinal)
            && binding.RelocationType == ElfConstants.RArm64GlobDat
            && binding.RelocationAddress == new VirtualAddress(import.RelocationOffset)
            && binding.RelocationTableAddress == import.RelocationTableAddress
            && binding.RawInfo == import.RelocationInfo);
    }

    private static string BuildRuntimeBinding(
        ulong slot,
        uint symbolIndex,
        string symbolName,
        ushort rawVersionIndex,
        SemanticDynamicImportVersionRequirement requirement)
    {
        var facts = string.Join("\0", new[]
        {
            slot.ToString("X", System.Globalization.CultureInfo.InvariantCulture),
            symbolIndex.ToString(System.Globalization.CultureInfo.InvariantCulture),
            symbolName,
            rawVersionIndex.ToString(System.Globalization.CultureInfo.InvariantCulture),
            requirement.RecordVersion.ToString(System.Globalization.CultureInfo.InvariantCulture),
            requirement.AuxiliaryCount.ToString(System.Globalization.CultureInfo.InvariantCulture),
            requirement.FileNameOffset.ToString(System.Globalization.CultureInfo.InvariantCulture),
            requirement.AuxiliaryOffset.ToString(System.Globalization.CultureInfo.InvariantCulture),
            requirement.NextOffset.ToString(System.Globalization.CultureInfo.InvariantCulture),
            requirement.FileName,
            requirement.Hash.ToString("X8", System.Globalization.CultureInfo.InvariantCulture),
            requirement.Flags.ToString(System.Globalization.CultureInfo.InvariantCulture),
            requirement.Other.ToString(System.Globalization.CultureInfo.InvariantCulture),
            requirement.NameOffset.ToString(System.Globalization.CultureInfo.InvariantCulture),
            requirement.Name,
        });
        var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(facts))).ToLowerInvariant();
        return $"{RuntimeBindingPrefix}@0x{slot:X}:facts-sha256={digest}";
    }

    private static bool TryGetUniqueWritableFileRange(
        ElfFile source,
        ulong address,
        ulong size,
        out (ulong FileOffset, LoadSegment Segment) range)
    {
        var owners = source.LoadMap.Segments
            .Where(segment => (segment.Flags & ElfConstants.PfW) != 0
                && ContainsRange(segment.VirtualAddress, segment.FileSize, address, size)
                && ContainsRange(segment.VirtualAddress, segment.MemorySize, address, size))
            .ToArray();
        if (owners.Length != 1
            || !TryGetSegmentFileOffset(owners[0], address, size, source.Bytes.Length, out var fileOffset))
        {
            range = default;
            return false;
        }

        range = (fileOffset, owners[0]);
        return true;
    }

    private static bool TryGetSegmentFileOffset(
        LoadSegment segment,
        ulong address,
        ulong size,
        int sourceLength,
        out ulong fileOffset)
    {
        fileOffset = 0;
        if (!ContainsRange(segment.VirtualAddress, segment.FileSize, address, size))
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

    private static bool TryGetSectionFileOffset(SectionHeader section, ulong address, ulong size, out ulong fileOffset)
    {
        fileOffset = 0;
        if (!ContainsRange(section.Address, section.Size, address, size))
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

    private static bool ContainsRange(ulong start, ulong extent, ulong address, ulong size) =>
        size > 0
        && extent > 0
        && address >= start
        && size <= extent
        && address - start <= extent - size;

    private static string FormatAddress(ulong address) => $"0x{address:X}";
}
