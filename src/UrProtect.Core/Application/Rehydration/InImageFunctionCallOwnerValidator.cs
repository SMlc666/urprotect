using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.SemanticPlanning;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Application.Rehydration;

/// <summary>
/// Independently re-derives same-image indirect-call function owners from the
/// source ELF and compares the result with retained runtime target claims.
/// </summary>
internal static class InImageFunctionCallOwnerValidator
{
    private const string RuntimeBindingPrefix = "aarch64:in-image-function:";

    public static bool ValidateSourceElf(
        ElfFile source,
        SemanticPlanSnapshot snapshot,
        DiagnosticBag diagnostics,
        IAarch64IndirectCallFunctionOwnerEvidenceProvider? indirectCallFunctionOwnerEvidenceProvider = null,
        IAarch64NonReturningCallEvidenceProvider? nonReturningCallEvidenceProvider = null,
        Aarch64HostContextProofContext? hostContextProofContext = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(diagnostics);

        var claims = snapshot.Extensions
            .OfType<SemanticIndirectTargetExtension>()
            .Where(extension => extension.Target.Resolution == SemanticTargetResolution.RuntimeResolved
                && extension.Target.RuntimeBinding?.StartsWith(RuntimeBindingPrefix, StringComparison.Ordinal) == true)
            .ToArray();
        var claimsBySource = claims
            .GroupBy(extension => extension.SourceAddress.Value)
            .ToDictionary(group => group.Key, group => group.ToArray());
        var valid = true;
        var expected = new Dictionary<ulong, Aarch64RuntimeIndirectCallResolution>();
        var unwindProvider = new UnwindFdeOwnerEvidenceProvider(source);
        var functionOwnerProvider = indirectCallFunctionOwnerEvidenceProvider
            ?? new IndirectCallFunctionOwnerEvidenceProvider(unwindProvider);
        var sourceFunctions = source.FunctionSymbols
            .GroupBy(function => (function.Value, function.Size))
            .ToDictionary(group => group.Key, group => group.First());
        long analyzedInstructionCount = 0;

        var functionEntries = snapshot.AddressMap.Functions
            .DistinctBy(entry => (entry.SourceRange.VirtualAddress.Value, entry.SourceRange.Size))
            .ToArray();
        if (functionEntries.Length > SemanticPlanSnapshotLimits.MaximumAddressMapEntries)
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanSnapshotLimitExceeded,
                "The retained semantic plan exceeds the selected-function owner revalidation bound.");
            return false;
        }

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

            var analysis = new Aarch64FunctionAnalyzer(
                new AsmStoneAdapter(),
                unwindProvider,
                functionOwnerProvider,
                nonReturningCallEvidenceProvider).Analyze(source, sourceFunction, hostContextProofContext);
            if (!analysis.IsComplete)
            {
                if (claims.Any(claim => IsWithinFunction(claim.SourceAddress.Value, sourceFunction)))
                {
                    diagnostics.Error(
                        DiagnosticCode.SemanticPlanMalformed,
                        "A retained same-image indirect-call owner cannot be reconstructed from the complete source-function analysis.",
                        sourceFunction.Value);
                    valid = false;
                }

                continue;
            }

            analyzedInstructionCount += analysis.Instructions.Count;
            if (analyzedInstructionCount > SemanticPlanSnapshotLimits.MaximumInstructions)
            {
                diagnostics.Error(
                    DiagnosticCode.SemanticPlanSnapshotLimitExceeded,
                    "The selected-function code-owner reanalysis exceeds its aggregate instruction bound.",
                    sourceFunction.Value);
                return false;
            }

            foreach (var resolution in analysis.RuntimeIndirectCallResolutions
                         .Where(call => call.OwnerKind == Aarch64RuntimeIndirectCallOwnerKind.InImageFunction))
            {
                if (!expected.TryAdd(resolution.SourceAddress, resolution))
                {
                    diagnostics.Error(
                        DiagnosticCode.SemanticPlanMalformed,
                        "Selected functions duplicate one same-image indirect-call owner site.",
                        resolution.SourceAddress);
                    valid = false;
                }
            }
        }

        if (claimsBySource.Count != claims.Length || claimsBySource.Count != expected.Count)
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanMalformed,
                "The retained same-image indirect-call owner inventory does not match source-derived target proofs.");
            valid = false;
        }

        foreach (var pair in expected)
        {
            if (!claimsBySource.TryGetValue(pair.Key, out var matchingClaims)
                || matchingClaims.Length != 1
                || matchingClaims[0].SourceInstruction != SemanticEntityId.Instruction(new VirtualAddress(pair.Key))
                || !string.Equals(
                    matchingClaims[0].Target.RuntimeBinding,
                    pair.Value.RuntimeBinding,
                    StringComparison.Ordinal)
                || !string.Equals(matchingClaims[0].Diagnostic, pair.Value.Proof, StringComparison.Ordinal))
            {
                diagnostics.Error(
                    DiagnosticCode.SemanticPlanMalformed,
                    "A retained same-image indirect-call target differs from its source-derived code-owner proof.",
                    pair.Key);
                valid = false;
            }
        }

        return valid && !diagnostics.HasErrors;
    }

    private static bool IsWithinFunction(ulong address, ElfFunctionSymbol function) =>
        function.Size > 0
        && address >= function.Value
        && address - function.Value < function.Size;
}
