using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.ArtifactProtocol;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.SemanticPlanning;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Application.Rehydration;

/// <summary>
/// Re-derives HostContext X0 field provenance, callback identity, and guards
/// from the exact source entry at the publication boundary. Retained runtime
/// target bindings are compared with this analysis; they are never used as
/// their own proof.
/// </summary>
internal static class HostContextCallbackOwnerValidator
{
    private const string RuntimeBindingPrefix = "aarch64:host-context:";

    public static bool ValidateSourceElf(
        ElfFile source,
        SemanticPlanSnapshot snapshot,
        ProtectedImageProfile expectedProfile,
        string? expectedEntrySymbol,
        DiagnosticBag diagnostics,
        IAarch64IndirectCallFunctionOwnerEvidenceProvider? functionOwnerEvidenceProvider = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(diagnostics);

        var claims = snapshot.Extensions
            .OfType<SemanticIndirectTargetExtension>()
            .Where(extension => extension.Target.RuntimeBinding?.StartsWith(
                    RuntimeBindingPrefix,
                    StringComparison.Ordinal) == true)
            .ToArray();
        if (expectedProfile != ProtectedImageProfile.HostContextEntry)
        {
            if (claims.Length == 0)
            {
                return true;
            }

            diagnostics.Error(
                DiagnosticCode.SemanticPlanMalformed,
                "A retained HostContext callback target is incompatible with the expected non-HostContext publication profile.",
                claims[0].SourceAddress.Value);
            return false;
        }

        var entrySymbol = expectedEntrySymbol ?? HostContextContract.EntrySymbol;
        var proofContext = HostContextProofContextFactory.TryCreate(
            source,
            ProtectedImageProfile.HostContextEntry,
            entrySymbol);
        if (proofContext is null || proofContext.ClosedEntryEvidence is null)
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanMalformed,
                "HostContext callback claims require a source-derived closed-entry HostContext proof context.");
            return false;
        }

        var selectedEntries = snapshot.AddressMap.Functions
            .DistinctBy(entry => (entry.SourceRange.VirtualAddress.Value, entry.SourceRange.Size))
            .Where(entry => entry.SourceRange.VirtualAddress.Value == proofContext.EntryFunction.Value
                && entry.SourceRange.Size == proofContext.EntryFunction.Size)
            .ToArray();
        if (selectedEntries.Length != 1)
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanMalformed,
                "The HostContext source entry is not represented by exactly one retained selected-function range.",
                proofContext.EntryFunction.Value);
            return false;
        }

        var unwindProvider = new UnwindFdeOwnerEvidenceProvider(source);
        var ownerProvider = functionOwnerEvidenceProvider
            ?? new IndirectCallFunctionOwnerEvidenceProvider(unwindProvider);
        var analysis = new Aarch64FunctionAnalyzer(
                new AsmStoneAdapter(),
                unwindProvider,
                ownerProvider)
            .Analyze(source, proofContext.EntryFunction, proofContext);
        if (!analysis.IsComplete)
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanMalformed,
                "The HostContext callback dataflow, field identity, or guards cannot be rederived from the selected source entry.",
                proofContext.EntryFunction.Value);
            return false;
        }

        var expected = analysis.RuntimeIndirectCallResolutions
            .Where(resolution => resolution.OwnerKind == Aarch64RuntimeIndirectCallOwnerKind.HostContextCallback)
            .ToDictionary(resolution => resolution.SourceAddress);
        var claimsBySource = claims
            .GroupBy(extension => extension.SourceAddress.Value)
            .ToDictionary(group => group.Key, group => group.ToArray());
        var valid = claims.Length == claimsBySource.Count && claimsBySource.Count == expected.Count;
        if (!valid)
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanMalformed,
                "The retained HostContext callback target inventory differs from source-derived X0 dataflow and callback fields.",
                proofContext.EntryFunction.Value);
        }

        foreach (var pair in expected)
        {
            if (!claimsBySource.TryGetValue(pair.Key, out var matchingClaims)
                || matchingClaims.Length != 1
                || matchingClaims[0].SourceInstruction != SemanticEntityId.Instruction(new VirtualAddress(pair.Key))
                || matchingClaims[0].Target.Resolution != SemanticTargetResolution.RuntimeResolved
                || !string.Equals(
                    matchingClaims[0].Target.RuntimeBinding,
                    pair.Value.RuntimeBinding,
                    StringComparison.Ordinal)
                || !string.Equals(
                    matchingClaims[0].Diagnostic,
                    pair.Value.Proof,
                    StringComparison.Ordinal))
            {
                diagnostics.Error(
                    DiagnosticCode.SemanticPlanMalformed,
                    "A retained HostContext callback target differs from its source-derived callback field and guard proof.",
                    pair.Key);
                valid = false;
            }
        }

        return valid && !diagnostics.HasErrors;
    }
}
