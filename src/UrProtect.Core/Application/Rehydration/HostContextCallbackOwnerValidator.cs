using System.Buffers.Binary;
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
        IAarch64IndirectCallFunctionOwnerEvidenceProvider? functionOwnerEvidenceProvider = null,
        IAarch64NonReturningCallEvidenceProvider? nonReturningCallEvidenceProvider = null,
        Aarch64HostContextProofContext? sourceProofContext = null,
        Func<Aarch64HostContextProofContext?>? sourceProofContextProvider = null)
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
        var entrySymbols = source.FunctionSymbols
            .Where(symbol => symbol.IsDynamic
                && string.Equals(symbol.Name, entrySymbol, StringComparison.Ordinal)
                && symbol.Size > 0
                && symbol.TryGetEnd(out _))
            .ToArray();
        if (claims.Length == 0 && entrySymbols.Length == 0)
        {
            // A HostContext loader profile can also publish unrelated selected
            // functions. Without a typed callback claim or the exact entry symbol,
            // there is no HostContext X0 callback proof to rederive.
            return true;
        }

        if (entrySymbols.Length != 1)
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanMalformed,
                "HostContext callback claims require one exact source entry symbol.");
            return false;
        }

        var entry = entrySymbols[0];
        var selectedEntries = snapshot.AddressMap.Functions
            .DistinctBy(candidate => (candidate.SourceRange.VirtualAddress.Value, candidate.SourceRange.Size))
            .Where(candidate => candidate.SourceRange.VirtualAddress.Value == entry.Value
                && candidate.SourceRange.Size == entry.Size)
            .ToArray();
        if (claims.Length == 0 && selectedEntries.Length == 0)
        {
            // Helper functions selected under this loader profile do not consume
            // the urp_entry HostContext callback ABI.
            return true;
        }

        if (selectedEntries.Length != 1)
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanMalformed,
                "The HostContext source entry is not represented by exactly one retained selected-function range.",
                entry.Value);
            return false;
        }

        if (!TryContainsNonTlsDescIndirectCall(source, snapshot, entry, out var containsIndirectCall))
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanMalformed,
                "The exact selected HostContext entry cannot be decoded to determine callback applicability.",
                entry.Value);
            return false;
        }

        if (!containsIndirectCall)
        {
            if (claims.Length == 0)
            {
                // An entry without indirect calls cannot carry a HostContext callback claim. The
                // general publication validators still check any other owner kind.
                return true;
            }

            diagnostics.Error(
                DiagnosticCode.SemanticPlanMalformed,
                "A retained HostContext callback claim has no source indirect call in the exact selected entry.",
                claims[0].SourceAddress.Value);
            return false;
        }

        var proofContext = sourceProofContext ?? sourceProofContextProvider?.Invoke();
        if (proofContext is null
            || proofContext.ClosedEntryEvidence is null
            || !proofContext.MatchesSource(source)
            || !entrySymbols.Any(proofContext.MatchesEntry))
        {
            diagnostics.Error(
                DiagnosticCode.SemanticPlanMalformed,
                "HostContext callback claims require a source-derived closed-entry HostContext proof context.");
            return false;
        }

        var unwindProvider = new UnwindFdeOwnerEvidenceProvider(source);
        var ownerProvider = functionOwnerEvidenceProvider
            ?? new IndirectCallFunctionOwnerEvidenceProvider(unwindProvider);
        var analysis = new Aarch64FunctionAnalyzer(
                new AsmStoneAdapter(),
                unwindProvider,
                ownerProvider,
                nonReturningCallEvidenceProvider)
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

    internal static bool TryContainsNonTlsDescIndirectCall(
        ElfFile source,
        SemanticPlanSnapshot snapshot,
        ElfFunctionSymbol function,
        out bool containsIndirectCall)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(function);
        containsIndirectCall = false;
        if (source.Bytes.Length is 0 or > HostContextClosedEntryInventory.MaximumSourceBytes
            || function.Size == 0
            || function.Size > HostContextClosedEntryInventory.MaximumExecutableBytes
            || function.Size % sizeof(uint) != 0
            || !source.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(function.Value),
                function.Size,
                out var fileOffset)
            || fileOffset.Value > (ulong)source.Bytes.Length
            || function.Size > (ulong)source.Bytes.Length - fileOffset.Value)
        {
            return false;
        }

        var decoder = new AsmStoneAdapter();
        for (ulong relative = 0; relative < function.Size; relative += sizeof(uint))
        {
            var address = checked(function.Value + relative);
            var sourceOffset = checked(fileOffset.Value + relative);
            var encoding = BinaryPrimitives.ReadUInt32LittleEndian(
                source.Bytes.Span.Slice(checked((int)sourceOffset), sizeof(uint)));
            var decoded = decoder.Decode(encoding, address);
            if (!decoded.IsSuccess || decoded.Instruction is null)
            {
                return false;
            }

            if (decoded.Instruction.IsIndirectCall
                && !GenericRehydrationEngine.IsValidatedTlsDescCall(
                    source,
                    snapshot,
                    new VirtualAddress(address)))
            {
                containsIndirectCall = true;
                return true;
            }
        }

        return true;
    }
}
