using System.Security.Cryptography;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.ArtifactProtocol;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Application.Protection;

/// <summary>
/// Projects the canonical HostContext ABI into the semantic proof context only
/// after the profile's exact dynamic entry symbol and executable extent validate.
/// It attaches closed-entry evidence only when the bounded full-image inventory
/// can independently exclude unmodeled direct or unwind entries.
/// </summary>
public static class HostContextProofContextFactory
{
    public static Aarch64HostContextProofContext? TryCreate(
        ElfFile file,
        ProtectedImageProfile profile,
        string entrySymbol) =>
        TryCreate(file, profile, entrySymbol, functionOwnerEvidenceProvider: null);

    internal static Aarch64HostContextProofContext? TryCreate(
        ElfFile file,
        ProtectedImageProfile profile,
        string entrySymbol,
        IAarch64IndirectCallFunctionOwnerEvidenceProvider? functionOwnerEvidenceProvider)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(entrySymbol);
        if (profile != ProtectedImageProfile.HostContextEntry
            || file.Header.Type != ElfConstants.TypeDyn
            || file.Kind != ElfFileKind.SharedObject
            || file.ProgramHeaders.Any(header => header.Type == ElfConstants.PtInterp)
            || !HostContextContract.TryValidateEntryName(entrySymbol, out _))
        {
            return null;
        }

        var entrySymbols = file.FunctionSymbols
            .Where(symbol => symbol.IsDynamic
                && string.Equals(symbol.Name, entrySymbol, StringComparison.Ordinal)
                && symbol.Size > 0
                && symbol.TryGetEnd(out _))
            .ToArray();
        if (entrySymbols.Length != 1)
        {
            return null;
        }

        var entry = entrySymbols[0];
        var executableOwners = file.LoadMap.Segments.Count(segment =>
            segment.IsExecutable
            && segment.ContainsVirtualAddress(entry.Value, entry.Size));
        if (executableOwners != 1
            || !file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(entry.Value),
                entry.Size,
                out _))
        {
            return null;
        }

        var sourceSha256 = Convert.ToHexString(SHA256.HashData(file.Bytes.Span)).ToLowerInvariant();
        Aarch64IndirectCallClosedEntryEvidence? closedEntryEvidence;
        Diagnostic? closedEntryFailureDiagnostic;
        if (functionOwnerEvidenceProvider is null)
        {
            closedEntryEvidence = HostContextClosedEntryInventory.TryCreate(
                file,
                entry,
                out closedEntryFailureDiagnostic);
        }
        else
        {
            closedEntryFailureDiagnostic = null;
            if (!functionOwnerEvidenceProvider.TryProveClosedFunctionEntry(
                    file,
                    entry,
                    entry.Value,
                    checked(entry.Value + entry.Size),
                    out var suppliedEvidence)
                || suppliedEvidence is null
                || suppliedEvidence.FunctionStart != entry.Value
                || suppliedEvidence.FunctionEnd != checked(entry.Value + entry.Size)
                || !string.Equals(
                    suppliedEvidence.SourceSha256,
                    sourceSha256,
                    StringComparison.OrdinalIgnoreCase)
                || string.IsNullOrWhiteSpace(suppliedEvidence.EntryInventoryIdentity))
            {
                closedEntryEvidence = null;
            }
            else
            {
                closedEntryEvidence = suppliedEvidence;
            }
        }
        return new Aarch64HostContextProofContext(
            entry,
            sourceSha256,
            HostContextContract.AbiVersion,
            HostContextContract.MinimumContextSize,
            HostContextContract.ThreadLifetimeContextSize,
            HostContextContract.StructSizeOffset,
            HostContextContract.CapabilitiesOffset,
            HostContextContract.UserDataOffset,
            HostContextContract.EmitDiagnosticCallbackOffset,
            HostContextContract.CreateImageThreadCallbackOffset,
            HostContextContract.JoinImageThreadCallbackOffset,
            (ulong)HostContextCapability.ThreadLifetime,
            closedEntryEvidence,
            closedEntryFailureDiagnostic);
    }
}
