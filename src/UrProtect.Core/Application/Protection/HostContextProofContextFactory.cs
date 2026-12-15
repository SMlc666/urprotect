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
        TryCreateCore(file, profile, entrySymbol);

    internal static Aarch64HostContextProofContext? TryCreateForSelectedFunctionDemand(
        ElfFile file,
        ProtectedImageProfile profile,
        string entrySymbol,
        IReadOnlyList<ElfFunctionSymbol> selectedFunctions,
        Func<ElfFile, ProtectedImageProfile, string, Aarch64HostContextProofContext?>? proofContextProvider = null)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(entrySymbol);
        ArgumentNullException.ThrowIfNull(selectedFunctions);
        if (profile != ProtectedImageProfile.HostContextEntry
            || !HostContextContract.TryValidateEntryName(entrySymbol, out _))
        {
            return null;
        }

        var entries = file.FunctionSymbols
            .Where(symbol => symbol.IsDynamic
                && string.Equals(symbol.Name, entrySymbol, StringComparison.Ordinal)
                && symbol.Size > 0
                && symbol.TryGetEnd(out _))
            .ToArray();
        if (entries.Length != 1)
        {
            return null;
        }

        var entry = entries[0];
        if (!selectedFunctions.Any(selected => selected.Table == entry.Table
                && selected.TableIndex == entry.TableIndex
                && selected.Value == entry.Value
                && selected.Size == entry.Size)
            || !ContainsIndirectCall(file, entry))
        {
            return null;
        }

        return (proofContextProvider ?? TryCreate)(file, profile, entrySymbol);
    }

    private static Aarch64HostContextProofContext? TryCreateCore(
        ElfFile file,
        ProtectedImageProfile profile,
        string entrySymbol)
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
        var provisionalProofContext = CreateProofContext(closedEntryEvidence: null, closedEntryFailureDiagnostic: null);
        var closedEntryEvidence = HostContextClosedEntryInventory.TryCreateForHostContext(
            file,
            entry,
            provisionalProofContext,
            out var closedEntryFailureDiagnostic);
        return CreateProofContext(closedEntryEvidence, closedEntryFailureDiagnostic);

        Aarch64HostContextProofContext CreateProofContext(
            Aarch64IndirectCallClosedEntryEvidence? closedEntryEvidence,
            Diagnostic? closedEntryFailureDiagnostic) => new(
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

    private static bool ContainsIndirectCall(ElfFile file, ElfFunctionSymbol entry)
    {
        if (file.Bytes.Length is 0 or > HostContextClosedEntryInventory.MaximumSourceBytes
            || entry.Size == 0
            || entry.Size > HostContextClosedEntryInventory.MaximumExecutableBytes
            || entry.Size % sizeof(uint) != 0
            || !file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(entry.Value),
                entry.Size,
                out var fileOffset)
            || fileOffset.Value > (ulong)file.Bytes.Length
            || entry.Size > (ulong)file.Bytes.Length - fileOffset.Value)
        {
            return false;
        }

        var containsIndirectCall = false;
        var decoder = new AsmStoneAdapter();
        for (ulong relative = 0; relative < entry.Size; relative += sizeof(uint))
        {
            var address = checked(entry.Value + relative);
            var sourceOffset = checked(fileOffset.Value + relative);
            var encoding = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(
                file.Bytes.Span.Slice(checked((int)sourceOffset), sizeof(uint)));
            var decoded = decoder.Decode(encoding, address);
            if (!decoded.IsSuccess || decoded.Instruction is null)
            {
                return false;
            }

            containsIndirectCall |= decoded.Instruction.IsIndirectCall;
        }

        return containsIndirectCall;
    }
}
