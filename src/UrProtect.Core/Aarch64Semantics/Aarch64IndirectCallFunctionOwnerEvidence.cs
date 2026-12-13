using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Aarch64Semantics;

/// <summary>
/// Supplies exact same-image callable extents and their relocation carrier
/// proofs without exposing unwind or toolchain metadata models to this layer.
/// </summary>
internal interface IAarch64IndirectCallFunctionOwnerEvidenceProvider
{
    bool TryResolveFunctionOwner(
        ElfFile file,
        ulong targetAddress,
        out Aarch64IndirectCallFunctionOwnerEvidence? evidence);

    bool TryResolveRelativeFunctionPointerOwner(
        ElfFile file,
        ulong slotAddress,
        RelaRelocation relocation,
        out Aarch64RelativeFunctionPointerOwnerEvidence? evidence);

    /// <summary>
    /// Supplies a source-digest-bound inventory proving that every relevant
    /// direct-control-flow and exception/unwind entry into the selected range
    /// is modeled. Exact extents and relocation records alone are insufficient.
    /// </summary>
    bool TryProveClosedFunctionEntry(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        ulong functionStart,
        ulong functionEnd,
        out Aarch64IndirectCallClosedEntryEvidence? evidence);

    /// <summary>
    /// Returns a source-bound rejection disposition for diagnostics only. A
    /// rejection never satisfies closed-entry validation or authorizes a call.
    /// Providers that do not retain these details may keep the default result.
    /// </summary>
    bool TryGetClosedEntryFailure(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        ulong functionStart,
        ulong functionEnd,
        out Aarch64IndirectCallClosedEntryFailureEvidence? evidence)
    {
        evidence = null;
        return false;
    }
}

internal sealed record Aarch64IndirectCallFunctionOwnerEvidence(
    ulong FunctionAddress,
    ulong FunctionSize,
    string OwnerIdentity,
    Aarch64IndirectCallCalleeAbi CalleeAbi = Aarch64IndirectCallCalleeAbi.Unknown);

internal enum Aarch64IndirectCallCalleeAbi
{
    Unknown,
    Aapcs64,
    GoAbiInternal,
}

internal sealed record Aarch64RelativeFunctionPointerOwnerEvidence(
    ulong SlotAddress,
    RelaRelocation Relocation,
    Aarch64IndirectCallFunctionOwnerEvidence FunctionOwner);

/// <summary>
/// Exact source/range binding for an exhaustive incoming-edge inventory.
/// The identity must include direct branches and exceptional/unwind entries.
/// </summary>
internal sealed record Aarch64IndirectCallClosedEntryEvidence(
    ulong FunctionStart,
    ulong FunctionEnd,
    string SourceSha256,
    string EntryInventoryIdentity);

internal sealed record Aarch64IndirectCallClosedEntryFailureEvidence(
    ulong FunctionStart,
    ulong FunctionEnd,
    string SourceSha256,
    string Disposition);
