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
