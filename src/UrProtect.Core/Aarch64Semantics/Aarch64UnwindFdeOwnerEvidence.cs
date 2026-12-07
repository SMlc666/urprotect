namespace UrProtect.Core.Aarch64Semantics;

/// <summary>
/// Supplies an unwind-owned function extent to the architecture analyzer
/// without making that layer depend on an unwind parser or its data model.
/// </summary>
internal interface IAarch64UnwindFdeOwnerEvidenceProvider
{
    bool TryResolve(ulong targetAddress, out Aarch64UnwindFdeOwnerEvidence? evidence);
}

internal sealed record Aarch64UnwindFdeOwnerEvidence(
    ulong InitialLocation,
    ulong AddressRange);
