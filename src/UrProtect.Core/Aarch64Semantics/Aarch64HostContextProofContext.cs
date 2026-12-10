using System.Numerics;
using System.Security.Cryptography;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Aarch64Semantics;

/// <summary>
/// Application-established HostContext invocation facts available to selected-function
/// indirect-call analysis. The entry symbol is the exact validated dynamic symbol whose
/// address and extent establish the AAPCS64 HostContext root for X0. The entry symbol
/// alone is not closed-entry proof; optional evidence is attached only after the
/// application derives the bounded source-image inventory.
/// </summary>
public sealed class Aarch64HostContextProofContext
{
    internal Aarch64HostContextProofContext(
        ElfFunctionSymbol entryFunction,
        string sourceSha256,
        uint abiVersion,
        uint minimumContextSize,
        uint threadLifetimeContextSize,
        uint structSizeOffset,
        uint capabilitiesOffset,
        uint userDataOffset,
        uint emitDiagnosticCallbackOffset,
        uint createImageThreadCallbackOffset,
        uint joinImageThreadCallbackOffset,
        ulong threadLifetimeCapabilityMask,
        Aarch64IndirectCallClosedEntryEvidence? closedEntryEvidence,
        Diagnostic? closedEntryFailureDiagnostic)
    {
        EntryFunction = entryFunction;
        SourceSha256 = sourceSha256;
        AbiVersion = abiVersion;
        MinimumContextSize = minimumContextSize;
        ThreadLifetimeContextSize = threadLifetimeContextSize;
        StructSizeOffset = structSizeOffset;
        CapabilitiesOffset = capabilitiesOffset;
        UserDataOffset = userDataOffset;
        EmitDiagnosticCallbackOffset = emitDiagnosticCallbackOffset;
        CreateImageThreadCallbackOffset = createImageThreadCallbackOffset;
        JoinImageThreadCallbackOffset = joinImageThreadCallbackOffset;
        ThreadLifetimeCapabilityMask = threadLifetimeCapabilityMask;
        ClosedEntryEvidence = closedEntryEvidence;
        ClosedEntryFailureDiagnostic = closedEntryFailureDiagnostic;
    }

    public ElfFunctionSymbol EntryFunction { get; }

    public string SourceSha256 { get; }

    public uint AbiVersion { get; }

    public uint MinimumContextSize { get; }

    public uint ThreadLifetimeContextSize { get; }

    public uint StructSizeOffset { get; }

    public uint CapabilitiesOffset { get; }

    public uint UserDataOffset { get; }

    public uint EmitDiagnosticCallbackOffset { get; }

    public uint CreateImageThreadCallbackOffset { get; }

    public uint JoinImageThreadCallbackOffset { get; }

    public ulong ThreadLifetimeCapabilityMask { get; }

    internal Aarch64IndirectCallClosedEntryEvidence? ClosedEntryEvidence { get; }

    internal Diagnostic? ClosedEntryFailureDiagnostic { get; }

    public int ThreadLifetimeCapabilityBitIndex => ThreadLifetimeCapabilityMask == 0
        ? -1
        : BitOperations.TrailingZeroCount(ThreadLifetimeCapabilityMask);

    internal bool MatchesEntry(ElfFunctionSymbol function) => EntryFunction == function;

    internal bool MatchesSource(ElfFile file) => string.Equals(
        SourceSha256,
        Convert.ToHexString(SHA256.HashData(file.Bytes.Span)).ToLowerInvariant(),
        StringComparison.Ordinal);

    internal bool TryGetClosedEntryEvidence(
        ElfFile file,
        ElfFunctionSymbol function,
        ulong functionStart,
        ulong functionEnd,
        out Aarch64IndirectCallClosedEntryEvidence? evidence)
    {
        evidence = ClosedEntryEvidence;
        return evidence is not null
            && MatchesSource(file)
            && MatchesEntry(function)
            && evidence.FunctionStart == functionStart
            && evidence.FunctionEnd == functionEnd
            && functionStart == EntryFunction.Value
            && functionEnd == EntryFunction.Value + EntryFunction.Size
            && string.Equals(evidence.SourceSha256, SourceSha256, StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(evidence.EntryInventoryIdentity);
    }

    internal bool TryGetClosedEntryFailureDiagnostic(
        ElfFile file,
        ElfFunctionSymbol function,
        out Diagnostic diagnostic)
    {
        diagnostic = ClosedEntryFailureDiagnostic.GetValueOrDefault();
        return ClosedEntryFailureDiagnostic is { } failure
            && failure.IsError
            && failure.Code == DiagnosticCode.UnwindMetadataMalformed
            && MatchesSource(file)
            && MatchesEntry(function);
    }
}
