using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.SemanticPlanning;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Application.Protection;

/// <summary>
/// Proves terminal call targets from exact dynamic PLT ownership or a complete
/// bounded CFG whose executable extent is owned by a function symbol or FDE.
/// Names alone never establish a non-returning call.
/// </summary>
internal sealed class NonReturningCallEvidenceProvider
{
    private const byte GlobalBinding = 1;
    private const byte FunctionType = ElfConstants.SttFunc;
    private const byte DefaultVisibility = 0;
    private const ushort UndefinedSectionIndex = 0;
    private const int MaximumProofDepth = 32;
    private const int MaximumProofFunctions = 64;

    private static readonly (string Name, string Version, string Provider)[] NonReturningImports =
    [
        ("exit", "GLIBC_2.17", "libc.so.6"),
        ("_exit", "GLIBC_2.17", "libc.so.6"),
        ("abort", "GLIBC_2.17", "libc.so.6"),
        ("__stack_chk_fail", "GLIBC_2.17", "libc.so.6"),
        ("_Unwind_Resume", "GCC_3.0", "libgcc_s.so.1"),
    ];

    private readonly ElfFile file;
    private readonly AsmStoneAdapter decoder;
    private readonly IAarch64UnwindFdeOwnerEvidenceProvider unwindFdeOwnerEvidenceProvider;
    private readonly Dictionary<ulong, string> provenTargets = new();

    public NonReturningCallEvidenceProvider(
        ElfFile file,
        AsmStoneAdapter decoder,
        IAarch64UnwindFdeOwnerEvidenceProvider unwindFdeOwnerEvidenceProvider)
    {
        this.file = file ?? throw new ArgumentNullException(nameof(file));
        this.decoder = decoder ?? throw new ArgumentNullException(nameof(decoder));
        this.unwindFdeOwnerEvidenceProvider = unwindFdeOwnerEvidenceProvider
            ?? throw new ArgumentNullException(nameof(unwindFdeOwnerEvidenceProvider));
    }

    public bool TryResolveCall(
        ulong sourceAddress,
        ulong? targetAddress,
        out Aarch64NonReturningCallResolution? resolution)
    {
        resolution = null;
        var examinedFunctions = 0;
        if (targetAddress is not { } target
            || !TryProveTarget(
                target,
                new HashSet<ulong>(),
                0,
                ref examinedFunctions,
                out var evidence))
        {
            return false;
        }

        resolution = new Aarch64NonReturningCallResolution(sourceAddress, target, evidence);
        return true;
    }

    private bool TryProveTarget(
        ulong targetAddress,
        HashSet<ulong> activeTargets,
        int depth,
        ref int examinedFunctions,
        out string evidence)
    {
        evidence = string.Empty;
        if (TryResolveNonReturningImport(targetAddress, out evidence))
        {
            return true;
        }

        if (provenTargets.TryGetValue(targetAddress, out var cachedEvidence))
        {
            evidence = cachedEvidence;
            return true;
        }

        if (depth >= MaximumProofDepth
            || examinedFunctions >= MaximumProofFunctions
            || !activeTargets.Add(targetAddress))
        {
            return false;
        }

        examinedFunctions++;
        try
        {
            if (!TryResolveFunctionExtent(targetAddress, out var function, out var ownerDescription))
            {
                return false;
            }

            var analysis = new Aarch64FunctionAnalyzer(decoder, unwindFdeOwnerEvidenceProvider)
                .Analyze(file, function);
            if (!analysis.IsComplete
                || !TryProveNoReturnBody(
                    analysis,
                    activeTargets,
                    depth + 1,
                    ref examinedFunctions,
                    out var terminalEvidence))
            {
                return false;
            }

            evidence = $"{ownerDescription}; bounded CFG has no return path; {terminalEvidence}";
            provenTargets[targetAddress] = evidence;
            return true;
        }
        finally
        {
            activeTargets.Remove(targetAddress);
        }
    }

    private bool TryProveNoReturnBody(
        Aarch64FunctionAnalysis analysis,
        HashSet<ulong> activeTargets,
        int depth,
        ref int examinedFunctions,
        out string terminalEvidence)
    {
        terminalEvidence = string.Empty;
        if (!analysis.Function.TryGetEnd(out var functionEnd))
        {
            return false;
        }

        var blocksByStart = analysis.Blocks.ToDictionary(block => block.StartAddress);
        if (!blocksByStart.ContainsKey(analysis.Function.Value))
        {
            return false;
        }

        var reachable = new HashSet<ulong>();
        var pending = new Stack<ulong>();
        pending.Push(analysis.Function.Value);
        var terminalProofs = new SortedDictionary<ulong, string>();
        while (pending.Count > 0)
        {
            var startAddress = pending.Pop();
            if (!reachable.Add(startAddress))
            {
                continue;
            }

            if (!blocksByStart.TryGetValue(startAddress, out var block)
                || block.Instructions.Count == 0)
            {
                return false;
            }

            var last = block.Instructions[^1];
            var decoded = last.Decode.Instruction;
            if (decoded is null || decoded.ControlFlow == Aarch64ControlFlowKind.Return)
            {
                return false;
            }

            if (decoded.ControlFlow == Aarch64ControlFlowKind.DirectCall)
            {
                // An interior callee can restore the enclosing function's
                // saved LR and return past a proven terminal continuation.
                // This walk has no interprocedural LR/stack state.
                if (!Aarch64FunctionAnalysis.TryGetCallContinuation(block, analysis.Function, out var continuation)
                    || decoded.DirectTarget is not { } target
                    || Aarch64FunctionAnalysis.IsLocalTarget(target, analysis.Function.Value, functionEnd))
                {
                    return false;
                }

                if (TryProveTarget(target, activeTargets, depth, ref examinedFunctions, out var evidence))
                {
                    terminalProofs[last.Address] = $"BL 0x{last.Address:X} -> 0x{target:X}: {evidence}";
                    continue;
                }

                if (continuation is not { } returnAddress
                    || returnAddress < analysis.Function.Value
                    || returnAddress >= functionEnd
                    || !blocksByStart.ContainsKey(returnAddress))
                {
                    return false;
                }

                pending.Push(returnAddress);
                continue;
            }

            if (decoded.ControlFlow == Aarch64ControlFlowKind.DirectBranch
                && analysis.ExternalTailTransfers.Any(transfer => transfer.SourceAddress == last.Address))
            {
                var tailEdges = block.Successors
                    .Where(edge => edge.Kind == Aarch64ControlFlowEdgeKind.ExternalTailTransfer)
                    .ToArray();
                if (block.Successors.Count != 1
                    || tailEdges.Length != 1
                    || tailEdges[0].TargetAddress != decoded.DirectTarget
                    || decoded.DirectTarget is not { } tailTarget
                    || !TryProveTarget(
                        tailTarget,
                        activeTargets,
                        depth,
                        ref examinedFunctions,
                        out var tailEvidence))
                {
                    return false;
                }

                terminalProofs[last.Address] = $"B 0x{last.Address:X} -> 0x{tailTarget:X}: {tailEvidence}";

                continue;
            }

            if (block.Successors.Count == 0)
            {
                return false;
            }

            foreach (var edge in block.Successors)
            {
                if (edge.Kind is Aarch64ControlFlowEdgeKind.Return
                    or Aarch64ControlFlowEdgeKind.Call
                    or Aarch64ControlFlowEdgeKind.ExternalTailTransfer
                    || edge.TargetAddress is not { } successor
                    || successor < analysis.Function.Value
                    || successor >= functionEnd
                    || !blocksByStart.ContainsKey(successor))
                {
                    return false;
                }

                pending.Push(successor);
            }
        }

        if (reachable.Count == 0)
        {
            return false;
        }

        terminalEvidence = terminalProofs.Count == 0
            ? "all reachable CFG edges remain within the exact function/FDE extent"
            : string.Join("; ", terminalProofs.Values);
        return true;
    }

    private bool TryResolveFunctionExtent(
        ulong targetAddress,
        out ElfFunctionSymbol function,
        out string ownerDescription)
    {
        function = default;
        ownerDescription = string.Empty;
        var coveringSymbols = file.FunctionSymbols
            .Where(symbol => symbol.SectionIndex != UndefinedSectionIndex
                && symbol.Size > 0
                && symbol.TryGetEnd(out var symbolEnd)
                && targetAddress >= symbol.Value
                && targetAddress < symbolEnd)
            .ToArray();
        if (coveringSymbols.Length > 0)
        {
            var distinctExtents = coveringSymbols
                .Select(symbol => (symbol.Value, symbol.Size, symbol.SectionIndex))
                .Distinct()
                .ToArray();
            if (distinctExtents.Length != 1
                || distinctExtents[0].Value != targetAddress
                || !IsUniqueExecutableSectionRange(
                    file,
                    targetAddress,
                    distinctExtents[0].Size,
                    distinctExtents[0].SectionIndex))
            {
                return false;
            }

            function = coveringSymbols[0];
            ownerDescription = $"exact STT_FUNC extent 0x{function.Value:X}+0x{function.Size:X}";
            return true;
        }

        if (!unwindFdeOwnerEvidenceProvider.TryResolve(targetAddress, out var fdeOwner)
            || fdeOwner is null
            || fdeOwner.InitialLocation != targetAddress
            || fdeOwner.AddressRange == 0
            || fdeOwner.AddressRange % sizeof(uint) != 0)
        {
            return false;
        }

        function = new ElfFunctionSymbol(
            "<fde-owned-function>",
            ElfSymbolTableKind.Static,
            0,
            0,
            0,
            UndefinedSectionIndex,
            fdeOwner.InitialLocation,
            fdeOwner.AddressRange);
        ownerDescription = $"unique nonoverlapping FDE extent 0x{fdeOwner.InitialLocation:X}+0x{fdeOwner.AddressRange:X}";
        return true;
    }

    private bool TryResolveNonReturningImport(ulong targetAddress, out string evidence)
    {
        evidence = string.Empty;
        var candidates = file.RelaRelocations
            .Where(relocation => relocation.IsPlt
                && relocation.Type == ElfConstants.RArm64JumpSlot
                && relocation.Addend == 0
                && TryGetApprovedImport(relocation.SymbolIndex, out _, out _, out _))
            .ToArray();
        var owners = candidates
            .Where(relocation => IsWritableFileBackedJumpSlot(relocation.Offset)
                && TlsStructuralAdapter.IsExactAarch64PltStub(file, targetAddress, relocation.Offset))
            .Select(relocation =>
            {
                TryGetApprovedImport(relocation.SymbolIndex, out var name, out var version, out var provider);
                return (Relocation: relocation, Name: name, Version: version, Provider: provider);
            })
            .ToArray();
        // Count competing writers even when their symbol or addend is not approved.
        if (owners.Length != 1
            || !HasExclusiveImportBinding(targetAddress, owners[0].Relocation))
        {
            return false;
        }

        var owner = owners[0];
        evidence = $"exact R_AARCH64_JUMP_SLOT PLT ownership for {owner.Name}@{owner.Version} from {owner.Provider} at 0x{targetAddress:X}";
        return true;
    }

    private bool HasExclusiveImportBinding(ulong stub, RelaRelocation approved)
    {
        var slot = approved.Offset;
        if (slot % sizeof(ulong) != 0 || OverlapsStub(slot, sizeof(ulong))
            || file.AndroidPackedRelocations.Count != 0
            || !HostContextClosedEntryInventory.TryGetRelrRelocationSlots(file, out var relativeSlots)
            || relativeSlots.Any(address => OverlapsStub(address, sizeof(ulong)) || OverlapsSlot(address, sizeof(ulong))))
        {
            return false;
        }

        var writers = 0;
        foreach (var relocation in file.RelaRelocations)
        {
            var size = relocation.Type switch
            {
                ElfConstants.RArm64TlsDesc => 2UL * sizeof(ulong),
                ElfConstants.RArm64Copy when relocation.SymbolIndex < file.DynamicSymbols.Count =>
                    file.DynamicSymbols[(int)relocation.SymbolIndex].Size,
                _ => SemanticFixup.GetRelocationWriteSize(relocation.Kind),
            };
            if (relocation.Kind == Aarch64RelocationKind.None)
            {
                continue;
            }

            if (size == 0 || size > ulong.MaxValue - relocation.Offset)
            {
                return false;
            }

            if (OverlapsStub(relocation.Offset, size)
                || (OverlapsSlot(relocation.Offset, size) && (relocation != approved || ++writers > 1)))
            {
                return false;
            }
        }

        return writers == 1;

        bool OverlapsSlot(ulong address, ulong size) =>
            address < slot ? slot - address < size : address - slot < sizeof(ulong);

        bool OverlapsStub(ulong address, ulong size) =>
            address < stub ? stub - address < size : address - stub < 4 * sizeof(uint);
    }

    private bool TryGetApprovedImport(
        uint symbolIndex,
        out string name,
        out string version,
        out string provider)
    {
        name = string.Empty;
        version = string.Empty;
        provider = string.Empty;
        if (symbolIndex >= file.DynamicSymbols.Count
            || symbolIndex >= file.SymbolVersions.VersionIndices.Count)
        {
            return false;
        }

        var symbol = file.DynamicSymbols[checked((int)symbolIndex)];
        var binding = (byte)(symbol.Info >> 4);
        var type = (byte)(symbol.Info & 0x0F);
        var visibility = (byte)(symbol.Other & 0x03);
        if (symbol.SectionIndex != UndefinedSectionIndex
            || symbol.Value != 0
            || binding != GlobalBinding
            || type != FunctionType
            || visibility != DefaultVisibility
            || !ElfParserUtilities.TryReadString(file.DynamicMetadata.StringTable, symbol.Name, out name)
            || string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        var versionIndex = file.SymbolVersions.VersionIndices[checked((int)symbolIndex)];
        if (versionIndex.IsHidden || versionIndex.Index <= 1)
        {
            return false;
        }

        if (file.SymbolVersions.DefinedVersions.Any(definition =>
                new SymbolVersionIndex(definition.Index).Index == versionIndex.Index))
        {
            return false;
        }

        var versionOwners = file.SymbolVersions.NeededVersions
            .SelectMany(need => need.Auxiliaries.Select(auxiliary => (Need: need, Auxiliary: auxiliary)))
            .Where(pair => new SymbolVersionIndex(pair.Auxiliary.Other).Index == versionIndex.Index)
            .ToArray();
        if (versionOwners.Length != 1)
        {
            return false;
        }

        var versionOwner = versionOwners[0];
        if (versionOwner.Auxiliary.Other != versionIndex.Index
            || versionOwner.Need.Version != 1
            || versionOwner.Need.AuxiliaryCount == 0
            || versionOwner.Need.AuxiliaryCount != versionOwner.Need.Auxiliaries.Count
            || string.IsNullOrWhiteSpace(versionOwner.Need.FileName)
            || string.IsNullOrWhiteSpace(versionOwner.Auxiliary.Name)
            || versionOwner.Auxiliary.Hash != ComputeElfHash(versionOwner.Auxiliary.Name)
            || file.DynamicMetadata.NeededLibraries.Count(library =>
                string.Equals(library, versionOwner.Need.FileName, StringComparison.Ordinal)) != 1)
        {
            return false;
        }

        foreach (var contract in NonReturningImports)
        {
            if (string.Equals(name, contract.Name, StringComparison.Ordinal)
                && string.Equals(versionOwner.Auxiliary.Name, contract.Version, StringComparison.Ordinal)
                && string.Equals(versionOwner.Need.FileName, contract.Provider, StringComparison.Ordinal))
            {
                version = contract.Version;
                provider = contract.Provider;
                return true;
            }
        }

        return false;
    }

    private static uint ComputeElfHash(string value)
    {
        uint hash = 0;
        foreach (var current in Encoding.UTF8.GetBytes(value))
        {
            unchecked
            {
                hash = (hash << 4) + current;
            }

            var high = hash & 0xF0000000U;
            if (high != 0)
            {
                hash ^= high >> 24;
            }

            hash &= ~high;
        }

        return hash;
    }

    private bool IsWritableFileBackedJumpSlot(ulong address) =>
        file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(address), sizeof(ulong), out _)
        && file.LoadMap.Segments.Count(segment =>
            segment.ContainsVirtualAddress(address, sizeof(ulong))
            && (segment.Flags & ElfConstants.PfW) != 0) == 1;

    private static bool IsUniqueExecutableSectionRange(
        ElfFile file,
        ulong address,
        ulong size,
        ushort sectionIndex) =>
        file.SectionHeaders
            .Select((section, index) => (section, index))
            .Count(candidate => candidate.index == sectionIndex
                && candidate.section.Type == ElfConstants.ShtProgbits
                && (candidate.section.Flags & ElfConstants.ShfExecInstr) != 0
                && candidate.section.Address <= address
                && size <= candidate.section.Size
                && address - candidate.section.Address <= candidate.section.Size - size) == 1;
}
