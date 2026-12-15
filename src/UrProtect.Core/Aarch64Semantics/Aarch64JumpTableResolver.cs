using System.Buffers.Binary;
using System.Text;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Aarch64Semantics;

public sealed record Aarch64JumpTableEntry(
    int Index,
    int EncodedValue,
    VirtualAddress TargetAddress,
    FileOffset SourceFileOffset,
    VirtualAddress SourceAddress);

public enum Aarch64JumpTableReferenceKind
{
    AdrpPage = 1,
    AddLow12 = 2,
}

public sealed record Aarch64JumpTableReferenceProducer(
    ulong InstructionAddress,
    Aarch64JumpTableReferenceKind Kind);

/// <summary>Static RELA evidence tying one consumer instruction to the resolved table object.</summary>
public sealed record Aarch64JumpTableOwnerReference(
    ulong InstructionAddress,
    int RelocationSectionIndex,
    uint SymbolTableSectionIndex,
    uint TargetSectionIndex,
    uint OwnerFunctionSectionIndex,
    SectionHeader OwnerFunctionSection,
    ulong RelocationSourceAddress,
    uint RelocationType,
    long Addend,
    uint SymbolIndex,
    string SymbolName,
    byte SymbolBinding,
    byte SymbolType,
    byte SymbolVisibility,
    ushort SymbolSectionIndex,
    ulong SymbolValue,
    ulong SymbolSize,
    string OwnerFunctionName,
    ulong OwnerFunctionStart,
    ulong OwnerFunctionSize,
    bool IsSelectedFunction);

public sealed record Aarch64JumpTableResolution
{
    public Aarch64JumpTableResolution(
        ulong sourceAddress,
        VirtualAddress tableBase,
        VirtualAddress targetBaseAddress,
        FileOffset tableFileOffset,
        int entryWidth,
        Aarch64RegisterView indexRegister,
        bool isSigned,
        int scale,
        long addend,
        int lowerBound,
        int upperBound,
        VirtualAddress defaultTargetAddress,
        IEnumerable<Aarch64JumpTableEntry> entries,
        IEnumerable<ulong> producerAddresses,
        IEnumerable<Aarch64JumpTableReferenceProducer> tableReferenceProducers,
        IEnumerable<Aarch64JumpTableOwnerReference> ownerReferences,
        bool hasObservedAdditionalOwner,
        string proof)
    {
        ArgumentNullException.ThrowIfNull(entries);
        ArgumentNullException.ThrowIfNull(producerAddresses);
        ArgumentNullException.ThrowIfNull(tableReferenceProducers);
        ArgumentNullException.ThrowIfNull(ownerReferences);
        ArgumentException.ThrowIfNullOrWhiteSpace(proof);
        if (entryWidth is not (1 or 2 or 4 or 8))
        {
            throw new ArgumentOutOfRangeException(nameof(entryWidth));
        }

        ArgumentOutOfRangeException.ThrowIfGreaterThan(lowerBound, upperBound, nameof(lowerBound));

        SourceAddress = sourceAddress;
        TableBase = tableBase;
        TargetBaseAddress = targetBaseAddress;
        TableFileOffset = tableFileOffset;
        EntryWidth = entryWidth;
        IndexRegister = indexRegister;
        IsSigned = isSigned;
        Scale = scale;
        Addend = addend;
        LowerBound = lowerBound;
        UpperBound = upperBound;
        DefaultTargetAddress = defaultTargetAddress;
        Entries = Array.AsReadOnly(entries.ToArray());
        ProducerAddresses = Array.AsReadOnly(producerAddresses.ToArray());
        TableReferenceProducers = Array.AsReadOnly(tableReferenceProducers
            .OrderBy(producer => producer.InstructionAddress)
            .ThenBy(producer => producer.Kind)
            .ToArray());
        OwnerReferences = Array.AsReadOnly(ownerReferences
            .OrderBy(reference => reference.InstructionAddress)
            .ThenBy(reference => reference.OwnerFunctionStart)
            .ThenBy(reference => reference.RelocationType)
            .ToArray());
        HasObservedAdditionalOwner = hasObservedAdditionalOwner;
        Proof = proof;
    }

    public ulong SourceAddress { get; }

    public VirtualAddress TableBase { get; }

    public VirtualAddress TargetBaseAddress { get; }

    public FileOffset TableFileOffset { get; }

    public int EntryWidth { get; }

    public Aarch64RegisterView IndexRegister { get; }

    public bool IsSigned { get; }

    public int Scale { get; }

    public long Addend { get; }

    public int LowerBound { get; }

    public int UpperBound { get; }

    public VirtualAddress DefaultTargetAddress { get; }

    public IReadOnlyList<Aarch64JumpTableEntry> Entries { get; }

    public IReadOnlyList<ulong> ProducerAddresses { get; }

    public IReadOnlyList<Aarch64JumpTableReferenceProducer> TableReferenceProducers { get; }

    public IReadOnlyList<Aarch64JumpTableOwnerReference> OwnerReferences { get; }

    /// <summary>True only when retained RELA evidence identifies another function consumer.</summary>
    public bool HasObservedAdditionalOwner { get; }

    public string Proof { get; }

    public ulong TableSize => checked((ulong)Entries.Count * (ulong)EntryWidth);

    public IReadOnlyList<VirtualAddress> TargetAddresses =>
        Entries.Select(entry => entry.TargetAddress).Distinct().ToArray();
}

/// <summary>
/// Resolves the first bounded compiler-shaped relative jump-table family from
/// a selected function. The helper performs only targeted reads named by the
/// producer chain and never scans unrelated executable ranges.
/// </summary>
public static class Aarch64JumpTableResolver
{
    private const ulong InstructionSize = sizeof(uint);
    private const int MaximumTableEntries = 65536;
    internal const int MaximumOwnerReferences = 1024;
    private const int MaximumExternalProofInstructions = 65536;
    private const int MaximumExternalProofDynamicEntries = 4096;
    private const int MaximumExternalProofDynamicSymbols = 65536;
    private const int MaximumExternalProofRelocations = 65536;
    private const int MaximumExternalProofStringTableBytes = 8 * 1024 * 1024;
    private const int MaximumSafeDefaultInstructions = 16;
    private const int MaximumJumpTableControlFlowProofInstructions = 65536;
    private const int MaximumNonReturningCallProofAttempts = 64;
    private static readonly int[] RequiredProviderEntryIndices = { 0, 1, 2, 3 };
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private sealed record JumpTableControlFlowGraph(
        int[][] Successors,
        bool[] HasUnresolvedControlFlowEdge,
        bool[] HasExternalDirectBranchExit,
        Dictionary<ulong, int> InstructionIndicesByAddress);

    private sealed class JumpTableCallProofContext
    {
        private readonly IAarch64NonReturningCallEvidenceProvider? evidenceProvider;
        private readonly Dictionary<ulong, bool> resultsByCallAddress = new();
        private int proofAttempts;

        public JumpTableCallProofContext(IAarch64NonReturningCallEvidenceProvider? evidenceProvider)
        {
            this.evidenceProvider = evidenceProvider;
        }

        public bool IsProvenNonReturning(Aarch64FunctionInstruction instruction)
        {
            if (instruction.Decode.Instruction is not
                    { ControlFlow: Aarch64ControlFlowKind.DirectCall, DirectTarget: { } target }
                || evidenceProvider is null)
            {
                return false;
            }

            if (resultsByCallAddress.TryGetValue(instruction.Address, out var cached))
            {
                return cached;
            }

            if (proofAttempts >= MaximumNonReturningCallProofAttempts)
            {
                return false;
            }

            proofAttempts++;
            var proven = evidenceProvider.TryResolveCall(
                    instruction.Address,
                    target,
                    out var resolution)
                && resolution is not null
                && resolution.SourceAddress == instruction.Address
                && resolution.TargetAddress == target
                && !string.IsNullOrWhiteSpace(resolution.Evidence);
            resultsByCallAddress[instruction.Address] = proven;
            return proven;
        }
    }

    public static bool TryResolve(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int branchIndex,
        ulong functionStart,
        ulong functionEnd,
        IReadOnlyDictionary<ulong, Aarch64FunctionInstruction> instructionsByAddress,
        ElfFile file,
        out Aarch64JumpTableResolution? resolution,
        out string failure,
        out bool recognized) =>
        TryResolve(
            instructions,
            branchIndex,
            functionStart,
            functionEnd,
            instructionsByAddress,
            file,
            out resolution,
            out failure,
            out recognized,
            nonReturningCallEvidenceProvider: null);

    internal static bool TryResolve(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int branchIndex,
        ulong functionStart,
        ulong functionEnd,
        IReadOnlyDictionary<ulong, Aarch64FunctionInstruction> instructionsByAddress,
        ElfFile file,
        out Aarch64JumpTableResolution? resolution,
        out string failure,
        out bool recognized,
        IAarch64NonReturningCallEvidenceProvider? nonReturningCallEvidenceProvider)
    {
        ArgumentNullException.ThrowIfNull(instructions);
        ArgumentNullException.ThrowIfNull(instructionsByAddress);
        ArgumentNullException.ThrowIfNull(file);

        var callProofContext = new JumpTableCallProofContext(nonReturningCallEvidenceProvider);

        resolution = null;
        failure = "The selected instruction does not match the promoted relative jump-table family.";
        recognized = false;
        if (branchIndex < 3 || branchIndex >= instructions.Count)
        {
            return false;
        }

        var branch = instructions[branchIndex].Decode.Instruction;
        var addTarget = instructions[branchIndex - 1].Decode.Instruction;
        var adr = instructions[branchIndex - 2].Decode.Instruction;
        var load = instructions[branchIndex - 3].Decode.Instruction;
        if (branch is null
            || addTarget is null
            || adr is null
            || load is null
            || !string.Equals(branch.Mnemonic, "br", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!TryGetInputRegister(branch, out var branchRegister)
            || !TryGetOutputRegister(addTarget, out var addTargetRegister)
            || branchRegister != addTargetRegister
            || !TryGetRelativeTargetAdd(
                addTarget,
                out var targetBaseRegister,
                out var loadedRegister,
                out var entryWidth,
                out var scale)
            || !TryGetOutputRegister(adr, out var adrRegister)
            || !TryGetDirectTarget(adr, out var targetBaseAddress)
            || adrRegister != targetBaseRegister
            || !TryGetOutputRegister(load, out var loadedOutputRegister)
            || loadedRegister != loadedOutputRegister
            || !TryGetIndexedJumpTableLoad(
                load,
                entryWidth,
                out var tableBaseRegister,
                out var indexRegister))
        {
            return false;
        }

        recognized = true;
        // The indexed load reads its W index before writing the loaded displacement.
        // The target ADD then runs after the load, so its destination may reuse the
        // index GPR. Only the table base must remain distinct from the checked index.
        if (tableBaseRegister.Index == indexRegister.Index)
        {
            failure = "The bounded jump-table index aliases the table-base register.";
            return false;
        }

        if (loadedOutputRegister.Index == targetBaseRegister.Index)
        {
            failure = "The relative jump-table target-base ADR overwrites the loaded signed displacement.";
            return false;
        }

        if (!TryGetBoundedJumpTableDispatch(
                instructions,
                branchIndex - 3,
                branchIndex,
                indexRegister,
                functionStart,
                functionEnd,
                callProofContext,
                out var lowerBound,
                out var upperBound,
                out var defaultTarget,
                out var boundsProof,
                out var compareIndex))
        {
            failure = string.IsNullOrEmpty(boundsProof)
                ? "The jump-table index has no unique in-range dispatch edge with a bounded unsigned CMP guard."
                : boundsProof;
            return false;
        }

        var indexedLoadIndex = branchIndex - 3;
        if (HasInterveningIndexWrite(instructions, compareIndex + 1, indexedLoadIndex, indexRegister))
        {
            failure = $"The checked jump-table index register W{indexRegister.Index}/X{indexRegister.Index} is overwritten "
                + "between its successful bounds check and the indexed load.";
            return false;
        }

        if (!TryResolveJumpTableAddress(
                instructions,
                indexedLoadIndex,
                tableBaseRegister,
                compareIndex,
                out var tableAddress,
                out var referenceProducers,
                out var tableAddressProducerIndices,
                out failure))
        {
            return false;
        }

        if (lowerBound != 0
            || upperBound < lowerBound
            || upperBound - lowerBound >= MaximumTableEntries)
        {
            failure = "The jump-table bounds exceed the configured bounded target-set limit.";
            return false;
        }

        var entryCount = checked((ulong)(upperBound - lowerBound + 1));
        var tableSize = checked(entryCount * (ulong)entryWidth);
        if (!file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(tableAddress),
                tableSize,
                out var tableFileOffset)
            || tableFileOffset.Value > (ulong)file.Bytes.Length
            || tableSize > (ulong)file.Bytes.Length - tableFileOffset.Value)
        {
            failure = "The jump-table range is not wholly file-backed by one bounded load mapping.";
            return false;
        }

        var entries = new List<Aarch64JumpTableEntry>(checked((int)entryCount));
        for (var index = lowerBound; index <= upperBound; index++)
        {
            var delta = checked((ulong)(index - lowerBound) * (ulong)entryWidth);
            var sourceFileOffset = checked(tableFileOffset.Value + delta);
            var sourceAddress = checked(tableAddress + delta);
            var entryBytes = file.Bytes.Span.Slice(checked((int)sourceFileOffset), entryWidth);
            var encodedValue = entryWidth switch
            {
                sizeof(short) => BinaryPrimitives.ReadInt16LittleEndian(entryBytes),
                sizeof(int) => BinaryPrimitives.ReadInt32LittleEndian(entryBytes),
                _ => throw new InvalidOperationException("The selected jump-table width was not admitted by its decoder."),
            };
            var scaledValue = checked((long)encodedValue * scale);
            if (!TryAddSigned(targetBaseAddress.Value, scaledValue, out var targetAddress))
            {
                failure = "A signed relative jump-table entry target calculation overflows the ELF64 address range.";
                return false;
            }

            if (!file.LoadMap.Segments.Any(segment =>
                    segment.IsExecutable
                    && segment.ContainsVirtualAddress(targetAddress, InstructionSize)))
            {
                failure = "A signed relative jump-table entry resolves outside an executable PT_LOAD range.";
                return false;
            }

            if (targetAddress < functionStart
                || targetAddress >= functionEnd
                || targetAddress % InstructionSize != 0
                || !instructionsByAddress.ContainsKey(targetAddress))
            {
                failure = "A signed relative jump-table entry resolves outside the selected function closure.";
                return false;
            }

            entries.Add(new Aarch64JumpTableEntry(
                index,
                encodedValue,
                new VirtualAddress(targetAddress),
                new FileOffset(sourceFileOffset),
                new VirtualAddress(sourceAddress)));
        }

        if (!instructionsByAddress.ContainsKey(defaultTarget))
        {
            failure = "The jump-table default target is not an instruction in the selected function closure.";
            return false;
        }

        if (!TryProveTableBaseProducerDominatesLoad(
                instructions,
                functionStart,
                indexedLoadIndex,
                branchIndex,
                entries.Select(entry => entry.TargetAddress).ToArray(),
                defaultTarget,
                tableBaseRegister,
                tableAddressProducerIndices,
                compareIndex,
                indexRegister,
                callProofContext,
                out failure))
        {
            return false;
        }

        if (!ValidateSelectedReferenceRelocations(
                file,
                referenceProducers,
                tableAddress,
                tableSize,
                out failure))
        {
            return false;
        }

        ResolveOwnerReferences(
            file,
            functionStart,
            functionEnd,
            tableAddress,
            tableSize,
            referenceProducers,
            out var ownerReferences,
            out var hasObservedAdditionalOwner,
            out var ownerReferenceLimitExceeded);
        if (ownerReferenceLimitExceeded)
        {
            failure = $"The bounded jump-table owner-reference limit of {MaximumOwnerReferences} was exceeded; no partial ownership evidence was retained.";
            return false;
        }

        resolution = new Aarch64JumpTableResolution(
            instructions[branchIndex].Address,
            new VirtualAddress(tableAddress),
            targetBaseAddress,
            tableFileOffset,
            entryWidth,
            indexRegister,
            isSigned: true,
            scale,
            addend: 0,
            lowerBound,
            upperBound,
            new VirtualAddress(defaultTarget),
            entries,
            tableAddressProducerIndices
                .Select(index => instructions[index].Address)
                .Concat(new[]
                {
                    instructions[indexedLoadIndex].Address,
                    instructions[branchIndex - 2].Address,
                    instructions[branchIndex - 1].Address,
                })
                .Distinct(),
            referenceProducers,
            ownerReferences,
            hasObservedAdditionalOwner,
            $"signed {entryWidth * 8}-bit relative table scaled by {scale}; {boundsProof}; source table range is file-backed; ownership is {(hasObservedAdditionalOwner ? "observed shared" : "ambiguous")}");
        return true;
    }

    /// <summary>
    /// Proves one explicitly selected function's bounded external signed-32
    /// table consumer. This demand-driven query is not production admission:
    /// callers must supply provider facts already verified against trusted
    /// provider bytes, and provider addresses are never placed in the consumer
    /// AddressMap or treated as consumer table bytes.
    /// </summary>
    public static bool TryProveExternalProviderTableConsumer(
        IReadOnlyList<Aarch64FunctionInstruction> selectedInstructions,
        int branchIndex,
        ElfFunctionSymbol selectedFunction,
        ElfFile consumer,
        Aarch64ExternalJumpTableProviderFacts providerFacts,
        out Aarch64ExternalJumpTableConsumerProof? proof,
        out string failure)
    {
        ArgumentNullException.ThrowIfNull(selectedInstructions);
        ArgumentNullException.ThrowIfNull(consumer);
        ArgumentNullException.ThrowIfNull(providerFacts);

        proof = null;
        failure = "The selected BR does not match the bounded external provider-table consumer proof family.";
        if (!TryValidateExternalProviderFacts(providerFacts, out failure)
            || !TryReDecodeSelectedFunction(
                selectedInstructions,
                selectedFunction,
                consumer,
                out var decodedInstructions,
                out var functionEnd,
                out failure)
            || !TryValidateExternalProviderDependency(consumer, providerFacts, out failure))
        {
            return false;
        }

        if (branchIndex < 4 || branchIndex >= decodedInstructions.Count)
        {
            failure = "The selected BR index is outside the bounded selected-function instruction sequence.";
            return false;
        }

        var branch = decodedInstructions[branchIndex].Decode.Instruction!;
        var targetAdd = decodedInstructions[branchIndex - 1].Decode.Instruction!;
        var indexedLoad = decodedInstructions[branchIndex - 2].Decode.Instruction!;
        var gotLoad = decodedInstructions[branchIndex - 3].Decode.Instruction!;
        var gotAdrp = decodedInstructions[branchIndex - 4].Decode.Instruction!;
        if (!string.Equals(branch.Mnemonic, "br", StringComparison.OrdinalIgnoreCase)
            || branch.ControlFlow != Aarch64ControlFlowKind.IndirectBranch
            || !TryGetInputRegister(branch, out var branchRegister)
            || branchRegister.Width != 64
            || !string.Equals(gotAdrp.Mnemonic, "adrp", StringComparison.OrdinalIgnoreCase)
            || !gotAdrp.Properties.HasFlag(Aarch64InstructionProperties.PcRelative)
            || !TryGetOutputRegister(gotAdrp, out var gotPageRegister)
            || gotPageRegister.Width != 64
            || gotPageRegister.Role != Aarch64RegisterRole.None
            || !TryGetDirectTarget(gotAdrp, out var gotPageAddress)
            || (gotPageAddress.Value & 0xFFFUL) != 0
            || !TryGetExternalGotLoad(gotLoad, gotPageRegister, out var gotPointerRegister, out var gotOffset)
            || !TryGetIndexedSignedLoad(
                indexedLoad,
                out var indexedBaseRegister,
                out var indexRegister,
                out var loadedDisplacementRegister,
                out var indexScaleShift)
            || indexedBaseRegister != gotPointerRegister
            || !TryGetOutputRegister(targetAdd, out var targetRegister)
            || targetRegister.Width != 64
            || targetRegister.Role != Aarch64RegisterRole.None
            || !TryGetRegisterAdd(targetAdd, out var tableBaseRegister, out var displacementRegister)
            || tableBaseRegister != gotPointerRegister
            || displacementRegister != loadedDisplacementRegister
            || targetRegister != branchRegister)
        {
            failure = "The selected BR does not have the exact ordered ADRP/GOT-LDR/indexed-LDRSW/table-base-ADD register-flow chain.";
            return false;
        }

        // The signed load and final ADD must preserve the checked index used by
        // the flattened dispatcher. Also reject an LDRSW destination that aliases
        // the table pointer: the ADD still needs that pointer as its base.
        if (gotPageRegister.Index == indexRegister.Index
            || gotPointerRegister.Index == indexRegister.Index
            || loadedDisplacementRegister.Index == indexRegister.Index
            || targetRegister.Index == indexRegister.Index)
        {
            failure = "The bounded external-table index is overwritten between CMP/B.HI and BR.";
            return false;
        }

        if (loadedDisplacementRegister.Index == tableBaseRegister.Index)
        {
            failure = "The external-table LDRSW overwrites the table-base register before the target ADD.";
            return false;
        }

        var dispatchStart = branchIndex - 4;
        if (!TryGetBoundedUnsignedSwitch(
                decodedInstructions,
                dispatchStart,
                indexRegister,
                selectedFunction.Value,
                functionEnd,
                out var lowerBound,
                out var upperBound,
                out var defaultTarget,
                out var boundsProof)
            || lowerBound != 0
            || upperBound != providerFacts.TargetSymbols.Count - 1
            || providerFacts.TargetSymbols.Count != Aarch64ExternalJumpTableProviderFacts.RequiredEntryCount)
        {
            failure = "The selected external-table index does not have one CMP/B.HI proof exactly bounded to the verified four-entry provider table.";
            return false;
        }

        if (HasInterveningIndexWrite(
                decodedInstructions,
                dispatchStart,
                branchIndex - 2,
                indexRegister))
        {
            failure = "The checked external-table index register is overwritten between B.HI and the indexed LDRSW.";
            return false;
        }

        if (!TryVerifySafeDefaultPath(
                decodedInstructions,
                branchIndex - 4,
                branchIndex,
                defaultTarget,
                selectedFunction.Value,
                functionEnd,
                out var safeDefaultPath,
                out failure))
        {
            return false;
        }

        if (gotPageAddress.Value > ulong.MaxValue - gotOffset)
        {
            failure = "The selected GOT-page plus low-12 displacement overflows the consumer address domain.";
            return false;
        }

        var gotAddress = checked(gotPageAddress.Value + gotOffset);
        if (gotAddress % sizeof(ulong) != 0)
        {
            failure = "The external provider GOT pointer slot is not aligned to an 8-byte consumer pointer.";
            return false;
        }

        var gotOwners = consumer.RelaRelocations
            .Where(relocation => relocation.Offset == gotAddress)
            .ToArray();
        if (gotOwners.Length != 1
            || gotOwners[0] is not { Type: ElfConstants.RArm64GlobDat, IsPlt: false } relocation
            || relocation.Addend != 0
            || relocation.SymbolIndex == 0
            || relocation.SymbolIndex >= (uint)consumer.DynamicSymbols.Count)
        {
            failure = "The external provider GOT slot does not have one exact non-PLT R_AARCH64_GLOB_DAT owner.";
            return false;
        }

        var symbolOwners = consumer.RelaRelocations
            .Where(candidate => candidate.SymbolIndex == relocation.SymbolIndex)
            .ToArray();
        if (symbolOwners.Length != 1
            || symbolOwners[0] != relocation)
        {
            failure = "The imported provider table symbol has duplicate or ambiguous dynamic relocation owners.";
            return false;
        }

        if (!Aarch64IndirectCallProofAnalyzer.TryResolveImportOwner(
                consumer,
                relocation,
                gotAddress,
                gotPageAddress.Value,
                decodedInstructions[branchIndex - 4].Address,
                decodedInstructions[branchIndex - 3].Address,
                out var importOwner,
                out failure)
            || importOwner is null
            || importOwner.SymbolBinding != 1
            || importOwner.SymbolType != ElfConstants.SttObject
            || importOwner.SymbolVisibility != 0
            || !string.Equals(importOwner.SymbolName, providerFacts.TableObjectName, StringComparison.Ordinal))
        {
            if (string.IsNullOrEmpty(failure))
            {
                failure = "The unique GLOB_DAT owner is not the exact undefined global/default provider table object.";
            }

            return false;
        }

        if (!TryValidateUniqueImportedObjectSymbol(
                consumer,
                relocation.SymbolIndex,
                importOwner.SymbolName,
                providerFacts.TableObjectSize,
                out failure)
            || !Aarch64IndirectCallProofAnalyzer.TryGetMappedRange(
                consumer,
                gotAddress,
                sizeof(ulong),
                out var gotFileOffset))
        {
            if (string.IsNullOrEmpty(failure))
            {
                failure = "The consumer GOT slot does not map to one unique writable, file-backed 8-byte range.";
            }

            return false;
        }

        var compareAddress = decodedInstructions[dispatchStart - 2].Address;
        var boundsBranchAddress = decodedInstructions[dispatchStart - 1].Address;
        var producerAddresses = new[]
        {
            decodedInstructions[branchIndex - 4].Address,
            decodedInstructions[branchIndex - 3].Address,
            decodedInstructions[branchIndex - 2].Address,
            decodedInstructions[branchIndex - 1].Address,
            decodedInstructions[branchIndex].Address,
        };
        proof = new Aarch64ExternalJumpTableConsumerProof(
            selectedFunction,
            compareAddress,
            boundsBranchAddress,
            defaultTarget,
            safeDefaultPath,
            producerAddresses[0],
            producerAddresses[1],
            producerAddresses[2],
            producerAddresses[3],
            producerAddresses[4],
            producerAddresses,
            indexRegister,
            gotPointerRegister,
            loadedDisplacementRegister,
            targetRegister,
            sizeof(int),
            isSigned: true,
            indexScaleShift,
            lowerBound,
            upperBound,
            new VirtualAddress(gotAddress),
            gotFileOffset,
            importOwner,
            providerFacts,
            $"{boundsProof}; one exact undefined global/default STT_OBJECT is bound by a unique writable/file-backed GLOB_DAT GOT pointer slot; provider table identity {providerFacts.TableIdentity} is retained in the provider domain.");
        failure = string.Empty;
        return true;
    }

    private static bool TryValidateExternalProviderFacts(
        Aarch64ExternalJumpTableProviderFacts facts,
        out string failure)
    {
        failure = "The supplied verified provider facts do not satisfy the bounded four-entry signed-relative provider contract.";
        if (!IsCanonicalIdentity(facts.TableIdentity)
            || !IsCanonicalSoname(facts.ProviderSoname)
            || !IsCanonicalHex(facts.ProviderBuildIdHex, 8, 128, evenLength: true)
            || !IsCanonicalHex(facts.ProviderSha256, 64, 64, evenLength: false)
            || !IsCanonicalHex(facts.TableBytesSha256, 64, 64, evenLength: false)
            || !IsCanonicalSymbolName(facts.TableObjectName)
            || facts.TableObjectSize != Aarch64ExternalJumpTableProviderFacts.RequiredTableByteLength
            || facts.TargetSymbols.Count != Aarch64ExternalJumpTableProviderFacts.RequiredEntryCount
            || facts.TargetSymbols.Any(target => target is null || target.Index < 0
                || target.Index >= Aarch64ExternalJumpTableProviderFacts.RequiredEntryCount
                || !IsCanonicalSymbolName(target.SymbolName))
            || !facts.TargetSymbols.Select(target => target.Index).Order().SequenceEqual(RequiredProviderEntryIndices)
            || facts.TargetSymbols.Select(target => target.SymbolName).Distinct(StringComparer.Ordinal).Count()
                != Aarch64ExternalJumpTableProviderFacts.RequiredEntryCount)
        {
            return false;
        }

        return true;
    }

    private static bool TryReDecodeSelectedFunction(
        IReadOnlyList<Aarch64FunctionInstruction> suppliedInstructions,
        ElfFunctionSymbol selectedFunction,
        ElfFile consumer,
        out IReadOnlyList<Aarch64FunctionInstruction> decodedInstructions,
        out ulong functionEnd,
        out string failure)
    {
        decodedInstructions = Array.Empty<Aarch64FunctionInstruction>();
        functionEnd = default;
        failure = "The selected function is not one exact bounded executable source range.";
        if (consumer.Header.Machine != ElfConstants.MachineAarch64
            || consumer.Header.Type != ElfConstants.TypeDyn
            || selectedFunction.Table != ElfSymbolTableKind.Dynamic
            || selectedFunction.Size == 0
            || selectedFunction.Value % InstructionSize != 0
            || selectedFunction.Size % InstructionSize != 0
            || !selectedFunction.TryGetEnd(out functionEnd)
            || consumer.FunctionSymbols.Count(candidate => candidate == selectedFunction) != 1)
        {
            return false;
        }

        var instructionCount = selectedFunction.Size / InstructionSize;
        if (instructionCount > MaximumExternalProofInstructions
            || instructionCount != (ulong)suppliedInstructions.Count)
        {
            failure = "The selected function exceeds the external-table proof instruction bound or is not a complete selected-function input.";
            return false;
        }

        var executableOwners = consumer.LoadMap.Segments
            .Where(segment => segment.IsExecutable
                && segment.ContainsVirtualAddress(selectedFunction.Value, selectedFunction.Size))
            .ToArray();
        if (executableOwners.Length != 1
            || !consumer.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(selectedFunction.Value),
                selectedFunction.Size,
                out var functionFileOffset)
            || functionFileOffset.Value > (ulong)consumer.Bytes.Length
            || selectedFunction.Size > (ulong)consumer.Bytes.Length - functionFileOffset.Value
            || executableOwners[0].VirtualAddress > selectedFunction.Value
            || selectedFunction.Value - executableOwners[0].VirtualAddress
                != functionFileOffset.Value - executableOwners[0].FileOffset)
        {
            return false;
        }

        var decoder = new AsmStoneAdapter();
        var instructions = new List<Aarch64FunctionInstruction>(checked((int)instructionCount));
        for (ulong index = 0; index < instructionCount; index++)
        {
            var expectedAddress = checked(selectedFunction.Value + (index * InstructionSize));
            var expectedOffset = checked(functionFileOffset.Value + (index * InstructionSize));
            if (suppliedInstructions[checked((int)index)].Address != expectedAddress
                || suppliedInstructions[checked((int)index)].FileOffset != expectedOffset
                || expectedOffset > int.MaxValue
                || expectedOffset > (ulong)consumer.Bytes.Length - sizeof(uint))
            {
                failure = "The selected-function instruction sequence is not a contiguous source-linked bounded range.";
                return false;
            }

            var encoding = BinaryPrimitives.ReadUInt32LittleEndian(
                consumer.Bytes.Span.Slice(checked((int)expectedOffset), sizeof(uint)));
            if (suppliedInstructions[checked((int)index)].Encoding != encoding)
            {
                failure = "A selected-function instruction encoding differs from its source ELF bytes.";
                return false;
            }

            var decoded = decoder.Decode(encoding, expectedAddress);
            if (!decoded.IsSuccess)
            {
                failure = "The selected-function source bytes contain an instruction that the project decoder cannot prove.";
                return false;
            }

            instructions.Add(new Aarch64FunctionInstruction(expectedOffset, expectedAddress, encoding, decoded));
        }

        decodedInstructions = Array.AsReadOnly(instructions.ToArray());
        failure = string.Empty;
        return true;
    }

    private static bool TryValidateExternalProviderDependency(
        ElfFile consumer,
        Aarch64ExternalJumpTableProviderFacts providerFacts,
        out string failure)
    {
        failure = "The consumer does not declare exactly the configured provider SONAME dependency.";
        if (consumer.DynamicEntries.Count is 0 or > MaximumExternalProofDynamicEntries
            || consumer.DynamicEntries.Count(entry => entry.Tag == ElfConstants.DtNull) != 1
            || !consumer.DynamicEntries[^1].IsTerminator
            || consumer.DynamicMetadata.NeededLibraries.Count != 1
            || !string.Equals(
                consumer.DynamicMetadata.NeededLibraries[0],
                providerFacts.ProviderSoname,
                StringComparison.Ordinal)
            || consumer.DynamicMetadata.Rpath is not null
            || consumer.DynamicMetadata.RunPath is not null
            || consumer.DynamicMetadata.StringTable.Length > MaximumExternalProofStringTableBytes)
        {
            return false;
        }

        var neededRows = consumer.DynamicEntries
            .Where(entry => entry.Tag == ElfConstants.DtNeeded)
            .ToArray();
        if (neededRows.Length != 1
            || neededRows[0].Value > uint.MaxValue
            || !ElfParserUtilities.TryReadString(
                consumer.DynamicMetadata.StringTable,
                checked((uint)neededRows[0].Value),
                out var neededName)
            || !string.Equals(neededName, providerFacts.ProviderSoname, StringComparison.Ordinal))
        {
            failure = "The consumer has a missing, duplicate, path-bearing, or mismatched provider DT_NEEDED row.";
            return false;
        }

        var forbiddenTags = new[]
        {
            ElfConstants.DtRpath,
            ElfConstants.DtRunPath,
            ElfConstants.DtConfig,
            ElfConstants.DtAudit,
            ElfConstants.DtDepAudit,
            ElfConstants.DtAuxiliary,
            ElfConstants.DtFilter,
            ElfConstants.DtSymbolic,
            ElfConstants.DtTextRel,
            ElfConstants.DtVersym,
            ElfConstants.DtVerneed,
            ElfConstants.DtVerneedNum,
            ElfConstants.DtVerdef,
            ElfConstants.DtVerdefNum,
        };
        if (forbiddenTags.Any(tag => consumer.DynamicEntries.Any(entry => entry.Tag == tag)))
        {
            failure = "The provider consumer carries a forbidden search-path, symbol-version, audit, symbolic-binding, or text-relocation dynamic tag.";
            return false;
        }

        var requiredTags = new[]
        {
            ElfConstants.DtStrTab,
            ElfConstants.DtStrSz,
            ElfConstants.DtSymTab,
            ElfConstants.DtSymEnt,
            ElfConstants.DtRela,
            ElfConstants.DtRelaSz,
            ElfConstants.DtRelaEnt,
        };
        if (requiredTags.Any(tag => consumer.DynamicEntries.Count(entry => entry.Tag == tag) != 1)
            || !TryGetDynamicValue(consumer.DynamicEntries, ElfConstants.DtStrTab, out var stringTableAddress)
            || !TryGetDynamicValue(consumer.DynamicEntries, ElfConstants.DtStrSz, out var stringTableSize)
            || !TryGetDynamicValue(consumer.DynamicEntries, ElfConstants.DtSymTab, out var symbolTableAddress)
            || !TryGetDynamicValue(consumer.DynamicEntries, ElfConstants.DtSymEnt, out var symbolEntrySize)
            || !TryGetDynamicValue(consumer.DynamicEntries, ElfConstants.DtRela, out var relaAddress)
            || !TryGetDynamicValue(consumer.DynamicEntries, ElfConstants.DtRelaSz, out var relaSize)
            || !TryGetDynamicValue(consumer.DynamicEntries, ElfConstants.DtRelaEnt, out var relaEntrySize)
            || symbolEntrySize != ElfConstants.SymbolEntrySize64
            || stringTableSize != (ulong)consumer.DynamicMetadata.StringTable.Length
            || relaEntrySize != ElfConstants.RelaEntrySize64
            || relaSize < ElfConstants.RelaEntrySize64
            || relaSize % ElfConstants.RelaEntrySize64 != 0
            || consumer.DynamicSymbols.Count is 0 or > MaximumExternalProofDynamicSymbols
            || consumer.RelaRelocations.Count > MaximumExternalProofRelocations
            || relaSize / ElfConstants.RelaEntrySize64 != (ulong)consumer.RelaRelocations.Count(relocation => !relocation.IsPlt)
            || !Aarch64IndirectCallProofAnalyzer.TryGetMappedRange(
                consumer,
                stringTableAddress,
                stringTableSize,
                out _)
            || !Aarch64IndirectCallProofAnalyzer.TryGetMappedRange(
                consumer,
                symbolTableAddress,
                checked((ulong)consumer.DynamicSymbols.Count * ElfConstants.SymbolEntrySize64),
                out _)
            || !Aarch64IndirectCallProofAnalyzer.TryGetMappedRange(consumer, relaAddress, relaSize, out _))
        {
            failure = "The consumer dynamic symbol/string/RELA tables are missing, duplicated, inconsistent, or not uniquely file-backed within proof limits.";
            return false;
        }

        failure = string.Empty;
        return true;
    }

    private static bool TryValidateUniqueImportedObjectSymbol(
        ElfFile consumer,
        uint symbolIndex,
        string symbolName,
        ulong providerTableSize,
        out string failure)
    {
        failure = "The GLOB_DAT row does not identify one unique undefined global/default STT_OBJECT matching the provider table object.";
        if (symbolIndex >= (uint)consumer.DynamicSymbols.Count
            || consumer.DynamicSymbols.Count > MaximumExternalProofDynamicSymbols
            || consumer.DynamicMetadata.StringTable.Length > MaximumExternalProofStringTableBytes
            || !TryEncodeStrictName(symbolName, out var expectedName))
        {
            return false;
        }

        var matches = new List<uint>(1);
        for (var index = 0; index < consumer.DynamicSymbols.Count; index++)
        {
            var candidate = consumer.DynamicSymbols[index];
            if (candidate.Name >= (uint)consumer.DynamicMetadata.StringTable.Length)
            {
                failure = "A consumer dynamic-symbol name offset is outside the bounded dynamic string table.";
                return false;
            }

            if (IsExactStringAt(consumer.DynamicMetadata.StringTable.Span, candidate.Name, expectedName))
            {
                matches.Add(checked((uint)index));
            }
        }

        var symbol = consumer.DynamicSymbols[checked((int)symbolIndex)];
        if (matches.Count != 1
            || matches[0] != symbolIndex
            || symbol.SectionIndex != 0
            || symbol.Value != 0
            || (symbol.Info >> 4) != 1
            || (symbol.Info & 0x0F) != ElfConstants.SttObject
            || symbol.Other != 0
            || (symbol.Size != 0 && symbol.Size != providerTableSize))
        {
            return false;
        }

        failure = string.Empty;
        return true;
    }

    private static bool TryGetExternalGotLoad(
        Aarch64Instruction instruction,
        Aarch64RegisterView expectedPageRegister,
        out Aarch64RegisterView gotPointerRegister,
        out ulong low12Offset)
    {
        gotPointerRegister = default;
        low12Offset = default;
        var memories = instruction.Operands
            .Where(operand => operand.Memory is not null)
            .Select(operand => operand.Memory!)
            .ToArray();
        if (!string.Equals(instruction.Mnemonic, "ldr", StringComparison.OrdinalIgnoreCase)
            || memories.Length != 1
            || memories[0].Index is not null
            || memories[0].WritesBack
            || memories[0].AccessSize != sizeof(ulong)
            || memories[0].Base != expectedPageRegister
            || memories[0].Offset < 0
            || memories[0].Offset >= 0x1000
            || !TryGetOutputRegister(instruction, out var destination)
            || destination.Width != 64
            || destination.Role != Aarch64RegisterRole.None)
        {
            return false;
        }

        gotPointerRegister = destination;
        low12Offset = checked((ulong)memories[0].Offset);
        return true;
    }

    private static bool TryGetIndexedSignedLoad(
        Aarch64Instruction instruction,
        out Aarch64RegisterView baseRegister,
        out Aarch64RegisterView indexRegister,
        out Aarch64RegisterView destinationRegister,
        out int indexScaleShift)
    {
        baseRegister = default;
        indexRegister = default;
        destinationRegister = default;
        indexScaleShift = default;
        var memories = instruction.Operands
            .Where(operand => operand.Memory is not null)
            .Select(operand => operand.Memory!)
            .ToArray();
        if (!string.Equals(instruction.Mnemonic, "ldrsw", StringComparison.OrdinalIgnoreCase)
            || memories.Length != 1
            || !TryGetIndexedLoad(instruction, out baseRegister, out indexRegister)
            || memories[0].AccessSize != sizeof(int)
            || memories[0].IndexModifierKind != "Uxtw"
            || memories[0].IndexModifierAmount != 2
            || indexRegister.Width != 32
            || indexRegister.Class != Aarch64RegisterClass.General
            || indexRegister.Role != Aarch64RegisterRole.None
            || baseRegister.Width != 64
            || baseRegister.Role != Aarch64RegisterRole.None
            || !TryGetOutputRegister(instruction, out destinationRegister)
            || destinationRegister.Width != 64
            || destinationRegister.Role != Aarch64RegisterRole.None)
        {
            return false;
        }

        indexScaleShift = memories[0].IndexModifierAmount;
        return true;
    }

    private static bool TryVerifySafeDefaultPath(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int dispatchStart,
        int branchIndex,
        ulong defaultTarget,
        ulong functionStart,
        ulong functionEnd,
        out IReadOnlyList<ulong> path,
        out string failure)
    {
        path = Array.Empty<ulong>();
        failure = "The B.HI edge does not terminate through one bounded safe default-return path.";
        var defaultIndex = -1;
        for (var index = 0; index < instructions.Count; index++)
        {
            if (instructions[index].Address == defaultTarget)
            {
                defaultIndex = index;
                break;
            }
        }

        if (defaultIndex < 0
            || defaultTarget < functionStart
            || defaultTarget >= functionEnd
            || defaultIndex >= dispatchStart - 2 && defaultIndex <= branchIndex)
        {
            failure = "The B.HI destination is missing, outside the selected function, or enters the bounds/dispatch chain.";
            return false;
        }

        var visited = new List<ulong>(MaximumSafeDefaultInstructions);
        for (var step = 0; step < MaximumSafeDefaultInstructions; step++)
        {
            var index = checked(defaultIndex + step);
            if (index >= instructions.Count)
            {
                break;
            }

            var instruction = instructions[index].Decode.Instruction!;
            var address = instructions[index].Address;
            if (address >= functionEnd
                || address < functionStart
                || address >= instructions[dispatchStart - 2].Address
                    && address <= instructions[branchIndex].Address
                || instruction.MemoryEffect != Aarch64MemoryEffect.None
                || instruction.Operands.Any(operand => operand.Memory is not null))
            {
                failure = "The B.HI default path reaches dispatch code or has a memory side effect before returning.";
                return false;
            }

            visited.Add(address);
            if (instruction.ControlFlow == Aarch64ControlFlowKind.Return)
            {
                path = Array.AsReadOnly(visited.ToArray());
                failure = string.Empty;
                return true;
            }

            if (instruction.ControlFlow != Aarch64ControlFlowKind.None)
            {
                failure = "The B.HI default path branches, calls, or transfers indirectly before its bounded return.";
                return false;
            }
        }

        failure = "The B.HI default path exceeds the bounded instruction limit without reaching RET.";
        return false;
    }

    private static bool IsCanonicalIdentity(string value) =>
        value.Length is > 0 and <= 128
        && value.All(character => character is >= 'A' and <= 'Z'
            or >= 'a' and <= 'z'
            or >= '0' and <= '9'
            or '.' or '_' or '-');

    private static bool IsCanonicalSoname(string value) =>
        value.Length is > 0 and <= 255
        && value[0] != '.'
        && value.All(character => character is >= 'A' and <= 'Z'
            or >= 'a' and <= 'z'
            or >= '0' and <= '9'
            or '.' or '_' or '+' or '-');

    private static bool IsCanonicalSymbolName(string value) =>
        value.Length is > 0 and <= 255
        && value.All(character => !char.IsControl(character) && character != '\0' && character != '/');

    private static bool IsCanonicalHex(string value, int minimumLength, int maximumLength, bool evenLength) =>
        value.Length >= minimumLength
        && value.Length <= maximumLength
        && (!evenLength || (value.Length & 1) == 0)
        && value.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static bool TryEncodeStrictName(string value, out byte[] bytes)
    {
        try
        {
            bytes = StrictUtf8.GetBytes(value);
            return bytes.Length is > 0 and <= 255;
        }
        catch (EncoderFallbackException)
        {
            bytes = Array.Empty<byte>();
            return false;
        }
    }

    private static bool IsExactStringAt(ReadOnlySpan<byte> stringTable, uint offset, ReadOnlySpan<byte> expected)
    {
        if (offset >= (uint)stringTable.Length)
        {
            return false;
        }

        var start = checked((int)offset);
        return expected.Length < stringTable.Length - start
            && stringTable.Slice(start, expected.Length).SequenceEqual(expected)
            && stringTable[start + expected.Length] == 0;
    }

    private static bool TryGetDynamicValue(
        IReadOnlyList<DynamicEntry> entries,
        ulong tag,
        out ulong value)
    {
        var matches = entries.Where(entry => entry.Tag == tag).ToArray();
        value = matches.Length == 1 ? matches[0].Value : default;
        return matches.Length == 1;
    }

    private static bool ValidateSelectedReferenceRelocations(
        ElfFile file,
        IReadOnlyList<Aarch64JumpTableReferenceProducer> producers,
        ulong tableAddress,
        ulong tableSize,
        out string failure)
    {
        failure = string.Empty;
        var pageAddress = producers.Single(producer =>
            producer.Kind == Aarch64JumpTableReferenceKind.AdrpPage).InstructionAddress;
        var addAddress = producers.Single(producer =>
            producer.Kind == Aarch64JumpTableReferenceKind.AddLow12).InstructionAddress;
        var pageRows = file.SectionRelocations
            .Where(row => row.Relocation.Offset == pageAddress)
            .ToArray();
        var addRows = file.SectionRelocations
            .Where(row => row.Relocation.Offset == addAddress)
            .ToArray();
        if (pageRows.Length > 1
            || addRows.Length > 1
            || pageRows.Length == 1
                && (pageRows[0].Relocation.Type is not (ElfConstants.RArm64AdrPrelPgHi21 or ElfConstants.RArm64AdrPrelPgHi21Nc)
                    || !IsTableSymbol(pageRows[0].Symbol, pageRows[0].Relocation.Addend, tableAddress, tableSize))
            || addRows.Length == 1
                && (addRows[0].Relocation.Type != ElfConstants.RArm64AddAbsLo12Nc
                    || !IsTableSymbol(addRows[0].Symbol, addRows[0].Relocation.Addend, tableAddress, tableSize)))
        {
            failure = "The selected jump-table base-reference sites have conflicting or malformed section-linked relocation evidence.";
            return false;
        }

        if (pageRows.Length == 1 && addRows.Length == 1)
        {
            var pageSymbol = pageRows[0].Symbol;
            var addSymbol = addRows[0].Symbol;
            if (pageSymbol is null || addSymbol is null || !SameSymbol(pageSymbol, addSymbol))
            {
                failure = "The selected jump-table base-reference sites identify conflicting section-linked symbols.";
                return false;
            }
        }

        return true;
    }

    private static void ResolveOwnerReferences(
        ElfFile file,
        ulong selectedFunctionStart,
        ulong selectedFunctionEnd,
        ulong tableAddress,
        ulong tableSize,
        IReadOnlyList<Aarch64JumpTableReferenceProducer> selectedProducers,
        out IReadOnlyList<Aarch64JumpTableOwnerReference> ownerReferences,
        out bool hasObservedAdditionalOwner,
        out bool ownerReferenceLimitExceeded)
    {
        ownerReferences = Array.Empty<Aarch64JumpTableOwnerReference>();
        hasObservedAdditionalOwner = false;
        ownerReferenceLimitExceeded = false;
        var pageAddress = selectedProducers.Single(producer =>
            producer.Kind == Aarch64JumpTableReferenceKind.AdrpPage).InstructionAddress;
        var addAddress = selectedProducers.Single(producer =>
            producer.Kind == Aarch64JumpTableReferenceKind.AddLow12).InstructionAddress;
        var pageRelocation = file.SectionRelocations
            .Where(relocation => relocation.Relocation.Offset == pageAddress
                && relocation.Relocation.Type is ElfConstants.RArm64AdrPrelPgHi21
                    or ElfConstants.RArm64AdrPrelPgHi21Nc)
            .Select(relocation => (Relocation: relocation, Symbol: relocation.Symbol))
            .Where(candidate => candidate.Symbol is not null
                && IsTableSymbol(candidate.Symbol, candidate.Relocation.Relocation.Addend, tableAddress, tableSize))
            .Take(2)
            .ToArray();
        var addRelocation = file.SectionRelocations
            .Where(relocation => relocation.Relocation.Offset == addAddress
                && relocation.Relocation.Type == ElfConstants.RArm64AddAbsLo12Nc)
            .Select(relocation => (Relocation: relocation, Symbol: relocation.Symbol))
            .Where(candidate => candidate.Symbol is not null
                && IsTableSymbol(candidate.Symbol, candidate.Relocation.Relocation.Addend, tableAddress, tableSize))
            .Take(2)
            .ToArray();
        if (pageRelocation.Length != 1
            || addRelocation.Length != 1
            || !SameSymbol(pageRelocation[0].Symbol!, addRelocation[0].Symbol!))
        {
            return;
        }

        var identity = pageRelocation[0].Symbol!;
        // Allocate at most cap + 1 rows so overflow fails closed without
        // materializing or publishing a truncated owner set.
        var matchingRows = file.SectionRelocations
            .Where(relocation => relocation.Symbol is { } relocationSymbol
                && SameSymbol(identity, relocationSymbol)
                && relocation.Relocation.Type is ElfConstants.RArm64AdrPrelPgHi21
                    or ElfConstants.RArm64AdrPrelPgHi21Nc
                    or ElfConstants.RArm64AddAbsLo12Nc
                && IsTableSymbol(
                    relocation.Symbol,
                    relocation.Relocation.Addend,
                    tableAddress,
                    tableSize))
            .Take(MaximumOwnerReferences + 1)
            .ToArray();
        if (matchingRows.Length > MaximumOwnerReferences)
        {
            ownerReferenceLimitExceeded = true;
            return;
        }

        var facts = new List<Aarch64JumpTableOwnerReference>();
        var ownersByIdentity = new Dictionary<(
            string Name,
            ulong Start,
            ulong Size,
            uint SectionIndex), ElfFunctionSymbol>();
        foreach (var relocation in matchingRows)
        {
            var ownerFunctions = file.FunctionSymbols
                .Where(function => function.TryGetEnd(out var end)
                    && relocation.Relocation.Offset >= function.Value
                    && relocation.Relocation.Offset < end)
                .GroupBy(function => (function.Name, function.Value, function.Size, function.SectionIndex))
                .Select(group => group.First())
                .ToArray();
            if (ownerFunctions.Length != 1
                || relocation.Symbol is not { } symbol
                || !TryGetValidatedOwnerSection(
                    file,
                    relocation.TargetSectionIndex,
                    ownerFunctions[0],
                    relocation.Relocation.Offset,
                    out var ownerSection))
            {
                // One malformed or section-mismatched candidate invalidates the
                // entire ownership proof; a partial owner inventory must never
                // be used to classify a shared table.
                return;
            }

            var owner = ownerFunctions[0];
            ownersByIdentity.TryAdd(
                (owner.Name, owner.Value, owner.Size, owner.SectionIndex),
                owner);
            facts.Add(new Aarch64JumpTableOwnerReference(
                relocation.Relocation.Offset,
                relocation.RelocationSectionIndex,
                relocation.SymbolTableSectionIndex,
                relocation.TargetSectionIndex,
                owner.SectionIndex,
                ownerSection,
                relocation.Relocation.SourceAddress,
                relocation.Relocation.Type,
                relocation.Relocation.Addend,
                symbol.SymbolIndex,
                symbol.Name,
                symbol.Binding,
                symbol.Type,
                symbol.Visibility,
                symbol.SectionIndex,
                symbol.Value,
                symbol.Size,
                owner.Name,
                owner.Value,
                owner.Size,
                owner.Value == selectedFunctionStart
                    && owner.TryGetEnd(out var ownerEnd)
                    && ownerEnd == selectedFunctionEnd));
        }

        ownerReferences = Array.AsReadOnly(facts
            .OrderBy(reference => reference.InstructionAddress)
            .ThenBy(reference => reference.OwnerFunctionStart)
            .ThenBy(reference => reference.RelocationType)
            .ToArray());
        var hasValidatedAdditionalOwner = false;
        foreach (var group in facts
            .Where(reference => !reference.IsSelectedFunction)
            .GroupBy(reference => (
                Name: reference.OwnerFunctionName,
                Start: reference.OwnerFunctionStart,
                Size: reference.OwnerFunctionSize,
                SectionIndex: reference.OwnerFunctionSectionIndex))
            .OrderBy(group => group.Key.Start)
            .ThenBy(group => group.Key.SectionIndex)
            .ThenBy(group => group.Key.Name, StringComparer.Ordinal))
        {
            var groupIsValidated = ownersByIdentity.TryGetValue(group.Key, out var owner)
                && HasValidatedAdditionalTableRead(file, owner, tableAddress, tableSize, group.ToArray());
            hasValidatedAdditionalOwner |= groupIsValidated;
        }

        hasObservedAdditionalOwner = hasValidatedAdditionalOwner;
    }

    private static bool HasValidatedAdditionalTableRead(
        ElfFile file,
        ElfFunctionSymbol owner,
        ulong tableAddress,
        ulong tableSize,
        IReadOnlyList<Aarch64JumpTableOwnerReference> ownerRows)
    {
        if (ownerRows.Count < 2
            || ownerRows.Count % 2 != 0
            || owner.Size < 3 * InstructionSize
            || owner.Value % InstructionSize != 0
            || owner.Size % InstructionSize != 0
            || !owner.TryGetEnd(out var ownerEnd)
            || ownerRows.Any(reference => reference.IsSelectedFunction
                || reference.OwnerFunctionName != owner.Name
                || reference.OwnerFunctionStart != owner.Value
                || reference.OwnerFunctionSize != owner.Size
                || reference.OwnerFunctionSectionIndex != owner.SectionIndex))
        {
            return false;
        }

        var pageRows = ownerRows.Where(reference => reference.RelocationType is
                ElfConstants.RArm64AdrPrelPgHi21 or ElfConstants.RArm64AdrPrelPgHi21Nc)
            .OrderBy(reference => reference.InstructionAddress)
            .ToArray();
        var addRows = ownerRows.Where(reference =>
            reference.RelocationType == ElfConstants.RArm64AddAbsLo12Nc)
            .OrderBy(reference => reference.InstructionAddress)
            .ToArray();
        if (pageRows.Length == 0
            || pageRows.Length != addRows.Length
            || ownerRows.Count != pageRows.Length + addRows.Length
            || pageRows.Select(reference => reference.InstructionAddress).Distinct().Count() != pageRows.Length
            || addRows.Select(reference => reference.InstructionAddress).Distinct().Count() != addRows.Length
            || owner.SectionIndex == 0
            || owner.SectionIndex == ElfConstants.ShnXindex)
        {
            return false;
        }

        var tableSymbol = pageRows[0];
        if (ownerRows.Any(reference =>
                reference.SymbolTableSectionIndex != tableSymbol.SymbolTableSectionIndex
                || reference.SymbolIndex != tableSymbol.SymbolIndex
                || reference.SymbolName != tableSymbol.SymbolName
                || reference.SymbolSectionIndex != tableSymbol.SymbolSectionIndex
                || reference.SymbolValue != tableSymbol.SymbolValue
                || reference.SymbolSize != tableSymbol.SymbolSize
                || reference.TargetSectionIndex != tableSymbol.TargetSectionIndex))
        {
            return false;
        }

        var tableReadSites = new List<(ulong PageAddress, ulong AddAddress, ulong LoadAddress)>(pageRows.Length);
        for (var index = 0; index < pageRows.Length; index++)
        {
            var pageAddress = pageRows[index].InstructionAddress;
            if (!TryAdd(pageAddress, InstructionSize, out var addAddress)
                || addRows[index].InstructionAddress != addAddress
                || !TryAdd(addAddress, InstructionSize, out var loadAddress)
                || pageAddress < owner.Value
                || loadAddress < owner.Value
                || pageAddress >= ownerEnd
                || InstructionSize > ownerEnd - pageAddress
                || loadAddress >= ownerEnd
                || InstructionSize > ownerEnd - loadAddress)
            {
                return false;
            }

            tableReadSites.Add((pageAddress, addAddress, loadAddress));
        }

        var ownerSections = ownerRows
            .Select(reference => (
                SectionIndex: reference.OwnerFunctionSectionIndex,
                Section: reference.OwnerFunctionSection))
            .Distinct()
            .ToArray();
        if (ownerSections.Length != 1
            || ownerSections[0].SectionIndex != owner.SectionIndex
            || ownerSections[0].Section.Type == ElfConstants.ShtNobits
            || (ownerSections[0].Section.Flags & ElfConstants.ShfExecInstr) == 0
            || ownerSections[0].Section.Address > owner.Value
            || owner.Value - ownerSections[0].Section.Address
                > ownerSections[0].Section.Size
            || owner.Size > ownerSections[0].Section.Size
                - (owner.Value - ownerSections[0].Section.Address))
        {
            return false;
        }

        var executableSegments = file.LoadMap.Segments
            .Where(segment => segment.IsExecutable
                && segment.ContainsVirtualAddress(owner.Value, owner.Size))
            .ToArray();
        if (executableSegments.Length != 1)
        {
            return false;
        }

        var overlappingExecutableMappings = 0;
        foreach (var segment in file.LoadMap.Segments)
        {
            if (!segment.IsExecutable || segment.FileSize == 0)
            {
                continue;
            }

            if (!TryAdd(segment.VirtualAddress, segment.FileSize, out var segmentFileBackedEnd))
            {
                return false;
            }

            if (segment.VirtualAddress < ownerEnd && owner.Value < segmentFileBackedEnd)
            {
                overlappingExecutableMappings++;
            }
        }

        if (overlappingExecutableMappings != 1)
        {
            return false;
        }

        var ownerSegment = executableSegments[0];
        var ownerDelta = owner.Value - ownerSegment.VirtualAddress;
        if (!TryAdd(ownerSegment.FileOffset, ownerDelta, out var ownerFileOffset)
            || !ownerSegment.ContainsFileOffset(ownerFileOffset, owner.Size)
            || ownerFileOffset > (ulong)file.Bytes.Length
            || owner.Size > (ulong)file.Bytes.Length - ownerFileOffset
            || ownerFileOffset > int.MaxValue)
        {
            return false;
        }

        if (tableSize == 0
            || tableSize % sizeof(int) != 0
            || tableAddress % sizeof(int) != 0)
        {
            return false;
        }

        var tableMappings = 0;
        foreach (var segment in file.LoadMap.Segments)
        {
            if (!segment.ContainsVirtualAddress(tableAddress, tableSize))
            {
                continue;
            }

            var tableDelta = tableAddress - segment.VirtualAddress;
            if (!TryAdd(segment.FileOffset, tableDelta, out var tableFileOffset)
                || !segment.ContainsFileOffset(tableFileOffset, tableSize)
                || tableFileOffset > (ulong)file.Bytes.Length
                || tableSize > (ulong)file.Bytes.Length - tableFileOffset)
            {
                continue;
            }

            tableMappings++;
        }

        if (tableMappings != 1)
        {
            return false;
        }

        var decoder = new AsmStoneAdapter();
        foreach (var site in tableReadSites)
        {
            if (!TryDecodeOwnerInstruction(site.PageAddress, out var adrp)
                || !TryDecodeOwnerInstruction(site.AddAddress, out var add)
                || !TryDecodeOwnerInstruction(site.LoadAddress, out var load)
                || !string.Equals(adrp!.Mnemonic, "adrp", StringComparison.OrdinalIgnoreCase)
                || !TryGetDirectTarget(adrp, out var pageAddress)
                || pageAddress.Value != (tableAddress & ~0xFFFUL)
                || !TryGetOutputRegister(adrp, out var tableBaseRegister)
                || tableBaseRegister.Width != 64
                || !string.Equals(add!.Mnemonic, "add", StringComparison.OrdinalIgnoreCase)
                || !TryGetImmediateAdd(add, tableBaseRegister, out var tableLow12)
                || tableLow12 != (tableAddress & 0xFFFUL)
                // R_AARCH64_ADD_ABS_LO12_NC supplies the unshifted low 12 bits.
                || (add.Encoding & (1u << 22)) != 0
                || !TryGetOutputRegister(add, out var addOutputRegister)
                || addOutputRegister != tableBaseRegister
                || pageAddress.Value > ulong.MaxValue - tableLow12
                || pageAddress.Value + tableLow12 != tableAddress
                || !TryGetIndexedSignedLoad(
                    load!,
                    out var loadBaseRegister,
                    out _,
                    out _,
                    out _)
                || loadBaseRegister != tableBaseRegister)
            {
                return false;
            }
        }

        return true;

        bool TryDecodeOwnerInstruction(ulong address, out Aarch64Instruction? instruction)
        {
            instruction = null;
            if (address < owner.Value
                || address >= ownerEnd
                || InstructionSize > ownerEnd - address)
            {
                return false;
            }

            var instructionDelta = address - owner.Value;
            if (instructionDelta > owner.Size
                || InstructionSize > owner.Size - instructionDelta
                || !TryAdd(ownerFileOffset, instructionDelta, out var instructionFileOffset)
                || instructionFileOffset > int.MaxValue
                || instructionFileOffset > (ulong)file.Bytes.Length
                || InstructionSize > (ulong)file.Bytes.Length - instructionFileOffset)
            {
                return false;
            }

            var encoding = BinaryPrimitives.ReadUInt32LittleEndian(
                file.Bytes.Span.Slice(checked((int)instructionFileOffset), sizeof(uint)));
            var decoded = decoder.Decode(encoding, address);
            if (!decoded.IsSuccess)
            {
                return false;
            }

            instruction = decoded.Instruction;
            return true;
        }
    }

    private static bool TryGetValidatedOwnerSection(
        ElfFile file,
        uint targetSectionIndex,
        ElfFunctionSymbol owner,
        ulong relocationSite,
        out SectionHeader section)
    {
        section = default;
        if (targetSectionIndex >= (uint)file.SectionHeaders.Count
            || owner.SectionIndex == 0
            || owner.SectionIndex == ElfConstants.ShnXindex
            || owner.SectionIndex != targetSectionIndex
            || relocationSite % InstructionSize != 0)
        {
            return false;
        }

        section = file.SectionHeaders[checked((int)targetSectionIndex)];
        if (section.Type == ElfConstants.ShtNobits
            || (section.Flags & ElfConstants.ShfExecInstr) == 0
            || section.Address > owner.Value
            || !owner.TryGetEnd(out var ownerEnd)
            || owner.Size == 0
            || owner.Value - section.Address > section.Size
            || owner.Size > section.Size - (owner.Value - section.Address)
            || relocationSite < owner.Value
            || relocationSite >= ownerEnd
            || relocationSite < section.Address
            || relocationSite - section.Address > section.Size
            || InstructionSize > section.Size - (relocationSite - section.Address)
            || !TryAdd(section.Offset, section.Size, out var sectionFileEnd)
            || section.Offset > (ulong)file.Bytes.Length
            || section.Size > (ulong)file.Bytes.Length - section.Offset)
        {
            return false;
        }

        var functionFileDelta = owner.Value - section.Address;
        var siteFileDelta = relocationSite - section.Address;
        if (!TryAdd(section.Offset, functionFileDelta, out var functionFileOffset)
            || functionFileOffset > sectionFileEnd
            || owner.Size > sectionFileEnd - functionFileOffset
            || !TryAdd(section.Offset, siteFileDelta, out var siteFileOffset)
            || siteFileOffset > sectionFileEnd
            || InstructionSize > sectionFileEnd - siteFileOffset
            || siteFileOffset > (ulong)file.Bytes.Length
            || InstructionSize > (ulong)file.Bytes.Length - siteFileOffset)
        {
            return false;
        }

        return file.LoadMap.Segments.Any(segment =>
                segment.IsExecutable
                && segment.ContainsVirtualAddress(owner.Value, owner.Size)
                && segment.ContainsFileOffset(functionFileOffset, owner.Size)
                && owner.Value - segment.VirtualAddress == functionFileOffset - segment.FileOffset)
            && file.LoadMap.Segments.Any(segment =>
                segment.IsExecutable
                && segment.ContainsVirtualAddress(relocationSite, InstructionSize)
                && segment.ContainsFileOffset(siteFileOffset, InstructionSize)
                && relocationSite - segment.VirtualAddress == siteFileOffset - segment.FileOffset);
    }

    private static bool TryAdd(ulong left, ulong right, out ulong result)
    {
        if (right > ulong.MaxValue - left)
        {
            result = 0;
            return false;
        }

        result = left + right;
        return true;
    }

    private static bool IsTableSymbol(
        ElfSectionSymbolIdentity? symbol,
        long addend,
        ulong tableAddress,
        ulong tableSize) =>
        symbol is not null
        && symbol.SymbolIndex != 0
        && symbol.SectionIndex != 0
        && TryAddSigned(symbol.Value, addend, out var relocatedAddress)
        && relocatedAddress == tableAddress
        && tableAddress >= symbol.Value
        && tableAddress - symbol.Value <= symbol.Size
        && tableSize <= symbol.Size - (tableAddress - symbol.Value);

    private static bool SameSymbol(ElfSectionSymbolIdentity left, ElfSectionSymbolIdentity right) =>
        left.SymbolIndex == right.SymbolIndex
        && left.SymbolTableSectionIndex == right.SymbolTableSectionIndex
        && left.Name == right.Name
        && left.SectionIndex == right.SectionIndex
        && left.Value == right.Value
        && left.Size == right.Size;

    private static bool HasInterveningIndexWrite(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int firstInstructionIndex,
        int indexedLoadIndex,
        Aarch64RegisterView indexRegister)
    {
        // Wn and Xn are two views of the same architectural GPR. The interval
        // ends before the indexed LDRSW because that instruction reads its index
        // before writing its destination, even when both registers alias.
        for (var instructionIndex = firstInstructionIndex;
             instructionIndex < indexedLoadIndex;
             instructionIndex++)
        {
            var instruction = instructions[instructionIndex].Decode.Instruction;
            if (instruction is null || WritesArchitecturalRegister(instruction, indexRegister))
            {
                return true;
            }
        }

        return false;
    }

    private static bool WritesArchitecturalRegister(
        Aarch64Instruction instruction,
        Aarch64RegisterView register)
    {
        foreach (var operand in instruction.Operands)
        {
            if (operand.Direction is not (Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput))
            {
                continue;
            }

            if (operand.Kind == Aarch64OperandKind.Register
                && operand.Register is { } writtenRegister
                && IsSameArchitecturalGpr(writtenRegister, register))
            {
                return true;
            }

            if (operand.Kind is Aarch64OperandKind.RegisterPair or Aarch64OperandKind.RegisterList
                && operand.Registers.Any(writtenRegister => IsSameArchitecturalGpr(writtenRegister, register)))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsSameArchitecturalGpr(
        Aarch64RegisterView left,
        Aarch64RegisterView right) =>
        left.Class == Aarch64RegisterClass.General
        && right.Class == Aarch64RegisterClass.General
        && left.Role == Aarch64RegisterRole.None
        && right.Role == Aarch64RegisterRole.None
        && left.Index == right.Index;

    private static bool TryGetBoundedJumpTableDispatch(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int indexedLoadIndex,
        int indirectBranchIndex,
        Aarch64RegisterView indexRegister,
        ulong functionStart,
        ulong functionEnd,
        JumpTableCallProofContext callProofContext,
        out int lowerBound,
        out int upperBound,
        out ulong defaultTarget,
        out string proof,
        out int compareIndex)
    {
        lowerBound = 0;
        upperBound = 0;
        defaultTarget = default;
        proof = string.Empty;
        compareIndex = -1;
        if (indexedLoadIndex <= 1
            || indexedLoadIndex >= indirectBranchIndex
            || indirectBranchIndex >= instructions.Count)
        {
            return false;
        }

        var instructionIndices = instructions
            .Select((instruction, index) => (instruction.Address, Index: index))
            .ToDictionary(pair => pair.Address, pair => pair.Index);
        var firstCandidate = Math.Max(0, indexedLoadIndex - 64);
        var matches = new List<(int CompareIndex, int UpperBound, ulong DefaultTarget, string Proof)>();
        for (var candidateIndex = indexedLoadIndex - 2; candidateIndex >= firstCandidate; candidateIndex--)
        {
            var compare = instructions[candidateIndex].Decode.Instruction;
            var conditional = instructions[candidateIndex + 1].Decode.Instruction;
            if (compare is null
                || conditional is null
                || !string.Equals(compare.Mnemonic, "cmp", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(compare.Mnemonic, "subs", StringComparison.OrdinalIgnoreCase)
                || !compare.Properties.HasFlag(Aarch64InstructionProperties.WritesNzcv)
                || conditional.ControlFlow != Aarch64ControlFlowKind.ConditionalBranch
                || conditional.DirectTarget is not { } conditionalTarget
                || !TryGetUnsignedCompareUpperBound(compare, indexRegister, out var candidateUpperBound)
                || !TryGetConditionCode(conditional, out var conditionCode)
                || conditionCode is not (8 or 9))
            {
                continue;
            }

            ulong candidateDefaultTarget;
            string candidateProof;
            if (conditionCode == 8)
            {
                // B.HI takes the out-of-range edge; the successful edge must be
                // the straight-line fallthrough into the indexed load.
                if (!IsStraightLineRange(instructions, candidateIndex + 2, indexedLoadIndex)
                    || !CanReachOnlyAfterRechecking(
                        instructions,
                        instructionIndices,
                        conditionalTarget,
                        instructions[indexedLoadIndex].Address,
                        instructions[candidateIndex].Address,
                        conditional.Address,
                        functionStart,
                        functionEnd,
                        callProofContext)
                    || HasUnexpectedJumpTableEntryThroughSafeExits(
                        instructions,
                        candidateIndex + 1,
                        indexedLoadIndex,
                        -1,
                        candidateIndex,
                        functionStart,
                        functionEnd,
                        instructionIndices,
                        callProofContext))
                {
                    proof = "The out-of-range B.HI edge can reach the indexed load without passing through the unsigned guard again.";
                    continue;
                }

                candidateDefaultTarget = conditionalTarget;
                candidateProof = $"unsigned index x{indexRegister.Index} in [0,{candidateUpperBound}] from CMP/B.HI; out-of-range edge rechecks or exits before the table load";
            }
            else
            {
                // B.LS may enter at the load itself or at its straight-line
                // table-base producer. The out-of-range fallthrough must leave
                // that entire interval before reaching the indexed load.
                if (!instructionIndices.TryGetValue(conditionalTarget, out var inRangeStartIndex)
                    || inRangeStartIndex < candidateIndex + 2
                    || inRangeStartIndex > indexedLoadIndex
                    || !IsStraightLineRange(instructions, inRangeStartIndex, indexedLoadIndex))
                {
                    continue;
                }

                if (!TryFindOutOfRangeContinuation(
                        instructions,
                        candidateIndex + 2,
                        indexedLoadIndex,
                        functionStart,
                        functionEnd,
                        out candidateDefaultTarget,
                        callProofContext))
                {
                    proof = "The out-of-range B.LS fallthrough reaches the indexed load before an explicit branch, return, or revalidated unsigned guard.";
                    continue;
                }

                if (!CanReachOnlyAfterRechecking(
                        instructions,
                        instructionIndices,
                        candidateDefaultTarget,
                        instructions[indexedLoadIndex].Address,
                        instructions[candidateIndex].Address,
                        conditional.Address,
                        functionStart,
                        functionEnd,
                        callProofContext))
                {
                    proof = "The out-of-range B.LS continuation can reenter the conditional guard without re-executing its comparison.";
                    continue;
                }

                if (HasUnexpectedJumpTableEntryThroughSafeExits(
                        instructions,
                        candidateIndex + 1,
                        indexedLoadIndex,
                    candidateIndex + 1,
                    candidateIndex,
                    functionStart,
                    functionEnd,
                    instructionIndices,
                    callProofContext))
                {
                    proof = "A direct transfer enters the B.LS guarded interval without a fresh bounds guard.";
                    continue;
                }

                candidateProof = $"unsigned index x{indexRegister.Index} in [0,{candidateUpperBound}] from CMP/B.LS; out-of-range fallthrough exits before the table load";
            }

            if (candidateDefaultTarget < functionStart
                || candidateDefaultTarget >= functionEnd
                || candidateDefaultTarget % InstructionSize != 0
                || !instructionIndices.ContainsKey(candidateDefaultTarget))
            {
                continue;
            }

            // The checked index is used unchanged on the in-range edge. Calls
            // or branch-shaped paths in this interval are rejected by the edge
            // checks above; this register check additionally covers Wn/Xn aliasing.
            if (HasInterveningIndexWrite(instructions, candidateIndex, indexedLoadIndex, indexRegister))
            {
                continue;
            }

            matches.Add((candidateIndex, candidateUpperBound, candidateDefaultTarget, candidateProof));
        }

        if (matches.Count != 1)
        {
            if (matches.Count > 1)
            {
                proof = "More than one bounded unsigned CMP guard can reach the selected jump-table load.";
            }

            return false;
        }

        var match = matches[0];
        lowerBound = 0;
        upperBound = match.UpperBound;
        defaultTarget = match.DefaultTarget;
        proof = match.Proof;
        compareIndex = match.CompareIndex;
        return true;
    }

    private static bool TryGetUnsignedCompareUpperBound(
        Aarch64Instruction compare,
        Aarch64RegisterView indexRegister,
        out int upperBound)
    {
        upperBound = default;
        var compareZeroDestinations = compare.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput
                && operand.Register is { Class: Aarch64RegisterClass.General, Role: Aarch64RegisterRole.Zero })
            .Select(operand => operand.Register!.Value)
            .ToArray();
        var compareWritesIndex = compare.Operands.Any(operand =>
            operand.Kind == Aarch64OperandKind.Register
            && operand.Direction is Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput
            && operand.Register is { } register
            && IsSameArchitecturalGpr(register, indexRegister));
        var compareRegisters = compare.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Input or Aarch64OperandDirection.InputOutput
                && operand.Register is { } register
                && register.Class == Aarch64RegisterClass.General
                && register.Role == Aarch64RegisterRole.None)
            .Select(operand => operand.Register!.Value)
            .ToArray();
        var compareImmediate = compare.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Immediate)
            .Select(operand => operand.Immediate)
            .ToArray();
        if (compareZeroDestinations.Length != 1
            || compareZeroDestinations[0].Width != indexRegister.Width
            || compareWritesIndex
            || compareRegisters.Length != 1
            || compareRegisters[0].Index != indexRegister.Index
            || compareRegisters[0].Width != indexRegister.Width
            || compareImmediate.Length != 1
            || compareImmediate[0] is not >= 0 or > 65535)
        {
            return false;
        }

        upperBound = checked((int)compareImmediate[0]!.Value);
        return true;
    }

    private static bool TryGetConditionCode(Aarch64Instruction conditional, out int conditionCode)
    {
        var conditions = conditional.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Immediate)
            .Select(operand => operand.Immediate)
            .ToArray();
        if (conditions.Length != 1 || conditions[0] is not { } condition)
        {
            conditionCode = default;
            return false;
        }

        conditionCode = checked((int)condition);
        return true;
    }

    private static bool IsStraightLineRange(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int startIndex,
        int endIndex)
    {
        for (var index = startIndex; index < endIndex; index++)
        {
            var instruction = instructions[index].Decode.Instruction;
            if (instruction is null
                || instruction.ControlFlow != Aarch64ControlFlowKind.None)
            {
                return false;
            }
        }

        return true;
    }

    internal static bool TryFindOutOfRangeContinuation(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int startIndex,
        int loadIndex,
        ulong functionStart,
        ulong functionEnd,
        out ulong defaultTarget)
        => TryFindOutOfRangeContinuation(
            instructions,
            startIndex,
            loadIndex,
            functionStart,
            functionEnd,
            out defaultTarget,
            callProofContext: null);

    private static bool TryFindOutOfRangeContinuation(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int startIndex,
        int loadIndex,
        ulong functionStart,
        ulong functionEnd,
        out ulong defaultTarget,
        JumpTableCallProofContext? callProofContext)
    {
        defaultTarget = default;
        var maximumInstructions = Math.Min(loadIndex, startIndex + MaximumSafeDefaultInstructions);
        for (var index = startIndex; index < maximumInstructions; index++)
        {
            var instruction = instructions[index].Decode.Instruction;
            if (instruction is null || instructions[index].Address == instructions[loadIndex].Address)
            {
                return false;
            }

            if (instruction.ControlFlow == Aarch64ControlFlowKind.None)
            {
                continue;
            }

            if (instruction.ControlFlow == Aarch64ControlFlowKind.DirectCall)
            {
                if (callProofContext?.IsProvenNonReturning(instructions[index]) == true)
                {
                    defaultTarget = instructions[index].Address;
                    return true;
                }

                if (instruction.DirectTarget is not { } callTarget
                    || Aarch64FunctionAnalysis.IsLocalTarget(callTarget, functionStart, functionEnd)
                    || index + 1 >= loadIndex
                    || index + 1 >= instructions.Count
                    || instructions[index + 1].Address != instructions[index].Address + InstructionSize
                    || instructions[index + 1].Address >= functionEnd)
                {
                    // A local call target is explored only when the call has
                    // its own exact no-return proof; otherwise this bounded
                    // prefix cannot skip the callee body.
                    return false;
                }

                // A returning external call has only its decoded in-function
                // return continuation in this proof. Its target is outside the
                // bounded selected-function instruction map.
                continue;
            }

            if (instruction.ControlFlow == Aarch64ControlFlowKind.DirectBranch
                && instruction.DirectTarget is { } target
                && target >= functionStart
                && target < functionEnd)
            {
                defaultTarget = target;
                return true;
            }

            if (instruction.ControlFlow == Aarch64ControlFlowKind.Return)
            {
                defaultTarget = instruction.Address;
                return true;
            }

            return false;
        }

        return false;
    }

    internal static bool HasUnexpectedJumpTableEntry(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int guardBranchIndex,
        int indexedLoadIndex,
        int allowedGuardBranchIndex)
        => HasUnexpectedJumpTableEntryThroughSafeExits(
            instructions,
            guardBranchIndex,
            indexedLoadIndex,
            allowedGuardBranchIndex,
            guardBranchIndex - 1,
            instructions.Count == 0 ? 0 : instructions[0].Address,
            instructions.Count == 0 || instructions[^1].Address > ulong.MaxValue - InstructionSize
                ? 0
                : instructions[^1].Address + InstructionSize,
            instructions.Select((instruction, index) => (instruction.Address, index))
                .ToDictionary(pair => pair.Address, pair => pair.index),
            new JumpTableCallProofContext(evidenceProvider: null));

    private static bool HasUnexpectedJumpTableEntryThroughSafeExits(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int guardBranchIndex,
        int indexedLoadIndex,
        int allowedGuardBranchIndex,
        int compareIndex,
        ulong functionStart,
        ulong functionEnd,
        Dictionary<ulong, int> instructionIndices,
        JumpTableCallProofContext callProofContext)
    {
        if (instructions.Count == 0
            || guardBranchIndex < 0
            || guardBranchIndex >= instructions.Count
            || indexedLoadIndex < guardBranchIndex
            || indexedLoadIndex >= instructions.Count
            || compareIndex < 0
            || compareIndex >= instructions.Count
            || functionEnd <= functionStart)
        {
            return true;
        }

        var startAddress = instructions[guardBranchIndex].Address;
        var endAddress = instructions[indexedLoadIndex].Address;
        for (var index = 0; index < instructions.Count; index++)
        {
            var instruction = instructions[index].Decode.Instruction;
            if (instruction?.DirectTarget is not { } target
                || instruction.ControlFlow is not (Aarch64ControlFlowKind.DirectBranch
                    or Aarch64ControlFlowKind.ConditionalBranch or Aarch64ControlFlowKind.DirectCall))
            {
                continue;
            }

            // Re-entering the conditional itself does not re-run the CMP. The
            // intervening path may have replaced NZCV, including in a call.
            if (target == startAddress)
            {
                return true;
            }

            if (target <= startAddress || target > endAddress)
            {
                continue;
            }

            if (index == allowedGuardBranchIndex && target > startAddress)
            {
                continue;
            }

            // A call into an interior address has both the callee route and
            // its return continuation. This edge-only walk cannot discharge
            // that paired route, so retain the fail-closed rejection.
            if (instruction.ControlFlow == Aarch64ControlFlowKind.DirectCall)
            {
                return true;
            }

            if (CanReachOnlyAfterRechecking(
                    instructions,
                    instructionIndices,
                    target,
                    endAddress,
                    instructions[compareIndex].Address,
                    startAddress,
                    functionStart,
                    functionEnd,
                    callProofContext))
            {
                continue;
            }

            return true;
        }

        return false;
    }

    /// <summary>
    /// Checks only whether bounded routes avoid the indexed load and re-enter
    /// through the exact compare. It does not prove link-register preservation
    /// or accept the table by itself; the full resolver must also validate
    /// every dispatch route and its entry-X30 state.
    /// </summary>
    internal static bool CanReachOnlyAfterRechecking(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        Dictionary<ulong, int> instructionIndices,
        ulong startAddress,
        ulong indexedLoadAddress,
        ulong compareAddress,
        ulong conditionalAddress,
        ulong functionStart,
        ulong functionEnd)
        => CanReachOnlyAfterRechecking(
            instructions,
            instructionIndices,
            startAddress,
            indexedLoadAddress,
            compareAddress,
            conditionalAddress,
            functionStart,
            functionEnd,
            callProofContext: null);

    private static bool CanReachOnlyAfterRechecking(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        Dictionary<ulong, int> instructionIndices,
        ulong startAddress,
        ulong indexedLoadAddress,
        ulong compareAddress,
        ulong conditionalAddress,
        ulong functionStart,
        ulong functionEnd,
        JumpTableCallProofContext? callProofContext)
    {
        var pending = new Queue<ulong>();
        var visited = new HashSet<ulong>();
        pending.Enqueue(startAddress);
        while (pending.Count > 0)
        {
            var address = pending.Dequeue();
            if (address == indexedLoadAddress)
            {
                return false;
            }

            if (address == compareAddress)
            {
                // The compare is immediately before the selected conditional,
                // so reaching it executes a fresh NZCV definition. Calls and
                // other flag writers on the path before this point are harmless
                // only because this exact compare runs again.
                continue;
            }

            if (address == conditionalAddress)
            {
                // The branch consumes NZCV. Re-entering here bypasses the
                // compare and cannot be treated as a revalidated guard.
                return false;
            }

            if (!visited.Add(address))
            {
                continue;
            }

            if (!instructionIndices.TryGetValue(address, out var index)
                || instructions[index].Decode.Instruction is not { } instruction)
            {
                return false;
            }

            var next = address <= ulong.MaxValue - InstructionSize
                ? address + InstructionSize
                : ulong.MaxValue;
            switch (instruction.ControlFlow)
            {
                case Aarch64ControlFlowKind.DirectCall:
                    if (instruction.DirectTarget is not { } callTarget)
                    {
                        return false;
                    }

                    var isLocalCall = Aarch64FunctionAnalysis.IsLocalTarget(
                        callTarget,
                        functionStart,
                        functionEnd);
                    var isProvenNonReturning = callProofContext?.IsProvenNonReturning(
                        instructions[index]) == true;
                    if (isLocalCall)
                    {
                        if (!instructionIndices.ContainsKey(callTarget))
                        {
                            return false;
                        }

                        // Keep the local callee target as an independent
                        // route. Only an exact no-return proof removes its
                        // call-return continuation.
                        pending.Enqueue(callTarget);
                    }

                    if (!isProvenNonReturning)
                    {
                        if (next >= functionEnd || !instructionIndices.ContainsKey(next))
                        {
                            return false;
                        }

                        // External calls contribute only their decoded
                        // in-function return continuation.
                        pending.Enqueue(next);
                    }

                    break;
                case Aarch64ControlFlowKind.None:
                    if (next >= functionEnd)
                    {
                        return false;
                    }

                    pending.Enqueue(next);
                    break;
                case Aarch64ControlFlowKind.ConditionalBranch:
                    if (instruction.DirectTarget is not { } branchTarget)
                    {
                        return false;
                    }

                    pending.Enqueue(branchTarget);
                    goto case Aarch64ControlFlowKind.None;
                case Aarch64ControlFlowKind.DirectBranch:
                    if (instruction.DirectTarget is { } directTarget
                        && directTarget >= functionStart
                        && directTarget < functionEnd)
                    {
                        pending.Enqueue(directTarget);
                    }
                    break;
                case Aarch64ControlFlowKind.Return:
                    break;
                case Aarch64ControlFlowKind.IndirectBranch:
                    return false;
                default:
                    return false;
            }
        }

        return true;
    }

    private static bool TryGetBoundedUnsignedSwitch(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int dispatchStart,
        Aarch64RegisterView indexRegister,
        ulong functionStart,
        ulong functionEnd,
        out int lowerBound,
        out int upperBound,
        out ulong defaultTarget,
        out string proof)
    {
        lowerBound = 0;
        upperBound = 0;
        defaultTarget = default;
        proof = string.Empty;
        if (dispatchStart < 2)
        {
            return false;
        }

        var compare = instructions[dispatchStart - 2].Decode.Instruction;
        var conditional = instructions[dispatchStart - 1].Decode.Instruction;
        if (compare is null
            || conditional is null
            || !string.Equals(compare.Mnemonic, "cmp", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(compare.Mnemonic, "subs", StringComparison.OrdinalIgnoreCase)
            || !compare.Properties.HasFlag(Aarch64InstructionProperties.WritesNzcv)
            || !conditional.Mnemonic.StartsWith("b.", StringComparison.OrdinalIgnoreCase)
                && !conditional.Mnemonic.Equals("b.$cond", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var compareZeroDestinations = compare.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput
                && operand.Register is { Class: Aarch64RegisterClass.General, Role: Aarch64RegisterRole.Zero })
            .Select(operand => operand.Register!.Value)
            .ToArray();
        var compareWritesIndex = compare.Operands.Any(operand =>
            operand.Kind == Aarch64OperandKind.Register
            && operand.Direction is Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput
            && operand.Register is { } register
            && IsSameArchitecturalGpr(register, indexRegister));
        var condition = conditional.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Immediate)
            .Select(operand => operand.Immediate)
            .FirstOrDefault();
        var compareRegisters = compare.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Input or Aarch64OperandDirection.InputOutput
                && operand.Register is { } register
                && register.Class == Aarch64RegisterClass.General
                && register.Role == Aarch64RegisterRole.None)
            .Select(operand => operand.Register!.Value)
            .ToArray();
        var compareImmediate = compare.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Immediate)
            .Select(operand => operand.Immediate)
            .FirstOrDefault();
        if (condition is not 8
            || compareZeroDestinations.Length != 1
            || compareZeroDestinations[0].Width != indexRegister.Width
            || compareWritesIndex
            || compareRegisters.Length != 1
            || compareRegisters[0].Index != indexRegister.Index
            || compareRegisters[0].Width != indexRegister.Width
            || compareImmediate is not { } compareImmediateValue
            || compareImmediateValue < 0
            || compareImmediateValue > 65535
            || conditional.DirectTarget is not { } target)
        {
            return false;
        }

        lowerBound = 0;
        upperBound = checked((int)compareImmediateValue);
        defaultTarget = target;
        if (defaultTarget < functionStart
            || defaultTarget >= functionEnd
            || defaultTarget % InstructionSize != 0)
        {
            return false;
        }

        proof = $"unsigned index x{indexRegister.Index} in [0,{upperBound}] from CMP/B.HI";
        return true;
    }

    private static bool TryGetIndexedLoad(
        Aarch64Instruction instruction,
        out Aarch64RegisterView baseRegister,
        out Aarch64RegisterView indexRegister)
    {
        baseRegister = default;
        indexRegister = default;
        var memory = instruction.Operands
            .Select(operand => operand.Memory)
            .FirstOrDefault(memory => memory is not null && memory.Index is not null);
        if (memory?.Index is not { } index
            || memory.AccessSize != sizeof(uint)
            || !string.Equals(memory.AddressingMode, "RegisterOffset", StringComparison.Ordinal)
            || !string.Equals(memory.IndexModifierKind, "Uxtw", StringComparison.Ordinal)
            || memory.IndexModifierAmount != 2
            || memory.Offset != 0
            || memory.WritesBack)
        {
            return false;
        }

        baseRegister = memory.Base;
        indexRegister = index;
        return true;
    }

    private static bool TryGetRelativeTargetAdd(
        Aarch64Instruction instruction,
        out Aarch64RegisterView targetBaseRegister,
        out Aarch64RegisterView displacementRegister,
        out int entryWidth,
        out int scale)
    {
        targetBaseRegister = default;
        displacementRegister = default;
        entryWidth = 0;
        scale = 0;
        if (TryGetRegisterAdd(instruction, out targetBaseRegister, out displacementRegister))
        {
            entryWidth = sizeof(int);
            scale = 1;
            return targetBaseRegister.Width == 64 && displacementRegister.Width == 64;
        }

        if (!string.Equals(instruction.Mnemonic, "add", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var inputs = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Input or Aarch64OperandDirection.InputOutput
                && operand.Register is { Class: Aarch64RegisterClass.General, Role: Aarch64RegisterRole.None })
            .ToArray();
        var outputs = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput
                && operand.Register is { Class: Aarch64RegisterClass.General, Role: Aarch64RegisterRole.None })
            .ToArray();
        if (inputs.Length != 2
            || outputs.Length != 1
            || outputs[0].Register is not { Width: 64 } output
            || inputs[0].Register is not { Width: 64 } targetBase
            || inputs[1].Register is not { Width: 32 } displacement
            || !HasIdentityRegisterModifier(inputs[0])
            || inputs[1].RegisterModifierKind != "Sxth"
            || inputs[1].RegisterModifierAmount != 2
            || instruction.Operands.Any(operand => operand.RegisterModifierKind is not null
                && !ReferenceEquals(operand, inputs[1])
                && !HasIdentityRegisterModifier(operand)))
        {
            return false;
        }

        targetBaseRegister = targetBase;
        displacementRegister = displacement;
        entryWidth = sizeof(short);
        scale = 4;
        return true;
    }

    private static bool TryGetIndexedJumpTableLoad(
        Aarch64Instruction instruction,
        int expectedEntryWidth,
        out Aarch64RegisterView baseRegister,
        out Aarch64RegisterView indexRegister)
    {
        baseRegister = default;
        indexRegister = default;
        var memory = instruction.Operands
            .Select(operand => operand.Memory)
            .FirstOrDefault(candidate => candidate is not null && candidate.Index is not null);
        var expectedShift = expectedEntryWidth switch
        {
            sizeof(short) => 1,
            sizeof(int) => 2,
            _ => -1,
        };
        if (memory?.Index is not { } index
            || memory.AccessSize != expectedEntryWidth
            || memory.AccessSize is not (sizeof(short) or sizeof(int))
            || !string.Equals(memory.AddressingMode, "RegisterOffset", StringComparison.Ordinal)
            || !string.Equals(memory.IndexModifierKind, "Uxtw", StringComparison.Ordinal)
            || memory.IndexModifierAmount != expectedShift
            || memory.Offset != 0
            || memory.WritesBack
            || memory.Base.Width != 64
            || index.Width != 32)
        {
            return false;
        }

        baseRegister = memory.Base;
        indexRegister = index;
        return true;
    }

    private static bool TryResolveJumpTableAddress(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int loadIndex,
        Aarch64RegisterView tableBaseRegister,
        int compareIndex,
        out ulong tableAddress,
        out IReadOnlyList<Aarch64JumpTableReferenceProducer> referenceProducers,
        out IReadOnlyList<int> producerIndices,
        out string failure)
    {
        tableAddress = default;
        referenceProducers = Array.Empty<Aarch64JumpTableReferenceProducer>();
        producerIndices = Array.Empty<int>();
        failure = "The indexed-load base is not derived from one exact selected ADRP/ADD table reference.";
        if (!TryFindPreviousRegisterWrite(instructions, loadIndex, tableBaseRegister, out var lastWriteIndex))
        {
            return false;
        }

        if (TryResolveAdrpAddAddress(
                instructions,
                lastWriteIndex,
                tableBaseRegister,
                out tableAddress,
                out var adrpIndex,
                out var addIndex))
        {
            referenceProducers = CreateTableReferenceProducers(instructions, adrpIndex, addIndex);
            producerIndices = new[] { adrpIndex, addIndex };
            failure = string.Empty;
            return true;
        }

        var baseLoad = instructions[lastWriteIndex].Decode.Instruction;
        if (baseLoad is null
            || !string.Equals(baseLoad.Mnemonic, "ldr", StringComparison.OrdinalIgnoreCase)
            || !TryGetOutputRegister(baseLoad, out var loadedBaseRegister)
            || loadedBaseRegister != tableBaseRegister
            || !TryGetStackSlot(baseLoad, out var loadStackOffset))
        {
            return TryResolvePriorAdrpAddTableBase(
                instructions,
                loadIndex,
                compareIndex,
                tableBaseRegister,
                out tableAddress,
                out referenceProducers,
                out producerIndices,
                out failure);
        }

        var storeIndex = -1;
        var storedValueRegister = default(Aarch64RegisterView);
        for (var index = lastWriteIndex - 1; index >= 0; index--)
        {
            var instruction = instructions[index].Decode.Instruction;
            if (instruction is null)
            {
                return false;
            }

            if (!TryGetStackSlot(instruction, out var slotOffset) || slotOffset != loadStackOffset)
            {
                continue;
            }

            if (!string.Equals(instruction.Mnemonic, "str", StringComparison.OrdinalIgnoreCase)
                || !TryGetInputRegister(instruction, out storedValueRegister)
                || storedValueRegister.Width != 64)
            {
                return false;
            }

            storeIndex = index;
            break;
        }

        if (storeIndex < 0
            || !TryFindPreviousRegisterWrite(
                instructions,
                storeIndex,
                storedValueRegister,
                out var storedBaseAddIndex)
            || !TryResolveAdrpAddAddress(
                instructions,
                storedBaseAddIndex,
                storedValueRegister,
                out tableAddress,
                out adrpIndex,
                out addIndex))
        {
            return TryResolvePriorAdrpAddTableBase(
                instructions,
                loadIndex,
                compareIndex,
                tableBaseRegister,
                out tableAddress,
                out referenceProducers,
                out producerIndices,
                out failure);
        }

        for (var index = storeIndex + 1; index < lastWriteIndex; index++)
        {
            var instruction = instructions[index].Decode.Instruction;
            if (instruction is null
                || TryGetStackSlot(instruction, out var slotOffset) && slotOffset == loadStackOffset
                || WritesRegister(instruction, new Aarch64RegisterView(
                    Aarch64RegisterClass.General,
                    31,
                    64,
                    Aarch64RegisterRole.StackPointer)))
            {
                return TryResolvePriorAdrpAddTableBase(
                    instructions,
                    loadIndex,
                    compareIndex,
                    tableBaseRegister,
                    out tableAddress,
                    out referenceProducers,
                    out producerIndices,
                    out failure);
            }
        }

        referenceProducers = CreateTableReferenceProducers(instructions, adrpIndex, addIndex);
        producerIndices = new[] { adrpIndex, addIndex, storeIndex, lastWriteIndex };
        failure = string.Empty;
        return true;
    }

    private static bool TryResolvePriorAdrpAddTableBase(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int loadIndex,
        int compareIndex,
        Aarch64RegisterView tableBaseRegister,
        out ulong tableAddress,
        out IReadOnlyList<Aarch64JumpTableReferenceProducer> referenceProducers,
        out IReadOnlyList<int> producerIndices,
        out string failure)
    {
        tableAddress = default;
        referenceProducers = Array.Empty<Aarch64JumpTableReferenceProducer>();
        producerIndices = Array.Empty<int>();
        failure = "The indexed-load base is not preserved from one exact selected ADRP/ADD producer on the guarded path.";
        var conditional = instructions[compareIndex + 1].Decode.Instruction;
        if (conditional is null || !TryGetConditionCode(conditional, out var conditionCode))
        {
            return false;
        }

        var latestCandidateAdd = conditionCode == 9 ? compareIndex : loadIndex;
        for (var addIndex = latestCandidateAdd - 1; addIndex >= 0; addIndex--)
        {
            var add = instructions[addIndex].Decode.Instruction;
            if (add is null
                || !TryGetOutputRegister(add, out var outputRegister)
                || outputRegister != tableBaseRegister
                || !TryGetImmediateAdd(add, tableBaseRegister, out _)
                || !TryResolveAdrpAddAddress(
                    instructions,
                    addIndex,
                    tableBaseRegister,
                    out var candidateAddress,
                    out var adrpIndex,
                    out _))
            {
                continue;
            }

            var producerAfterGuard = addIndex > compareIndex + 1;
            if (conditionCode == 9 && addIndex >= compareIndex)
            {
                // B.LS reaches the indexed load directly, so a producer in its
                // out-of-range fallthrough is not available on the in-range edge.
                continue;
            }

            var registerChangedBeforeCheck = !producerAfterGuard
                && HasRegisterWriteInRange(
                    instructions,
                    addIndex + 1,
                    compareIndex + 1,
                    tableBaseRegister);
            var registerChangedOnSuccess = producerAfterGuard
                ? HasRegisterWriteInRange(instructions, addIndex + 1, loadIndex, tableBaseRegister)
                : conditionCode == 8
                    && HasRegisterWriteInRange(
                        instructions,
                        compareIndex + 2,
                        loadIndex,
                        tableBaseRegister);
            if (registerChangedBeforeCheck || registerChangedOnSuccess)
            {
                continue;
            }

            tableAddress = candidateAddress;
            referenceProducers = CreateTableReferenceProducers(instructions, adrpIndex, addIndex);
            producerIndices = new[] { adrpIndex, addIndex };
            failure = string.Empty;
            return true;
        }

        return false;
    }

    private static bool TryProveTableBaseProducerDominatesLoad(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        ulong functionStart,
        int indexedLoadIndex,
        int dispatchBranchIndex,
        IReadOnlyList<VirtualAddress> tableTargets,
        ulong defaultTarget,
        Aarch64RegisterView tableBaseRegister,
        IReadOnlyList<int> producerIndices,
        int checkedIndexCompareIndex,
        Aarch64RegisterView checkedIndexRegister,
        JumpTableCallProofContext callProofContext,
        out string failure)
    {
        failure = "The indexed jump-table load does not have a proven ADRP/ADD producer on every function CFG path.";
        if (instructions.Count is 0 or > MaximumJumpTableControlFlowProofInstructions
            || instructions[0].Address != functionStart
            || indexedLoadIndex <= 0
            || indexedLoadIndex >= instructions.Count
            || dispatchBranchIndex <= indexedLoadIndex
            || dispatchBranchIndex >= instructions.Count
            || producerIndices.Count < 2)
        {
            failure = $"The selected function exceeds the bounded jump-table CFG proof shape or its {MaximumJumpTableControlFlowProofInstructions}-instruction budget.";
            return false;
        }

        var chain = producerIndices.Concat(new[] { indexedLoadIndex }).ToArray();
        if (chain.Any(index => index < 0 || index >= instructions.Count)
            || chain.Zip(chain.Skip(1), (left, right) => left < right).Any(isOrdered => !isOrdered))
        {
            failure = "The selected ADRP/ADD table-base producer chain is not ordered before the indexed load.";
            return false;
        }

        if (!TryBuildJumpTableControlFlowGraph(
                instructions,
                functionStart,
                dispatchBranchIndex,
                tableTargets,
                defaultTarget,
                out var graph))
        {
            failure = "The selected function CFG contains an unmapped edge that prevents proving the table-base producer.";
            return false;
        }

        // A resolved target calculation may overwrite the table-base register.
        // Treat each dispatch destination as starting with an invalid base and
        // require the complete producer chain to run again before any later
        // indexed load. This inductive check covers every subsequent cycle.
        var dispatchTargetIndices = tableTargets
            .Select(target => graph.InstructionIndicesByAddress[target.Value])
            .Append(graph.InstructionIndicesByAddress[defaultTarget])
            .Distinct()
            .ToArray();

        if (!TryGetExternalLinkRegisterStateAtFunctionInstructions(
                graph,
                instructions,
                functionStart,
                callProofContext,
                out var externalLinkRegisterAtInstruction))
        {
            failure = "X30 provenance cannot be derived from the function-entry control-flow routes.";
            return false;
        }

        if (!EveryDispatchRoutePassesFreshBoundsGuard(
                graph,
                dispatchTargetIndices,
                externalLinkRegisterAtInstruction,
                instructions,
                checkedIndexCompareIndex,
                indexedLoadIndex,
                checkedIndexRegister,
                callProofContext,
                out var routeFailure))
        {
            failure = routeFailure;
            return false;
        }

        for (var chainIndex = 0; chainIndex < chain.Length - 1; chainIndex++)
        {
            var producerIndex = chain[chainIndex];
            var dependentIndex = chain[chainIndex + 1];
            if (dependentIndex == indexedLoadIndex
                && (instructions[producerIndex].Decode.Instruction is not { } finalProducer
                    || !TryGetOutputRegister(finalProducer, out var producedTableBase)
                    || !IsSameArchitecturalGpr(producedTableBase, tableBaseRegister)))
            {
                failure = "The final table-base producer does not write the indexed load's base register.";
                return false;
            }

            if (!DominatesEveryModeledPathTo(
                    graph,
                    instructions,
                    producerIndex,
                    dependentIndex,
                    callProofContext))
            {
                failure = "The ADRP/ADD table-base producer does not dominate every path to the indexed load in the function CFG.";
                return false;
            }

            if (HasCallOrClobberOnPath(
                    graph,
                    instructions,
                    producerIndex,
                    dependentIndex,
                    externalLinkRegisterAtInstruction,
                    callProofContext))
            {
                failure = "A call or alternate register/stack write can invalidate the ADRP/ADD table-base producer before the indexed load.";
                return false;
            }

            if (!ProducerDominatesEveryDispatchRouteToDependent(
                    graph,
                    dispatchTargetIndices,
                    externalLinkRegisterAtInstruction,
                    instructions,
                    producerIndex,
                    dependentIndex,
                    callProofContext))
            {
                failure = "A resolved dispatch target can reach the indexed load without rebuilding the table-base producer.";
                return false;
            }
        }

        failure = string.Empty;
        return true;
    }

    private static bool EveryDispatchRoutePassesFreshBoundsGuard(
        JumpTableControlFlowGraph graph,
        IReadOnlyList<int> dispatchTargetIndices,
        IReadOnlyList<bool> externalLinkRegisterAtInstruction,
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int compareIndex,
        int indexedLoadIndex,
        Aarch64RegisterView indexRegister,
        JumpTableCallProofContext callProofContext,
        out string failure)
    {
        failure = "A resolved dispatch destination can reach the indexed load without a fresh bounds guard.";
        const byte Unchecked = 0;
        const byte FreshCompare = 1;
        const byte GuardPassed = 2;

        var guardIndex = compareIndex + 1;
        if (dispatchTargetIndices.Count == 0
            || compareIndex < 0
            || guardIndex >= graph.Successors.Length
            || indexedLoadIndex < 0
            || indexedLoadIndex >= graph.Successors.Length
            || graph.Successors.Length != instructions.Count
            || instructions[compareIndex].Decode.Instruction is not { } compare
            || !compare.Properties.HasFlag(Aarch64InstructionProperties.WritesNzcv)
            || instructions[guardIndex].Decode.Instruction is not { ControlFlow: Aarch64ControlFlowKind.ConditionalBranch } guard
            || !TryGetConditionCode(guard, out var conditionCode)
            || conditionCode is not (8 or 9)
            || guard.DirectTarget is not { } takenTarget
            || !graph.InstructionIndicesByAddress.TryGetValue(takenTarget, out var takenIndex)
            || guardIndex + 1 >= graph.Successors.Length)
        {
            failure = "A resolved dispatch destination can reach the indexed load without a fresh bounds guard; the CFG guard state is incomplete.";
            return false;
        }

        var fallthroughIndex = guardIndex + 1;
        var inRangeIndex = conditionCode == 9 ? takenIndex : fallthroughIndex;
        var outOfRangeIndex = conditionCode == 9 ? fallthroughIndex : takenIndex;
        if (inRangeIndex == outOfRangeIndex
            || !graph.Successors[guardIndex].Contains(inRangeIndex)
            || !graph.Successors[guardIndex].Contains(outOfRangeIndex))
        {
            failure = "A resolved dispatch destination can reach the indexed load without a fresh bounds guard; the guard successors are not mapped.";
            return false;
        }

        if (externalLinkRegisterAtInstruction.Count != instructions.Count)
        {
            failure = "A resolved dispatch destination can reach the indexed load without a fresh bounds guard; X30 state is incomplete.";
            return false;
        }

        var pending = new Stack<(int InstructionIndex, byte GuardState, bool ExternalLinkRegister)>();
        foreach (var dispatchTargetIndex in dispatchTargetIndices)
        {
            pending.Push((
                dispatchTargetIndex,
                Unchecked,
                externalLinkRegisterAtInstruction[dispatchTargetIndex]));
        }

        var visited = new HashSet<(int InstructionIndex, byte GuardState, bool ExternalLinkRegister)>();
        while (pending.Count > 0)
        {
            var (instructionIndex, guardState, externalLinkRegister) = pending.Pop();
            if (instructionIndex < 0 || instructionIndex >= instructions.Count)
            {
                failure = "A resolved dispatch destination can reach the indexed load without a fresh bounds guard; a CFG successor is outside the decoded range.";
                return false;
            }

            if (instructionIndex == indexedLoadIndex)
            {
                if (guardState != GuardPassed)
                {
                    failure = $"A resolved dispatch destination can reach the indexed load without a fresh bounds guard; route reaches load at 0x{instructions[indexedLoadIndex].Address:X} with guard state {guardState}.";
                    return false;
                }

                // Prove the next table read only; every resolved destination
                // is also a root, making this check inductive across dispatches.
                continue;
            }

            if (!visited.Add((instructionIndex, guardState, externalLinkRegister)))
            {
                continue;
            }

            if (instructions[instructionIndex].Decode.Instruction is not { } instruction)
            {
                failure = $"A resolved dispatch destination can reach the indexed load without a fresh bounds guard; instruction at 0x{instructions[instructionIndex].Address:X} is undecoded.";
                return false;
            }

            var provenNonReturningCall = instruction.ControlFlow == Aarch64ControlFlowKind.DirectCall
                && callProofContext.IsProvenNonReturning(instructions[instructionIndex]);
            if (!provenNonReturningCall
                && IsUnknownControlFlowAtLinkRegisterState(
                    graph,
                    instructions,
                    instructionIndex,
                    externalLinkRegister))
            {
                failure = $"A resolved dispatch destination can reach the indexed load without a fresh bounds guard; route at 0x{instructions[instructionIndex].Address:X} has unresolved control flow or X30 provenance.";
                return false;
            }

            if (instructionIndex == guardIndex)
            {
                // A resolved table destination that lands on B.LS reaches it
                // without the preceding CMP, even if the old NZCV happens to
                // still authorize the branch.
                if (guardState != FreshCompare)
                {
                    failure = $"A resolved dispatch destination can reach the indexed load without a fresh bounds guard; branch at 0x{instructions[instructionIndex].Address:X} is re-entered without its compare.";
                    return false;
                }

                foreach (var successor in graph.Successors[instructionIndex])
                {
                    if (successor == inRangeIndex)
                    {
                        pending.Push((successor, GuardPassed, externalLinkRegister));
                    }
                    else if (successor == outOfRangeIndex)
                    {
                        pending.Push((successor, Unchecked, externalLinkRegister));
                    }
                    else
                    {
                        return false;
                    }
                }

                continue;
            }

            var nextGuardState = guardState;
            if (instructionIndex == compareIndex)
            {
                nextGuardState = FreshCompare;
            }
            else if (instruction.ControlFlow is Aarch64ControlFlowKind.DirectCall
                || instruction.ControlFlow == Aarch64ControlFlowKind.IndirectBranch
                    && instruction.Properties.HasFlag(Aarch64InstructionProperties.Call)
                || WritesArchitecturalRegister(instruction, indexRegister)
                || guardState == FreshCompare
                    && instruction.Properties.HasFlag(Aarch64InstructionProperties.WritesNzcv))
            {
                // Calls may change both the comparison flags and caller-saved
                // index GPRs. Any observed index write invalidates the guard.
                nextGuardState = Unchecked;
            }

            var nextExternalLinkRegister = externalLinkRegister && !WritesLinkRegister(instruction);

            if (provenNonReturningCall)
            {
                // A local call still contributes its callee route. The exact
                // no-return proof removes only the call-return continuation;
                // an external target has no selected-function edge to visit.
                if (instruction.DirectTarget is { } callTarget
                    && graph.InstructionIndicesByAddress.TryGetValue(callTarget, out var localTargetIndex))
                {
                    pending.Push((
                        localTargetIndex,
                        nextGuardState,
                        nextExternalLinkRegister));
                }

                continue;
            }

            foreach (var successor in graph.Successors[instructionIndex])
            {
                pending.Push((successor, nextGuardState, nextExternalLinkRegister));
            }
        }

        return true;
    }

    private static bool TryGetExternalLinkRegisterStateAtFunctionInstructions(
        JumpTableControlFlowGraph graph,
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        ulong functionStart,
        JumpTableCallProofContext callProofContext,
        out bool[] externalLinkRegisterAtInstruction)
    {
        externalLinkRegisterAtInstruction = new bool[instructions.Count];
        if (instructions.Count == 0
            || graph.Successors.Length != instructions.Count
            || graph.HasUnresolvedControlFlowEdge.Length != instructions.Count
            || graph.HasExternalDirectBranchExit.Length != instructions.Count
            || !graph.InstructionIndicesByAddress.TryGetValue(functionStart, out var entryIndex))
        {
            return false;
        }

        var reachedWithExternalLinkRegister = new bool[instructions.Count];
        var reachedWithClobberedLinkRegister = new bool[instructions.Count];
        var pending = new Stack<(int InstructionIndex, bool ExternalLinkRegister)>();
        pending.Push((entryIndex, true));
        var visited = new HashSet<(int InstructionIndex, bool ExternalLinkRegister)>();
        var hasUnknownEntryRoute = false;
        while (pending.Count > 0)
        {
            var (instructionIndex, externalLinkRegister) = pending.Pop();
            if (instructionIndex < 0 || instructionIndex >= instructions.Count)
            {
                return false;
            }

            if (!visited.Add((instructionIndex, externalLinkRegister)))
            {
                continue;
            }

            if (externalLinkRegister)
            {
                reachedWithExternalLinkRegister[instructionIndex] = true;
            }
            else
            {
                reachedWithClobberedLinkRegister[instructionIndex] = true;
            }

            if (instructions[instructionIndex].Decode.Instruction is not { } instruction)
            {
                return false;
            }

            var provenNonReturningCall = instruction.ControlFlow == Aarch64ControlFlowKind.DirectCall
                && callProofContext.IsProvenNonReturning(instructions[instructionIndex]);
            if (provenNonReturningCall)
            {
                if (instruction.DirectTarget is { } callTarget
                    && graph.InstructionIndicesByAddress.TryGetValue(callTarget, out var localTargetIndex))
                {
                    pending.Push((localTargetIndex, false));
                }

                continue;
            }

            if (IsUnknownControlFlowAtLinkRegisterState(
                    graph,
                    instructions,
                    instructionIndex,
                    externalLinkRegister))
            {
                // An unknown edge or clobbered LR exit prevents proving
                // external X30 provenance at downstream instructions.
                hasUnknownEntryRoute = true;
            }

            var successorLinkRegister = externalLinkRegister && !WritesLinkRegister(instruction);
            foreach (var successor in graph.Successors[instructionIndex])
            {
                pending.Push((successor, successorLinkRegister));
            }
        }

        for (var instructionIndex = 0; instructionIndex < instructions.Count; instructionIndex++)
        {
            externalLinkRegisterAtInstruction[instructionIndex] =
                !hasUnknownEntryRoute
                && reachedWithExternalLinkRegister[instructionIndex]
                && !reachedWithClobberedLinkRegister[instructionIndex];
        }

        return true;
    }

    private static bool WritesLinkRegister(Aarch64Instruction instruction)
    {
        var linkRegister = new Aarch64RegisterView(
            Aarch64RegisterClass.General,
            30,
            64,
            Aarch64RegisterRole.None);
        return instruction.ControlFlow == Aarch64ControlFlowKind.DirectCall
            || instruction.Properties.HasFlag(Aarch64InstructionProperties.Call)
            || WritesArchitecturalRegister(instruction, linkRegister);
    }

    private static bool IsUnknownControlFlowAtLinkRegisterState(
        JumpTableControlFlowGraph graph,
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int instructionIndex,
        bool externalLinkRegister)
    {
        if (instructionIndex < 0
            || instructionIndex >= graph.Successors.Length
            || instructionIndex >= instructions.Count
            || graph.HasUnresolvedControlFlowEdge.Length != graph.Successors.Length
            || graph.HasExternalDirectBranchExit.Length != graph.Successors.Length
            || graph.HasUnresolvedControlFlowEdge[instructionIndex]
            || instructions[instructionIndex].Decode.Instruction is not { } instruction)
        {
            return true;
        }

        return !externalLinkRegister
            && (graph.HasExternalDirectBranchExit[instructionIndex]
                || instruction.ControlFlow == Aarch64ControlFlowKind.Return
                    && IsOrdinaryFunctionExitReturn(instruction));
    }

    private static bool TryBuildJumpTableControlFlowGraph(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        ulong functionStart,
        int dispatchBranchIndex,
        IReadOnlyList<VirtualAddress> tableTargets,
        ulong defaultTarget,
        out JumpTableControlFlowGraph graph)
    {
        graph = new JumpTableControlFlowGraph(
            Array.Empty<int[]>(),
            Array.Empty<bool>(),
            Array.Empty<bool>(),
            new Dictionary<ulong, int>());
        var indicesByAddress = new Dictionary<ulong, int>(instructions.Count);
        for (var index = 0; index < instructions.Count; index++)
        {
            var address = instructions[index].Address;
            if (address % InstructionSize != 0 || !indicesByAddress.TryAdd(address, index))
            {
                return false;
            }
        }

        var successors = new int[instructions.Count][];
        var unresolvedControlFlowEdges = new bool[instructions.Count];
        var externalDirectBranchExits = new bool[instructions.Count];
        if (instructions[^1].Address > ulong.MaxValue - InstructionSize)
        {
            return false;
        }

        var functionEnd = instructions[^1].Address + InstructionSize;

        for (var index = 0; index < instructions.Count; index++)
        {
            var instruction = instructions[index].Decode.Instruction;
            if (instruction is null)
            {
                return false;
            }

            var edges = new List<int>(2);
            var hasFallthrough = index + 1 < instructions.Count;
            switch (instruction.ControlFlow)
            {
                case Aarch64ControlFlowKind.None:
                    if (hasFallthrough)
                    {
                        edges.Add(index + 1);
                    }
                    else
                    {
                        unresolvedControlFlowEdges[index] = true;
                    }

                    break;
                case Aarch64ControlFlowKind.DirectCall:
                    if (instruction.DirectTarget is not { } callTarget)
                    {
                        return false;
                    }

                    if (Aarch64FunctionAnalysis.IsLocalTarget(callTarget, functionStart, functionEnd))
                    {
                        if (!indicesByAddress.TryGetValue(callTarget, out var callTargetIndex))
                        {
                            return false;
                        }

                        // Guard reachability explores this call target from
                        // the invalidated state as well as the returning
                        // continuation. A target that can reach the indexed
                        // load must establish a fresh guard itself.
                        edges.Add(callTargetIndex);
                    }

                    if (hasFallthrough)
                    {
                        edges.Add(index + 1);
                    }
                    else
                    {
                        // A returning call without a decoded continuation
                        // leaves this bounded proof. Only an exact no-return
                        // proof can discharge this edge at the callsite walk.
                        unresolvedControlFlowEdges[index] = true;
                    }

                    break;
                case Aarch64ControlFlowKind.ConditionalBranch:
                    if (instruction.DirectTarget is not { } conditionalTarget
                        || !indicesByAddress.TryGetValue(conditionalTarget, out var conditionalTargetIndex))
                    {
                        return false;
                    }

                    edges.Add(conditionalTargetIndex);
                    if (hasFallthrough)
                    {
                        edges.Add(index + 1);
                    }
                    else
                    {
                        unresolvedControlFlowEdges[index] = true;
                    }

                    break;
                case Aarch64ControlFlowKind.DirectBranch:
                    if (instruction.DirectTarget is not { } directTarget)
                    {
                        return false;
                    }

                    if (directTarget >= functionStart && directTarget < functionEnd)
                    {
                        if (!indicesByAddress.TryGetValue(directTarget, out var directTargetIndex))
                        {
                            return false;
                        }

                        edges.Add(directTargetIndex);
                    }
                    else
                    {
                        // A validated external owner can still return through
                        // X30, so the guard walk must validate LR provenance.
                        externalDirectBranchExits[index] = true;
                    }

                    break;
                case Aarch64ControlFlowKind.IndirectBranch when index == dispatchBranchIndex:
                    foreach (var target in tableTargets)
                    {
                        if (!indicesByAddress.TryGetValue(target.Value, out var targetIndex))
                        {
                            return false;
                        }

                        edges.Add(targetIndex);
                    }

                    if (!indicesByAddress.TryGetValue(defaultTarget, out var defaultTargetIndex))
                    {
                        return false;
                    }

                    edges.Add(defaultTargetIndex);
                    break;
                case Aarch64ControlFlowKind.IndirectBranch when
                    instruction.Properties.HasFlag(Aarch64InstructionProperties.Call):
                    if (hasFallthrough)
                    {
                        edges.Add(index + 1);
                    }

                    // Its target is not represented by this bounded CFG. Do
                    // not certify the call as a fallthrough-only path when it
                    // is reachable from a resolved dispatch destination.
                    unresolvedControlFlowEdges[index] = true;
                    break;
                case Aarch64ControlFlowKind.IndirectBranch:
                    // An unclassified indirect jump can target any selected
                    // instruction. Dominance queries treat this as an unknown
                    // edge and fail closed when it lies on a relevant path.
                    unresolvedControlFlowEdges[index] = true;
                    break;
                case Aarch64ControlFlowKind.Return:
                    if (!IsOrdinaryFunctionExitReturn(instruction))
                    {
                        // RET Xn can transfer to the indexed load or another
                        // unmodeled path. Only RET X30 is a proven function
                        // exit for this bounded guard proof.
                        unresolvedControlFlowEdges[index] = true;
                    }

                    break;
                default:
                    return false;
            }

            successors[index] = edges.Distinct().ToArray();
        }

        graph = new JumpTableControlFlowGraph(
            successors,
            unresolvedControlFlowEdges,
            externalDirectBranchExits,
            indicesByAddress);
        return true;
    }

    private static bool IsOrdinaryFunctionExitReturn(Aarch64Instruction instruction)
    {
        const uint ReturnOpcodeMask = 0xFFFF_FC1Fu;
        const uint ReturnOpcode = 0xD65F_0000u;
        const int ReturnRegisterShift = 5;
        const uint LinkRegisterIndex = 30;

        return string.Equals(instruction.Mnemonic, "RET", StringComparison.OrdinalIgnoreCase)
            && (instruction.Encoding & ReturnOpcodeMask) == ReturnOpcode
            && ((instruction.Encoding >> ReturnRegisterShift) & 0x1Fu) == LinkRegisterIndex;
    }

    private static bool ProducerDominatesEveryDispatchRouteToDependent(
        JumpTableControlFlowGraph graph,
        IReadOnlyList<int> dispatchTargetIndices,
        IReadOnlyList<bool> externalLinkRegisterAtInstruction,
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int producerIndex,
        int dependentIndex,
        JumpTableCallProofContext callProofContext)
    {
        if (externalLinkRegisterAtInstruction.Count != instructions.Count)
        {
            return false;
        }

        var startStates = dispatchTargetIndices
            .Select(index => (InstructionIndex: index, ExternalLinkRegister: externalLinkRegisterAtInstruction[index]))
            .ToArray();
        if (!TryReachAnyInstruction(
                graph,
                instructions,
                startStates,
                dependentIndex,
                blockedIndex: -1,
                out var dependentReachable,
                out var unknownBeforeDependent,
                callProofContext)
            || unknownBeforeDependent)
        {
            return false;
        }

        if (!dependentReachable)
        {
            return true;
        }

        if (!TryReachAnyInstruction(
                graph,
                instructions,
                startStates,
                dependentIndex,
                producerIndex,
                out var reachableWithoutProducer,
                out var unknownWithoutProducer,
                callProofContext))
        {
            return false;
        }

        return !reachableWithoutProducer && !unknownWithoutProducer;
    }

    private static bool DominatesEveryModeledPathTo(
        JumpTableControlFlowGraph graph,
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int dominatorIndex,
        int targetIndex,
        JumpTableCallProofContext callProofContext)
    {
        if (dominatorIndex < 0
            || targetIndex < 0
            || dominatorIndex >= graph.Successors.Length
            || targetIndex >= graph.Successors.Length
            || dominatorIndex == targetIndex)
        {
            return false;
        }

        if (!TryReachInstruction(
                graph,
                instructions,
                startIndex: 0,
                targetIndex,
                blockedIndex: -1,
                out var targetReachable,
                out var unknownBeforeTarget,
                callProofContext)
            || !targetReachable
            || unknownBeforeTarget)
        {
            return false;
        }

        if (!TryReachInstruction(
                graph,
                instructions,
                startIndex: 0,
                targetIndex,
                blockedIndex: dominatorIndex,
                out var reachableWithoutProducer,
                out var unknownWithoutProducer,
                callProofContext))
        {
            return false;
        }

        return !reachableWithoutProducer && !unknownWithoutProducer;
    }

    private static bool TryReachInstruction(
        JumpTableControlFlowGraph graph,
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int startIndex,
        int targetIndex,
        int blockedIndex,
        out bool targetReachable,
        out bool unknownBeforeTarget,
        JumpTableCallProofContext callProofContext)
        => TryReachAnyInstruction(
            graph,
            instructions,
            new[] { (InstructionIndex: startIndex, ExternalLinkRegister: true) },
            targetIndex,
            blockedIndex,
            out targetReachable,
            out unknownBeforeTarget,
            callProofContext);

    private static bool TryReachAnyInstruction(
        JumpTableControlFlowGraph graph,
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        IReadOnlyList<(int InstructionIndex, bool ExternalLinkRegister)> startStates,
        int targetIndex,
        int blockedIndex,
        out bool targetReachable,
        out bool unknownBeforeTarget,
        JumpTableCallProofContext callProofContext)
    {
        targetReachable = false;
        unknownBeforeTarget = false;
        if (startStates.Count == 0
            || targetIndex < 0
            || targetIndex >= graph.Successors.Length
            || graph.Successors.Length != instructions.Count
            || startStates.Any(startState => startState.InstructionIndex < 0
                || startState.InstructionIndex >= graph.Successors.Length))
        {
            return false;
        }

        var visited = new HashSet<(int InstructionIndex, bool ExternalLinkRegister)>();
        var pending = new Stack<(int InstructionIndex, bool ExternalLinkRegister)>();
        foreach (var startState in startStates)
        {
            pending.Push(startState);
        }

        while (pending.Count > 0)
        {
            var (index, externalLinkRegister) = pending.Pop();
            if (index == blockedIndex || !visited.Add((index, externalLinkRegister)))
            {
                continue;
            }

            if (index == targetIndex)
            {
                targetReachable = true;
                continue;
            }

            var instruction = instructions[index].Decode.Instruction;
            if (instruction is null)
            {
                unknownBeforeTarget = true;
                continue;
            }

            var provenNonReturningCall = instruction.ControlFlow == Aarch64ControlFlowKind.DirectCall
                && callProofContext.IsProvenNonReturning(instructions[index]);
            if (provenNonReturningCall)
            {
                if (instruction.DirectTarget is { } callTarget
                    && graph.InstructionIndicesByAddress.TryGetValue(callTarget, out var localTargetIndex))
                {
                    pending.Push((localTargetIndex, ExternalLinkRegister: false));
                }

                continue;
            }

            if (IsUnknownControlFlowAtLinkRegisterState(graph, instructions, index, externalLinkRegister))
            {
                unknownBeforeTarget = true;
                continue;
            }

            foreach (var successor in graph.Successors[index])
            {
                pending.Push((successor, externalLinkRegister && !WritesLinkRegister(instruction)));
            }
        }

        return true;
    }

    private static bool HasCallOrClobberOnPath(
        JumpTableControlFlowGraph graph,
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int producerIndex,
        int dependentIndex,
        IReadOnlyList<bool> externalLinkRegisterAtInstruction,
        JumpTableCallProofContext callProofContext)
    {
        var producer = instructions[producerIndex].Decode.Instruction;
        var dependent = instructions[dependentIndex].Decode.Instruction;
        if (producer is null
            || dependent is null
            || externalLinkRegisterAtInstruction.Count != instructions.Count)
        {
            return true;
        }

        var stackSlot = TryGetStackSlot(producer, out var producerStackOffset)
            && string.Equals(producer.Mnemonic, "str", StringComparison.OrdinalIgnoreCase)
            && TryGetStackSlot(dependent, out var dependentStackOffset)
            && string.Equals(dependent.Mnemonic, "ldr", StringComparison.OrdinalIgnoreCase)
            && producerStackOffset == dependentStackOffset
                ? producerStackOffset
                : (long?)null;
        Aarch64RegisterView? protectedRegister = null;
        if (stackSlot is null)
        {
            if (!TryGetOutputRegister(producer, out var outputRegister))
            {
                return true;
            }

            protectedRegister = outputRegister;
        }

        var stackPointer = new Aarch64RegisterView(
            Aarch64RegisterClass.General,
            31,
            64,
            Aarch64RegisterRole.StackPointer);
        // This secondary scan remains independently exit-aware even though
        // the preceding entry and dispatch proofs reject the same unsafe
        // clobbered-X30 exits before this helper is reached.
        var pending = new Queue<(int Index, bool HazardSeen, bool ExternalLinkRegister)>();
        var visited = new HashSet<(int Index, bool HazardSeen, bool ExternalLinkRegister)>();
        pending.Enqueue((producerIndex, false, externalLinkRegisterAtInstruction[producerIndex]));
        while (pending.Count > 0)
        {
            var (index, hazardSeen, externalLinkRegister) = pending.Dequeue();
            if (index == dependentIndex)
            {
                if (hazardSeen)
                {
                    return true;
                }

                continue;
            }

            if (!visited.Add((index, hazardSeen, externalLinkRegister)))
            {
                continue;
            }

            var instructionAtIndex = instructions[index].Decode.Instruction;
            if (instructionAtIndex is null)
            {
                return true;
            }

            var provenNonReturningCall = instructionAtIndex.ControlFlow == Aarch64ControlFlowKind.DirectCall
                && callProofContext.IsProvenNonReturning(instructions[index]);
            if (provenNonReturningCall)
            {
                // Calls still clobber the protected state on an explored local
                // callee route. A proved external no-return call has no
                // return edge that could reach the dependent producer use.
                if (instructionAtIndex.DirectTarget is { } callTarget
                    && graph.InstructionIndicesByAddress.TryGetValue(callTarget, out var localTargetIndex))
                {
                    pending.Enqueue((
                        localTargetIndex,
                        true,
                        ExternalLinkRegister: false));
                }

                continue;
            }

            if (IsUnknownControlFlowAtLinkRegisterState(
                    graph,
                    instructions,
                    index,
                    externalLinkRegister))
            {
                return true;
            }

            foreach (var successor in graph.Successors[index])
            {
                if (successor == dependentIndex)
                {
                    if (hazardSeen)
                    {
                        return true;
                    }

                    continue;
                }

                var instruction = instructions[successor].Decode.Instruction;
                if (instruction is null)
                {
                    return true;
                }

                var callClobber = instruction.ControlFlow == Aarch64ControlFlowKind.DirectCall
                    || instruction.Properties.HasFlag(Aarch64InstructionProperties.Call);
                var registerClobber = protectedRegister is { } register
                    && WritesRegister(instruction, register);
                var stackClobber = stackSlot is { } offset
                    && (MayWriteTrackedStackSlot(instruction, offset)
                        || WritesRegister(instruction, stackPointer));
                var successorExternalLinkRegister = externalLinkRegister
                    && !WritesLinkRegister(instructionAtIndex);
                pending.Enqueue((
                    successor,
                    hazardSeen || callClobber || registerClobber || stackClobber,
                    successorExternalLinkRegister));
            }
        }

        return false;
    }

    private static bool MayWriteTrackedStackSlot(Aarch64Instruction instruction, long trackedOffset)
    {
        foreach (var operand in instruction.Operands.Where(operand => operand.Kind == Aarch64OperandKind.Memory))
        {
            if (operand.Direction is not (Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput))
            {
                continue;
            }

            if (operand.Memory is not { } memory
                || memory.Base.Role != Aarch64RegisterRole.StackPointer
                || memory.Index is not null
                || memory.WritesBack
                || memory.Offset < 0
                || memory.AccessSize <= 0
                || trackedOffset > long.MaxValue - sizeof(ulong)
                || memory.Offset > long.MaxValue - memory.AccessSize)
            {
                // A write through another base, indexed address, or writeback
                // may alias the tracked slot and cannot be disproved here.
                return true;
            }

            var trackedEnd = trackedOffset + sizeof(ulong);
            var writeEnd = memory.Offset + memory.AccessSize;
            if (memory.Offset < trackedEnd && trackedOffset < writeEnd)
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasRegisterWriteInRange(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int startIndex,
        int endIndex,
        Aarch64RegisterView register)
    {
        for (var index = startIndex; index < endIndex; index++)
        {
            if (instructions[index].Decode.Instruction is not { } instruction
                || WritesRegister(instruction, register))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryResolveAdrpAddAddress(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int addIndex,
        Aarch64RegisterView register,
        out ulong address,
        out int adrpIndex,
        out int resolvedAddIndex)
    {
        address = default;
        adrpIndex = -1;
        resolvedAddIndex = -1;
        if (addIndex < 1
            || !TryGetImmediateAdd(instructions[addIndex].Decode.Instruction!, register, out var low12)
            || low12 > 0xFFF
            || !TryFindPreviousRegisterWrite(instructions, addIndex, register, out adrpIndex))
        {
            return false;
        }

        var adrp = instructions[adrpIndex].Decode.Instruction;
        if (adrp is null
            || !string.Equals(adrp.Mnemonic, "adrp", StringComparison.OrdinalIgnoreCase)
            || !TryGetOutputRegister(adrp, out var pageRegister)
            || pageRegister != register
            || !TryGetDirectTarget(adrp, out var pageAddress)
            || (pageAddress.Value & 0xFFFUL) != 0
            || pageAddress.Value > ulong.MaxValue - low12)
        {
            return false;
        }

        address = pageAddress.Value + low12;
        resolvedAddIndex = addIndex;
        return true;
    }

    private static Aarch64JumpTableReferenceProducer[] CreateTableReferenceProducers(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int adrpIndex,
        int addIndex) =>
        new[]
        {
            new Aarch64JumpTableReferenceProducer(
                instructions[adrpIndex].Address,
                Aarch64JumpTableReferenceKind.AdrpPage),
            new Aarch64JumpTableReferenceProducer(
                instructions[addIndex].Address,
                Aarch64JumpTableReferenceKind.AddLow12),
        };

    private static bool TryGetStackSlot(Aarch64Instruction instruction, out long offset)
    {
        offset = default;
        var stackMemory = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Memory && operand.Memory is not null)
            .Select(operand => operand.Memory!)
            .Where(memory => memory.Base.Class == Aarch64RegisterClass.General
                && memory.Base.Role == Aarch64RegisterRole.StackPointer
                && memory.Index is null
                && memory.AccessSize == sizeof(ulong)
                && !memory.WritesBack)
            .Take(2)
            .ToArray();
        if (stackMemory.Length != 1 || stackMemory[0].Offset < 0)
        {
            return false;
        }

        offset = stackMemory[0].Offset;
        return true;
    }

    private static bool TryFindPreviousRegisterWrite(
        IReadOnlyList<Aarch64FunctionInstruction> instructions,
        int beforeIndex,
        Aarch64RegisterView register,
        out int writeIndex)
    {
        writeIndex = -1;
        for (var index = beforeIndex - 1; index >= 0; index--)
        {
            if (instructions[index].Decode.Instruction is not { } instruction)
            {
                writeIndex = index;
                return false;
            }

            if (!WritesRegister(instruction, register))
            {
                continue;
            }

            writeIndex = index;
            return true;
        }

        return false;
    }

    private static bool WritesRegister(Aarch64Instruction instruction, Aarch64RegisterView register)
    {
        foreach (var operand in instruction.Operands)
        {
            if (operand.Direction is not (Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput))
            {
                continue;
            }

            if (operand.Kind == Aarch64OperandKind.Register
                && operand.Register is { } output
                && SameArchitecturalRegister(output, register))
            {
                return true;
            }

            if (operand.Kind is Aarch64OperandKind.RegisterPair or Aarch64OperandKind.RegisterList
                && operand.Registers.Any(output => SameArchitecturalRegister(output, register)))
            {
                return true;
            }
        }

        return false;
    }

    private static bool SameArchitecturalRegister(Aarch64RegisterView left, Aarch64RegisterView right) =>
        left.Class == right.Class
        && left.Index == right.Index
        && left.Role == right.Role
        && (left.Role != Aarch64RegisterRole.None || left.Width == 32 || left.Width == 64)
        && (right.Role != Aarch64RegisterRole.None || right.Width == 32 || right.Width == 64);

    private static bool TryGetInputRegister(
        Aarch64Instruction instruction,
        out Aarch64RegisterView register)
    {
        register = default;
        var inputs = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Input or Aarch64OperandDirection.InputOutput
                && operand.Register is { } value
                && value.Class == Aarch64RegisterClass.General
                && value.Role == Aarch64RegisterRole.None)
            .Select(operand => operand.Register!.Value)
            .ToArray();
        if (inputs.Length != 1)
        {
            return false;
        }

        register = inputs[0];
        return true;
    }

    private static bool TryGetOutputRegister(
        Aarch64Instruction instruction,
        out Aarch64RegisterView register)
    {
        register = default;
        var outputs = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput
                && operand.Register is { } value
                && value.Class == Aarch64RegisterClass.General
                && value.Role == Aarch64RegisterRole.None)
            .Select(operand => operand.Register!.Value)
            .ToArray();
        if (outputs.Length != 1)
        {
            return false;
        }

        register = outputs[0];
        return true;
    }

    private static bool TryGetRegisterAdd(
        Aarch64Instruction instruction,
        out Aarch64RegisterView baseRegister,
        out Aarch64RegisterView loadedRegister)
    {
        baseRegister = default;
        loadedRegister = default;
        if (!string.Equals(instruction.Mnemonic, "add", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var inputs = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Input or Aarch64OperandDirection.InputOutput
                && operand.Register is { } value
                && value.Class == Aarch64RegisterClass.General
                && value.Role == Aarch64RegisterRole.None)
            .ToArray();
        if (inputs.Length != 2
            || !HasIdentityRegisterModifier(inputs[0])
            || !HasIdentityRegisterModifier(inputs[1])
            || instruction.Operands.Any(operand => operand.RegisterModifierKind is not null
                && !HasIdentityRegisterModifier(operand)))
        {
            return false;
        }

        baseRegister = inputs[0].Register!.Value;
        loadedRegister = inputs[1].Register!.Value;
        return true;
    }

    private static bool HasIdentityRegisterModifier(Aarch64SemanticOperand operand) =>
        operand.RegisterModifierKind is null
        || operand.RegisterModifierAmount == 0
            && operand.RegisterModifierKind is ("Lsl" or "Uxtx" or "Sxtx");

    private static bool TryGetImmediateAdd(
        Aarch64Instruction instruction,
        Aarch64RegisterView expectedBase,
        out ulong immediate)
    {
        immediate = default;
        if (!string.Equals(instruction.Mnemonic, "add", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var output = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput
                && operand.Register == expectedBase)
            .ToArray();
        var input = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Register
                && operand.Direction is Aarch64OperandDirection.Input or Aarch64OperandDirection.InputOutput
                && operand.Register == expectedBase)
            .ToArray();
        var immediates = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Immediate)
            .Select(operand => operand.Immediate)
            .ToArray();
        if (output.Length != 1
            || input.Length != 1
            || immediates.Length == 0
            || immediates[0] is not >= 0)
        {
            return false;
        }

        immediate = checked((ulong)immediates[0]!.Value);
        return true;
    }

    private static bool TryGetDirectTarget(
        Aarch64Instruction instruction,
        out VirtualAddress target)
    {
        target = default;
        if (instruction.DirectTarget is not { } direct)
        {
            return false;
        }

        target = new VirtualAddress(direct);
        return true;
    }

    private static bool TryAddSigned(
        long value,
        long delta,
        out long result)
    {
        if (delta > 0 && value > long.MaxValue - delta
            || delta < 0 && value < long.MinValue - delta)
        {
            result = default;
            return false;
        }

        result = value + delta;
        return true;
    }

    private static bool TryAddSigned(
        ulong value,
        long delta,
        out ulong result)
    {
        if (delta >= 0)
        {
            var amount = checked((ulong)delta);
            if (value > ulong.MaxValue - amount)
            {
                result = default;
                return false;
            }

            result = value + amount;
            return true;
        }

        var magnitude = checked((ulong)(-(delta + 1))) + 1;
        if (value < magnitude)
        {
            result = default;
            return false;
        }

        result = value - magnitude;
        return true;
    }
}
