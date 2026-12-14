using System.Buffers.Binary;
using System.Globalization;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.SemanticPlanning;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Application.Protection;

/// <summary>
/// Follows image-local control flow with a bounded X30 provenance state. A
/// return or external branch is accepted only when X30 is proven external to
/// the selected extent, or when a selected call returns to its modeled
/// fallthrough. Unknown X30 writes are never treated as ordinary returns.
/// </summary>
internal static class HostContextLinkRegisterRouteInventory
{
    internal const int MaximumInstructions = 1_048_576;
    private const int MaximumStackSlots = 4_096;
    private const long MaximumStackSlotWork = 1_048_576;
    private const long MaximumCallEffectInstructionWork = 1_048_576;

    public static bool IsClosed(
        ElfFile file,
        IReadOnlyList<string> sectionNames,
        ElfFunctionSymbol selectedFunction,
        IReadOnlyList<(ulong Address, Aarch64Instruction Instruction)> instructions,
        BoundedRelocationOffsetIndex relocations,
        out string? failureReason,
        IReadOnlyList<(ulong Start, ulong End)>? functionEntryRanges = null,
        bool requireKnownRootInstructions = true,
        IReadOnlyList<(ulong Start, ulong End)>? noInteriorEntryRanges = null,
        IReadOnlyList<(ulong SourceAddress, ulong TargetAddress)>? validatedIndirectBranchTargets = null,
        IReadOnlyList<(ulong Start, ulong End)>? recognizedTerminalRanges = null,
        IReadOnlyList<(ulong Start, ulong End)>? entryRootForbiddenRanges = null,
        IReadOnlyList<(ulong Start, ulong End)>? linkRegisterGuardedTransferRanges = null,
        IReadOnlyList<(ulong Start, ulong End)>? linkRegisterIntraFunctionOwnerRanges = null,
        IReadOnlySet<ulong>? validatedAapcsCallTargets = null,
        IReadOnlySet<ulong>? validatedAapcsCallSites = null)
    {
        failureReason = null;
        if (instructions.Count == 0 || instructions.Count > MaximumInstructions)
        {
            failureReason = "instruction-budget";
            return false;
        }

        var indexByAddress = instructions
            .Select((row, index) => (row.Address, index))
            .ToDictionary(row => row.Address, row => row.index);
        var linkValueSafety = new LinkValueSafetyContext(
            file,
            selectedFunction,
            indexByAddress,
            AddressRangeIndex.Create(noInteriorEntryRanges),
            AddressRangeIndex.Create((entryRootForbiddenRanges ?? Array.Empty<(ulong Start, ulong End)>())
                .Concat(linkRegisterGuardedTransferRanges ?? Array.Empty<(ulong Start, ulong End)>())
                .ToArray()),
            AddressRangeIndex.Create(linkRegisterIntraFunctionOwnerRanges),
            AddressRangeIndex.CreateStarts(recognizedTerminalRanges));
        var knownIndirectTargets = (validatedIndirectBranchTargets ?? Array.Empty<(ulong SourceAddress, ulong TargetAddress)>())
            .GroupBy(edge => edge.SourceAddress)
            .ToDictionary(group => group.Key, group => group.Select(edge => edge.TargetAddress).Distinct().ToArray());
        var successors = new List<RouteEdge>[instructions.Count];
        var externalExits = new bool[instructions.Count];
        var hasUnmappedExecutableTarget = false;
        ulong? firstUnmappedExecutableTarget = null;
        var hasUnmodeledTransferTarget = false;
        ulong? firstUnmodeledTransferSource = null;
        ulong? firstUnmodeledTransferTarget = null;
        var hasForbiddenInteriorTarget = false;
        ulong? firstForbiddenInteriorTarget = null;
        var hasForbiddenEntryRoute = false;
        ulong? firstForbiddenEntryRoute = null;
        for (var index = 0; index < instructions.Count; index++)
        {
            var row = instructions[index];
            var instruction = row.Instruction;
            var edges = new List<RouteEdge>(3);
            var nextAddress = row.Address <= ulong.MaxValue - sizeof(uint)
                ? row.Address + sizeof(uint)
                : ulong.MaxValue;
            var nextIndex = -1;
            var hasFallthrough = nextAddress < ulong.MaxValue
                && indexByAddress.TryGetValue(nextAddress, out nextIndex);

            switch (instruction.ControlFlow)
            {
                case Aarch64ControlFlowKind.Return:
                    break;
                case Aarch64ControlFlowKind.DirectBranch:
                    AddDirectTarget(instruction.DirectTarget, isCallTarget: false);
                    break;
                case Aarch64ControlFlowKind.ConditionalBranch:
                    AddDirectTarget(instruction.DirectTarget, isCallTarget: false);
                    AddFallthrough();
                    break;
                case Aarch64ControlFlowKind.DirectCall:
                    AddDirectTarget(instruction.DirectTarget, isCallTarget: true);
                    AddFallthrough();
                    break;
                case Aarch64ControlFlowKind.IndirectBranch when instruction.Properties.HasFlag(
                    Aarch64InstructionProperties.Call):
                    AddFallthrough();
                    break;
                case Aarch64ControlFlowKind.IndirectBranch:
                    if (knownIndirectTargets.TryGetValue(row.Address, out var indirectTargets)
                        && indirectTargets.Length > 0)
                    {
                        foreach (var target in indirectTargets)
                        {
                            AddDirectTarget(target, isCallTarget: false);
                        }
                    }
                    else
                    {
                        externalExits[index] = true;
                    }

                    break;
                default:
                    AddFallthrough();
                    break;
            }

            successors[index] = edges;

            void AddFallthrough()
            {
                if (nextAddress < ulong.MaxValue
                    && entryRootForbiddenRanges is not null
                    && entryRootForbiddenRanges.Any(range =>
                        nextAddress >= range.Start && nextAddress < range.End)
                    && !entryRootForbiddenRanges.Any(range =>
                        row.Address >= range.Start && row.Address < range.End))
                {
                    hasForbiddenEntryRoute = true;
                    firstForbiddenEntryRoute ??= nextAddress;
                    return;
                }

                if (hasFallthrough)
                {
                    edges.Add(new RouteEdge(nextIndex, IsCallTarget: false));
                }
                else if (instruction.ControlFlow is not Aarch64ControlFlowKind.Return
                    and not Aarch64ControlFlowKind.DirectBranch)
                {
                    if (recognizedTerminalRanges is not null
                        && recognizedTerminalRanges.Any(range => range.Start == nextAddress))
                    {
                        // Exact source-validated Go terminal-undefined suffixes
                        // are nonreturning sinks. The producer separately
                        // rejects every branch or root into their interiors.
                        return;
                    }

                    externalExits[index] = true;
                    if (nextAddress < ulong.MaxValue && IsExecutableLoadAddress(file, nextAddress))
                    {
                        hasUnmappedExecutableTarget = true;
                        firstUnmappedExecutableTarget ??= nextAddress;
                    }
                }
            }

            void AddDirectTarget(ulong? target, bool isCallTarget)
            {
                if (target is not { } address
                    || address % sizeof(uint) != 0
                    || !IsExecutableLoadAddress(file, address)
                    || !indexByAddress.TryGetValue(address, out var targetIndex))
                {
                    hasUnmodeledTransferTarget = true;
                    firstUnmodeledTransferSource ??= row.Address;
                    firstUnmodeledTransferTarget ??= target;
                    return;
                }

                if (noInteriorEntryRanges is not null
                    && noInteriorEntryRanges.Any(range => address > range.Start && address < range.End))
                {
                    hasForbiddenInteriorTarget = true;
                    firstForbiddenInteriorTarget ??= address;
                }

                edges.Add(new RouteEdge(targetIndex, isCallTarget));
            }
        }

        if (hasUnmodeledTransferTarget
            || hasUnmappedExecutableTarget
            || hasForbiddenInteriorTarget
            || hasForbiddenEntryRoute)
        {
            failureReason = hasForbiddenEntryRoute
                ? $"forbidden-entry-route:{firstForbiddenEntryRoute:X}"
                : hasForbiddenInteriorTarget
                    ? $"forbidden-interior-target:{firstForbiddenInteriorTarget:X}"
                    : hasUnmodeledTransferTarget
                        ? $"unmodeled-direct-target:{firstUnmodeledTransferSource:X}:{firstUnmodeledTransferTarget?.ToString("X", CultureInfo.InvariantCulture) ?? "unknown"}"
                        : $"unmapped-executable-target:{firstUnmappedExecutableTarget:X}";
            return false;
        }

        var incoming = new RouteState?[instructions.Count];
        var pending = new Queue<int>();
        var stackSlotWork = new StackSlotWorkBudget(MaximumStackSlotWork);
        var callStackEffects = new CallStackEffectAnalyzer(
            file,
            selectedFunction,
            instructions,
            indexByAddress,
            functionEntryRanges ?? Array.Empty<(ulong Start, ulong End)>(),
            relocations,
            validatedAapcsCallTargets ?? new HashSet<ulong>(),
            validatedAapcsCallSites ?? new HashSet<ulong>(),
            linkValueSafety,
            stackSlotWork);
        var entryRoots = GetEntryRoots(
            file,
            sectionNames,
            instructions,
            indexByAddress,
            relocations,
            functionEntryRanges,
            requireKnownRootInstructions,
            noInteriorEntryRanges,
            entryRootForbiddenRanges,
            out var entryRootsValid);
        if (!entryRootsValid)
        {
            failureReason = "entry-root-closure";
            return false;
        }

        foreach (var entry in entryRoots)
        {
            MergeAt(entry, RouteState.CreateEntry());
            if (stackSlotWork.Exceeded)
            {
                failureReason = "stack-slot-budget";
                return false;
            }
        }

        // Route state is required for every instruction reachable from a
        // modeled root and edge. The producer has already scanned every word
        // in the bounded slice for transfer encodings and validates all roots,
        // direct edges, and fallthrough targets while building this graph.
        // Unreachable words still participate in those structural checks, but
        // they do not need an LR state: a word after RET or an unconditional
        // branch has no modeled execution path unless a root or edge reaches it.
        if (pending.Count == 0)
        {
            failureReason = "missing-entry-root";
            return false;
        }

        var updates = 0;
        var updateLimit = Math.Min((long)instructions.Count * 64 + 64, int.MaxValue);
        while (pending.Count > 0)
        {
            var index = pending.Dequeue();
            if (incoming[index] is not { } before)
            {
                failureReason = "missing-route-state";
                return false;
            }

            var instruction = instructions[index].Instruction;
            var after = Transfer(
                file,
                selectedFunction,
                instructions[index].Address,
                instruction,
                before,
                relocations,
                stackSlotWork,
                callStackEffects);
            if (stackSlotWork.Exceeded)
            {
                failureReason = "stack-slot-budget";
                return false;
            }
            if (externalExits[index]
                && IsUnsafeExit(after.LinkRegister, linkValueSafety))
            {
                failureReason = "unsafe-external-exit";
                return false;
            }

            if (instruction.ControlFlow == Aarch64ControlFlowKind.Return
                && IsUnsafeReturn(
                    after.LinkRegister,
                    instructions[index].Address,
                    linkValueSafety))
            {
                failureReason = "unsafe-return";
                return false;
            }

            foreach (var edge in successors[index])
            {
                var outgoing = edge.IsCallTarget
                    ? after.CreateCalleeEntry()
                    : after.Clone(stackSlotWork);
                if (stackSlotWork.Exceeded)
                {
                    failureReason = "stack-slot-budget";
                    return false;
                }

                if (!MergeAt(edge.TargetIndex, outgoing))
                {
                    updates++;
                    if (updates > updateLimit)
                    {
                        failureReason = "route-update-budget";
                        return false;
                    }
                }

                if (stackSlotWork.Exceeded)
                {
                    failureReason = "stack-slot-budget";
                    return false;
                }
            }
        }

        return true;

        bool MergeAt(int targetIndex, RouteState outgoing)
        {
            if (incoming[targetIndex] is null)
            {
                incoming[targetIndex] = outgoing;
                pending.Enqueue(targetIndex);
                return false;
            }

            if (incoming[targetIndex]!.MergeFrom(outgoing, linkValueSafety, stackSlotWork))
            {
                pending.Enqueue(targetIndex);
                return false;
            }

            return true;
        }
    }

    private static RouteState Transfer(
        ElfFile file,
        ElfFunctionSymbol selectedFunction,
        ulong address,
        Aarch64Instruction instruction,
        RouteState before,
        BoundedRelocationOffsetIndex relocations,
        StackSlotWorkBudget stackSlotWork,
        CallStackEffectAnalyzer callStackEffects)
    {
        var state = before.Clone(stackSlotWork);
        if (instruction.ControlFlow == Aarch64ControlFlowKind.DirectCall || instruction.IsIndirectCall)
        {
            var continuation = address <= ulong.MaxValue - sizeof(uint)
                ? address + sizeof(uint)
                : ulong.MaxValue;
            state.SetLinkRegister(
                continuation,
                IsInside(selectedFunction, continuation),
                isCallContinuation: true);
            // BL/BLR replaces X30 with the continuation. The new link value
            // is not the prior value's stack-derived address, so do not carry
            // that independent provenance fact across the architectural write.
            state.RegisterStackBases[30] = null;
            state.RegisterStackBaseUnknown[30] = false;
            // Retain caller stack facts only for an exact local callee with a
            // bounded stack-write effect or an exact source-validated AAPCS
            // stub target whose stack boundary passes the alias and extent
            // checks below. Escaped stack aliases, unknown local extents,
            // recursive effects, and unknown ABIs invalidate caller slots.
            var callStackFactsPreserved = callStackEffects.TryApply(
                address,
                instruction,
                state,
                out var preservesAapcsCalleeSavedRegisters,
                out var preservesSimulatedRegisterStackBases);
            if (!callStackFactsPreserved)
            {
                InvalidateCallerStackFactsAtCall(state, stackSlotWork);
            }

            // Caller-saved registers are invalidated at every call. Preserve
            // X19-X29 only when the exact target has the source-validated
            // AAPCS contract; Go ABIInternal and unknown in-image ABIs provide
            // no callee-save guarantee.
            for (var register = 0; register <= 29; register++)
            {
                if (preservesAapcsCalleeSavedRegisters && register >= 19)
                {
                    continue;
                }

                state.RegisterAddresses[register] = null;
                if (!preservesSimulatedRegisterStackBases)
                {
                    state.RegisterStackBases[register] = null;
                    state.RegisterStackBaseUnknown[register] = false;
                }
            }

            return state;
        }

        var writtenRegisters = GetWrittenRegisters(instruction);
        var hasStackBaseInput = HasStackBaseRegisterOrMemoryInput(instruction, state);
        var writtenAddressValues = new ulong?[writtenRegisters.Length];
        var writtenStackBaseValues = new long?[writtenRegisters.Length];
        var writtenStackBaseKnown = new bool[writtenRegisters.Length];
        for (var outputIndex = 0; outputIndex < writtenRegisters.Length; outputIndex++)
        {
            var output = writtenRegisters[outputIndex];
            if (output.Class != Aarch64RegisterClass.General
                || output.Role == Aarch64RegisterRole.Zero
                || IsStackPointerRegister(output))
            {
                continue;
            }

            if (output.Width == 64
                && TryGetWrittenAddress(file, instruction, state, output, relocations, out var knownAddress))
            {
                writtenAddressValues[outputIndex] = knownAddress;
            }

            writtenStackBaseKnown[outputIndex] = TryGetWrittenStackBase(
                instruction,
                state,
                output,
                out var knownStackBase);
            if (writtenStackBaseKnown[outputIndex])
            {
                writtenStackBaseValues[outputIndex] = knownStackBase;
            }
        }

        // Pair loads and writeback can change the base register or SP in the
        // stack-access transfer below. Preserve each output's provenance from
        // the architectural pre-instruction state so one lane cannot affect
        // the next lane's lookup and writeback cannot shift the loaded slot.
        var stackHandled = TryTransferLinkRegisterStackAccess(
            instruction,
            state,
            stackSlotWork,
            out var linkRegisterRestoredFromTrackedSlot,
            out var writebackBaseHandled);
        if (hasStackBaseInput
            && (writtenRegisters.Any(register => register.Class != Aarch64RegisterClass.General)
                || writtenRegisters.Length == 0
                    && instruction.Properties.HasFlag(Aarch64InstructionProperties.SideEffects)))
        {
            // This state tracks stack-derived values only in GPRs and modeled
            // SP-relative spills. A write into FP/vector/SVE/predicate/system/
            // special state, or an opaque side-effect-only destination, can
            // preserve the pointer for a later callee even after its GPR source
            // is overwritten, so every saved-slot fact becomes unsafe.
            state.StackBaseEscaped = true;
        }

        for (var outputIndex = 0; outputIndex < writtenRegisters.Length; outputIndex++)
        {
            var output = writtenRegisters[outputIndex];
            if (output.Class != Aarch64RegisterClass.General || output.Role == Aarch64RegisterRole.Zero)
            {
                continue;
            }

            if (IsStackPointerRegister(output))
            {
                if (!stackHandled)
                {
                    TransferStackPointer(instruction, state, output);
                }

                continue;
            }

            if (output.Index == 30 && stackHandled && linkRegisterRestoredFromTrackedSlot)
            {
                // The saved return fact is independently rederived from the
                // tracked slot, but this load replaced X30's old value. Its
                // former stack-base provenance must never survive that write.
                state.RegisterStackBases[30] = null;
                state.RegisterStackBaseUnknown[30] = false;
                continue;
            }

            var addressValue = writtenAddressValues[outputIndex];
            var hasKnownStackBase = writtenStackBaseKnown[outputIndex];
            var stackBase = writtenStackBaseValues[outputIndex];
            state.RegisterAddresses[output.Index] = addressValue;
            state.RegisterStackBases[output.Index] = stackBase;
            state.RegisterStackBaseUnknown[output.Index] = hasStackBaseInput && !hasKnownStackBase;
            if (output.Index == 30)
            {
                if (addressValue is { } targetAddress)
                {
                    state.SetLinkRegister(
                        targetAddress,
                        selectedCallContinuation: false,
                        isCallContinuation: false);
                }
                else
                {
                    state.LinkRegister = LinkValue.Unknown;
                }
            }
        }

        // A writeback base is an architectural destination even when the
        // decoder omits its implicit output from GetWrittenRegisters. Apply
        // this after ordinary output transfer so an output in the same
        // architectural register cannot restore facts for the old/new view.
        InvalidateUnmodeledWritebackBaseFacts(
            instruction,
            state,
            writebackBaseHandled,
            writtenRegisters);

        return state;
    }

    private static bool TryTransferLinkRegisterStackAccess(
        Aarch64Instruction instruction,
        RouteState state,
        StackSlotWorkBudget stackSlotWork,
        out bool linkRegisterRestoredFromTrackedSlot,
        out bool writebackBaseHandled)
    {
        linkRegisterRestoredFromTrackedSlot = false;
        writebackBaseHandled = !instruction.Operands.Any(operand =>
            operand.Kind == Aarch64OperandKind.Memory
            && operand.Memory is { WritesBack: true });
        var memoryRows = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Memory
                && operand.Memory is not null
                && !operand.IsImplicit)
            .Select(operand => operand.Memory!)
            .Take(2)
            .ToArray();
        var memoryEffect = instruction.MemoryEffect;

        if (memoryEffect is Aarch64MemoryEffect.ReadModifyWrite
            or Aarch64MemoryEffect.ConditionalWrite)
        {
            if (HasStackBaseRegisterOrMemoryInput(instruction, state))
            {
                state.StackBaseEscaped = true;
            }

            // Generated scalar and multi-register RMW/conditional-write
            // families can project only one element's AccessSize (or an
            // unclassified shape). Never infer a complete architectural
            // footprint from that field or enumerate instruction mnemonics
            // here: any such write may alias a saved LR or tracked pointer
            // slot, so invalidate the entire bounded slot inventory. This
            // covers CASP/STXP and feature-gated RCWCASP/RCWSCASP plus the
            // other D128 pair operations.
            ClearStackSlots(state, stackSlotWork);
            if (state.StackBaseSpills.Count > 0)
            {
                state.StackBaseEscaped = true;
                state.StackBaseSpills.Clear();
            }

            // RMW result registers are still architectural writes, so leave
            // them to Transfer's ordinary register-clobber handling.
            return false;
        }

        if (memoryEffect == Aarch64MemoryEffect.Unclassified
            || memoryEffect == Aarch64MemoryEffect.None && memoryRows.Length > 0)
        {
            // The backend reports a memory effect but cannot establish its
            // exact read/write shape. Do not retain any saved-slot fact.
            ClearStackSlots(state, stackSlotWork);
            MarkUntrackedStackBaseStore(instruction, state);
            return false;
        }

        var isLoad = memoryEffect == Aarch64MemoryEffect.Read;
        var isStore = memoryEffect == Aarch64MemoryEffect.PlainWrite;
        if (!isLoad && !isStore)
        {
            return false;
        }

        if (memoryRows.Length != 1)
        {
            if (isStore)
            {
                ClearStackSlots(state, stackSlotWork);
                MarkUntrackedStackBaseStore(instruction, state);
            }

            return false;
        }

        var memory = memoryRows[0];
        if (!TryGetMemoryBaseStackOffset(memory, state, out var baseOffset))
        {
            if (isStore)
            {
                // An untracked base or indexed address may alias any saved frame slot.
                ClearStackSlots(state, stackSlotWork);
                MarkUntrackedStackBaseStore(instruction, state);
            }

            return false;
        }

        var isGeneralRegisterPairTransfer = IsGeneralRegisterPairTransfer(instruction);
        var pair = isGeneralRegisterPairTransfer
            ? GetGeneralRegisterPairLanes(
                instruction,
                isStore ? Aarch64OperandDirection.Input : Aarch64OperandDirection.Output)
            : [];
        if (isGeneralRegisterPairTransfer
            && (pair.Length != 2
                || pair.Any(register => register.Class != Aarch64RegisterClass.General
                    || register.Role == Aarch64RegisterRole.StackPointer)
                || pair[0].Width is not (32 or 64)
                || pair[1].Width != pair[0].Width))
        {
            // The generated GPR pair forms have exactly two ordered lanes,
            // including XZR/WZR placeholders. If a future decoder shape does
            // not expose that contract, do not fall through to a scalar
            // AccessSize interpretation: clear every affected fact.
            ClearStackSlots(state, stackSlotWork);
            state.StackBaseEscaped = true;
            state.StackBaseSpills.Clear();
            if (isLoad && GetWrittenRegisters(instruction).Any(register => IsLinkRegisterIndex(register)))
            {
                state.LinkRegister = LinkValue.Unknown;
                state.RegisterAddresses[30] = null;
            }

            writebackBaseHandled = UpdateStackPointer(memory, state, baseOffset);
            return true;
        }

        var single = GetInputRegisters(instruction)
            .Where(register => IsLinkRegister(register) && register.Width == 64)
            .ToArray();
        var dataOutputs = GetGeneralRegisterOutputLanes(instruction);
        if (pair.Length > 0)
        {
            var linkIndex = Array.FindIndex(pair, IsLinkRegisterIndex);
            var elementSize = pair[0].Width / 8;
            if (elementSize <= 0
                || pair.Any(register => register.Width / 8 != elementSize)
                || memory.AccessSize != elementSize
                || !TryGetStackMemoryAddress(memory, baseOffset, out var memoryAddress))
            {
                if (isStore)
                {
                    ClearStackSlots(state, stackSlotWork);
                    MarkUntrackedStackBaseStore(instruction, state);
                }

                return false;
            }

            if (linkIndex < 0)
            {
                if (isStore)
                {
                    var transferWidth = checked(elementSize * pair.Length);
                    InvalidateStackSlots(state, memoryAddress, transferWidth, stackSlotWork);
                    InvalidateStackBaseSpills(state, memoryAddress, transferWidth, stackSlotWork);
                    TransferStackBasePairSpills(pair, memoryAddress, elementSize, state, stackSlotWork);
                    TransferRegisterAddressPairSpills(pair, memoryAddress, elementSize, state, stackSlotWork);
                }

                writebackBaseHandled = UpdateStackPointer(memory, state, baseOffset);
                return true;
            }

            var slot = checked(memoryAddress + checked((long)linkIndex * elementSize));
            if (isStore)
            {
                var transferWidth = checked(elementSize * pair.Length);
                InvalidateStackSlots(state, memoryAddress, transferWidth, stackSlotWork);
                InvalidateStackBaseSpills(state, memoryAddress, transferWidth, stackSlotWork);
                TransferStackBasePairSpills(pair, memoryAddress, elementSize, state, stackSlotWork);
                TransferRegisterAddressPairSpills(pair, memoryAddress, elementSize, state, stackSlotWork);
                if (elementSize == sizeof(ulong))
                {
                    TrySaveLinkRegisterSlot(state, slot, stackSlotWork);
                }
            }
            else if (elementSize != sizeof(ulong))
            {
                // W-register pair loads zero-extend into X30. A narrow element
                // cannot restore the original full-width saved provenance.
                state.LinkRegister = LinkValue.Unknown;
                state.RegisterAddresses[30] = null;
            }
            else if (state.StackSlots.TryGetValue(slot, out var saved))
            {
                state.LinkRegister = saved.LinkRegister;
                state.RegisterAddresses[30] = saved.Address;
                linkRegisterRestoredFromTrackedSlot = true;
            }
            else
            {
                state.LinkRegister = LinkValue.Unknown;
                state.RegisterAddresses[30] = null;
            }

            writebackBaseHandled = UpdateStackPointer(memory, state, baseOffset);
            return true;
        }

        if (memory.AccessSize == sizeof(ulong)
            && (isStore && single.Length == 1
                || isLoad && dataOutputs.Length == 1
                    && IsLinkRegister(dataOutputs[0])
                    && dataOutputs[0].Width == 64))
        {
            if (!TryGetStackMemoryAddress(memory, baseOffset, out var slot))
            {
                return false;
            }

            if (isStore)
            {
                InvalidateStackSlots(state, slot, sizeof(ulong), stackSlotWork);
                InvalidateStackBaseSpills(state, slot, sizeof(ulong), stackSlotWork);
                TrySaveLinkRegisterSlot(state, slot, stackSlotWork);
            }
            else if (state.StackSlots.TryGetValue(slot, out var saved))
            {
                state.LinkRegister = saved.LinkRegister;
                state.RegisterAddresses[30] = saved.Address;
                linkRegisterRestoredFromTrackedSlot = true;
            }
            else
            {
                state.LinkRegister = LinkValue.Unknown;
                state.RegisterAddresses[30] = null;
            }

            writebackBaseHandled = UpdateStackPointer(memory, state, baseOffset);
            return true;
        }

        if (isLoad && GetWrittenRegisters(instruction).Any(register =>
                IsLinkRegisterIndex(register) && register.Width != 64))
        {
            // LDR W30 (and other narrow writes to X30) zero-extends its value;
            // it is never an exact 64-bit reload of a saved continuation.
            state.LinkRegister = LinkValue.Unknown;
            state.RegisterAddresses[30] = null;
            writebackBaseHandled = UpdateStackPointer(memory, state, baseOffset);
            return true;
        }

        if (isStore)
        {
            if (TryGetStackMemoryAddress(memory, baseOffset, out var storeAddress))
            {
                InvalidateStackSlots(state, storeAddress, memory.AccessSize, stackSlotWork);
                InvalidateStackBaseSpills(state, storeAddress, memory.AccessSize, stackSlotWork);
                var trackedInput = GetInputRegisters(instruction)
                    .Where(register => HasStackBaseProvenance(register, state))
                    .ToArray();
                if (trackedInput.Length == 1
                    && memory.AccessSize == sizeof(ulong)
                    && trackedInput[0].Width == 64
                    && TryGetStackBaseValue(trackedInput[0], state, out var spilledStackBase))
                {
                    SaveStackBaseSpill(
                        state,
                        storeAddress,
                        spilledStackBase,
                        stackSlotWork);
                }
                else if (trackedInput.Length > 0)
                {
                    // The exact spilled value or its full transfer width is not
                    // represented by this store shape. Keep a fail-closed alias
                    // marker so the next call cannot trust a saved LR slot.
                    state.StackBaseEscaped = true;
                }

                var addressInputs = GetInputRegisters(instruction)
                    .Where(register => register.Class == Aarch64RegisterClass.General
                        && register.Role != Aarch64RegisterRole.Zero
                        && register.Index < state.RegisterAddresses.Length
                        && state.RegisterAddresses[register.Index] is not null)
                    .ToArray();
                if (addressInputs.Length == 1
                    && memory.AccessSize == sizeof(ulong)
                    && addressInputs[0].Width == 64)
                {
                    SaveRegisterAddressSpill(
                        state,
                        storeAddress,
                        state.RegisterAddresses[addressInputs[0].Index]!.Value,
                        stackSlotWork);
                }
            }
            else
            {
                ClearStackSlots(state, stackSlotWork);
                MarkUntrackedStackBaseStore(instruction, state);
            }
        }

        writebackBaseHandled = UpdateStackPointer(memory, state, baseOffset);
        // Only the store path above has conservatively consumed this memory
        // operation. An unmodeled load must fall through to Transfer's normal
        // destination invalidation; otherwise a multi-output load such as
        // LDPSW X30, X30 could retain the prior X30 value.
        return isStore;
    }

    private static void InvalidateStackSlots(
        RouteState state,
        long storeAddress,
        int accessSize,
        StackSlotWorkBudget stackSlotWork)
    {
        if (accessSize <= 0 || storeAddress > long.MaxValue - accessSize)
        {
            ClearStackSlots(state, stackSlotWork);
            return;
        }

        if (!stackSlotWork.TryCharge(state.StackSlots.Count))
        {
            return;
        }

        var storeEnd = storeAddress + accessSize;
        foreach (var slot in state.StackSlots.Keys.ToArray())
        {
            if (slot > long.MaxValue - sizeof(ulong)
                || storeAddress < slot + sizeof(ulong) && slot < storeEnd)
            {
                state.StackSlots.Remove(slot);
            }
        }

        InvalidateRegisterAddressSpills(state, storeAddress, accessSize, stackSlotWork);
    }

    private static void InvalidateRegisterAddressSpills(
        RouteState state,
        long storeAddress,
        int accessSize,
        StackSlotWorkBudget stackSlotWork)
    {
        if (accessSize <= 0 || storeAddress > long.MaxValue - accessSize)
        {
            if (stackSlotWork.TryCharge(state.RegisterAddressSpills.Count))
            {
                state.RegisterAddressSpills.Clear();
            }

            return;
        }

        if (!stackSlotWork.TryCharge(state.RegisterAddressSpills.Count))
        {
            return;
        }

        var storeEnd = storeAddress + accessSize;
        foreach (var slot in state.RegisterAddressSpills.Keys.ToArray())
        {
            if (slot > long.MaxValue - sizeof(ulong)
                || storeAddress < slot + sizeof(ulong) && slot < storeEnd)
            {
                state.RegisterAddressSpills.Remove(slot);
            }
        }
    }

    private static void InvalidateStackBaseSpills(
        RouteState state,
        long storeAddress,
        int accessSize,
        StackSlotWorkBudget stackSlotWork)
    {
        if (accessSize <= 0 || storeAddress > long.MaxValue - accessSize)
        {
            if (state.StackBaseSpills.Count > 0)
            {
                state.StackBaseEscaped = true;
                state.StackBaseSpills.Clear();
            }

            return;
        }

        if (!stackSlotWork.TryCharge(state.StackBaseSpills.Count))
        {
            return;
        }

        var storeEnd = storeAddress + accessSize;
        foreach (var slot in state.StackBaseSpills.Keys.ToArray())
        {
            if (slot > long.MaxValue - sizeof(ulong)
                || storeAddress < slot + sizeof(ulong) && slot < storeEnd)
            {
                state.StackBaseSpills.Remove(slot);
            }
        }
    }

    private static void TransferStackBasePairSpills(
        IReadOnlyList<Aarch64RegisterView> pair,
        long memoryAddress,
        int elementSize,
        RouteState state,
        StackSlotWorkBudget stackSlotWork)
    {
        for (var index = 0; index < pair.Count; index++)
        {
            var register = pair[index];
            if (!HasStackBaseProvenance(register, state))
            {
                continue;
            }

            if (elementSize != sizeof(ulong)
                || register.Width != 64
                || !TryGetStackBaseValue(register, state, out var stackBase))
            {
                state.StackBaseEscaped = true;
                continue;
            }

            SaveStackBaseSpill(
                state,
                checked(memoryAddress + checked((long)index * elementSize)),
                stackBase,
                stackSlotWork);
        }
    }

    private static void TransferRegisterAddressPairSpills(
        IReadOnlyList<Aarch64RegisterView> pair,
        long memoryAddress,
        int elementSize,
        RouteState state,
        StackSlotWorkBudget stackSlotWork)
    {
        for (var index = 0; index < pair.Count; index++)
        {
            var register = pair[index];
            if (register.Class != Aarch64RegisterClass.General
                || register.Role == Aarch64RegisterRole.Zero
                || register.Width != 64
                || elementSize != sizeof(ulong)
                || register.Index >= state.RegisterAddresses.Length
                || state.RegisterAddresses[register.Index] is not { } address)
            {
                continue;
            }

            SaveRegisterAddressSpill(
                state,
                checked(memoryAddress + checked((long)index * elementSize)),
                address,
                stackSlotWork);
        }
    }

    private static void SaveRegisterAddressSpill(
        RouteState state,
        long slot,
        ulong address,
        StackSlotWorkBudget stackSlotWork)
    {
        if (!state.RegisterAddressSpills.ContainsKey(slot)
            && state.RegisterAddressSpills.Count >= MaximumStackSlots)
        {
            stackSlotWork.Exceeded = true;
            return;
        }

        state.RegisterAddressSpills[slot] = address;
    }

    private static void SaveStackBaseSpill(
        RouteState state,
        long slot,
        long stackBase,
        StackSlotWorkBudget stackSlotWork)
    {
        if (!state.StackBaseSpills.ContainsKey(slot)
            && state.StackBaseSpills.Count >= MaximumStackSlots)
        {
            stackSlotWork.Exceeded = true;
            return;
        }

        state.StackBaseSpills[slot] = stackBase;
    }

    private static void MarkUntrackedStackBaseStore(Aarch64Instruction instruction, RouteState state)
    {
        if (HasStackBaseRegisterOrMemoryInput(instruction, state)
            || state.StackBaseSpills.Count > 0)
        {
            state.StackBaseEscaped = true;
            state.StackBaseSpills.Clear();
        }
    }

    private static void InvalidateCallerStackFactsAtCall(
        RouteState state,
        StackSlotWorkBudget stackSlotWork)
    {
        // The callee receives SP and may mutate caller-visible stack memory.
        // This is also sticky across subsequent joins: any stack-base spill
        // reloaded after this point lacks a trustworthy value unless it is
        // explicitly re-established by later instructions.
        state.StackBaseEscaped = true;
        state.StackBaseSpills.Clear();
        ClearStackSlots(state, stackSlotWork);
    }

    private static void ClearStackSlots(RouteState state, StackSlotWorkBudget stackSlotWork)
    {
        if (stackSlotWork.TryCharge(checked((long)state.StackSlots.Count
                + state.RegisterAddressSpills.Count)))
        {
            state.StackSlots.Clear();
            state.RegisterAddressSpills.Clear();
        }
    }

    private static void TrySaveLinkRegisterSlot(RouteState state, long slot, StackSlotWorkBudget stackSlotWork)
    {
        if (!state.StackSlots.ContainsKey(slot) && state.StackSlots.Count >= MaximumStackSlots)
        {
            stackSlotWork.Exceeded = true;
            return;
        }

        state.StackSlots[slot] = new SavedLinkValue(state.LinkRegister, state.RegisterAddresses[30]);
    }

    private static bool UpdateStackPointer(Aarch64MemoryReference memory, RouteState state, long baseOffset)
    {
        if (!memory.WritesBack)
        {
            return true;
        }

        var mode = memory.AddressingMode;
        if (string.IsNullOrEmpty(mode)
            || !(mode.Contains("Post", StringComparison.OrdinalIgnoreCase)
                || mode.Contains("Pre", StringComparison.OrdinalIgnoreCase)
                || mode.Contains("Offset", StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        var index = memory.Base.Index;
        var updated = checked(baseOffset + memory.Offset);
        if (IsStackPointerRegister(memory.Base))
        {
            state.StackPointerOffset = updated;
        }
        else if (index < state.RegisterStackBases.Length)
        {
            // Writeback changes the architectural GPR value. The new stack
            // base is known from the bounded transfer, but an old code/data
            // address fact does not describe the updated register.
            state.RegisterAddresses[index] = null;
            state.RegisterStackBases[index] = updated;
            state.RegisterStackBaseUnknown[index] = false;
            if (index == 30)
            {
                state.LinkRegister = LinkValue.Unknown;
            }
        }

        return true;
    }

    private static void InvalidateUnmodeledWritebackBaseFacts(
        Aarch64Instruction instruction,
        RouteState state,
        bool writebackBaseHandled,
        IReadOnlyList<Aarch64RegisterView> writtenRegisters)
    {
        foreach (var memory in instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Memory
                && operand.Memory is { WritesBack: true })
            .Select(operand => operand.Memory!))
        {
            var aliasesWrittenDestination = writtenRegisters.Any(output =>
                SameArchitecturalRegister(output, memory.Base));
            if (writebackBaseHandled && !aliasesWrittenDestination)
            {
                continue;
            }

            var baseRegister = memory.Base;
            if (IsStackPointerRegister(baseRegister))
            {
                state.StackPointerOffset = null;
                continue;
            }

            if (baseRegister.Class != Aarch64RegisterClass.General
                || baseRegister.Index >= state.RegisterStackBases.Length)
            {
                continue;
            }

            var index = baseRegister.Index;
            var hadStackBaseFact = state.RegisterStackBases[index] is not null
                || state.RegisterStackBaseUnknown[index];
            state.RegisterAddresses[index] = null;
            state.RegisterStackBases[index] = null;
            state.RegisterStackBaseUnknown[index] = hadStackBaseFact;
            if (index == 30)
            {
                state.LinkRegister = LinkValue.Unknown;
            }
        }
    }

    private static bool SameArchitecturalRegister(
        Aarch64RegisterView left,
        Aarch64RegisterView right) =>
        left.Class == right.Class
        && left.Index == right.Index
        && left.Role == right.Role;

    private static bool TryGetMemoryBaseStackOffset(
        Aarch64MemoryReference memory,
        RouteState state,
        out long baseOffset)
    {
        if (memory.Index is not null)
        {
            baseOffset = default;
            return false;
        }

        var index = memory.Base.Index;
        if (IsStackPointerRegister(memory.Base))
        {
            baseOffset = state.StackPointerOffset.GetValueOrDefault();
            return state.StackPointerOffset is not null;
        }

        if (index < state.RegisterStackBases.Length && state.RegisterStackBases[index] is { } stackBase)
        {
            baseOffset = stackBase;
            return true;
        }

        baseOffset = default;
        return false;
    }

    private static bool TryGetStackMemoryAddress(
        Aarch64MemoryReference memory,
        long baseOffset,
        out long address)
    {
        var mode = memory.AddressingMode;
        if (mode.Contains("Post", StringComparison.OrdinalIgnoreCase))
        {
            address = baseOffset;
            return true;
        }

        if (mode.Contains("Pre", StringComparison.OrdinalIgnoreCase)
            || mode.Contains("Offset", StringComparison.OrdinalIgnoreCase))
        {
            address = checked(baseOffset + memory.Offset);
            return true;
        }

        address = default;
        return false;
    }

    private static void TransferStackPointer(
        Aarch64Instruction instruction,
        RouteState state,
        Aarch64RegisterView output)
    {
        var inputs = GetInputRegisters(instruction);
        var immediate = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Immediate && operand.Immediate is not null)
            .Select(operand => operand.Immediate!.Value)
            .Take(2)
            .ToArray();
        var isAdd = instruction.Mnemonic.Equals("ADD", StringComparison.OrdinalIgnoreCase);
        var isSubtract = instruction.Mnemonic.Equals("SUB", StringComparison.OrdinalIgnoreCase);
        if (inputs.Length == 1
            && immediate.Length == 1
            && (isAdd || isSubtract)
            && TryGetStackBaseValue(inputs[0], state, out var baseOffset))
        {
            var delta = immediate[0];
            if (isSubtract)
            {
                delta = checked(-delta);
            }

            state.StackPointerOffset = checked(baseOffset + delta);
            return;
        }

        if (instruction.Mnemonic.Equals("MOV", StringComparison.OrdinalIgnoreCase)
            && inputs.Length == 1
            && inputs[0].Width == 64
            && !instruction.Operands.Any(operand => operand.Kind == Aarch64OperandKind.Immediate
                && !operand.IsImplicit)
            && TryGetStackBaseValue(inputs[0], state, out var copiedBase))
        {
            state.StackPointerOffset = copiedBase;
            return;
        }

        // SP is encoded as register 31 for several unrelated instruction
        // families. A single GPR input does not make the instruction a copy:
        // ADD/SUB immediates must include their adjustment, and unsupported
        // writes (including realignment/masking) cannot retain an old offset.
        state.StackPointerOffset = null;
    }

    private static bool TryGetWrittenAddress(
        ElfFile file,
        Aarch64Instruction instruction,
        RouteState state,
        Aarch64RegisterView output,
        BoundedRelocationOffsetIndex relocations,
        out ulong address)
    {
        address = default;
        if ((instruction.Mnemonic.Equals("ADR", StringComparison.OrdinalIgnoreCase)
                || instruction.Mnemonic.Equals("ADRP", StringComparison.OrdinalIgnoreCase))
            && instruction.DirectTarget is { } pcRelative)
        {
            address = pcRelative;
            return true;
        }

        var inputs = GetInputRegisters(instruction);
        if (instruction.Mnemonic.Equals("ADD", StringComparison.OrdinalIgnoreCase)
            || instruction.Mnemonic.Equals("SUB", StringComparison.OrdinalIgnoreCase))
        {
            var immediate = instruction.Operands
                .Where(operand => operand.Kind == Aarch64OperandKind.Immediate && operand.Immediate is not null)
                .Select(operand => operand.Immediate!.Value)
                .Take(2)
                .ToArray();
            if (inputs.Length == 1
                && immediate.Length == 1
                && state.RegisterAddresses[inputs[0].Index] is { } sourceAddress)
            {
                var delta = immediate[0];
                if (instruction.Mnemonic.Equals("SUB", StringComparison.OrdinalIgnoreCase))
                {
                    delta = checked(-delta);
                }

                if (delta < 0 && sourceAddress < checked((ulong)-delta)
                    || delta > 0 && sourceAddress > ulong.MaxValue - checked((ulong)delta))
                {
                    return false;
                }

                address = delta < 0
                    ? sourceAddress - checked((ulong)-delta)
                    : sourceAddress + checked((ulong)delta);
                return true;
            }
        }

        if (instruction.Mnemonic.Equals("MOV", StringComparison.OrdinalIgnoreCase) && inputs.Length == 1)
        {
            if (state.RegisterAddresses[inputs[0].Index] is { } inputAddress)
            {
                address = inputAddress;
                return true;
            }

            var immediate = instruction.Operands
                .Where(operand => operand.Kind == Aarch64OperandKind.Immediate && operand.Immediate is not null)
                .Select(operand => operand.Immediate!.Value)
                .Take(2)
                .ToArray();
            if (immediate.Length == 1 && immediate[0] >= 0)
            {
                address = checked((ulong)immediate[0]);
                return true;
            }
        }

        if (TryGetWrittenRegisterAddressSpill(instruction, state, output, out var stackSpilledAddress))
        {
            address = stackSpilledAddress;
            return true;
        }

        var memory = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Memory
                && !operand.IsImplicit
                && operand.Memory is not null)
            .Select(operand => operand.Memory!)
            .Take(2)
            .ToArray();
        if (!instruction.Mnemonic.Equals("LDR", StringComparison.OrdinalIgnoreCase)
            || memory.Length != 1
            || memory[0].AccessSize != sizeof(ulong)
            || memory[0].Index is not null
            || memory[0].Base.Class != Aarch64RegisterClass.General
            || memory[0].Base.Role == Aarch64RegisterRole.Zero
            || memory[0].Base.Index >= state.RegisterAddresses.Length
            || state.RegisterAddresses[memory[0].Base.Index] is not { } baseAddress)
        {
            return false;
        }

        var memoryReference = memory[0];
        var addressOffset = memoryReference.AddressingMode switch
        {
            "Offset" when !memoryReference.WritesBack => memoryReference.Offset,
            "PreIndexed" when memoryReference.WritesBack => memoryReference.Offset,
            "PostIndexed" when memoryReference.WritesBack => 0,
            _ => (long?)null,
        };
        return addressOffset is { } offset
            && TryAddOffset(baseAddress, offset, out var slotAddress)
            && TryReadRelocatedPointer(file, relocations, slotAddress, out address);
    }

    private static bool TryGetWrittenStackBase(
        Aarch64Instruction instruction,
        RouteState state,
        Aarch64RegisterView output,
        out long stackBase)
    {
        stackBase = default;
        var inputs = GetInputRegisters(instruction);
        var outputs = GetWrittenRegisters(instruction)
            .Where(register => register.Class == Aarch64RegisterClass.General)
            .ToArray();
        if (outputs.Length == 1
            && outputs[0].Width == 64
            && output.Width == 64
            && TryGetRegisterCopySource(instruction, inputs, output, out var copySource))
        {
            if (IsStackPointerRegister(copySource)
                && state.StackPointerOffset is { } sp)
            {
                stackBase = sp;
                return true;
            }

            if (copySource.Index < state.RegisterStackBases.Length
                && state.RegisterStackBases[copySource.Index] is { } copiedBase)
            {
                stackBase = copiedBase;
                return true;
            }
        }

        if ((instruction.Mnemonic.Equals("ADD", StringComparison.OrdinalIgnoreCase)
                || instruction.Mnemonic.Equals("SUB", StringComparison.OrdinalIgnoreCase))
            && inputs.Length == 1
            && inputs[0].Width == 64
            && output.Width == 64)
        {
            var immediate = instruction.Operands
                .Where(operand => operand.Kind == Aarch64OperandKind.Immediate && operand.Immediate is not null)
                .Select(operand => operand.Immediate!.Value)
                .Take(2)
                .ToArray();
            long? inputBase = IsStackPointerRegister(inputs[0])
                ? state.StackPointerOffset
                : inputs[0].Index < state.RegisterStackBases.Length
                    ? state.RegisterStackBases[inputs[0].Index]
                    : null;
            if (immediate.Length == 1 && inputBase is { } baseValue)
            {
                var delta = instruction.Mnemonic.Equals("SUB", StringComparison.OrdinalIgnoreCase)
                    ? checked(-immediate[0])
                    : immediate[0];
                stackBase = checked(baseValue + delta);
                return true;
            }
        }

        if (output.Width == 64
            && instruction.MemoryEffect == Aarch64MemoryEffect.Read
            && (instruction.Mnemonic.Equals("LDR", StringComparison.OrdinalIgnoreCase)
                || instruction.Mnemonic.Equals("LDUR", StringComparison.OrdinalIgnoreCase)
                || IsGeneralRegisterPairTransfer(instruction)))
        {
            var memoryRows = instruction.Operands
                .Where(operand => operand.Kind == Aarch64OperandKind.Memory
                    && operand.Memory is not null
                    && !operand.IsImplicit)
                .Select(operand => operand.Memory!)
                .Take(2)
                .ToArray();
            if (memoryRows.Length == 1
                && memoryRows[0].AccessSize == sizeof(ulong)
                && memoryRows[0].Index is null
                && TryGetMemoryBaseStackOffset(memoryRows[0], state, out var baseOffset)
                && TryGetStackMemoryAddress(memoryRows[0], baseOffset, out var firstSlot))
            {
                var outputIndex = 0;
                if (IsGeneralRegisterPairTransfer(instruction))
                {
                    var pairOutputs = GetGeneralRegisterPairLanes(
                        instruction,
                        Aarch64OperandDirection.Output);
                    outputIndex = Array.FindLastIndex(pairOutputs, register => register == output);
                    if (pairOutputs.Length != 2
                        || pairOutputs[0].Width is not (32 or 64)
                        || pairOutputs[1].Width != pairOutputs[0].Width
                        || outputIndex < 0)
                    {
                        return false;
                    }
                }

                var spillAddress = checked(firstSlot + checked((long)outputIndex * sizeof(ulong)));
                if (state.StackBaseSpills.TryGetValue(spillAddress, out stackBase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool TryGetWrittenRegisterAddressSpill(
        Aarch64Instruction instruction,
        RouteState state,
        Aarch64RegisterView output,
        out ulong address)
    {
        address = default;
        var mnemonic = instruction.Mnemonic;
        var isPair = mnemonic.Equals("LDP", StringComparison.OrdinalIgnoreCase)
            || mnemonic.Equals("LDNP", StringComparison.OrdinalIgnoreCase);
        if (instruction.MemoryEffect != Aarch64MemoryEffect.Read
            || !isPair
                && !mnemonic.Equals("LDR", StringComparison.OrdinalIgnoreCase)
                && !mnemonic.Equals("LDUR", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var memoryRows = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Memory
                && operand.Memory is not null
                && !operand.IsImplicit)
            .Select(operand => operand.Memory!)
            .Take(2)
            .ToArray();
        if (memoryRows.Length != 1
            || memoryRows[0].AccessSize != sizeof(ulong)
            || memoryRows[0].Index is not null
            || !TryGetMemoryBaseStackOffset(memoryRows[0], state, out var baseOffset)
            || !TryGetStackMemoryAddress(memoryRows[0], baseOffset, out var firstSlot))
        {
            return false;
        }

        if (isPair)
        {
            var pairOutputs = GetGeneralRegisterPairLanes(instruction, Aarch64OperandDirection.Output);
            if (pairOutputs.Length != 2
                || pairOutputs[0] == pairOutputs[1]
                || pairOutputs.Any(register => register.Width != 64
                    || register.Class != Aarch64RegisterClass.General)
                || output.Width != 64
                || output.Role == Aarch64RegisterRole.Zero)
            {
                return false;
            }

            var outputIndex = Array.FindIndex(pairOutputs, register => register == output);
            if (outputIndex < 0)
            {
                return false;
            }

            var slot = checked(firstSlot + checked((long)outputIndex * sizeof(ulong)));
            return state.RegisterAddressSpills.TryGetValue(slot, out address);
        }

        var outputs = GetGeneralRegisterOutputLanes(instruction);
        if (outputs.Length != 1
            || outputs[0] != output
            || output.Width != 64
            || output.Role == Aarch64RegisterRole.Zero)
        {
            return false;
        }

        return state.RegisterAddressSpills.TryGetValue(firstSlot, out address);
    }

    private static bool TryGetRegisterCopySource(
        Aarch64Instruction instruction,
        IReadOnlyList<Aarch64RegisterView> inputs,
        Aarch64RegisterView output,
        out Aarch64RegisterView source)
    {
        source = default;
        if (instruction.Mnemonic.Equals("MOV", StringComparison.OrdinalIgnoreCase)
            && inputs.Count == 1
            && inputs[0].Width == 64)
        {
            source = inputs[0];
            return true;
        }

        // The backend names the architectural MOV alias ORR. Accept only the
        // exact 64-bit Xd = XZR | Xm, LSL #0 encoding; any other ORR expression
        // is not a stack-base-preserving transfer.
        var sourceIndex = (int)((instruction.Encoding >> 16) & 0x1Fu);
        if (!instruction.Mnemonic.Equals("ORR", StringComparison.OrdinalIgnoreCase)
            || (instruction.Encoding & 0xFFE0_FFE0u) != 0xAA00_03E0u
            || (int)(instruction.Encoding & 0x1Fu) != output.Index)
        {
            return false;
        }

        var sourceMatches = inputs
            .Where(register => register.Index == sourceIndex
                && register.Width == 64
                && register.Role != Aarch64RegisterRole.Zero)
            .Take(2)
            .ToArray();
        if (sourceMatches.Length != 1)
        {
            return false;
        }

        source = sourceMatches[0];
        return true;
    }

    private static bool HasStackBaseProvenance(Aarch64RegisterView register, RouteState state) =>
        register.Class == Aarch64RegisterClass.General
        && register.Width == 64
        && (IsStackPointerRegister(register)
            ? state.StackPointerOffset is not null
            : register.Index < state.RegisterStackBases.Length
                && (state.RegisterStackBases[register.Index] is not null
                    || state.RegisterStackBaseUnknown[register.Index]));

    private static bool IsStackPointerRegister(Aarch64RegisterView register) =>
        register.Role == Aarch64RegisterRole.StackPointer
        || register.Index == 31 && register.Role != Aarch64RegisterRole.Zero;

    private static bool TryGetStackBaseValue(
        Aarch64RegisterView register,
        RouteState state,
        out long stackBase)
    {
        stackBase = default;
        if (register.Class != Aarch64RegisterClass.General || register.Width != 64)
        {
            return false;
        }

        if (IsStackPointerRegister(register))
        {
            if (state.StackPointerOffset is not { } stackPointerOffset)
            {
                return false;
            }

            stackBase = stackPointerOffset;
            return true;
        }

        if (register.Index < state.RegisterStackBases.Length
            && state.RegisterStackBases[register.Index] is { } registerStackBase)
        {
            stackBase = registerStackBase;
            return true;
        }

        return false;
    }

    internal static bool TryReadRelocatedPointer(
        ElfFile file,
        BoundedRelocationOffsetIndex relocations,
        ulong slotAddress,
        out ulong target)
    {
        target = default;
        if (!HostContextClosedEntryInventory.IsLoaderStableFileBackedRange(
                file,
                slotAddress,
                sizeof(ulong))
            || !file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(slotAddress), sizeof(ulong), out var offset)
            || offset.Value > (ulong)file.Bytes.Length
            || sizeof(ulong) > (ulong)file.Bytes.Length - offset.Value)
        {
            return false;
        }

        var raw = BinaryPrimitives.ReadUInt64LittleEndian(file.Bytes.Span.Slice(
            checked((int)offset.Value), sizeof(ulong)));
        if (!relocations.TryGetUniqueForRange(file, slotAddress, sizeof(ulong), out var indexed))
        {
            return false;
        }

        if (indexed is null)
        {
            if (!TlsStructuralAdapter.HasNoRelocationWriteOverlap(
                    file,
                    slotAddress,
                    sizeof(ulong),
                    relocations.DynamicRelocations,
                    relocations.DynamicNonPltCount,
                    relocations.DynamicPltCount))
            {
                return false;
            }

            target = raw;
            return true;
        }

        var relocation = indexed.Relocation;
        if (indexed.IsDynamic
            && relocation.Kind == Aarch64RelocationKind.Relative
            && relocation.SymbolIndex == 0
            && relocation.Addend >= 0)
        {
            if (!TlsStructuralAdapter.HasExclusiveRelocationWriteRange(
                        file,
                        relocation,
                        sizeof(ulong),
                        relocations.DynamicRelocations,
                        relocations.DynamicNonPltCount,
                        relocations.DynamicPltCount))
            {
                return false;
            }

            target = checked((ulong)relocation.Addend);
            return true;
        }

        var sectionOwner = indexed.SectionSymbol;
        if (!indexed.IsDynamic
            && relocation.Kind == Aarch64RelocationKind.Absolute64
            && TlsStructuralAdapter.HasNoRelocationWriteOverlap(
                file,
                slotAddress,
                sizeof(ulong),
                relocations.DynamicRelocations,
                relocations.DynamicNonPltCount,
                relocations.DynamicPltCount)
            && sectionOwner is { SectionIndex: not 0 }
            && HostContextClosedEntryInventory.TryGetRelocationTarget(
                file,
                relocation,
                sectionOwner,
                isDynamic: false,
                out var sectionTarget) == HostContextClosedEntryInventory.RelocationTargetDisposition.Pointer
            && raw == sectionTarget)
        {
            target = sectionTarget;
            return true;
        }

        return false;
    }

    private static bool TryAddOffset(ulong address, long offset, out ulong result)
    {
        result = default;
        if (offset < 0)
        {
            var magnitude = checked((ulong)-offset);
            if (address < magnitude)
            {
                return false;
            }

            result = address - magnitude;
            return true;
        }

        if (address > ulong.MaxValue - checked((ulong)offset))
        {
            return false;
        }

        result = address + checked((ulong)offset);
        return true;
    }

    private static bool IsGeneralRegisterPairTransfer(Aarch64Instruction instruction) =>
        instruction.Mnemonic.Equals("STP", StringComparison.OrdinalIgnoreCase)
        || instruction.Mnemonic.Equals("STNP", StringComparison.OrdinalIgnoreCase)
        || instruction.Mnemonic.Equals("LDP", StringComparison.OrdinalIgnoreCase)
        || instruction.Mnemonic.Equals("LDNP", StringComparison.OrdinalIgnoreCase);

    private static Aarch64RegisterView[] GetGeneralRegisterPairLanes(
        Aarch64Instruction instruction,
        Aarch64OperandDirection direction) => instruction.Operands
        .Where(operand => (operand.Kind is Aarch64OperandKind.Register or Aarch64OperandKind.RegisterPair)
            && operand.Direction == direction)
        .SelectMany(operand => operand.Register is { } register
            ? new[] { register }
            : operand.Registers)
        .Where(register => register.Class == Aarch64RegisterClass.General
            && register.Role != Aarch64RegisterRole.StackPointer)
        .ToArray();

    private static Aarch64RegisterView[] GetGeneralRegisterOutputLanes(
        Aarch64Instruction instruction) => instruction.Operands
        .Where(operand => (operand.Kind is Aarch64OperandKind.Register or Aarch64OperandKind.RegisterPair)
            && operand.Direction is Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput)
        .SelectMany(operand => operand.Register is { } register
            ? new[] { register }
            : operand.Registers)
        .Where(register => register.Class == Aarch64RegisterClass.General
            && register.Role != Aarch64RegisterRole.StackPointer)
        .ToArray();

    private static Aarch64RegisterView[] GetWrittenRegisters(Aarch64Instruction instruction) =>
        instruction.Operands
            .Where(operand => operand.Direction is Aarch64OperandDirection.Output or Aarch64OperandDirection.InputOutput)
            .SelectMany(operand => operand.Register is { } register
                ? new[] { register }
                : operand.Registers)
            .Distinct()
            .ToArray();

    private static Aarch64RegisterView[] GetInputRegisters(Aarch64Instruction instruction) =>
        instruction.Operands
            .Where(operand => operand.Direction is Aarch64OperandDirection.Input or Aarch64OperandDirection.InputOutput)
            .SelectMany(operand => operand.Register is { } register
                ? new[] { register }
                : operand.Registers)
            .Where(register => register.Class == Aarch64RegisterClass.General)
            .Distinct()
            .ToArray();

    private static bool HasStackBaseRegisterOrMemoryInput(
        Aarch64Instruction instruction,
        RouteState state)
    {
        if (GetInputRegisters(instruction).Any(register => HasStackBaseProvenance(register, state)))
        {
            return true;
        }

        foreach (var operand in instruction.Operands.Where(operand =>
                     operand.Kind == Aarch64OperandKind.Memory && operand.Memory is not null))
        {
            var memory = operand.Memory!;
            if (state.StackBaseSpills.Count == 0)
            {
                continue;
            }

            if (memory.Index is { } index)
            {
                if (HasStackBaseProvenance(memory.Base, state)
                    || HasStackBaseProvenance(index, state))
                {
                    return true;
                }

                continue;
            }

            if (!HasStackBaseProvenance(memory.Base, state))
            {
                continue;
            }

            if (!TryGetMemoryBaseStackOffset(memory, state, out var baseOffset)
                || !TryGetStackMemoryAddress(memory, baseOffset, out var address)
                || !TryGetMemoryTransferWidth(instruction, memory, out var transferWidth)
                || address > long.MaxValue - transferWidth)
            {
                return true;
            }

            var end = address + transferWidth;
            if (state.StackBaseSpills.Keys.Any(slot =>
                    slot <= long.MaxValue - sizeof(ulong)
                    && address < slot + sizeof(ulong)
                    && slot < end))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryGetMemoryTransferWidth(
        Aarch64Instruction instruction,
        Aarch64MemoryReference memory,
        out int transferWidth)
    {
        transferWidth = memory.AccessSize;
        if (transferWidth <= 0)
        {
            return false;
        }

        var pairMnemonic = instruction.Mnemonic.ToUpperInvariant() is
            "LDP" or "LDNP" or "LDPSW" or "STP" or "STNP"
                or "LDXP" or "LDAXP" or "STXP" or "STLXP";
        var pairOperands = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.RegisterPair
                && !operand.IsImplicit
                && operand.Direction is Aarch64OperandDirection.Input
                    or Aarch64OperandDirection.Output
                    or Aarch64OperandDirection.InputOutput)
            .ToArray();
        if (!pairMnemonic && pairOperands.Length == 0)
        {
            return true;
        }

        if (pairOperands.Length > 1 || (!pairMnemonic && pairOperands.Length != 1))
        {
            return false;
        }

        IReadOnlyList<Aarch64RegisterView> lanes;
        if (pairMnemonic)
        {
            var laneDirection = instruction.Mnemonic.ToUpperInvariant() is
                "STP" or "STNP" or "STXP" or "STLXP"
                    ? Aarch64OperandDirection.Input
                    : Aarch64OperandDirection.Output;
            lanes = instruction.Operands
                .Where(operand => (operand.Kind is Aarch64OperandKind.Register or Aarch64OperandKind.RegisterPair)
                    && !operand.IsImplicit
                    && operand.Direction == laneDirection)
                .SelectMany(operand => operand.Register is { } register
                    ? new[] { register }
                    : operand.Registers)
                .ToArray();
        }
        else
        {
            lanes = pairOperands[0].Register is { } register
                ? new[] { register }
                : pairOperands[0].Registers;
        }

        if (lanes.Count != 2 || transferWidth > int.MaxValue / lanes.Count)
        {
            return false;
        }

        transferWidth = checked(transferWidth * lanes.Count);
        return true;
    }

    private static bool HasStackBaseCallArgument(RouteState state)
    {
        // BL/BLR operands do not enumerate the AAPCS argument registers. Any
        // tracked selected-frame pointer in X0-X8 can therefore be retained or
        // written by the callee even when the call instruction has no explicit
        // memory operand.
        for (var register = 0; register <= 8; register++)
        {
            if (state.RegisterStackBases[register] is not null
                || state.RegisterStackBaseUnknown[register])
            {
                return true;
            }
        }

        return false;
    }

    private static HashSet<int> GetEntryRoots(
        ElfFile file,
        IReadOnlyList<string> sectionNames,
        IReadOnlyList<(ulong Address, Aarch64Instruction Instruction)> instructions,
        Dictionary<ulong, int> indexByAddress,
        BoundedRelocationOffsetIndex relocations,
        IReadOnlyList<(ulong Start, ulong End)>? functionEntryRanges,
        bool requireKnownRootInstructions,
        IReadOnlyList<(ulong Start, ulong End)>? noInteriorEntryRanges,
        IReadOnlyList<(ulong Start, ulong End)>? entryRootForbiddenRanges,
        out bool valid)
    {
        var roots = new HashSet<int>();
        var lifecycleArrayBudget = new LifecycleArrayWorkBudget();
        var rootsValid = true;
        foreach (var function in file.FunctionSymbols)
        {
            if (function.SectionIndex != 0)
            {
                AddRoot(function.Value);
            }
        }

        if (functionEntryRanges is not null)
        {
            foreach (var range in functionEntryRanges)
            {
                AddRoot(range.Start);
            }
        }

        // ET_DYN shared objects are entered through loader-resolved symbols,
        // not through e_entry. In particular, the common zero value may fall
        // inside an executable PT_LOAD that also carries ELF metadata; it is
        // not a runtime instruction root. Executable ELF kinds retain the
        // header entry root, including an entry value of zero.
        if (file.Kind != ElfFileKind.SharedObject)
        {
            AddRoot(file.Header.Entry);
        }
        foreach (var entry in file.DynamicEntries.Where(entry => entry.Tag is ElfConstants.DtInit or ElfConstants.DtFini))
        {
            AddRoot(entry.Value);
        }

        foreach (var pair in new[]
        {
            (ElfConstants.DtPreinitArray, ElfConstants.DtPreinitArraySz),
            (ElfConstants.DtInitArray, ElfConstants.DtInitArraySz),
            (ElfConstants.DtFiniArray, ElfConstants.DtFiniArraySz),
        })
        {
            var address = file.DynamicEntries.Where(entry => entry.Tag == pair.Item1).Select(entry => entry.Value).SingleOrDefault();
            var size = file.DynamicEntries.Where(entry => entry.Tag == pair.Item2).Select(entry => entry.Value).SingleOrDefault();
            AddArrayRoots(address, size);
        }

        for (var index = 0; index < file.SectionHeaders.Count; index++)
        {
            var section = file.SectionHeaders[index];
            var name = sectionNames[index];
            if (section.Type is ElfConstants.ShtPreinitArray or ElfConstants.ShtInitArray or ElfConstants.ShtFiniArray
                || name.StartsWith(".preinit_array", StringComparison.Ordinal)
                || name.StartsWith(".init_array", StringComparison.Ordinal)
                || name.StartsWith(".fini_array", StringComparison.Ordinal)
                || name.StartsWith(".ctors", StringComparison.Ordinal)
                || name.StartsWith(".dtors", StringComparison.Ordinal))
            {
                AddArrayRoots(section.Address, section.Size);
            }
        }

        foreach (var indexedRelocation in relocations.Rows)
        {
            var relocation = indexedRelocation.Relocation;
            if (relocation.Type == ElfConstants.RArm64IRelative && relocation.Addend >= 0)
            {
                AddRoot(checked((ulong)relocation.Addend));
            }
        }

        // A defined, non-local dynamic symbol can be found by the loader or
        // referenced by another image even when ELF classifies it as NOTYPE,
        // OBJECT, or a zero-sized FUNC. Treat each such executable address as
        // an entry root; AddRoot ignores ordinary non-executable data values
        // and fails closed for uncovered PF_X addresses.
        foreach (var symbol in file.DynamicSymbols.Where(symbol =>
                     symbol.SectionIndex != 0
                     && (symbol.Info >> 4) != 0))
        {
            AddRoot(symbol.Value);
        }

        if (roots.Count == 0 && instructions.Count > 0)
        {
            AddRoot(instructions[0].Address);
        }

        valid = rootsValid;
        return roots;

        void AddRoot(ulong address)
        {
            if (entryRootForbiddenRanges is not null
                && entryRootForbiddenRanges.Any(range => address >= range.Start && address < range.End))
            {
                rootsValid = false;
                return;
            }

            if (noInteriorEntryRanges is not null
                && noInteriorEntryRanges.Any(range => address > range.Start && address < range.End))
            {
                rootsValid = false;
                return;
            }

            if (indexByAddress.TryGetValue(address, out var index))
            {
                roots.Add(index);
            }
            else if (requireKnownRootInstructions && IsExecutableLoadAddress(file, address))
            {
                rootsValid = false;
            }
        }

        void AddArrayRoots(ulong address, ulong size)
        {
            if (size == 0)
            {
                return;
            }

            if (size % sizeof(ulong) != 0
                || size > 1024 * 1024
                || !file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(address), size, out var offset)
                || offset.Value > (ulong)file.Bytes.Length
                || size > (ulong)file.Bytes.Length - offset.Value)
            {
                rootsValid = false;
                return;
            }

            if (!lifecycleArrayBudget.TryReserve(address, size, out var alreadyScanned))
            {
                rootsValid = false;
                return;
            }

            if (alreadyScanned)
            {
                return;
            }

            for (ulong relative = 0; relative < size; relative += sizeof(ulong))
            {
                var slotAddress = address + relative;
                if (!TryReadLifecycleArrayPointer(file, slotAddress, relocations, out var target))
                {
                    rootsValid = false;
                    return;
                }

                if (target is 0 or ulong.MaxValue)
                {
                    continue;
                }

                AddRoot(target);
            }
        }
    }

    private static bool IsExecutableLoadAddress(ElfFile file, ulong address) =>
        file.ProgramHeaders.Any(header => header.Type == ElfConstants.PtLoad
            && (header.Flags & ElfConstants.PfX) != 0
            && address >= header.VirtualAddress
            && address - header.VirtualAddress < header.MemorySize);

    internal static bool TryReadLifecycleArrayPointer(
        ElfFile file,
        ulong slotAddress,
        BoundedRelocationOffsetIndex relocations,
        out ulong target)
    {
        target = default;
        if (!file.LoadMap.TryVirtualAddressToFileOffset(
                new VirtualAddress(slotAddress),
                sizeof(ulong),
                out var offset)
            || offset.Value > (ulong)file.Bytes.Length
            || sizeof(ulong) > (ulong)file.Bytes.Length - offset.Value)
        {
            return false;
        }

        var rawTarget = BinaryPrimitives.ReadUInt64LittleEndian(file.Bytes.Span.Slice(
            checked((int)offset.Value), sizeof(ulong)));
        return relocations.TryResolve(file, slotAddress, rawTarget, out target);
    }

    private static bool IsUnsafeReturn(
        LinkValue value,
        ulong returnInstructionAddress,
        LinkValueSafetyContext safety)
    {
        if (value.Kind == LinkValueKind.Unknown)
        {
            return true;
        }

        if (value.MayBeSelectedCallContinuation
            && IsInside(safety.SelectedFunction, returnInstructionAddress))
        {
            return true;
        }

        if (safety.IsUnsafeDestination(value))
        {
            return true;
        }

        return value.Kind == LinkValueKind.Address
            && IsInside(safety.SelectedFunction, value.Address)
            && !value.SelectedCallContinuation;
    }

    private static bool IsUnsafeExit(
        LinkValue value,
        LinkValueSafetyContext safety) =>
        value.Kind == LinkValueKind.Unknown
        || value.MayBeSelectedCallContinuation
        || safety.IsUnsafeDestination(value)
        || value.Kind == LinkValueKind.Address
            && IsInside(safety.SelectedFunction, value.Address);

    private static bool IsUndecodedExecutableAddress(
        ElfFile file,
        ulong address,
        Dictionary<ulong, int> decodedInstructionByAddress) =>
        IsExecutableLoadAddress(file, address)
        && !decodedInstructionByAddress.ContainsKey(address);

    private static bool IsInside(ElfFunctionSymbol function, ulong address) =>
        address >= function.Value && address - function.Value < function.Size;

    private static bool IsLinkRegister(Aarch64RegisterView register) =>
        register.Class == Aarch64RegisterClass.General
        && register.Index == 30
        && register.Width == 64
        && register.Role == Aarch64RegisterRole.None;

    private static bool IsLinkRegisterIndex(Aarch64RegisterView register) =>
        register.Class == Aarch64RegisterClass.General
        && register.Index == 30
        && register.Role == Aarch64RegisterRole.None;

    private readonly record struct RouteEdge(int TargetIndex, bool IsCallTarget);

    private enum LinkValueKind
    {
        SafeExit,
        Address,
        Unknown,
    }

    private readonly record struct LinkValue(
        LinkValueKind Kind,
        ulong Address,
        bool SelectedCallContinuation,
        bool MayBeSelectedCallContinuation,
        bool IsCallContinuation)
    {
        public static LinkValue SafeExit => new(LinkValueKind.SafeExit, 0, false, false, false);

        public static LinkValue Unknown => new(LinkValueKind.Unknown, 0, false, false, false);

        public static LinkValue FromAddress(
            ulong address,
            bool selectedCallContinuation,
            bool isCallContinuation) =>
            new(LinkValueKind.Address, address, selectedCallContinuation, selectedCallContinuation, isCallContinuation);

        public static LinkValue Merge(LinkValue left, LinkValue right, LinkValueSafetyContext safety)
        {
            if (left == right)
            {
                return left;
            }

            if (left.Kind == LinkValueKind.Unknown || right.Kind == LinkValueKind.Unknown)
            {
                return Unknown;
            }

            if (IsSafeTerminal(left, safety) && IsSafeTerminal(right, safety))
            {
                return new LinkValue(
                    LinkValueKind.SafeExit,
                    0,
                    false,
                    left.MayBeSelectedCallContinuation
                        || right.MayBeSelectedCallContinuation
                        || left.SelectedCallContinuation
                        || right.SelectedCallContinuation,
                    false);
            }

            return Unknown;
        }

        private static bool IsSafeTerminal(LinkValue value, LinkValueSafetyContext safety) =>
            value.Kind == LinkValueKind.SafeExit
            || value.Kind == LinkValueKind.Address
                && !safety.IsUnsafeDestination(value)
                && (!IsInside(safety.SelectedFunction, value.Address) || value.SelectedCallContinuation);
    }

    private readonly record struct LinkValueSafetyContext(
        ElfFile File,
        ElfFunctionSymbol SelectedFunction,
        Dictionary<ulong, int> DecodedInstructionByAddress,
        AddressRangeIndex NoInteriorEntryRanges,
        AddressRangeIndex WholeProtectedRanges,
        AddressRangeIndex IntraFunctionOwnerRanges,
        AddressRangeIndex RecognizedTerminalStarts)
    {
        public bool IsUnsafeDestination(LinkValue value)
        {
            if (value.Kind != LinkValueKind.Address)
            {
                return false;
            }

            var address = value.Address;
            // A source-validated Go terminal-undefined suffix is intentionally
            // absent from the decoded instruction map. Preserve only the exact
            // authentic BL/BLR continuation to that suffix start; an ADR,
            // branch target, root, or continuation into its interior remains
            // forbidden by the producer's ingress checks and this predicate.
            var isRecognizedTerminalContinuation = value.IsCallContinuation
                && RecognizedTerminalStarts.Contains(address, includeRangeStart: true);
            var isUndecodedExecutable = IsUndecodedExecutableAddress(
                File,
                address,
                DecodedInstructionByAddress);
            return isUndecodedExecutable && !isRecognizedTerminalContinuation
                || WholeProtectedRanges.Contains(address, includeRangeStart: true)
                || NoInteriorEntryRanges.Contains(address, includeRangeStart: false)
                || IntraFunctionOwnerRanges.Contains(address, includeRangeStart: true)
                    && !value.IsCallContinuation;
        }
    }

    private sealed class AddressRangeIndex
    {
        private static readonly AddressRangeIndex Empty = new([], []);
        private readonly (ulong Start, ulong End)[] ranges;
        private readonly ulong[] prefixMaxEnds;

        private AddressRangeIndex((ulong Start, ulong End)[] ranges, ulong[] prefixMaxEnds)
        {
            this.ranges = ranges;
            this.prefixMaxEnds = prefixMaxEnds;
        }

        public static AddressRangeIndex Create(IReadOnlyList<(ulong Start, ulong End)>? source)
        {
            if (source is null || source.Count == 0)
            {
                return Empty;
            }

            var ranges = source
                .Where(range => range.Start < range.End)
                .OrderBy(range => range.Start)
                .ThenBy(range => range.End)
                .ToArray();
            if (ranges.Length == 0)
            {
                return Empty;
            }

            var prefixMaxEnds = new ulong[ranges.Length];
            var maxEnd = 0UL;
            for (var index = 0; index < ranges.Length; index++)
            {
                maxEnd = Math.Max(maxEnd, ranges[index].End);
                prefixMaxEnds[index] = maxEnd;
            }

            return new AddressRangeIndex(ranges, prefixMaxEnds);
        }

        public static AddressRangeIndex CreateStarts(IReadOnlyList<(ulong Start, ulong End)>? source)
        {
            if (source is null || source.Count == 0)
            {
                return Empty;
            }

            var starts = source
                .Where(range => range.Start < range.End)
                .Select(range => (range.Start, End: checked(range.Start + 1)))
                .ToArray();
            return Create(starts);
        }

        public bool Contains(ulong address, bool includeRangeStart)
        {
            var low = 0;
            var high = ranges.Length;
            while (low < high)
            {
                var middle = low + ((high - low) / 2);
                var startsBeforeAddress = includeRangeStart
                    ? ranges[middle].Start <= address
                    : ranges[middle].Start < address;
                if (startsBeforeAddress)
                {
                    low = middle + 1;
                }
                else
                {
                    high = middle;
                }
            }

            return low > 0 && prefixMaxEnds[low - 1] > address;
        }
    }

    private readonly record struct SavedLinkValue(LinkValue LinkRegister, ulong? Address);

    private sealed class StackSlotWorkBudget
    {
        private readonly long maximum;
        private long used;

        public StackSlotWorkBudget(long maximum)
        {
            this.maximum = maximum;
        }

        public bool Exceeded { get; set; }

        public bool TryCharge(int slots) => TryCharge((long)slots);

        public bool TryCharge(long slots)
        {
            if (Exceeded || slots < 0 || slots > maximum - used)
            {
                Exceeded = true;
                return false;
            }

            used += slots;
            return true;
        }
    }

    private sealed class CallStackEffectAnalyzer
    {
        private readonly ElfFile file;
        private readonly ElfFunctionSymbol selectedFunction;
        private readonly IReadOnlyList<(ulong Address, Aarch64Instruction Instruction)> instructions;
        private readonly IReadOnlyDictionary<ulong, int> indexByAddress;
        private readonly IReadOnlyList<(ulong Start, ulong End)> functionEntryRanges;
        private readonly BoundedRelocationOffsetIndex relocations;
        private readonly IReadOnlySet<ulong> validatedAapcsCallTargets;
        private readonly IReadOnlySet<ulong> validatedAapcsCallSites;
        private readonly LinkValueSafetyContext linkValueSafety;
        private readonly StackSlotWorkBudget stackSlotWork;
        private readonly Dictionary<ulong, CallTargetBody?> bodyByEntry = [];
        private readonly HashSet<ulong> activeEntries = [];
        private long instructionWork;

        public CallStackEffectAnalyzer(
            ElfFile file,
            ElfFunctionSymbol selectedFunction,
            IReadOnlyList<(ulong Address, Aarch64Instruction Instruction)> instructions,
            IReadOnlyDictionary<ulong, int> indexByAddress,
            IReadOnlyList<(ulong Start, ulong End)> functionEntryRanges,
            BoundedRelocationOffsetIndex relocations,
            IReadOnlySet<ulong> validatedAapcsCallTargets,
            IReadOnlySet<ulong> validatedAapcsCallSites,
            LinkValueSafetyContext linkValueSafety,
            StackSlotWorkBudget stackSlotWork)
        {
            this.file = file;
            this.selectedFunction = selectedFunction;
            this.instructions = instructions;
            this.indexByAddress = indexByAddress;
            this.functionEntryRanges = functionEntryRanges;
            this.relocations = relocations;
            this.validatedAapcsCallTargets = validatedAapcsCallTargets;
            this.validatedAapcsCallSites = validatedAapcsCallSites;
            this.linkValueSafety = linkValueSafety;
            this.stackSlotWork = stackSlotWork;
        }

        public bool TryApply(
            ulong callAddress,
            Aarch64Instruction call,
            RouteState callerState,
            out bool preservesAapcsCalleeSavedRegisters,
            out bool preservesSimulatedRegisterStackBases)
        {
            preservesAapcsCalleeSavedRegisters = false;
            preservesSimulatedRegisterStackBases = false;
            var hasTarget = TryGetCallTarget(call, callerState, out var target);
            var validatedAapcsCallSite = call.IsIndirectCall
                && call.Mnemonic.Equals("BLR", StringComparison.OrdinalIgnoreCase)
                && validatedAapcsCallSites.Contains(callAddress);
            if (!hasTarget && !validatedAapcsCallSite)
            {
                return false;
            }

            var validatedAapcsTarget = hasTarget && validatedAapcsCallTargets.Contains(target);
            preservesAapcsCalleeSavedRegisters = validatedAapcsTarget || validatedAapcsCallSite;
            if (callerState.StackBaseEscaped
                || HasStackBaseCallArgument(callerState)
                || HasStackBaseRegisterOrMemoryInput(call, callerState))
            {
                return false;
            }

            if (validatedAapcsTarget || validatedAapcsCallSite)
            {
                return CanPreserveCallerStackFactsAcrossAapcsCall(callerState);
            }

            if (!IsExecutableLoadAddress(file, target))
            {
                return false;
            }

            if (!TryGetCallTargetBody(target, out var body)
                || !activeEntries.Add(target))
            {
                return false;
            }

            try
            {
                if (!TrySimulateCallTarget(body, callerState))
                {
                    return false;
                }

                preservesSimulatedRegisterStackBases = true;
                return true;
            }
            finally
            {
                activeEntries.Remove(target);
            }
        }

        private static bool CanPreserveCallerStackFactsAcrossAapcsCall(RouteState callerState)
        {
            if (callerState.StackPointerOffset is not { } entryStackPointer
                || callerState.StackBaseSpills.Count > 0
                || callerState.StackSlots.Keys.Any(slot => slot < entryStackPointer)
                || callerState.RegisterAddressSpills.Keys.Any(slot => slot < entryStackPointer))
            {
                return false;
            }

            for (var register = 0; register <= 29; register++)
            {
                if (callerState.RegisterStackBases[register] is not null
                    || callerState.RegisterStackBaseUnknown[register])
                {
                    return false;
                }
            }

            return true;
        }

        private bool TrySimulateCallTarget(CallTargetBody body, RouteState callerState)
        {
            if (callerState.StackPointerOffset is not { } entryStackPointer)
            {
                return false;
            }

            var incoming = new RouteState?[body.Instructions.Count];
            var pending = new Queue<int>();
            incoming[0] = callerState.Clone(stackSlotWork);
            pending.Enqueue(0);
            RouteState? returned = null;
            var updates = 0;
            var updateLimit = Math.Min((long)body.Instructions.Count * 64 + 64, int.MaxValue);
            while (pending.Count > 0)
            {
                if (++instructionWork > MaximumCallEffectInstructionWork)
                {
                    return false;
                }

                var index = pending.Dequeue();
                if (incoming[index] is not { } before)
                {
                    return false;
                }

                if (body.HasUnmodeledTransfer[index])
                {
                    return false;
                }

                var row = body.Instructions[index];
                var after = Transfer(
                    file,
                    selectedFunction,
                    row.Address,
                    row.Instruction,
                    before,
                    relocations,
                    stackSlotWork,
                    this);
                if (stackSlotWork.Exceeded)
                {
                    return false;
                }

                if (body.IsReturn[index])
                {
                    if (after.StackPointerOffset != entryStackPointer)
                    {
                        return false;
                    }

                    if (returned is null)
                    {
                        returned = after.Clone(stackSlotWork);
                    }
                    else
                    {
                        returned.MergeFrom(after, linkValueSafety, stackSlotWork);
                    }

                    if (stackSlotWork.Exceeded)
                    {
                        return false;
                    }
                }

                foreach (var successor in body.Successors[index])
                {
                    var outgoing = after.Clone(stackSlotWork);
                    if (stackSlotWork.Exceeded)
                    {
                        return false;
                    }

                    if (incoming[successor] is null)
                    {
                        incoming[successor] = outgoing;
                        pending.Enqueue(successor);
                        continue;
                    }

                    if (incoming[successor]!.MergeFrom(outgoing, linkValueSafety, stackSlotWork))
                    {
                        pending.Enqueue(successor);
                        updates++;
                        if (updates > updateLimit)
                        {
                            return false;
                        }
                    }

                    if (stackSlotWork.Exceeded)
                    {
                        return false;
                    }
                }
            }

            if (returned is null)
            {
                return false;
            }

            if (returned.StackBaseEscaped)
            {
                // A callee path with an untracked or conflicting stack-base
                // escape cannot be summarized. Let the caller invalidate its
                // saved slots instead of treating a missing spill as clean.
                return false;
            }

            // Only caller-owned slot identities survive a return. Callee frame
            // saves are dead at this boundary and cannot become caller facts.
            var originalSlots = callerState.StackSlots.ToArray();
            foreach (var original in originalSlots)
            {
                if (returned.StackSlots.TryGetValue(original.Key, out var finalValue)
                    && finalValue == original.Value)
                {
                    continue;
                }

                callerState.StackSlots.Remove(original.Key);
            }

            var originalSpills = callerState.StackBaseSpills.ToArray();
            foreach (var original in originalSpills)
            {
                if (returned.StackBaseSpills.TryGetValue(original.Key, out var finalValue)
                    && finalValue == original.Value)
                {
                    continue;
                }

                callerState.StackBaseSpills.Remove(original.Key);
                callerState.StackBaseEscaped = true;
            }

            if (!stackSlotWork.TryCharge(returned.StackBaseSpills.Count))
            {
                return false;
            }

            foreach (var returnedSpill in returned.StackBaseSpills)
            {
                SaveStackBaseSpill(
                    callerState,
                    returnedSpill.Key,
                    returnedSpill.Value,
                    stackSlotWork);
                if (stackSlotWork.Exceeded)
                {
                    return false;
                }
            }

            var originalAddressSpills = callerState.RegisterAddressSpills.ToArray();
            foreach (var original in originalAddressSpills)
            {
                if (returned.RegisterAddressSpills.TryGetValue(original.Key, out var finalValue)
                    && finalValue == original.Value)
                {
                    continue;
                }

                callerState.RegisterAddressSpills.Remove(original.Key);
            }

            for (var register = 0; register <= 29; register++)
            {
                callerState.RegisterStackBases[register] = returned.RegisterStackBases[register];
                callerState.RegisterStackBaseUnknown[register] = returned.RegisterStackBaseUnknown[register];
            }

            return true;
        }

        private bool TryGetCallTargetBody(ulong target, out CallTargetBody body)
        {
            if (bodyByEntry.TryGetValue(target, out var cached))
            {
                body = cached!;
                return cached is not null;
            }

            var ends = new HashSet<ulong>();
            foreach (var symbol in file.FunctionSymbols)
            {
                if (symbol.Value == target
                    && symbol.Size > 0
                    && symbol.TryGetEnd(out var symbolEnd))
                {
                    ends.Add(symbolEnd);
                }
            }

            foreach (var range in functionEntryRanges)
            {
                if (range.Start == target && range.End > range.Start)
                {
                    ends.Add(range.End);
                }
            }

            if (ends.Count != 1)
            {
                bodyByEntry[target] = null;
                body = null!;
                return false;
            }

            var end = ends.Single();
            if (end <= target
                || (end - target) % sizeof(uint) != 0
                || (end - target) / sizeof(uint) > MaximumInstructions)
            {
                bodyByEntry[target] = null;
                body = null!;
                return false;
            }

            var count = checked((int)((end - target) / sizeof(uint)));
            var rows = new (ulong Address, Aarch64Instruction Instruction)[count];
            for (var index = 0; index < count; index++)
            {
                var address = checked(target + checked((ulong)index * sizeof(uint)));
                if (!IsExecutableLoadAddress(file, address)
                    || !indexByAddress.TryGetValue(address, out var instructionIndex))
                {
                    bodyByEntry[target] = null;
                    body = null!;
                    return false;
                }

                rows[index] = instructions[instructionIndex];
            }

            var localIndexByAddress = rows
                .Select((row, index) => (row.Address, index))
                .ToDictionary(row => row.Address, row => row.index);
            var successors = new int[count][];
            var isReturn = new bool[count];
            var hasUnmodeledTransfer = new bool[count];
            for (var index = 0; index < count; index++)
            {
                var row = rows[index];
                var instruction = row.Instruction;
                var edges = new List<int>(2);
                var hasFallthrough = index + 1 < count;
                switch (instruction.ControlFlow)
                {
                    case Aarch64ControlFlowKind.Return:
                        isReturn[index] = true;
                        break;
                    case Aarch64ControlFlowKind.DirectBranch:
                        if (!AddInternalTarget(instruction.DirectTarget))
                        {
                            hasUnmodeledTransfer[index] = true;
                        }

                        break;
                    case Aarch64ControlFlowKind.ConditionalBranch:
                        if (!AddInternalTarget(instruction.DirectTarget)
                            || !AddFallthrough())
                        {
                            hasUnmodeledTransfer[index] = true;
                        }

                        break;
                    case Aarch64ControlFlowKind.DirectCall:
                        // The bounded call effect is applied by Transfer; only
                        // the returning continuation is part of this CFG.
                        hasUnmodeledTransfer[index] = !AddFallthrough();
                        break;
                    case Aarch64ControlFlowKind.IndirectBranch when instruction.IsIndirectCall:
                        hasUnmodeledTransfer[index] = !AddFallthrough();
                        break;
                    case Aarch64ControlFlowKind.IndirectBranch:
                        hasUnmodeledTransfer[index] = true;
                        break;
                    default:
                        hasUnmodeledTransfer[index] = !AddFallthrough();
                        break;
                }

                successors[index] = edges.Distinct().ToArray();

                bool AddFallthrough()
                {
                    if (!hasFallthrough)
                    {
                        return false;
                    }

                    edges.Add(index + 1);
                    return true;
                }

                bool AddInternalTarget(ulong? targetAddress)
                {
                    if (targetAddress is { } address
                        && localIndexByAddress.TryGetValue(address, out var targetIndex))
                    {
                        edges.Add(targetIndex);
                        return true;
                    }

                    return false;
                }
            }

            body = new CallTargetBody(rows, successors, isReturn, hasUnmodeledTransfer);
            bodyByEntry[target] = body;
            return true;
        }

        private static bool TryGetCallTarget(
            Aarch64Instruction instruction,
            RouteState state,
            out ulong target)
        {
            target = default;
            if (instruction.ControlFlow == Aarch64ControlFlowKind.DirectCall)
            {
                if (instruction.DirectTarget is not { } directTarget)
                {
                    return false;
                }

                target = directTarget;
                return true;
            }

            if (!instruction.IsIndirectCall
                || !instruction.Mnemonic.Equals("BLR", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            var targetRegisters = instruction.Operands
                .Where(operand => operand.Direction == Aarch64OperandDirection.Input
                    && operand.Kind == Aarch64OperandKind.Register
                    && operand.Register is
                    {
                        Class: Aarch64RegisterClass.General,
                        Width: 64,
                        Role: Aarch64RegisterRole.None,
                    })
                .Select(operand => operand.Register!.Value.Index)
                .Distinct()
                .Take(2)
                .ToArray();
            if (targetRegisters.Length != 1
                || targetRegisters[0] >= state.RegisterAddresses.Length
                || state.RegisterAddresses[targetRegisters[0]] is not { } indirectTarget)
            {
                return false;
            }

            target = indirectTarget;
            return true;
        }

        private sealed record CallTargetBody(
            IReadOnlyList<(ulong Address, Aarch64Instruction Instruction)> Instructions,
            int[][] Successors,
            bool[] IsReturn,
            bool[] HasUnmodeledTransfer);
    }

    private sealed class RouteState
    {
        public LinkValue LinkRegister { get; set; }

        public ulong?[] RegisterAddresses { get; }

        public long?[] RegisterStackBases { get; }

        public bool[] RegisterStackBaseUnknown { get; }

        public long? StackPointerOffset { get; set; }

        public bool StackBaseEscaped { get; set; }

        public Dictionary<long, SavedLinkValue> StackSlots { get; }

        public Dictionary<long, long> StackBaseSpills { get; }

        public Dictionary<long, ulong> RegisterAddressSpills { get; }

        private RouteState(
            LinkValue linkRegister,
            ulong?[] registerAddresses,
            long?[] registerStackBases,
            bool[] registerStackBaseUnknown,
            long? stackPointerOffset,
            bool stackBaseEscaped,
            Dictionary<long, SavedLinkValue> stackSlots,
            Dictionary<long, long> stackBaseSpills,
            Dictionary<long, ulong> registerAddressSpills)
        {
            LinkRegister = linkRegister;
            RegisterAddresses = registerAddresses;
            RegisterStackBases = registerStackBases;
            RegisterStackBaseUnknown = registerStackBaseUnknown;
            StackPointerOffset = stackPointerOffset;
            StackBaseEscaped = stackBaseEscaped;
            StackSlots = stackSlots;
            StackBaseSpills = stackBaseSpills;
            RegisterAddressSpills = registerAddressSpills;
        }

        public static RouteState CreateEntry() => new(
            LinkValue.SafeExit,
            new ulong?[32],
            new long?[32],
            new bool[32],
            0,
            false,
            new Dictionary<long, SavedLinkValue>(),
            new Dictionary<long, long>(),
            new Dictionary<long, ulong>());

        public void SetLinkRegister(
            ulong address,
            bool selectedCallContinuation,
            bool isCallContinuation)
        {
            LinkRegister = LinkValue.FromAddress(address, selectedCallContinuation, isCallContinuation);
            RegisterAddresses[30] = address;
        }

        public RouteState CreateCalleeEntry()
        {
            var callee = CreateEntry();
            callee.LinkRegister = LinkRegister;
            callee.RegisterAddresses[30] = RegisterAddresses[30];
            return callee;
        }

        public RouteState Clone(StackSlotWorkBudget stackSlotWork)
        {
            stackSlotWork.TryCharge(checked((long)StackSlots.Count
                + StackBaseSpills.Count
                + RegisterAddressSpills.Count));
            return new RouteState(
                LinkRegister,
                (ulong?[])RegisterAddresses.Clone(),
                (long?[])RegisterStackBases.Clone(),
                (bool[])RegisterStackBaseUnknown.Clone(),
                StackPointerOffset,
                StackBaseEscaped,
                new Dictionary<long, SavedLinkValue>(StackSlots),
                new Dictionary<long, long>(StackBaseSpills),
                new Dictionary<long, ulong>(RegisterAddressSpills));
        }

        public bool MergeFrom(
            RouteState other,
            LinkValueSafetyContext safety,
            StackSlotWorkBudget stackSlotWork)
        {
            if (!stackSlotWork.TryCharge(checked((long)StackSlots.Count
                    + other.StackSlots.Count
                    + StackBaseSpills.Count
                    + other.StackBaseSpills.Count
                    + RegisterAddressSpills.Count
                    + other.RegisterAddressSpills.Count)))
            {
                return false;
            }

            var changed = false;
            if (other.StackBaseEscaped && !StackBaseEscaped)
            {
                StackBaseEscaped = true;
                changed = true;
            }

            var mergedLink = LinkValue.Merge(LinkRegister, other.LinkRegister, safety);
            if (mergedLink != LinkRegister)
            {
                LinkRegister = mergedLink;
                changed = true;
            }

            for (var index = 0; index < RegisterAddresses.Length; index++)
            {
                if (RegisterAddresses[index] != other.RegisterAddresses[index]
                    && RegisterAddresses[index] is not null)
                {
                    RegisterAddresses[index] = null;
                    changed = true;
                }

                var currentHasStackBase = RegisterStackBases[index] is not null
                    || RegisterStackBaseUnknown[index];
                var otherHasStackBase = other.RegisterStackBases[index] is not null
                    || other.RegisterStackBaseUnknown[index];
                var sameKnownStackBase = !RegisterStackBaseUnknown[index]
                    && !other.RegisterStackBaseUnknown[index]
                    && RegisterStackBases[index] == other.RegisterStackBases[index];
                if ((currentHasStackBase || otherHasStackBase) && !sameKnownStackBase)
                {
                    if (RegisterStackBases[index] is not null)
                    {
                        RegisterStackBases[index] = null;
                        changed = true;
                    }

                    if (!RegisterStackBaseUnknown[index])
                    {
                        RegisterStackBaseUnknown[index] = true;
                        changed = true;
                    }
                }
            }

            if (StackPointerOffset != other.StackPointerOffset && StackPointerOffset is not null)
            {
                StackPointerOffset = null;
                changed = true;
            }

            foreach (var spill in StackBaseSpills.ToArray())
            {
                if (!other.StackBaseSpills.TryGetValue(spill.Key, out var otherBase)
                    || otherBase != spill.Value)
                {
                    StackBaseSpills.Remove(spill.Key);
                    StackBaseEscaped = true;
                    changed = true;
                }
            }

            if (other.StackBaseSpills.Any(spill => !StackBaseSpills.ContainsKey(spill.Key)))
            {
                if (!StackBaseEscaped)
                {
                    StackBaseEscaped = true;
                    changed = true;
                }
            }

            foreach (var spill in RegisterAddressSpills.ToArray())
            {
                if (!other.RegisterAddressSpills.TryGetValue(spill.Key, out var otherAddress)
                    || otherAddress != spill.Value)
                {
                    RegisterAddressSpills.Remove(spill.Key);
                    changed = true;
                }
            }

            foreach (var slot in StackSlots.Keys.ToArray())
            {
                if (!other.StackSlots.TryGetValue(slot, out var otherValue))
                {
                    StackSlots[slot] = new SavedLinkValue(LinkValue.Unknown, null);
                    changed = true;
                    continue;
                }

                var current = StackSlots[slot];
                var merged = new SavedLinkValue(
                    LinkValue.Merge(current.LinkRegister, otherValue.LinkRegister, safety),
                    current.Address == otherValue.Address ? current.Address : null);
                if (merged != current)
                {
                    StackSlots[slot] = merged;
                    changed = true;
                }
            }

            foreach (var slot in other.StackSlots)
            {
                if (StackSlots.ContainsKey(slot.Key))
                {
                    continue;
                }

                StackSlots[slot.Key] = new SavedLinkValue(LinkValue.Unknown, null);
                changed = true;
            }

            if (StackSlots.Count > MaximumStackSlots)
            {
                stackSlotWork.Exceeded = true;
            }

            return changed;
        }

    }
}
