using System.Buffers.Binary;
using UrProtect.Core.Aarch64Semantics;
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
    private const int MaximumInstructions = 65_536;
    private const int MaximumStackSlots = 4_096;
    private const long MaximumStackSlotWork = 1_048_576;

    public static bool IsClosed(
        ElfFile file,
        IReadOnlyList<string> sectionNames,
        ElfFunctionSymbol selectedFunction,
        IReadOnlyList<(ulong Address, Aarch64Instruction Instruction)> instructions)
    {
        if (instructions.Count == 0 || instructions.Count > MaximumInstructions)
        {
            return false;
        }

        var indexByAddress = instructions
            .Select((row, index) => (row.Address, index))
            .ToDictionary(row => row.Address, row => row.index);
        var successors = new List<RouteEdge>[instructions.Count];
        var externalExits = new bool[instructions.Count];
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
                    externalExits[index] = true;
                    break;
                default:
                    AddFallthrough();
                    break;
            }

            successors[index] = edges;

            void AddFallthrough()
            {
                if (hasFallthrough)
                {
                    edges.Add(new RouteEdge(nextIndex, IsCallTarget: false));
                }
                else if (instruction.ControlFlow is not Aarch64ControlFlowKind.Return
                    and not Aarch64ControlFlowKind.DirectBranch)
                {
                    externalExits[index] = true;
                }
            }

            void AddDirectTarget(ulong? target, bool isCallTarget)
            {
                if (target is { } address && indexByAddress.TryGetValue(address, out var targetIndex))
                {
                    edges.Add(new RouteEdge(targetIndex, isCallTarget));
                }
                else
                {
                    externalExits[index] = !isCallTarget;
                }
            }
        }

        var incoming = new RouteState?[instructions.Count];
        var pending = new Queue<int>();
        var stackSlotWork = new StackSlotWorkBudget(MaximumStackSlotWork);
        var entryRoots = GetEntryRoots(file, sectionNames, instructions, indexByAddress, out var entryRootsValid);
        if (!entryRootsValid)
        {
            return false;
        }

        foreach (var entry in entryRoots)
        {
            MergeAt(entry, RouteState.CreateEntry());
            if (stackSlotWork.Exceeded)
            {
                return false;
            }
        }

        // No code may be silently omitted from the source-only entry inventory:
        // every executable word must be reached from an ELF function/lifecycle
        // entry or from a decoded direct-control-flow edge.
        if (pending.Count == 0)
        {
            return false;
        }

        var updates = 0;
        var updateLimit = Math.Min((long)instructions.Count * 64 + 64, int.MaxValue);
        while (pending.Count > 0)
        {
            var index = pending.Dequeue();
            if (incoming[index] is not { } before)
            {
                return false;
            }

            var instruction = instructions[index].Instruction;
            var after = Transfer(
                file,
                selectedFunction,
                instructions[index].Address,
                instruction,
                before,
                stackSlotWork);
            if (stackSlotWork.Exceeded)
            {
                return false;
            }
            if (externalExits[index] && IsUnsafeExit(after.LinkRegister, selectedFunction))
            {
                return false;
            }

            if (instruction.ControlFlow == Aarch64ControlFlowKind.Return
                && IsUnsafeReturn(
                    after.LinkRegister,
                    selectedFunction,
                    instructions[index].Address))
            {
                return false;
            }

            foreach (var edge in successors[index])
            {
                var outgoing = edge.IsCallTarget
                    ? after.CreateCalleeEntry()
                    : after.Clone(stackSlotWork);
                if (stackSlotWork.Exceeded)
                {
                    return false;
                }

                if (!MergeAt(edge.TargetIndex, outgoing))
                {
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

        return incoming.All(state => state is not null);

        bool MergeAt(int targetIndex, RouteState outgoing)
        {
            if (incoming[targetIndex] is null)
            {
                incoming[targetIndex] = outgoing;
                pending.Enqueue(targetIndex);
                return false;
            }

            if (incoming[targetIndex]!.MergeFrom(outgoing, selectedFunction, stackSlotWork))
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
        StackSlotWorkBudget stackSlotWork)
    {
        var state = before.Clone(stackSlotWork);
        if (instruction.ControlFlow == Aarch64ControlFlowKind.DirectCall
            || instruction.ControlFlow == Aarch64ControlFlowKind.IndirectBranch
                && instruction.Properties.HasFlag(Aarch64InstructionProperties.Call))
        {
            var continuation = address <= ulong.MaxValue - sizeof(uint)
                ? address + sizeof(uint)
                : ulong.MaxValue;
            state.SetLinkRegister(
                continuation,
                IsInside(selectedFunction, continuation));
            // Inspect escaped stack pointers before the call invalidates the
            // caller's register provenance below.
            InvalidateEscapedStackSlotsAtCall(state, stackSlotWork);

            // This image-wide route walk carries no call-effect contract for
            // arbitrary callees. In particular, Go ABIInternal has no
            // callee-saved X19-X29, and unknown ABIs provide no preservation
            // guarantee. Match the indirect-call provenance rule by discarding
            // all general-register provenance through X29 at each call.
            for (var register = 0; register <= 29; register++)
            {
                state.RegisterAddresses[register] = null;
                state.RegisterStackBases[register] = null;
            }

            return state;
        }

        var stackHandled = TryTransferLinkRegisterStackAccess(instruction, state, stackSlotWork);
        var writtenRegisters = GetWrittenRegisters(instruction);
        foreach (var output in writtenRegisters)
        {
            if (output.Class != Aarch64RegisterClass.General || output.Role == Aarch64RegisterRole.Zero)
            {
                continue;
            }

            if (output.Role == Aarch64RegisterRole.StackPointer || output.Index == 31)
            {
                if (!stackHandled)
                {
                    TransferStackPointer(instruction, state, output);
                }

                continue;
            }

            if (output.Index == 30 && stackHandled)
            {
                continue;
            }

            var addressValue = output.Index == 30 && output.Width != 64
                ? null
                : TryGetWrittenAddress(file, instruction, state, out var knownAddress)
                ? knownAddress
                : (ulong?)null;
            var stackBase = TryGetWrittenStackBase(instruction, state, out var knownStackBase)
                ? knownStackBase
                : (long?)null;
            state.RegisterAddresses[output.Index] = addressValue;
            state.RegisterStackBases[output.Index] = stackBase;
            if (output.Index == 30)
            {
                if (addressValue is { } targetAddress)
                {
                    state.SetLinkRegister(
                        targetAddress,
                        selectedCallContinuation: false);
                }
                else
                {
                    state.LinkRegister = LinkValue.Unknown;
                }
            }
        }

        return state;
    }

    private static bool TryTransferLinkRegisterStackAccess(
        Aarch64Instruction instruction,
        RouteState state,
        StackSlotWorkBudget stackSlotWork)
    {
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
            if (memoryRows.Length != 1
                || memoryRows[0].AccessSize <= 0
                || !TryGetMemoryBaseStackOffset(memoryRows[0], state, out var atomicBaseOffset)
                || !TryGetStackMemoryAddress(memoryRows[0], atomicBaseOffset, out var writeAddress))
            {
                // An atomic or conditional write with an untracked address may
                // alias any caller-saved LR slot.
                ClearStackSlots(state, stackSlotWork);
            }
            else
            {
                InvalidateStackSlots(state, writeAddress, memoryRows[0].AccessSize, stackSlotWork);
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
            }

            return false;
        }

        var pair = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.RegisterPair)
            .SelectMany(operand => operand.Registers)
            .ToArray();
        if (pair.Length == 0
            && (instruction.Mnemonic.Equals("STP", StringComparison.OrdinalIgnoreCase)
                || instruction.Mnemonic.Equals("LDP", StringComparison.OrdinalIgnoreCase)))
        {
            pair = (isStore ? GetInputRegisters(instruction) : GetWrittenRegisters(instruction))
                .Where(register => register.Class == Aarch64RegisterClass.General
                    && register.Index < 31
                    && register.Role is not (Aarch64RegisterRole.Zero or Aarch64RegisterRole.StackPointer))
                .ToArray();
        }

        var single = GetInputRegisters(instruction)
            .Where(register => IsLinkRegister(register) && register.Width == 64)
            .ToArray();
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
                }

                return false;
            }

            if (linkIndex < 0)
            {
                if (isStore)
                {
                    InvalidateStackSlots(state, memoryAddress, checked(elementSize * pair.Length), stackSlotWork);
                }

                UpdateStackPointer(memory, state, baseOffset);
                return true;
            }

            var slot = checked(memoryAddress + checked((long)linkIndex * elementSize));
            if (isStore)
            {
                InvalidateStackSlots(state, memoryAddress, checked(elementSize * pair.Length), stackSlotWork);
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
            }
            else
            {
                state.LinkRegister = LinkValue.Unknown;
                state.RegisterAddresses[30] = null;
            }

            UpdateStackPointer(memory, state, baseOffset);
            return true;
        }

        if (memory.AccessSize == sizeof(ulong)
            && (isStore && single.Length == 1
                || isLoad && GetWrittenRegisters(instruction).Any(register =>
                    IsLinkRegister(register) && register.Width == 64)))
        {
            if (!TryGetStackMemoryAddress(memory, baseOffset, out var slot))
            {
                return false;
            }

            if (isStore)
            {
                InvalidateStackSlots(state, slot, sizeof(ulong), stackSlotWork);
                TrySaveLinkRegisterSlot(state, slot, stackSlotWork);
            }
            else if (state.StackSlots.TryGetValue(slot, out var saved))
            {
                state.LinkRegister = saved.LinkRegister;
                state.RegisterAddresses[30] = saved.Address;
            }
            else
            {
                state.LinkRegister = LinkValue.Unknown;
                state.RegisterAddresses[30] = null;
            }

            UpdateStackPointer(memory, state, baseOffset);
            return true;
        }

        if (isLoad && GetWrittenRegisters(instruction).Any(register =>
                IsLinkRegisterIndex(register) && register.Width != 64))
        {
            // LDR W30 (and other narrow writes to X30) zero-extends its value;
            // it is never an exact 64-bit reload of a saved continuation.
            state.LinkRegister = LinkValue.Unknown;
            state.RegisterAddresses[30] = null;
            UpdateStackPointer(memory, state, baseOffset);
            return true;
        }

        if (isStore)
        {
            if (TryGetStackMemoryAddress(memory, baseOffset, out var storeAddress))
            {
                InvalidateStackSlots(state, storeAddress, memory.AccessSize, stackSlotWork);
            }
            else
            {
                ClearStackSlots(state, stackSlotWork);
            }
        }

        UpdateStackPointer(memory, state, baseOffset);
        return true;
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
    }

    private static void InvalidateEscapedStackSlotsAtCall(
        RouteState state,
        StackSlotWorkBudget stackSlotWork)
    {
        if (state.StackSlots.Count == 0)
        {
            return;
        }

        if (!state.RegisterStackBases.Any(address => address is not null))
        {
            return;
        }

        // A callee with an escaped stack pointer can adjust that pointer before
        // storing, so checking only whether the pointer currently falls inside
        // a saved slot would preserve stale facts for nearby aliases. The
        // caller has no memory-effect contract for the callee; discard every
        // saved-slot fact when any stack-derived address escapes.
        ClearStackSlots(state, stackSlotWork);
    }

    private static void ClearStackSlots(RouteState state, StackSlotWorkBudget stackSlotWork)
    {
        if (stackSlotWork.TryCharge(state.StackSlots.Count))
        {
            state.StackSlots.Clear();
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

    private static void UpdateStackPointer(Aarch64MemoryReference memory, RouteState state, long baseOffset)
    {
        if (!memory.WritesBack)
        {
            return;
        }

        var mode = memory.AddressingMode;
        var index = memory.Base.Index;
        var updated = checked(baseOffset + memory.Offset);
        if (index == 31 || memory.Base.Role == Aarch64RegisterRole.StackPointer)
        {
            state.StackPointerOffset = updated;
        }
        else if (index < state.RegisterStackBases.Length)
        {
            state.RegisterStackBases[index] = updated;
        }

        if (string.IsNullOrEmpty(mode))
        {
            state.StackPointerOffset = null;
        }
    }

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
        if (memory.Base.Role == Aarch64RegisterRole.StackPointer || index == 31)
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
        if (inputs.Length == 1
            && (inputs[0].Role == Aarch64RegisterRole.StackPointer || inputs[0].Index == 31)
            && immediate.Length == 1
            && state.StackPointerOffset is { } spOffset
            && (instruction.Mnemonic.Equals("ADD", StringComparison.OrdinalIgnoreCase)
                || instruction.Mnemonic.Equals("SUB", StringComparison.OrdinalIgnoreCase)))
        {
            var delta = immediate[0];
            if (instruction.Mnemonic.Equals("SUB", StringComparison.OrdinalIgnoreCase))
            {
                delta = checked(-delta);
            }

            state.StackPointerOffset = checked(spOffset + delta);
            return;
        }

        if (inputs.Length == 1
            && inputs[0].Index < state.RegisterStackBases.Length
            && inputs[0].Role != Aarch64RegisterRole.StackPointer)
        {
            state.StackPointerOffset = state.RegisterStackBases[inputs[0].Index];
            return;
        }

        state.StackPointerOffset = null;
    }

    private static bool TryGetWrittenAddress(
        ElfFile file,
        Aarch64Instruction instruction,
        RouteState state,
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

        var memory = instruction.Operands
            .Where(operand => operand.Kind == Aarch64OperandKind.Memory && operand.Memory is not null)
            .Select(operand => operand.Memory!)
            .Take(2)
            .ToArray();
        if (instruction.Mnemonic.StartsWith("LDR", StringComparison.OrdinalIgnoreCase)
            && memory.Length == 1
            && memory[0].AccessSize == sizeof(ulong)
            && memory[0].Index is null
            && state.RegisterAddresses[memory[0].Base.Index] is { } baseAddress
            && TryAddOffset(baseAddress, memory[0].Offset, out var slotAddress))
        {
            return TryReadRelocatedPointer(file, slotAddress, out address);
        }

        return false;
    }

    private static bool TryGetWrittenStackBase(
        Aarch64Instruction instruction,
        RouteState state,
        out long stackBase)
    {
        stackBase = default;
        var inputs = GetInputRegisters(instruction);
        if (instruction.Mnemonic.Equals("MOV", StringComparison.OrdinalIgnoreCase) && inputs.Length == 1
            && (inputs[0].Role == Aarch64RegisterRole.StackPointer || inputs[0].Index == 31)
            && state.StackPointerOffset is { } sp)
        {
            stackBase = sp;
            return true;
        }

        if ((instruction.Mnemonic.Equals("ADD", StringComparison.OrdinalIgnoreCase)
                || instruction.Mnemonic.Equals("SUB", StringComparison.OrdinalIgnoreCase))
            && inputs.Length == 1)
        {
            var immediate = instruction.Operands
                .Where(operand => operand.Kind == Aarch64OperandKind.Immediate && operand.Immediate is not null)
                .Select(operand => operand.Immediate!.Value)
                .Take(2)
                .ToArray();
            long? inputBase = (inputs[0].Role == Aarch64RegisterRole.StackPointer || inputs[0].Index == 31)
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

        return false;
    }

    private static bool TryReadRelocatedPointer(ElfFile file, ulong slotAddress, out ulong target)
    {
        target = default;
        if (!file.LoadMap.TryVirtualAddressToFileOffset(new VirtualAddress(slotAddress), sizeof(ulong), out var offset)
            || offset.Value > (ulong)file.Bytes.Length
            || sizeof(ulong) > (ulong)file.Bytes.Length - offset.Value)
        {
            return false;
        }

        var raw = BinaryPrimitives.ReadUInt64LittleEndian(file.Bytes.Span.Slice(
            checked((int)offset.Value), sizeof(ulong)));
        var rows = file.RelaRelocations
            .Concat(file.SectionRelocations.Select(row => row.Relocation))
            .Where(row => row.Offset == slotAddress)
            .DistinctBy(row => (row.Offset, row.Info, row.Addend, row.SourceAddress, row.IsPlt))
            .ToArray();
        if (rows.Length == 0)
        {
            target = raw;
            return true;
        }

        if (rows.Length != 1)
        {
            return false;
        }

        var relocation = rows[0];
        if (relocation.Type == ElfConstants.RArm64Relative && relocation.Addend >= 0)
        {
            target = checked((ulong)relocation.Addend);
            return true;
        }

        var sectionOwner = file.SectionRelocations.FirstOrDefault(row => row.Relocation == relocation)?.Symbol;
        if (sectionOwner is { SectionIndex: not 0 } && sectionOwner.Value <= ulong.MaxValue - checked((ulong)Math.Max(0, relocation.Addend)))
        {
            target = sectionOwner.Value + checked((ulong)Math.Max(0, relocation.Addend));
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

    private static HashSet<int> GetEntryRoots(
        ElfFile file,
        IReadOnlyList<string> sectionNames,
        IReadOnlyList<(ulong Address, Aarch64Instruction Instruction)> instructions,
        Dictionary<ulong, int> indexByAddress,
        out bool valid)
    {
        var roots = new HashSet<int>();
        var lifecycleArrayBudget = new LifecycleArrayWorkBudget();
        if (!LifecycleArrayRelocationIndex.TryCreate(
                file.RelaRelocations,
                file.SectionRelocations.Select(row => row.Relocation),
                out var lifecycleRelocations)
            || lifecycleRelocations is null)
        {
            valid = false;
            return roots;
        }

        var rootsValid = true;
        foreach (var function in file.FunctionSymbols)
        {
            if (indexByAddress.TryGetValue(function.Value, out var index))
            {
                roots.Add(index);
            }
        }

        AddRoot(file.Header.Entry);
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

        foreach (var relocation in file.RelaRelocations.Concat(file.SectionRelocations.Select(row => row.Relocation)))
        {
            if (relocation.Type == ElfConstants.RArm64IRelative && relocation.Addend >= 0)
            {
                AddRoot(checked((ulong)relocation.Addend));
            }
        }

        foreach (var symbol in file.DynamicSymbols.Where(symbol => (symbol.Info & 0x0Fu) == ElfConstants.SttGnuIfunc))
        {
            AddRoot(symbol.Value);
        }

        if (roots.Count == 0 && instructions.Count > 0)
        {
            roots.Add(0);
        }

        valid = rootsValid;
        return roots;

        void AddRoot(ulong address)
        {
            if (indexByAddress.TryGetValue(address, out var index))
            {
                roots.Add(index);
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
                if (!TryReadLifecycleArrayPointer(file, slotAddress, lifecycleRelocations, out var target))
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

    private static bool TryReadLifecycleArrayPointer(
        ElfFile file,
        ulong slotAddress,
        LifecycleArrayRelocationIndex relocations,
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
        return relocations.TryResolve(slotAddress, rawTarget, out target);
    }

    private static bool IsUnsafeReturn(
        LinkValue value,
        ElfFunctionSymbol selectedFunction,
        ulong returnInstructionAddress)
    {
        if (value.Kind == LinkValueKind.Unknown)
        {
            return true;
        }

        if (value.MayBeSelectedCallContinuation
            && IsInside(selectedFunction, returnInstructionAddress))
        {
            return true;
        }

        return value.Kind == LinkValueKind.Address
            && IsInside(selectedFunction, value.Address)
            && !value.SelectedCallContinuation;
    }

    private static bool IsUnsafeExit(LinkValue value, ElfFunctionSymbol selectedFunction) =>
        value.Kind == LinkValueKind.Unknown
        || value.MayBeSelectedCallContinuation
        || value.Kind == LinkValueKind.Address && IsInside(selectedFunction, value.Address);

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
        bool MayBeSelectedCallContinuation)
    {
        public static LinkValue SafeExit => new(LinkValueKind.SafeExit, 0, false, false);

        public static LinkValue Unknown => new(LinkValueKind.Unknown, 0, false, false);

        public static LinkValue FromAddress(ulong address, bool selectedCallContinuation) =>
            new(LinkValueKind.Address, address, selectedCallContinuation, selectedCallContinuation);

        public static LinkValue Merge(LinkValue left, LinkValue right, ElfFunctionSymbol selectedFunction)
        {
            if (left == right)
            {
                return left;
            }

            if (left.Kind == LinkValueKind.Unknown || right.Kind == LinkValueKind.Unknown)
            {
                return Unknown;
            }

            if (IsSafeTerminal(left, selectedFunction) && IsSafeTerminal(right, selectedFunction))
            {
                return new LinkValue(
                    LinkValueKind.SafeExit,
                    0,
                    false,
                    left.MayBeSelectedCallContinuation
                        || right.MayBeSelectedCallContinuation
                        || left.SelectedCallContinuation
                        || right.SelectedCallContinuation);
            }

            return Unknown;
        }

        private static bool IsSafeTerminal(LinkValue value, ElfFunctionSymbol selectedFunction) =>
            value.Kind == LinkValueKind.SafeExit
            || value.Kind == LinkValueKind.Address
                && (!IsInside(selectedFunction, value.Address) || value.SelectedCallContinuation);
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

    private sealed class RouteState
    {
        public LinkValue LinkRegister { get; set; }

        public ulong?[] RegisterAddresses { get; }

        public long?[] RegisterStackBases { get; }

        public long? StackPointerOffset { get; set; }

        public Dictionary<long, SavedLinkValue> StackSlots { get; }

        private RouteState(
            LinkValue linkRegister,
            ulong?[] registerAddresses,
            long?[] registerStackBases,
            long? stackPointerOffset,
            Dictionary<long, SavedLinkValue> stackSlots)
        {
            LinkRegister = linkRegister;
            RegisterAddresses = registerAddresses;
            RegisterStackBases = registerStackBases;
            StackPointerOffset = stackPointerOffset;
            StackSlots = stackSlots;
        }

        public static RouteState CreateEntry() => new(
            LinkValue.SafeExit,
            new ulong?[32],
            new long?[32],
            0,
            new Dictionary<long, SavedLinkValue>());

        public void SetLinkRegister(ulong address, bool selectedCallContinuation)
        {
            LinkRegister = LinkValue.FromAddress(address, selectedCallContinuation);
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
            stackSlotWork.TryCharge(StackSlots.Count);
            return new RouteState(
                LinkRegister,
                (ulong?[])RegisterAddresses.Clone(),
                (long?[])RegisterStackBases.Clone(),
                StackPointerOffset,
                new Dictionary<long, SavedLinkValue>(StackSlots));
        }

        public bool MergeFrom(
            RouteState other,
            ElfFunctionSymbol selectedFunction,
            StackSlotWorkBudget stackSlotWork)
        {
            if (!stackSlotWork.TryCharge(checked((long)StackSlots.Count + other.StackSlots.Count)))
            {
                return false;
            }

            var changed = false;
            var mergedLink = LinkValue.Merge(LinkRegister, other.LinkRegister, selectedFunction);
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

                if (RegisterStackBases[index] != other.RegisterStackBases[index]
                    && RegisterStackBases[index] is not null)
                {
                    RegisterStackBases[index] = null;
                    changed = true;
                }
            }

            if (StackPointerOffset != other.StackPointerOffset && StackPointerOffset is not null)
            {
                StackPointerOffset = null;
                changed = true;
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
                    LinkValue.Merge(current.LinkRegister, otherValue.LinkRegister, selectedFunction),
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
