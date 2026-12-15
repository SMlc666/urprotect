using UrProtect.Core.Aarch64Semantics;

namespace UrProtect.Core.Tests.Application;

public sealed class DirectCallRouteTests
{
    private const uint Return = 0xd65f03c0;
    private const uint Nop = 0xd503201f;

    [Theory]
    [InlineData(0x94000001u, false)] // CMP
    [InlineData(0x94000002u, true)]  // conditional
    [InlineData(0x94000003u, true)]  // table producer
    [InlineData(0x94000004u, true)]  // indexed load
    public void GuardEntryInventoryIncludesLocalCalls(uint call, bool unexpected)
    {
        var words = Decode(call, 0x7100041f, 0x54000068, Nop, Nop);
        Assert.Equal(unexpected, Aarch64JumpTableResolver.HasUnexpectedJumpTableEntry(words, 2, 4, -1));
    }

    [Theory]
    [InlineData(0x94000002u, true)]  // fresh CMP
    [InlineData(0x94000003u, false)] // bypass CMP
    [InlineData(0x94000004u, false)] // load directly
    [InlineData(0x94000005u, true)]  // narrow guard check; TryResolve separately validates X30
    public void OutOfRangeWalkChecksGuardRecurrenceAcrossCalls(uint call, bool safe)
    {
        var words = Decode(call, Return, 0x7100041f, 0x54000048, Nop);
        Assert.Equal(safe, Aarch64JumpTableResolver.CanReachOnlyAfterRechecking(
            words, Index(words), 0, 16, 8, 12, 0, 20));
    }

    [Fact]
    public void OutOfRangeWalkFollowsExternalCallContinuationToFreshCompare()
    {
        var words = Decode(0x94000100u, 0x7100041f, 0x54000040, Nop, Nop);

        Assert.True(Aarch64JumpTableResolver.CanReachOnlyAfterRechecking(
            words, Index(words), 0, 16, 4, 8, 0, 20));
    }

    [Fact]
    public void OutOfRangeContinuationFindsExitBranchAfterReturningExternalCall()
    {
        var words = Decode(0x94000100u, Nop, 0x14000003u, Nop, Nop, Return, Nop);

        Assert.True(Aarch64JumpTableResolver.TryFindOutOfRangeContinuation(
            words, 0, 6, 0, 28, out var defaultTarget));
        Assert.Equal(20UL, defaultTarget);
    }

    [Fact]
    public void OutOfRangeWalkRejectsExternalCallToIndexedLoadWithoutNoReturnProof()
    {
        var words = Decode(0x94000100u, Nop, Nop, Nop, Nop);

        Assert.False(Aarch64JumpTableResolver.CanReachOnlyAfterRechecking(
            words, Index(words), 0, 4, 12, 16, 0, 20));
    }

    [Fact]
    public void OutOfRangeWalkStillExploresLocalCallTargetThatBypassesTheLoadGuard()
    {
        var words = Decode(0x94000002u, Nop, Nop, 0x7100041f, 0x54000040);

        Assert.False(Aarch64JumpTableResolver.CanReachOnlyAfterRechecking(
            words, Index(words), 0, 8, 12, 16, 0, 20));
    }

    [Fact]
    public void OutOfRangeContinuationCannotTreatUnprovedExternalCallAsTerminal()
    {
        var words = Decode(0x94000100u, Nop, Nop);

        Assert.False(Aarch64JumpTableResolver.TryFindOutOfRangeContinuation(
            words, 0, 1, 0, 12, out _));
    }

    [Fact]
    public void OutOfRangeWalkRejectsCallWithNoDecodedContinuation()
    {
        var words = Decode(0x7100041f, 0x54000048, Nop, 0x97fffffdu);
        Assert.False(Aarch64JumpTableResolver.CanReachOnlyAfterRechecking(
            words, Index(words), 12, 8, 0, 4, 0, 16));
    }

    [Fact]
    public void DefaultPrefixCannotSkipOverACallToTheLoad()
    {
        var words = Decode(0x94000002, Return, Nop);
        Assert.False(Aarch64JumpTableResolver.TryFindOutOfRangeContinuation(words, 0, 2, 0, 12, out _));
    }

    [Fact]
    public void IndirectProofHasLocalCallTargetAndContinuationPredecessors()
    {
        var words = Decode(0x94000002, Nop, 0xd63f0040, Return);
        var edges = Aarch64IndirectCallProofAnalyzer.BuildSuccessors(words, Index(words), 0, 16);
        Assert.Collection(edges[0].OrderBy(edge => edge.TargetIndex),
            edge => Assert.Equal(1, edge.TargetIndex),
            edge => Assert.Equal(2, edge.TargetIndex));
    }

    private static Dictionary<ulong, int> Index(Aarch64FunctionInstruction[] words) =>
        words.Select((word, index) => (word.Address, index)).ToDictionary(pair => pair.Address, pair => pair.index);

    private static Aarch64FunctionInstruction[] Decode(params uint[] words)
    {
        var decoder = new AsmStoneAdapter();
        return words.Select((word, index) =>
        {
            var address = (ulong)index * sizeof(uint);
            var decoded = decoder.Decode(word, address);
            Assert.True(decoded.IsSuccess);
            return new Aarch64FunctionInstruction(address, address, word, decoded);
        }).ToArray();
    }
}
