using System.Buffers.Binary;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.ElfLayout;
using UrProtect.Core.SemanticPlanning;
using CoreUnwind = UrProtect.Core.UnwindMetadata;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Tests.UnwindMetadata;

public sealed class UnwindMetadataRewriterTests
{
    [Theory]
    [InlineData("padding", true)]
    [InlineData("zero-operand", false)]
    [InlineData("interior-nop", false)]
    [InlineData("too-wide", false)]
    [InlineData("outside-output", false)]
    [InlineData("output-end", false)]
    [InlineData("outside-source", false)]
    public void CompactCfiAdvanceCanSpendOnlyDecodedTrailingPadding(string mutation, bool valid)
    {
        var bytes = UnwindMetadataParserTests.UnwindFixture.GccShapedElf();
        var cfi = bytes.AsSpan(UnwindMetadataParserTests.UnwindFixture.EhFrameOffset + 0x25, 3);
        cfi[0] = mutation == "outside-source" ? (byte)0x64 : (byte)0x5c;
        cfi[1] = mutation switch
        {
            "zero-operand" => 0x81, // DW_CFA_offset r1, 0 (operand is not padding)
            "interior-nop" => 0,
            _ => 0xc1, // DW_CFA_restore r1
        };
        cfi[2] = mutation == "interior-nop" ? (byte)0xc1 : (byte)0;
        var file = Assert.IsType<ElfFile>(ElfParser.Parse(bytes).File);
        var source = new SemanticSourceRange(new FileOffset(0x400), new VirtualAddress(0x1400), 32);
        var outputSize = mutation is "outside-output" or "output-end" ? 64UL : 512UL;
        var output = new SemanticSourceRange(new FileOffset(0x500), new VirtualAddress(0x1800), outputSize);
        var wordOffset = mutation == "outside-source" ? 0x24UL : 0x1cUL;
        var word = new SemanticSourceRange(
            new FileOffset(0x400 + wordOffset),
            new VirtualAddress(0x1400 + wordOffset),
            4);
        var delta = mutation switch
        {
            "too-wide" => 256UL,
            "output-end" => 64UL,
            _ => 96UL,
        };
        var mapped = new SemanticSourceRange(new FileOffset(0x500 + delta), new VirtualAddress(0x1800 + delta), 4);
        var map = Assert.IsType<AddressMap>(AddressMap.Create(new[]
        {
            new AddressMapEntry(SemanticEntityId.Function("owner"), source, output),
            new AddressMapEntry(SemanticEntityId.Instruction(word.VirtualAddress), word, mapped),
        }).Map);
        var result = CoreUnwind.UnwindMetadataRewriter.Rewrite(file, map);
        Assert.Equal(valid, result.IsSuccess);
        if (!valid)
        {
            Assert.Empty(result.Edits);
            return;
        }

        Assert.True(result.EhFrameBytes!.AsSpan(0x25, 3).SequenceEqual(new byte[] { 0x02, 96, 0xc1 }));
        foreach (var edit in result.Edits)
        {
            edit.Bytes.CopyTo(bytes, checked((int)edit.Offset.Value));
        }

        var reparsed = CoreUnwind.UnwindMetadataParser.Parse(ElfParser.Parse(bytes).File!);
        Assert.True(reparsed.IsSuccess);
        var instructions = Assert.Single(reparsed.Model!.Fdes).Instructions;
        Assert.Equal(96UL, instructions[0].Operand);
        Assert.Equal(CoreUnwind.UnwindInstructionKind.Restore, instructions[1].Kind);
    }

    [Theory]
    [InlineData(16UL, true)]
    [InlineData(80UL, false)]
    public void MultipleCompactCfiWideningsExhaustTrailingPadding(ulong secondDelta, bool valid)
    {
        var bytes = UnwindMetadataParserTests.UnwindFixture.GccShapedElf();
        var cfi = bytes.AsSpan(UnwindMetadataParserTests.UnwindFixture.EhFrameOffset + 0x25, 3);
        cfi[0] = 0x44; // DW_CFA_advance_loc 4 -> 0x1404
        cfi[1] = 0x44; // DW_CFA_advance_loc 4 -> 0x1408
        cfi[2] = 0x00; // sole trailing DW_CFA_nop
        var file = Assert.IsType<ElfFile>(ElfParser.Parse(bytes).File);
        var source = new SemanticSourceRange(new FileOffset(0x400), new VirtualAddress(0x1400), 32);
        var output = new SemanticSourceRange(new FileOffset(0x500), new VirtualAddress(0x1800), 512);
        var first = new SemanticSourceRange(new FileOffset(0x404), new VirtualAddress(0x1404), 4);
        var firstMapped = new SemanticSourceRange(new FileOffset(0x500 + 80), new VirtualAddress(0x1800 + 80), 4);
        var second = new SemanticSourceRange(new FileOffset(0x408), new VirtualAddress(0x1408), 4);
        var secondMapped = new SemanticSourceRange(
            new FileOffset(0x500 + 80 + secondDelta),
            new VirtualAddress(0x1800 + 80 + secondDelta),
            4);
        var map = Assert.IsType<AddressMap>(AddressMap.Create(new[]
        {
            new AddressMapEntry(SemanticEntityId.Function("owner"), source, output),
            new AddressMapEntry(SemanticEntityId.Instruction(first.VirtualAddress), first, firstMapped),
            new AddressMapEntry(SemanticEntityId.Instruction(second.VirtualAddress), second, secondMapped),
        }).Map);

        var result = CoreUnwind.UnwindMetadataRewriter.Rewrite(file, map);

        Assert.Equal(valid, result.IsSuccess);
        if (!valid)
        {
            Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.UnwindAddressMapMissing);
            Assert.Empty(result.Edits);
            return;
        }

        Assert.True(result.EhFrameBytes!.AsSpan(0x25, 3).SequenceEqual(new byte[] { 0x02, 80, 0x50 }));
        foreach (var edit in result.Edits)
        {
            edit.Bytes.CopyTo(bytes, checked((int)edit.Offset.Value));
        }

        var reparsed = CoreUnwind.UnwindMetadataParser.Parse(ElfParser.Parse(bytes).File!);
        Assert.True(reparsed.IsSuccess);
        var instructions = Assert.Single(reparsed.Model!.Fdes).Instructions;
        Assert.Equal(80UL, instructions[0].Operand);
        Assert.Equal(16UL, instructions[1].Operand);
    }

    [Theory]
    [InlineData(28UL, true)]
    [InlineData(96UL, false)]
    public void NonEmptyCfiEffectsCannotSpendTrailingPadding(ulong delta, bool valid)
    {
        var bytes = UnwindMetadataParserTests.UnwindFixture.GccShapedElf();
        var cfi = bytes.AsSpan(UnwindMetadataParserTests.UnwindFixture.EhFrameOffset + 0x25, 3);
        cfi[0] = 0x5c; // DW_CFA_advance_loc 28 -> 0x141c
        cfi[1] = 0xc1; // DW_CFA_restore r1
        cfi[2] = 0x00; // trailing DW_CFA_nop
        var file = Assert.IsType<ElfFile>(ElfParser.Parse(bytes).File);
        var source = new SemanticSourceRange(new FileOffset(0x400), new VirtualAddress(0x1400), 32);
        var output = new SemanticSourceRange(new FileOffset(0x500), new VirtualAddress(0x1800), 512);
        var word = new SemanticSourceRange(new FileOffset(0x41c), new VirtualAddress(0x141c), 4);
        var mapped = new SemanticSourceRange(new FileOffset(0x500 + delta), new VirtualAddress(0x1800 + delta), 4);
        var map = Assert.IsType<AddressMap>(AddressMap.Create(new[]
        {
            new AddressMapEntry(SemanticEntityId.Function("owner"), source, output),
            new AddressMapEntry(SemanticEntityId.Instruction(word.VirtualAddress), word, mapped),
        }).Map);
        var effect = new SemanticCfiEffectExtension(SemanticEntityId.Instruction(word.VirtualAddress), word, "nop");

        var result = CoreUnwind.UnwindMetadataRewriter.Rewrite(file, map, new[] { effect });

        Assert.Equal(valid, result.IsSuccess);
        if (!valid)
        {
            Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.UnwindAddressMapMissing);
            Assert.Empty(result.Edits);
            return;
        }

        Assert.True(result.EhFrameBytes!.AsSpan(0x25, 3).SequenceEqual(new byte[] { 0x5c, 0x00, 0x00 }));
    }

    [Fact]
    public void ExactEndCfiTransitionStillMapsToOutputEnd()
    {
        var bytes = UnwindMetadataParserTests.UnwindFixture.GccShapedElf();
        var cfi = bytes.AsSpan(UnwindMetadataParserTests.UnwindFixture.EhFrameOffset + 0x25, 3);
        cfi[0] = 0x60; // DW_CFA_advance_loc 32 -> 0x1420 (exact source end)
        cfi[1] = 0x00;
        cfi[2] = 0x00;
        var file = Assert.IsType<ElfFile>(ElfParser.Parse(bytes).File);
        var source = new SemanticSourceRange(new FileOffset(0x400), new VirtualAddress(0x1400), 32);
        var output = new SemanticSourceRange(new FileOffset(0x500), new VirtualAddress(0x1800), 96);
        var map = Assert.IsType<AddressMap>(AddressMap.Create(new[]
        {
            new AddressMapEntry(SemanticEntityId.Function("owner"), source, output),
        }).Map);

        var result = CoreUnwind.UnwindMetadataRewriter.Rewrite(file, map);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.True(result.EhFrameBytes!.AsSpan(0x25, 3).SequenceEqual(new byte[] { 0x02, 96, 0x00 }));
    }

    [Theory]
    [InlineData("agree", true)]
    [InlineData("different-va", false)]
    [InlineData("different-file", false)]
    [InlineData("different-kind", false)]
    [InlineData("third-owner", false)]
    [InlineData("outside", false)]
    public void FinalWordCfiRequiresOneCoincidentInstructionAndBlock(string mutation, bool valid)
    {
        var bytes = UnwindMetadataParserTests.UnwindFixture.GccShapedElf();
        // Advance 28 bytes to the last word of the 32-byte FDE, then two NOPs.
        var cfi = bytes.AsSpan(UnwindMetadataParserTests.UnwindFixture.EhFrameOffset + 0x25, 3);
        cfi.Clear();
        cfi[0] = 0x5c;
        var file = Assert.IsType<ElfFile>(ElfParser.Parse(bytes).File);
        var source = new SemanticSourceRange(new FileOffset(0x400), new VirtualAddress(0x1400), 32);
        var output = new SemanticSourceRange(new FileOffset(0x500), new VirtualAddress(0x1800), 40);
        var word = new SemanticSourceRange(new FileOffset(0x41c), new VirtualAddress(0x141c), 4);
        var mapped = new SemanticSourceRange(new FileOffset(0x524), new VirtualAddress(0x1824), 4);
        if (mutation == "outside")
        {
            mapped = new SemanticSourceRange(new FileOffset(0x528), new VirtualAddress(0x1828), 4);
        }

        var entries = new List<AddressMapEntry>
        {
            new(SemanticEntityId.Function("owner"), source, output),
            new(SemanticEntityId.Instruction(word.VirtualAddress), word, mapped),
            new(mutation == "different-kind" ? SemanticEntityId.Literal("other") : SemanticEntityId.BasicBlock("last"),
                word, mutation switch
                {
                    "different-va" => mapped with { VirtualAddress = new VirtualAddress(0x1820) },
                    "different-file" => mapped with { FileOffset = new FileOffset(0x520) },
                    _ => mapped,
                }),
        };
        if (mutation == "third-owner")
        {
            entries.Add(new AddressMapEntry(SemanticEntityId.Literal("extra"), word, mapped));
        }

        var map = Assert.IsType<AddressMap>(AddressMap.Create(entries).Map);
        Assert.False(map.TryMapSourceAddress(word.VirtualAddress, out _));
        var result = CoreUnwind.UnwindMetadataRewriter.Rewrite(file, map);
        if (valid)
        {
            Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
            Assert.Equal(0x64, result.EhFrameBytes![0x25]);
        }
        else
        {
            Assert.False(result.IsSuccess);
            Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.UnwindAddressMapMissing);
            Assert.Empty(result.Edits);
        }
    }

    [Fact]
    public void IdentityMapProducesNoMetadataEditsAndPreservesAllRecords()
    {
        var parsed = ElfParser.Parse(UnwindMetadataParserTests.UnwindFixture.GccShapedElf());
        var file = Assert.IsType<ElfFile>(parsed.File);
        var model = Assert.IsType<CoreUnwind.UnwindMetadataModel>(
            CoreUnwind.UnwindMetadataParser.Parse(file).Model);

        var map = IdentityMap(model);
        var result = CoreUnwind.UnwindMetadataRewriter.Rewrite(file, map);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.Equal(model.EhFrameBytes.ToArray(), result.EhFrameBytes);
        Assert.Equal(model.EhFrameHeaderBytes.ToArray(), result.EhFrameHeaderBytes);
        Assert.Empty(result.Edits);
        Assert.All(result.FdeRewrites, rewrite => Assert.False(rewrite.IsChanged));
    }

    [Fact]
    public void PiecewiseMapRewritesFdeLocationAndHeaderEntries()
    {
        var parsed = ElfParser.Parse(UnwindMetadataParserTests.UnwindFixture.GccShapedElf());
        var file = Assert.IsType<ElfFile>(parsed.File);
        var source = CoreUnwind.UnwindMetadataParser.Parse(file);
        var model = Assert.IsType<CoreUnwind.UnwindMetadataModel>(source.Model);
        var fde = Assert.Single(model.Fdes);
        var sourceRange = new SemanticSourceRange(
            new FileOffset(0x400),
            new VirtualAddress(fde.InitialLocation),
            fde.AddressRange);
        var outputRange = new SemanticSourceRange(
            new FileOffset(0x500),
            new VirtualAddress(0x1800),
            fde.AddressRange);
        var identity = SemanticEntityId.Function("unwind-fixture");
        var mapResult = AddressMap.Create(new[]
        {
            new AddressMapEntry(identity, sourceRange, outputRange),
        });
        Assert.True(mapResult.IsSuccess, string.Join(Environment.NewLine, mapResult.Diagnostics));

        var result = CoreUnwind.UnwindMetadataRewriter.Rewrite(
            file,
            Assert.IsType<AddressMap>(mapResult.Map));

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var rewrite = Assert.Single(result.FdeRewrites);
        Assert.True(rewrite.IsChanged);
        Assert.Equal(0x1800UL, rewrite.OutputCodeRange.VirtualAddress.Value);
        Assert.Contains(result.Edits, edit => edit.Kind == ElfLayoutEditKind.UnwindMetadata);

        var output = file.Bytes.ToArray();
        foreach (var edit in result.Edits)
        {
            edit.Bytes.CopyTo(output, checked((int)edit.Offset.Value));
        }

        var reparsed = ElfParser.Parse(output);
        Assert.True(reparsed.IsSuccess, string.Join(Environment.NewLine, reparsed.Diagnostics));
        var reparsedUnwind = CoreUnwind.UnwindMetadataParser.Parse(
            Assert.IsType<ElfFile>(reparsed.File));
        Assert.True(reparsedUnwind.IsSuccess, string.Join(Environment.NewLine, reparsedUnwind.Diagnostics));
        Assert.Equal(
            0x1800UL,
            Assert.Single(reparsedUnwind.Model!.Fdes).InitialLocation);
    }

    [Fact]
    public void CanonicalNopEffectReplacesAnExistingInstructionWithoutChangingRecordLength()
    {
        var parsed = ElfParser.Parse(UnwindMetadataParserTests.UnwindFixture.GccShapedElf());
        var file = Assert.IsType<ElfFile>(parsed.File);
        var model = Assert.IsType<CoreUnwind.UnwindMetadataModel>(
            CoreUnwind.UnwindMetadataParser.Parse(file).Model);
        var fde = Assert.Single(model.Fdes);
        var range = new SemanticSourceRange(
            new FileOffset(0x400),
            new VirtualAddress(fde.InitialLocation),
            fde.AddressRange);
        var map = Assert.IsType<AddressMap>(AddressMap.Create(new[]
        {
            new AddressMapEntry(SemanticEntityId.Function("nop-effect"), range, range),
        }).Map);
        var effect = new SemanticCfiEffectExtension(
            SemanticEntityId.Instruction(new VirtualAddress(fde.InitialLocation)),
            new SemanticSourceRange(new FileOffset(0x400), new VirtualAddress(fde.InitialLocation), sizeof(uint)),
            "cfa=sp+0");

        var result = CoreUnwind.UnwindMetadataRewriter.Rewrite(file, map, new[] { effect });

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.Contains(result.Edits, edit => edit.Kind == ElfLayoutEditKind.UnwindMetadata);
        Assert.Equal(model.EhFrameBytes.Length, result.EhFrameBytes!.Length);
    }

    [Fact]
    public void ExternalCallTargetMappingDoesNotSelectAnUnrelatedFde()
    {
        var parsed = ElfParser.Parse(UnwindMetadataParserTests.UnwindFixture.GccShapedElf());
        var file = Assert.IsType<ElfFile>(parsed.File);
        var model = Assert.IsType<CoreUnwind.UnwindMetadataModel>(
            CoreUnwind.UnwindMetadataParser.Parse(file).Model);
        var fde = Assert.Single(model.Fdes);
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(fde.InitialLocation),
            sizeof(uint),
            out var targetOffset));
        var targetRange = new SemanticSourceRange(
            targetOffset,
            new VirtualAddress(fde.InitialLocation),
            sizeof(uint));
        var map = Assert.IsType<AddressMap>(AddressMap.Create(new[]
        {
            new AddressMapEntry(
                SemanticEntityId.RelocationTarget("external-call-target"),
                targetRange,
                targetRange),
        }).Map);

        var result = CoreUnwind.UnwindMetadataRewriter.Rewrite(file, map);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.Empty(result.FdeRewrites);
        Assert.Empty(result.Edits);
    }

    [Fact]
    public void MissingMappingForSelectedFdeFailsClosed()
    {
        var parsed = ElfParser.Parse(UnwindMetadataParserTests.UnwindFixture.GccShapedElf());
        var file = Assert.IsType<ElfFile>(parsed.File);
        var model = Assert.IsType<CoreUnwind.UnwindMetadataModel>(
            CoreUnwind.UnwindMetadataParser.Parse(file).Model);
        var fde = Assert.Single(model.Fdes);
        var range = new SemanticSourceRange(
            new FileOffset(0x400),
            new VirtualAddress(fde.InitialLocation),
            fde.AddressRange);
        var mapResult = AddressMap.Create(new[]
        {
            new AddressMapEntry(
                SemanticEntityId.Function("partial"),
                range with { Size = 4 },
                range with { Size = 4 }),
        });
        Assert.True(mapResult.IsSuccess);

        var result = CoreUnwind.UnwindMetadataRewriter.Rewrite(
            file,
            Assert.IsType<AddressMap>(mapResult.Map));

        Assert.False(result.IsSuccess);
        Assert.Contains(
            result.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.UnwindAddressMapMissing);
        Assert.Null(result.EhFrameBytes);
        Assert.Empty(result.Edits);
    }

    [Fact]
    public void LayoutPlannerAndMaterializerOwnUnwindEditsAtomically()
    {
        var source = UnwindMetadataParserTests.UnwindFixture.GccShapedElf();
        source.AsSpan(ElfFixture.InterpreterProgramHeaderOffset, ElfConstants.ProgramHeaderSize64).Clear();
        var parsed = ElfParser.Parse(source);
        var file = Assert.IsType<ElfFile>(parsed.File);
        var model = Assert.IsType<CoreUnwind.UnwindMetadataModel>(
            CoreUnwind.UnwindMetadataParser.Parse(file).Model);
        var fde = Assert.Single(model.Fdes);
        var range = new SemanticSourceRange(
            new FileOffset(0x400),
            new VirtualAddress(fde.InitialLocation),
            fde.AddressRange);
        var map = Assert.IsType<AddressMap>(AddressMap.Create(new[]
        {
            new AddressMapEntry(SemanticEntityId.Function("layout-unwind"), range, range),
        }).Map);
        var effect = new SemanticCfiEffectExtension(
            SemanticEntityId.Instruction(new VirtualAddress(fde.InitialLocation)),
            new SemanticSourceRange(new FileOffset(0x400), new VirtualAddress(fde.InitialLocation), sizeof(uint)),
            "cfa=sp+0");
        var rewrite = CoreUnwind.UnwindMetadataRewriter.Rewrite(file, map, new[] { effect });
        Assert.True(rewrite.IsSuccess, string.Join(Environment.NewLine, rewrite.Diagnostics));

        var region = new ElfLayoutRegionRequest(
            "region:unwind",
            "function:unwind",
            new VirtualAddress(0x1200),
            sizeof(uint),
            new byte[] { 0x1F, 0x20, 0x03, 0xD5 });
        var planning = ElfLayoutPlanner.Plan(
            source,
            file,
            new[] { region },
            Array.Empty<ElfLayoutBranchRequest>(),
            new ElfLayoutOptions(RequestedStrategy: ElfLayoutStrategy.AvailableProgramHeaderSlot),
            unwindEdits: rewrite.Edits);
        Assert.True(planning.IsSuccess, string.Join(Environment.NewLine, planning.Diagnostics));
        Assert.NotEmpty(planning.Plan!.UnwindEdits);

        var materialized = ElfLayoutMaterializer.Materialize(source, file, planning.Plan);
        Assert.True(materialized.IsSuccess, string.Join(Environment.NewLine, materialized.Diagnostics));
        var reparsed = CoreUnwind.UnwindMetadataParser.Parse(materialized.ParsedOutput!);
        Assert.True(reparsed.IsSuccess, string.Join(Environment.NewLine, reparsed.Diagnostics));
    }

    [Fact]
    public void UnsupportedCfiEffectDoesNotPublishPartialBytes()
    {
        var parsed = ElfParser.Parse(UnwindMetadataParserTests.UnwindFixture.GccShapedElf());
        var file = Assert.IsType<ElfFile>(parsed.File);
        var model = Assert.IsType<CoreUnwind.UnwindMetadataModel>(
            CoreUnwind.UnwindMetadataParser.Parse(file).Model);
        var fde = Assert.Single(model.Fdes);
        var sourceRange = new SemanticSourceRange(
            new FileOffset(0x400),
            new VirtualAddress(fde.InitialLocation),
            fde.AddressRange);
        var mapResult = AddressMap.Create(new[]
        {
            new AddressMapEntry(
                SemanticEntityId.Function("unsupported"),
                sourceRange,
                sourceRange),
        });
        var effect = new SemanticCfiEffectExtension(
            SemanticEntityId.Instruction(new VirtualAddress(0x1404)),
            new SemanticSourceRange(
                new FileOffset(0x404),
                new VirtualAddress(0x1400),
                sizeof(uint)),
            "expression[0]");

        var result = CoreUnwind.UnwindMetadataRewriter.Rewrite(
            file,
            Assert.IsType<AddressMap>(mapResult.Map),
            new[] { effect });

        Assert.False(result.IsSuccess);
        Assert.Contains(
            result.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.UnwindMetadataUnsupported);
        Assert.Null(result.EhFrameBytes);
        Assert.Empty(result.Edits);
    }

    private static AddressMap IdentityMap(CoreUnwind.UnwindMetadataModel model)
    {
        var entries = model.Fdes.Select((fde, index) =>
        {
            var fileOffset = new FileOffset(
                0x400UL + checked((ulong)(index * 0x40)));
            return new AddressMapEntry(
                SemanticEntityId.Function($"fde-{index}"),
                new SemanticSourceRange(fileOffset, new VirtualAddress(fde.InitialLocation), fde.AddressRange),
                new SemanticSourceRange(fileOffset, new VirtualAddress(fde.InitialLocation), fde.AddressRange));
        });
        return Assert.IsType<AddressMap>(AddressMap.Create(entries).Map);
    }
}
