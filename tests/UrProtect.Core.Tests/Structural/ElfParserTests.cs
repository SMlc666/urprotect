using System.Buffers.Binary;
using System.Text;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.Application.Rehydration;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.SemanticPlanning;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Tests.Structural;

public sealed class ElfParserTests
{
    [Fact]
    public void ParsesMinimalDynamicAarch64Pie()
    {
        var result = ElfParser.Parse(ElfFixture.MinimalPie());

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        Assert.Equal(ElfFileKind.PieExecutable, result.File!.Kind);
        Assert.Equal(4, result.File.ProgramHeaders.Count);
        Assert.Equal(2, result.File.LoadMap.Segments.Count);
        Assert.Single(result.File.LoadMap.Segments, segment => segment.IsExecutable);
        Assert.Empty(result.File.DynamicSymbols);
        Assert.Empty(result.File.SymbolVersions.VersionIndices);
    }

    [Fact]
    public void IncludesTrailingDynamicFunctionBoundByDynsymSectionWhenGnuHashOmitsIt()
    {
        var result = ElfParser.Parse(ElfFixture.GnuHashWithUnhashedTrailingDynamicFunctionPie());

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        Assert.Equal(3, result.File!.DynamicSymbols.Count);
        var trailing = Assert.Single(result.File.FunctionSymbols, function =>
            function.Table == ElfSymbolTableKind.Dynamic && function.TableIndex == 2);
        Assert.Equal("trailing", trailing.Name);
        Assert.Equal(0x1604UL, trailing.Value);
    }

    [Fact]
    public void DoesNotExtendGnuHashCountFromAnUnboundDynsymSection()
    {
        var bytes = ElfFixture.GnuHashWithUnhashedTrailingDynamicFunctionPie();
        const int dynamicSymbolSectionHeaderOffset = 0x700 + (2 * ElfConstants.SectionHeaderSize64);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(dynamicSymbolSectionHeaderOffset + 24),
            0x358);

        var result = ElfParser.Parse(bytes);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        Assert.Equal(2, result.File!.DynamicSymbols.Count);
        Assert.DoesNotContain(result.File.FunctionSymbols, function =>
            function.Table == ElfSymbolTableKind.Dynamic && function.TableIndex == 2);
    }

    [Fact]
    public void WalksGnuHashChainsAfterTheBucketArrayWithoutSectionHeaders()
    {
        var result = ElfParser.Parse(ElfFixture.GnuHashWithTwoHashedFunctionsSectionlessPie());

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        Assert.Equal(3, result.File!.DynamicSymbols.Count);
        Assert.Contains(result.File.FunctionSymbols, function =>
            function.Table == ElfSymbolTableKind.Dynamic
            && function.TableIndex == 2
            && function.Name == "trailing");
    }

    [Fact]
    public void AcceptsSectionlessPieUsingProgramHeaders()
    {
        var result = ElfParser.Parse(ElfFixture.MinimalPie());

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        Assert.Equal(0UL, result.File!.Header.SectionHeaderOffset);
        Assert.Equal(0, result.File.Header.SectionHeaderCount);
        Assert.Equal(2, result.File.LoadMap.Segments.Count);
        Assert.True(result.File.LoadMap.TryVirtualAddressToFileOffset(0x1200, out var fileOffset));
        Assert.Equal(0x200UL, fileOffset);
    }

    [Fact]
    public void AcceptsCongruentNonPageSizedPtLoadAlignment()
    {
        var result = ElfParser.Parse(ElfFixture.CongruentNonPageSizedLoadAlignmentPie());

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        Assert.Equal(2, result.File!.LoadMap.Segments.Count);
        Assert.All(result.File.LoadMap.Segments, segment => Assert.Equal(0x200UL, segment.Alignment));
        Assert.Equal(0UL, result.File.LoadMap.Segments[0].FileOffset);
        Assert.Equal(0UL, result.File.LoadMap.Segments[0].VirtualAddress);
        Assert.Equal(0x200UL, result.File.LoadMap.Segments[1].FileOffset);
        Assert.Equal(0x1200UL, result.File.LoadMap.Segments[1].VirtualAddress);
    }

    [Fact]
    public void RejectsNonCongruentNonPageSizedPtLoadAlignment()
    {
        var bytes = ElfFixture.CongruentNonPageSizedLoadAlignmentPie();
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(24), 0x1201);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(120 + 16), 0x1201);

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.InvalidAlignment);
    }

    [Fact]
    public void RejectsUnsupportedElfIdentificationVersion()
    {
        var bytes = ElfFixture.MinimalPie();
        bytes[6] = 2;

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.InvalidHeader);
    }

    [Fact]
    public void ParsesDynamicEtExecAsASeparateExecutableClass()
    {
        var result = ElfParser.Parse(ElfFixture.DynamicExecPayload());

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        Assert.Equal(ElfFileKind.DynamicExecutable, result.File!.Kind);
        Assert.Equal(ElfConstants.TypeExec, result.File.Header.Type);
    }

    [Fact]
    public void ParsesStaticEtExecAsObservationWithoutImplyingPackSupport()
    {
        var result = ElfParser.Parse(ElfFixture.StaticExecPayload());

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        Assert.Equal(ElfFileKind.StaticExecutable, result.File!.Kind);
        Assert.Equal(ElfConstants.TypeExec, result.File.Header.Type);
    }

    [Fact]
    public void RejectsDuplicateInterpreterProgramHeaders()
    {
        var bytes = ElfFixture.DynamicExecPayload();
        bytes.AsSpan(ElfFixture.InterpreterProgramHeaderOffset, ElfConstants.ProgramHeaderSize64)
            .CopyTo(bytes.AsSpan(288, ElfConstants.ProgramHeaderSize64));
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(ElfHeaderOffsets.ProgramHeaderCount), 5);

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(
            result.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.InvalidProgramHeader);
    }

    [Fact]
    public void DistinguishesSharedObjectWithoutAnInterpreterFromPie()
    {
        var bytes = ElfFixture.MinimalPie();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(232), ElfConstants.PtNull);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(24), 0);

        var result = ElfParser.Parse(bytes);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        Assert.Equal(ElfFileKind.SharedObject, result.File!.Kind);
    }

    [Fact]
    public void ClassifiesAStaticPieLauncherWithoutAnInterpreter()
    {
        var result = ElfParser.Parse(ElfFixture.StaticPieLauncher());

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        Assert.Equal(ElfFileKind.StaticPieExecutable, result.File!.Kind);
    }

    [Fact]
    public void PreservesStaticPieDynamicSegmentRequirement()
    {
        var bytes = ElfFixture.StaticPiePayload();
        bytes.AsSpan(ElfFixture.DynamicProgramHeaderOffset, ElfConstants.ProgramHeaderSize64).Clear();

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.MissingDynamicSegment);
    }

    [Fact]
    public void RejectsNonAarch64Machine()
    {
        var bytes = ElfFixture.MinimalPie();
        bytes[18] = 0;
        bytes[19] = 0x3E;

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.UnsupportedMachine);
    }

    [Fact]
    public void RejectsProgramHeaderTableOverflow()
    {
        var bytes = ElfFixture.MinimalPie();
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(32), ulong.MaxValue);

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TableOutOfBounds);
    }

    [Fact]
    public void RejectsUnsupportedExtendedNumberingExplicitly()
    {
        var bytes = ElfFixture.MinimalPie();
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(56), ElfConstants.PnXnum);

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.UnsupportedExtendedNumbering);
    }

    [Fact]
    public void PreservesUnknownProgramHeaderTypesAsWarnings()
    {
        var bytes = ElfFixture.MinimalPie();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(64), 0x60000000);

        var result = ElfParser.Parse(bytes);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        Assert.Equal(ProgramHeaderKind.Unknown, result.File!.ProgramHeaders[0].Kind);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.UnknownProgramHeaderType);
    }

    [Fact]
    public void RejectsTruncatedInput()
    {
        var bytes = ElfFixture.MinimalPie()[..32];

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.InputTooSmall);
    }

    [Fact]
    public void RejectsPieEntryPointOutsideExecutableSegment()
    {
        var bytes = ElfFixture.MinimalPie();
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(24), 0x100);

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.AddressUnmapped);
    }

    [Fact]
    public void RejectsLoadSegmentWhoseFileSizeExceedsMemorySize()
    {
        var bytes = ElfFixture.MinimalPie();
        // PT_LOAD #1 p_filesz at 120 + 32, p_memsz at 120 + 40.
        bytes[152] = 8;
        bytes[160] = 4;

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.InvalidSegment);
    }

    [Fact]
    public void ParsesLocalExecFunctionRelocationsAndSelectedFunctionIdentity()
    {
        var result = ElfParser.Parse(ElfFixture.TlsLocalExecFunctionPie());

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.Contains(result.File!.FunctionSymbols, function => function.Name == "tls_fixture" && function.Size == 28);
        Assert.Collection(
            result.File.TlsMetadata.StaticRelocations,
            fact => Assert.Equal(ElfConstants.RArm64TlsLeAddTprelHi12, fact.Relocation.Type),
            fact => Assert.Equal(ElfConstants.RArm64TlsLeAddTprelLo12Nc, fact.Relocation.Type));
    }

    [Fact]
    public void ParsesBoundedPtTlsTemplateZeroFillAndOwningLoad()
    {
        var result = ElfParser.Parse(ElfFixture.TlsPie());

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var file = Assert.IsType<ElfFile>(result.File);
        var tls = Assert.Single(file.TlsMetadata.Segments);
        Assert.Equal(4UL, tls.FileSize);
        Assert.Equal(8UL, tls.MemorySize);
        Assert.Equal(4UL, tls.ZeroFillSize);
        Assert.Equal(new FileOffset(0x1E0), tls.TemplateFileOffset);
        Assert.Equal(new VirtualAddress(0x1E0), tls.TemplateAddress);
        Assert.Equal(4UL, tls.Alignment);
        Assert.Equal(0, tls.OwningLoadProgramHeaderIndex);
        Assert.Equal(new byte[] { 0x11, 0x22, 0x33, 0x44 }, tls.InitializedTemplate.ToArray());
        Assert.Empty(file.TlsMetadata.Dynamic.Relocations);
    }

    [Fact]
    public void PreservesZeroFileTlsWithoutAnOwningLoadForStructuralObservation()
    {
        var bytes = ElfFixture.TlsPie();
        var tlsHeaderOffset = ElfFixture.FirstProgramHeaderOffset + (4 * ElfConstants.ProgramHeaderSize64);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(ElfFixture.FirstProgramHeaderOffset + ElfProgramHeaderOffsets.VirtualAddress),
            0x1000);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.FileOffset),
            0x200);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.VirtualAddress),
            0);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.FileSize),
            0);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.MemorySize),
            16);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.Alignment),
            8);

        var result = ElfParser.Parse(bytes);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var file = Assert.IsType<ElfFile>(result.File);
        var tls = Assert.Single(file.TlsMetadata.Segments);
        Assert.Equal(-1, tls.OwningLoadProgramHeaderIndex);
        Assert.Equal(0UL, tls.FileSize);
        Assert.Equal(16UL, tls.MemorySize);

        var projection = TlsStructuralAdapter.CreateImageModule(file);
        Assert.False(projection.IsSuccess);
        Assert.Contains(
            projection.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
    }

    [Fact]
    public void RejectsOwnerlessZeroFileTlsWithAnUnboundedFileOffset()
    {
        var bytes = ElfFixture.TlsPie();
        var tlsHeaderOffset = ElfFixture.FirstProgramHeaderOffset + (4 * ElfConstants.ProgramHeaderSize64);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(ElfFixture.FirstProgramHeaderOffset + ElfProgramHeaderOffsets.VirtualAddress),
            0x1000);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.FileOffset),
            checked((ulong)bytes.Length + 8));
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.VirtualAddress),
            8);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.FileSize),
            0);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.MemorySize),
            16);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.Alignment),
            8);

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(
            result.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.TlsMetadataMalformed);
    }

    [Fact]
    public void PreservesOwnerlessZeroFileTlsWithNonZeroVirtualAddressForStructuralObservation()
    {
        var bytes = ElfFixture.TlsPie();
        var tlsHeaderOffset = ElfFixture.FirstProgramHeaderOffset + (4 * ElfConstants.ProgramHeaderSize64);
        var eofOffset = checked((ulong)bytes.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(ElfFixture.FirstProgramHeaderOffset + ElfProgramHeaderOffsets.VirtualAddress),
            0x1000);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.FileOffset),
            eofOffset);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.VirtualAddress),
            0x400);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.FileSize),
            0);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.MemorySize),
            16);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.Alignment),
            8);

        var result = ElfParser.Parse(bytes);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var file = Assert.IsType<ElfFile>(result.File);
        var tls = Assert.Single(file.TlsMetadata.Segments);
        Assert.Equal(-1, tls.OwningLoadProgramHeaderIndex);
        Assert.Equal(eofOffset, tls.TemplateFileOffset.Value);
        Assert.Equal(0UL, tls.FileSize);
        Assert.Equal(new VirtualAddress(0x400), tls.TemplateAddress);
        Assert.Equal(16UL, tls.MemorySize);

        var projection = TlsStructuralAdapter.CreateImageModule(file);
        Assert.False(projection.IsSuccess);
        Assert.Contains(
            projection.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);
    }

    [Fact]
    public void RejectsOwnerlessNonZeroFileTlsTemplate()
    {
        var bytes = ElfFixture.TlsPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(ElfFixture.FirstProgramHeaderOffset + ElfProgramHeaderOffsets.VirtualAddress),
            0x1000);

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(
            result.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.TlsMetadataMalformed);
    }

    [Fact]
    public void RejectsMalformedPtTlsSizeAlignmentAndPermissions()
    {
        var fileszExceedsMemsz = ElfFixture.TlsPie();
        var tlsHeaderOffset = ElfFixture.FirstProgramHeaderOffset + (4 * ElfConstants.ProgramHeaderSize64);
        BinaryPrimitives.WriteUInt64LittleEndian(
            fileszExceedsMemsz.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.MemorySize),
            2);
        var malformedSize = ElfParser.Parse(fileszExceedsMemsz);
        Assert.False(malformedSize.IsSuccess);
        Assert.Contains(malformedSize.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsMetadataMalformed);

        var incongruent = ElfFixture.TlsPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            incongruent.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.VirtualAddress),
            0x1E1);
        var malformedAlignment = ElfParser.Parse(incongruent);
        Assert.False(malformedAlignment.IsSuccess);
        Assert.Contains(malformedAlignment.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.InvalidAlignment);

        var executable = ElfFixture.TlsPie();
        BinaryPrimitives.WriteUInt32LittleEndian(
            executable.AsSpan(tlsHeaderOffset + ElfProgramHeaderOffsets.Flags),
            ElfConstants.PfR | ElfConstants.PfX);
        var malformedPermissions = ElfParser.Parse(executable);
        Assert.False(malformedPermissions.IsSuccess);
        Assert.Contains(malformedPermissions.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsMetadataMalformed);
    }

    [Fact]
    public void ParsesTypedTlsRelocationFactsAndRejectsWrongTargetPermissions()
    {
        var result = ElfParser.Parse(ElfFixture.TlsRelocationPie());

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var relocation = Assert.Single(result.File!.TlsMetadata.Dynamic.Relocations);
        Assert.Equal(ElfConstants.RArm64TlsLeMovwTprelG1, relocation.Relocation.Type);
        Assert.Equal(4UL, relocation.WriteSize);
        Assert.Null(relocation.Symbol);
        Assert.False(relocation.UsesRuntimeModuleResolution);

        var wrongPermissions = ElfParser.Parse(ElfFixture.TlsRelocationPie(ElfConstants.RArm64TlsDtpMod64));
        Assert.False(wrongPermissions.IsSuccess);
        Assert.Contains(
            wrongPermissions.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.TlsMetadataMalformed
                && diagnostic.Message.Contains("permissions required", StringComparison.Ordinal));
    }

    [Fact]
    public void ParsesSectionOwnedTlsInstructionRelocationsAndStaticSymbolIdentity()
    {
        var result = ElfParser.Parse(ElfFixture.TlsStaticRelocationPie());

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var file = Assert.IsType<ElfFile>(result.File);
        var relocation = Assert.Single(file.TlsMetadata.StaticRelocations);
        Assert.False(relocation.IsDynamic);
        Assert.Equal(ElfConstants.RArm64TlsIeAdrGottprelPage21, relocation.Relocation.Type);
        Assert.Equal(4UL, relocation.WriteSize);
        Assert.Equal("tls_value", relocation.Symbol!.Name);
        Assert.Equal(ElfConstants.SttTls, relocation.Symbol.Type);
        Assert.Equal(3, relocation.Symbol.SectionIndex);
        var table = Assert.Single(file.TlsMetadata.StaticRelocationSections);
        Assert.Equal(5, table.SectionHeaderIndex);
        Assert.Equal(new FileOffset(0x240), table.FileOffset);
        Assert.Equal(2U, table.SymbolTableSectionIndex);
        var structuralRelocation = Assert.Single(file.SectionRelocations);
        Assert.Equal(ElfConstants.RArm64TlsIeAdrGottprelPage21, structuralRelocation.Relocation.Type);
        Assert.Equal("tls_value", structuralRelocation.Symbol!.Name);
        Assert.Equal(2U, structuralRelocation.Symbol.SymbolTableSectionIndex);
        Assert.Equal(3, structuralRelocation.Symbol.SectionIndex);
        Assert.Equal(4U, table.TargetSectionIndex);
        Assert.Empty(file.TlsMetadata.Dynamic.Relocations);
    }

    [Fact]
    public void ProjectsStructuralTlsFactsIntoTheExistingTypedSemanticOwners()
    {
        var parse = ElfParser.Parse(ElfFixture.TlsStaticRelocationPie());
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var file = parse.File!;
        var module = TlsStructuralAdapter.CreateImageModule(file);
        Assert.True(module.IsSuccess, string.Join(Environment.NewLine, module.Diagnostics));
        Assert.Equal(TlsModuleIdentityKind.ImageLocal, module.Value!.Kind);
        Assert.Equal(4UL, module.Value.Template!.FileSize);
        Assert.Equal(4UL, module.Value.Template.ZeroFillSize);
        Assert.Equal(64, module.Value.Template.InitializedTemplateSha256.Length);

        var fact = Assert.Single(file.TlsMetadata.StaticRelocations);
        var projected = TlsStructuralAdapter.ProjectRelocationSite(file, module.Value, fact, 0);
        Assert.True(projected.IsSuccess, string.Join(Environment.NewLine, projected.Diagnostics));
        Assert.Equal(TlsRelocationFamily.GotTprel, projected.Value!.Family);
        Assert.Equal(ElfConstants.RArm64TlsIeAdrGottprelPage21, projected.Value.Binding.RelocationType);
        Assert.Equal("tls_value", projected.Value.Binding.SymbolName);
    }

    [Fact]
    public void ParsesSectionOwnedEightByteTlsRelocationFacts()
    {
        var bytes = ElfFixture.TlsStaticRelocationPie();
        BinaryPrimitives.WriteUInt32LittleEndian(
            bytes.AsSpan(ElfFixture.FirstProgramHeaderOffset + ElfProgramHeaderOffsets.Flags),
            ElfConstants.PfR | ElfConstants.PfW);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x240), 0x100);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(0x248),
            (1UL << 32) | ElfConstants.RArm64TlsTprel64);

        var result = ElfParser.Parse(bytes);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        var relocation = Assert.Single(result.File!.TlsMetadata.StaticRelocations);
        Assert.Equal(ElfConstants.RArm64TlsTprel64, relocation.Relocation.Type);
        Assert.Equal(8UL, relocation.WriteSize);
        Assert.Equal(0x100UL, relocation.Relocation.Offset);
    }

    [Fact]
    public void RejectsMalformedSectionOwnedTlsSymbolAndRelocationMetadata()
    {
        var malformedSymbol = ElfFixture.TlsStaticRelocationPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            malformedSymbol.AsSpan(0x248),
            (4UL << 32) | ElfConstants.RArm64TlsIeAdrGottprelPage21);
        var unresolved = ElfParser.Parse(malformedSymbol);
        Assert.False(unresolved.IsSuccess);
        Assert.Contains(unresolved.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.TlsBindingUnresolved);

        var malformedEntrySize = ElfFixture.TlsStaticRelocationPie();
        BinaryPrimitives.WriteUInt64LittleEndian(malformedEntrySize.AsSpan(0x300 + (5 * ElfConstants.SectionHeaderSize64) + 56), 8);
        var malformedTable = ElfParser.Parse(malformedEntrySize);
        Assert.False(malformedTable.IsSuccess);
        Assert.Contains(malformedTable.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.RelocationTableMalformed);
    }

    [Fact]
    public void RejectsPartialDuplicateAndUnmappedTlsRelocationTables()
    {
        var partial = ElfFixture.TlsRelocationPie();
        BinaryPrimitives.WriteUInt64LittleEndian(partial.AsSpan(ElfFixture.DynamicTableOffset + 16), ElfConstants.DtNull);
        var partialResult = ElfParser.Parse(partial);
        Assert.False(partialResult.IsSuccess);
        Assert.Contains(partialResult.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.RelocationTableMalformed);

        var entrySizeOnly = ElfFixture.TlsRelocationPie();
        BinaryPrimitives.WriteUInt64LittleEndian(
            entrySizeOnly.AsSpan(ElfFixture.DynamicTableOffset),
            ElfConstants.DtRelaEnt);
        BinaryPrimitives.WriteUInt64LittleEndian(
            entrySizeOnly.AsSpan(ElfFixture.DynamicTableOffset + 16),
            ElfConstants.DtNull);
        var entrySizeOnlyResult = ElfParser.Parse(entrySizeOnly);
        Assert.False(entrySizeOnlyResult.IsSuccess);
        Assert.Contains(entrySizeOnlyResult.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.RelocationTableMalformed);

        var duplicate = ElfFixture.TlsRelocationPie();
        BinaryPrimitives.WriteUInt64LittleEndian(duplicate.AsSpan(ElfFixture.DynamicTableOffset + 48), ElfConstants.DtRelaSz);
        BinaryPrimitives.WriteUInt64LittleEndian(duplicate.AsSpan(ElfFixture.DynamicTableOffset + 56), ElfConstants.RelaEntrySize64);
        var duplicateResult = ElfParser.Parse(duplicate);
        Assert.False(duplicateResult.IsSuccess);
        Assert.Contains(
            duplicateResult.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.RelocationTableMalformed
                && diagnostic.Message.Contains("duplicated", StringComparison.Ordinal));

        var unmapped = ElfFixture.TlsRelocationPie();
        BinaryPrimitives.WriteUInt64LittleEndian(unmapped.AsSpan(ElfFixture.DynamicTableOffset + 8), 0xFFFF_FFFF);
        var unmappedResult = ElfParser.Parse(unmapped);
        Assert.False(unmappedResult.IsSuccess);
        Assert.Contains(unmappedResult.Diagnostics, diagnostic => diagnostic.Code is
            DiagnosticCode.DynamicPointerUnmapped or DiagnosticCode.RelocationTableMalformed);
    }

    [Fact]
    public void RejectsDuplicateAndPartialRelrAndAndroidPackedMetadata()
    {
        var duplicateRelr = BuildWithDynamic(
            (ElfConstants.DtRelr, 0x1F0),
            (ElfConstants.DtRelr, 0x1F8),
            (ElfConstants.DtRelrSz, 8),
            (ElfConstants.DtRelrEnt, 8));
        AssertMalformed(duplicateRelr);

        var duplicateRelrSize = BuildWithDynamic(
            (ElfConstants.DtRelr, 0x1F0),
            (ElfConstants.DtRelrSz, 0),
            (ElfConstants.DtRelrSz, 8));
        AssertMalformed(duplicateRelrSize);

        var duplicateRelrEnt = BuildWithDynamic(
            (ElfConstants.DtRelr, 0x1F0),
            (ElfConstants.DtRelrSz, 8),
            (ElfConstants.DtRelrEnt, 8),
            (ElfConstants.DtRelrEnt, 16));
        AssertMalformed(duplicateRelrEnt);

        var partialRelr = BuildWithDynamic((ElfConstants.DtRelr, 0x1F0));
        AssertMalformed(partialRelr);

        var partialRelrSize = BuildWithDynamic((ElfConstants.DtRelrSz, 8));
        AssertMalformed(partialRelrSize);

        var partialRelrEnt = BuildWithDynamic((ElfConstants.DtRelrEnt, 8));
        AssertMalformed(partialRelrEnt);

        var duplicateAndroidRelr = BuildWithDynamic(
            (ElfConstants.DtAndroidRelr, 0x1F0),
            (ElfConstants.DtAndroidRelr, 0x1F8),
            (ElfConstants.DtAndroidRelrsz, 8));
        AssertMalformed(duplicateAndroidRelr);

        var duplicateAndroidRelrCount = BuildWithDynamic(
            (ElfConstants.DtAndroidRelr, 0x1F0),
            (ElfConstants.DtAndroidRelrsz, 8),
            (ElfConstants.DtAndroidRelrCount, 1),
            (ElfConstants.DtAndroidRelrCount, 2));
        AssertMalformed(duplicateAndroidRelrCount);

        var partialAndroidRelrCount = BuildWithDynamic((ElfConstants.DtAndroidRelrCount, 1));
        AssertMalformed(partialAndroidRelrCount);

        var nonZeroCountEmptyAndroidRelr = BuildWithDynamic(
            (ElfConstants.DtAndroidRelr, 0x1F0),
            (ElfConstants.DtAndroidRelrsz, 0),
            (ElfConstants.DtAndroidRelrCount, 1));
        AssertMalformed(nonZeroCountEmptyAndroidRelr);

        var mixedCompletePlusPartial = BuildWithDynamic(
            (ElfConstants.DtRelr, 0x1F0),
            (ElfConstants.DtRelrSz, 8),
            (ElfConstants.DtAndroidRelr, 0x1F8));
        AssertMalformed(mixedCompletePlusPartial);

        var duplicateAndroidRel = BuildWithDynamic(
            (ElfConstants.DtAndroidRel, 0x1F0),
            (ElfConstants.DtAndroidRel, 0x1F8),
            (ElfConstants.DtAndroidRelsz, 8));
        AssertMalformed(duplicateAndroidRel, expectRelrRejected: false);

        var partialAndroidRel = BuildWithDynamic((ElfConstants.DtAndroidRel, 0x1F0));
        AssertMalformed(partialAndroidRel, expectRelrRejected: false);

        static byte[] BuildWithDynamic(params (ulong Tag, ulong Value)[] entries)
        {
            var bytes = ElfFixture.MinimalPie();
            Array.Resize(ref bytes, 0x400);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(ElfFixture.FirstProgramHeaderOffset + ElfProgramHeaderOffsets.FileSize), 0x400);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(ElfFixture.FirstProgramHeaderOffset + ElfProgramHeaderOffsets.MemorySize), 0x400);
            const int dynamicOffset = 0x200;
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(ElfFixture.DynamicProgramHeaderOffset + ElfProgramHeaderOffsets.FileOffset), dynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(ElfFixture.DynamicProgramHeaderOffset + ElfProgramHeaderOffsets.VirtualAddress), dynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(ElfFixture.DynamicProgramHeaderOffset + ElfProgramHeaderOffsets.PhysicalAddress), dynamicOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(ElfFixture.DynamicProgramHeaderOffset + ElfProgramHeaderOffsets.FileSize), checked((ulong)((entries.Length + 1) * ElfConstants.DynamicEntrySize64)));
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(ElfFixture.DynamicProgramHeaderOffset + ElfProgramHeaderOffsets.MemorySize), checked((ulong)((entries.Length + 1) * ElfConstants.DynamicEntrySize64)));
            for (var index = 0; index < entries.Length; index++)
            {
                var offset = dynamicOffset + (index * ElfConstants.DynamicEntrySize64);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset), entries[index].Tag);
                BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset + 8), entries[index].Value);
            }

            var nullOffset = dynamicOffset + (entries.Length * ElfConstants.DynamicEntrySize64);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(nullOffset), ElfConstants.DtNull);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(nullOffset + 8), 0);
            return bytes;
        }

        static void AssertMalformed(byte[] bytes, bool expectRelrRejected = true)
        {
            var result = ElfParser.Parse(bytes);
            Assert.False(result.IsSuccess);
            Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.RelocationTableMalformed);
            Assert.NotNull(result.File);
            if (expectRelrRejected)
            {
                Assert.False(ElfParserUtilities.TryGetRelrRelocationSlots(result.File!, out _));
            }
            else
            {
                Assert.True(ElfParserUtilities.HasUnsupportedDynamicRelocationMetadata(result.File!));
            }
        }
    }

    [Fact]
    public void RejectsSectionOwnedTlsRelocationWithUnboundedSymbolTableLink()
    {
        var bytes = ElfFixture.TlsStaticRelocationPie();
        var relocationSectionHeader = 0x300 + (5 * ElfConstants.SectionHeaderSize64);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(relocationSectionHeader + 40), uint.MaxValue);

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(result.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.SymbolTableMalformed);
    }

    [Fact]
    public void LoadMapRoundTripsFileAndVirtualAddresses()
    {
        var result = ElfParser.Parse(ElfFixture.MinimalPie());
        Assert.NotNull(result.File);

        Assert.True(result.File!.LoadMap.TryFileOffsetToVirtualAddress(0x200, out var virtualAddress));
        Assert.Equal(0x1200UL, virtualAddress);
        Assert.True(result.File.LoadMap.TryVirtualAddressToFileOffset(0x1200, out var fileOffset));
        Assert.Equal(0x200UL, fileOffset);
    }

    [Fact]
    public void PreservesBoundedAndroidPackedRelocationTable()
    {
        var bytes = ElfFixture.MinimalPie();
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x190), ElfConstants.DtAndroidRel);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x198), 0x1F0);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x1A0), ElfConstants.DtAndroidRelsz);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x1A8), 8);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x1B0), ElfConstants.DtNull);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x1B8), 0);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(176 + 32), 64);
        bytes[0x1F0] = 0x81;
        bytes[0x1F1] = 0x80;
        bytes[0x1F2] = 0x01;

        var result = ElfParser.Parse(bytes);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        var table = Assert.Single(result.File!.AndroidPackedRelocations);
        Assert.False(table.IsRela);
        Assert.Equal(0x1F0UL, table.Address);
        Assert.Equal(8UL, table.Size);
        Assert.Equal(bytes.AsSpan(0x1F0, 8).ToArray(), table.RawBytes.ToArray());
    }

    [Fact]
    public void CanonicalAndroidPackedRelocationTagsAreRejectedByHostContextPolicy()
    {
        var expectedTags = new[]
        {
            0x6000000FUL,
            0x60000010UL,
            0x60000011UL,
            0x60000012UL,
            0x6FFFE000UL,
            0x6FFFE005UL,
            0x6FFFE001UL,
            0x6FFFE003UL,
        };

        Assert.Equal(expectedTags, ElfConstants.AndroidPackedRelocationTags);
        Assert.Equal(8, ElfConstants.AndroidPackedRelocationTags.Distinct().Count());

        foreach (var tag in ElfConstants.AndroidPackedRelocationTags)
        {
            var bytes = ElfFixture.MinimalPie();
            var dynamicEntries = tag is ElfConstants.DtAndroidRelr
                or ElfConstants.DtAndroidRelrsz
                or ElfConstants.DtAndroidRelrent
                or ElfConstants.DtAndroidRelrCount
                ? new (ulong Tag, ulong Value)[]
                {
                    (ElfConstants.DtAndroidRelr, 0x1F0),
                    (ElfConstants.DtAndroidRelrsz, 8),
                    (ElfConstants.DtAndroidRelrent, 8),
                    (ElfConstants.DtAndroidRelrCount, 1),
                    (ElfConstants.DtNull, 0),
                }
                : new (ulong Tag, ulong Value)[]
                {
                    (ElfConstants.DtAndroidRel, 0x1F0),
                    (ElfConstants.DtAndroidRelsz, 8),
                    (ElfConstants.DtAndroidRela, 0x1F0),
                    (ElfConstants.DtAndroidRelasz, 8),
                    (ElfConstants.DtNull, 0),
                };
            for (var index = 0; index < dynamicEntries.Length; index++)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(
                    bytes.AsSpan(ElfFixture.DynamicTableOffset + (index * ElfConstants.DynamicEntrySize64)),
                    dynamicEntries[index].Tag);
                BinaryPrimitives.WriteUInt64LittleEndian(
                    bytes.AsSpan(ElfFixture.DynamicTableOffset + (index * ElfConstants.DynamicEntrySize64) + 8),
                    dynamicEntries[index].Value);
            }
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(ElfFixture.DynamicProgramHeaderOffset + ElfProgramHeaderOffsets.FileSize),
                checked((ulong)(dynamicEntries.Length * ElfConstants.DynamicEntrySize64)));
            BinaryPrimitives.WriteUInt64LittleEndian(
                bytes.AsSpan(ElfFixture.DynamicProgramHeaderOffset + ElfProgramHeaderOffsets.MemorySize),
                checked((ulong)(dynamicEntries.Length * ElfConstants.DynamicEntrySize64)));

            var parsed = ElfParser.Parse(bytes);
            Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
            var diagnostics = new DiagnosticBag();
            var options = new RehydrationOptions(
                new string('a', 64),
                new string('b', 64),
                "unit.android-packed",
                ProtectedImageProfile.HostContextEntry,
                "producer.android-packed",
                new string('c', 64),
                ProtectedImageAbiV1.DefaultRehydratorConsumerId,
                new string('d', 64));

            var accepted = new HostContextEntryMaterializationPolicy()
                .ValidateSource(parsed.File!, options, diagnostics);

            Assert.False(accepted);
            Assert.Contains(
                diagnostics,
                diagnostic => diagnostic.Code == DiagnosticCode.ProtectedImageUnsupported
                    && diagnostic.Message.Contains($"0x{tag:X}", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public void PreservesUnknownDynamicTagsWithoutGuessing()
    {
        var bytes = ElfFixture.MinimalPie();
        const ulong unknownTag = 0x70000001;
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x180), unknownTag);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x188), 0x1234);

        var result = ElfParser.Parse(bytes);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        Assert.Contains(result.File!.DynamicEntries, entry => entry.Tag == unknownTag && entry.Value == 0x1234);
    }

    [Fact]
    public void ParsesAlignedNotePayloadsFromNoteSegments()
    {
        var bytes = ElfFixture.MinimalPie();
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(56), 5);
        var programHeaderOffset = 64 + (4 * ElfConstants.ProgramHeaderSize64);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(programHeaderOffset), ElfConstants.PtNote);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(programHeaderOffset + 4), ElfConstants.PfR);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(programHeaderOffset + 8), 0x1E0);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(programHeaderOffset + 16), 0x1E0);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(programHeaderOffset + 32), 20);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(programHeaderOffset + 40), 20);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(programHeaderOffset + 48), 4);

        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x1E0), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x1E4), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x1E8), 5);
        Encoding.ASCII.GetBytes("GNU\0").CopyTo(bytes.AsSpan(0x1EC));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x1F0), 0xB);

        var result = ElfParser.Parse(bytes);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        var note = Assert.Single(result.File!.Notes);
        Assert.Equal(ElfConstants.PtNote, note.SegmentType);
        Assert.Equal(5U, note.Type);
        Assert.Equal("GNU\0", Encoding.ASCII.GetString(note.Name.Span));
        Assert.Equal(0xBU, BinaryPrimitives.ReadUInt32LittleEndian(note.Descriptor.Span));
    }

    [Fact]
    public void ResolvesBoundedDynamicStringMetadata()
    {
        var bytes = ElfFixture.MinimalPie();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(232), ElfConstants.PtNull);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(176 + 32), 96);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x180), ElfConstants.DtStrTab);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x188), 0x1E0);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x190), ElfConstants.DtStrSz);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x198), 28);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x1A0), ElfConstants.DtNeeded);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x1A8), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x1B0), ElfConstants.DtSoname);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x1B8), 9);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x1C0), ElfConstants.DtRunPath);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x1C8), 23);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x1D0), ElfConstants.DtNull);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x1D8), 0);
        Encoding.ASCII.GetBytes("\0libc.so\0libfixture.so\0/lib\0").CopyTo(bytes.AsSpan(0x1E0));

        var result = ElfParser.Parse(bytes);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        Assert.Equal("libc.so", Assert.Single(result.File!.DynamicMetadata.NeededLibraries));
        Assert.Equal("libfixture.so", result.File.DynamicMetadata.Soname);
        Assert.Equal("/lib", result.File.DynamicMetadata.RunPath);
        Assert.Null(result.File.DynamicMetadata.Rpath);
    }

    [Fact]
    public void ClassifiesCommonAarch64RelocationKindsWithoutApplyingThem()
    {
        var relative = new RelaRelocation(0, ElfConstants.RArm64Relative, 0, 0x1000, false);
        var jumpSlot = new RelaRelocation(0, ElfConstants.RArm64JumpSlot, 1, 0x1000, true);
        var branch = new RelaRelocation(0, ElfConstants.RArm64Call26, 0, 0x1004, false);
        var loadStore = new RelaRelocation(0, ElfConstants.RArm64Ldst64AbsLo12Nc, 0, 0x1008, false);
        var unknown = new RelaRelocation(0, 0xFFFF, 0, 0x100C, false);

        Assert.Equal(Aarch64RelocationKind.Relative, relative.Kind);
        Assert.Equal(Aarch64RelocationKind.JumpSlot, jumpSlot.Kind);
        Assert.Equal(Aarch64RelocationKind.Call26, branch.Kind);
        Assert.Equal(Aarch64RelocationKind.LoadStore, loadStore.Kind);
        Assert.Equal(Aarch64RelocationKind.Unknown, unknown.Kind);
    }

    [Fact]
    public void ParsesBoundedSymbolVersionTables()
    {
        var bytes = VersionedPie();

        var result = ElfParser.Parse(bytes);

        Assert.True(result.IsSuccess, string.Join(Environment.NewLine, result.Diagnostics));
        Assert.NotNull(result.File);
        var versions = result.File!.SymbolVersions;
        Assert.Equal(0x180UL, versions.VersionTableAddress);
        Assert.Equal(bytes.AsSpan(0x180, 4).ToArray(), versions.VersionTableBytes.ToArray());
        Assert.Equal(2, versions.VersionIndices.Count);
        Assert.Equal(2, versions.VersionIndices[1].Index);
        Assert.False(versions.VersionIndices[1].IsHidden);
        var need = Assert.Single(versions.NeededVersions);
        Assert.Equal("libc.so", need.FileName);
        var auxiliary = Assert.Single(need.Auxiliaries);
        Assert.Equal(2, auxiliary.Other);
        Assert.Equal("GLIBC_2.34", auxiliary.Name);
        Assert.Equal(32, versions.VersionNeedBytes.Length);
    }

    [Theory]
    [InlineData(ElfConstants.DtSymTab)]
    [InlineData(ElfConstants.DtSymEnt)]
    [InlineData(ElfConstants.DtStrTab)]
    [InlineData(ElfConstants.DtStrSz)]
    [InlineData(ElfConstants.DtHash)]
    [InlineData(ElfConstants.DtGnuHash)]
    [InlineData(ElfConstants.DtVersym)]
    [InlineData(ElfConstants.DtVerneed)]
    [InlineData(ElfConstants.DtVerneedNum)]
    [InlineData(ElfConstants.DtVerdef)]
    [InlineData(ElfConstants.DtVerdefNum)]
    public void RejectsDuplicateDynamicSymbolStringHashAndVersionTags(ulong tag)
    {
        var source = tag == ElfConstants.DtGnuHash
            ? ElfFixture.GnuHashWithUnhashedTrailingDynamicFunctionPie()
            : VersionedPie();
        var baseline = ElfParser.Parse(source);
        Assert.True(baseline.IsSuccess, string.Join(Environment.NewLine, baseline.Diagnostics));

        var file = baseline.File!;
        var existing = file.DynamicEntries.Where(entry => entry.Tag == tag).ToArray();
        var addedCount = existing.Length == 0 ? 2 : 1;
        var bytes = source.ToArray();
        var dynamicHeader = Assert.Single(file.ProgramHeaders.Select((header, index) => (header, index)),
            row => row.header.Type == ElfConstants.PtDynamic);
        var dynamicFileOffset = checked((int)dynamicHeader.header.Offset);
        var entriesBeforeTerminator = file.DynamicEntries.Count - 1;
        var duplicateValue = existing.Length == 0 ? 0x190UL : existing[0].Value;
        for (var index = 0; index < addedCount; index++)
        {
            var entryOffset = dynamicFileOffset
                + ((entriesBeforeTerminator + index) * ElfConstants.DynamicEntrySize64);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entryOffset), tag);
            BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(entryOffset + sizeof(ulong)), duplicateValue);
        }

        var nullOffset = dynamicFileOffset
            + ((entriesBeforeTerminator + addedCount) * ElfConstants.DynamicEntrySize64);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(nullOffset), ElfConstants.DtNull);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(nullOffset + sizeof(ulong)), 0);
        var dynamicHeaderOffset = checked((int)(file.Header.ProgramHeaderOffset
            + ((ulong)dynamicHeader.index * file.Header.ProgramHeaderEntrySize)));
        var dynamicSize = checked((ulong)((entriesBeforeTerminator + addedCount + 1)
            * ElfConstants.DynamicEntrySize64));
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(dynamicHeaderOffset + ElfProgramHeaderOffsets.FileSize),
            dynamicSize);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(dynamicHeaderOffset + ElfProgramHeaderOffsets.MemorySize),
            dynamicSize);

        var result = ElfParser.Parse(bytes);

        Assert.Contains(result.Diagnostics, diagnostic =>
            diagnostic.Code == DiagnosticCode.DynamicTableMalformed
            && diagnostic.Message.Contains("duplicated", StringComparison.Ordinal));
        Assert.False(result.IsSuccess);
        Assert.Null(result.File);
    }

    [Fact]
    public void RejectsUnmappedSymbolVersionTable()
    {
        var bytes = VersionedPie();
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x298), 0x3FF);

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(
            result.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.SymbolVersionTableMalformed);
    }

    [Fact]
    public void RejectsVersionNeedChainShorterThanDeclaredCount()
    {
        var bytes = VersionedPie();
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x2B8), 2);

        var result = ElfParser.Parse(bytes);

        Assert.False(result.IsSuccess);
        Assert.Contains(
            result.Diagnostics,
            diagnostic => diagnostic.Code == DiagnosticCode.VersionNeedTableMalformed);
    }

    private static byte[] VersionedPie()
    {
        var bytes = ElfFixture.MinimalPie();
        Array.Resize(ref bytes, 0x404);

        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(24), 0x1400);

        // Extend the first load segment to cover the synthetic metadata.
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(64 + 32), 0x400);
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(64 + 40), 0x400);

        // Move the executable segment and entry point away from the metadata.
        WriteProgramHeaderField(bytes, 120, 8, 0x400);
        WriteProgramHeaderField(bytes, 120, 16, 0x1400);

        // Move PT_DYNAMIC and PT_INTERP into the enlarged first load segment.
        WriteProgramHeaderField(bytes, 176, 8, 0x240);
        WriteProgramHeaderField(bytes, 176, 16, 0x240);
        WriteProgramHeaderField(bytes, 176, 32, 0xA0);
        WriteProgramHeaderField(bytes, 176, 40, 0xA0);
        WriteProgramHeaderField(bytes, 232, 8, 0x3C0);
        WriteProgramHeaderField(bytes, 232, 16, 0x3C0);
        "/lib/ld-linux-aarch64.so.1\0"u8.CopyTo(bytes.AsSpan(0x3C0));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x400), 0xD503201F);

        // SysV hash: one bucket and two symbol-chain entries.
        WriteUInt32(bytes, 0x120, 1);
        WriteUInt32(bytes, 0x124, 2);

        // The null symbol and one named dynamic symbol.
        WriteUInt32(bytes, 0x148, 1);
        bytes[0x14C] = 0x12;
        WriteUInt16(bytes, 0x14E, 1);
        WriteUInt64(bytes, 0x150, 0x1400);
        WriteUInt64(bytes, 0x158, 4);

        Encoding.ASCII.GetBytes("\0libc.so\0GLIBC_2.34\0").CopyTo(bytes.AsSpan(0x160));

        // Two symbol-version indices, one for the null symbol and one for the named symbol.
        WriteUInt16(bytes, 0x180, 0);
        WriteUInt16(bytes, 0x182, 2);

        // Elf64_Verneed followed by one Elf64_Vernaux.
        WriteUInt16(bytes, 0x190, 1);
        WriteUInt16(bytes, 0x192, 1);
        WriteUInt32(bytes, 0x194, 1);
        WriteUInt32(bytes, 0x198, 16);
        WriteUInt32(bytes, 0x19C, 0);
        WriteUInt32(bytes, 0x1A0, 0x1234);
        WriteUInt16(bytes, 0x1A4, 0);
        WriteUInt16(bytes, 0x1A6, 2);
        WriteUInt32(bytes, 0x1A8, 9);
        WriteUInt32(bytes, 0x1AC, 0);

        WriteDynamicEntry(bytes, 0x240, ElfConstants.DtHash, 0x120);
        WriteDynamicEntry(bytes, 0x250, ElfConstants.DtSymTab, 0x130);
        WriteDynamicEntry(bytes, 0x260, ElfConstants.DtSymEnt, ElfConstants.SymbolEntrySize64);
        WriteDynamicEntry(bytes, 0x270, ElfConstants.DtStrTab, 0x160);
        WriteDynamicEntry(bytes, 0x280, ElfConstants.DtStrSz, 20);
        WriteDynamicEntry(bytes, 0x290, ElfConstants.DtVersym, 0x180);
        WriteDynamicEntry(bytes, 0x2A0, ElfConstants.DtVerneed, 0x190);
        WriteDynamicEntry(bytes, 0x2B0, ElfConstants.DtVerneedNum, 1);
        WriteDynamicEntry(bytes, 0x2C0, ElfConstants.DtNull, 0);
        return bytes;

        static void WriteDynamicEntry(byte[] destination, int offset, ulong tag, ulong value)
        {
            WriteUInt64(destination, offset, tag);
            WriteUInt64(destination, offset + 8, value);
        }

        static void WriteProgramHeaderField(byte[] destination, int offset, int fieldOffset, ulong value) =>
            WriteUInt64(destination, offset + fieldOffset, value);

        static void WriteUInt16(byte[] destination, int offset, ushort value) =>
            BinaryPrimitives.WriteUInt16LittleEndian(destination.AsSpan(offset), value);

        static void WriteUInt32(byte[] destination, int offset, uint value) =>
            BinaryPrimitives.WriteUInt32LittleEndian(destination.AsSpan(offset), value);

        static void WriteUInt64(byte[] destination, int offset, ulong value) =>
            BinaryPrimitives.WriteUInt64LittleEndian(destination.AsSpan(offset), value);
    }
}
