using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.Application.Rehydration;
using UrProtect.Core.ArtifactProtocol;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.SemanticPlanning;
using UrProtect.Cli.Commands;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Tests.Cli;

public sealed class CliApplicationTests
{
    private const string VersionedFixturePath = "Fixtures/SymbolVersions/liburp-versioned.so";
    private const string NoReturnFixturePath = "Fixtures/NoReturn/liburp-noreturn.so";
    private static readonly string[] UnknownArgumentArgs = { "validate", "input.elf", "--unknown" };
    private static readonly string[] MissingInputArgs = { "validate", "/tmp/urprotect-does-not-exist.elf" };
    private static readonly string[] ThreadLifetimeOuterArgs =
        { "pack", "missing.so", "--output", "out", "--launcher", "launcher", "--thread-lifetime" };
    private static readonly string[] HelpArgs = { "--help" };

    [Fact]
    [Trait("Category", "Cli")]
    public void WritesSchemaVersionOneJsonToStdout()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var input = ElfFixture.MinimalPie();
        File.WriteAllBytes(inputPath, input);
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[] { "validate", inputPath, "--json", "-" },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.Empty(stderr.ToString());
        using var document = JsonDocument.Parse(stdout.ToString());
        var root = document.RootElement;
        Assert.Equal(1, root.GetProperty("schemaVersion").GetInt32());
        Assert.Equal(CliApplication.ToolVersion, root.GetProperty("toolVersion").GetString());
        Assert.True(root.GetProperty("success").GetBoolean());
        Assert.Equal(input.Length, root.GetProperty("input").GetProperty("byteLength").GetInt32());
        Assert.Equal(
            Convert.ToHexString(SHA256.HashData(input)).ToLowerInvariant(),
            root.GetProperty("input").GetProperty("sha256").GetString());
        Assert.Equal("ET_DYN", root.GetProperty("elf").GetProperty("type").GetString());
        Assert.Equal("structural", root.GetProperty("summary").GetProperty("analysisMode").GetString());
        Assert.Equal(0, root.GetProperty("summary").GetProperty("analysisCandidates").GetInt32());
        Assert.False(root.TryGetProperty("output", out _));
    }

    [Fact]
    [Trait("Category", "Cli")]
    public void ObserveAnalysisFlagEnablesOnlyTheObservationPass()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        File.WriteAllBytes(inputPath, ElfFixture.MinimalPie());
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[] { "validate", inputPath, "--json", "-", "--observe-analysis" },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.Empty(stderr.ToString());
        using var document = JsonDocument.Parse(stdout.ToString());
        var summary = document.RootElement.GetProperty("summary");
        Assert.Equal("observation-only", summary.GetProperty("analysisMode").GetString());
        Assert.True(summary.GetProperty("analysisCandidates").GetInt32() > 0);
    }

    [Fact]
    [Trait("Category", "Cli")]
    public void HelpNamesStructuralDefaultAndExplicitObservationMode()
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(HelpArgs, stdout, stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.Contains("--observe-analysis", stdout.ToString(), StringComparison.Ordinal);
        Assert.Contains("Structural validation is the default", stdout.ToString(), StringComparison.Ordinal);
        Assert.Contains("--provider-file", stdout.ToString(), StringComparison.Ordinal);
        Assert.Contains("--provider-sha256", stdout.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Cli")]
    public void ReportsEtExecTypeAndKindInJsonAndHumanOutput()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input-exec.elf");
        File.WriteAllBytes(inputPath, ElfFixture.DynamicExecPayload());
        using var jsonStdout = new StringWriter();
        using var jsonStderr = new StringWriter();

        var jsonExitCode = CliApplication.Run(
            new[] { "validate", inputPath, "--json", "-" },
            jsonStdout,
            jsonStderr);

        Assert.Equal((int)ProductExitCode.Success, jsonExitCode);
        Assert.Empty(jsonStderr.ToString());
        using var document = JsonDocument.Parse(jsonStdout.ToString());
        Assert.Equal("ET_EXEC", document.RootElement.GetProperty("elf").GetProperty("type").GetString());
        Assert.Equal("DynamicExecutable", document.RootElement.GetProperty("elf").GetProperty("kind").GetString());
        Assert.Equal("structural", document.RootElement.GetProperty("summary").GetProperty("analysisMode").GetString());

        using var humanStdout = new StringWriter();
        using var humanStderr = new StringWriter();
        var humanExitCode = CliApplication.Run(
            new[] { "validate", inputPath },
            humanStdout,
            humanStderr);

        Assert.Equal((int)ProductExitCode.Success, humanExitCode);
        Assert.Empty(humanStderr.ToString());
        Assert.Contains("Validated AArch64 ET_EXEC DynamicExecutable", humanStdout.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Cli")]
    public void WritesAtomicJsonReportAndByteIdenticalCopy()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var copyPath = directory.Path("copy.elf");
        var reportPath = directory.Path("report.json");
        var input = ElfFixture.MinimalPie();
        File.WriteAllBytes(inputPath, input);
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[]
            {
                "validate", inputPath, "--copy", copyPath, "--json", reportPath,
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.True(File.Exists(reportPath));
        Assert.Equal(input, File.ReadAllBytes(copyPath));
        using var document = JsonDocument.Parse(File.ReadAllText(reportPath));
        var output = document.RootElement.GetProperty("output");
        Assert.True(output.GetProperty("requested").GetBoolean());
        Assert.True(output.GetProperty("published").GetBoolean());
        Assert.True(output.GetProperty("byteIdentical").GetBoolean());
        Assert.Equal(
            Convert.ToHexString(SHA256.HashData(input)).ToLowerInvariant(),
            output.GetProperty("sha256").GetString());
    }

    [Fact]
    [Trait("Category", "Cli")]
    public void EmitsFailureReportWithoutPublishingAReportFile()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("invalid.elf");
        File.WriteAllBytes(inputPath, new byte[] { 0x7F, (byte)'E', (byte)'L', (byte)'F' });
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[] { "validate", inputPath, "--json", "-" },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Validation, exitCode);
        Assert.Empty(stderr.ToString());
        using var document = JsonDocument.Parse(stdout.ToString());
        Assert.False(document.RootElement.GetProperty("success").GetBoolean());
        Assert.Contains(
            document.RootElement.GetProperty("diagnostics").EnumerateArray(),
            diagnostic => diagnostic.GetProperty("code").GetString() == "InputTooSmall");
    }

    [Fact]
    [Trait("Category", "Cli")]
    public void DoesNotPublishJsonFileForInvalidInput()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("invalid.elf");
        var reportPath = directory.Path("report.json");
        File.WriteAllBytes(inputPath, new byte[] { 0x7F, (byte)'E', (byte)'L', (byte)'F' });
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[] { "validate", inputPath, "--json", reportPath },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Validation, exitCode);
        Assert.False(File.Exists(reportPath));
        Assert.Contains("InputTooSmall", stderr.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "ProtectCli")]
    public void ProtectJsonReportsCandidateNeedsValidationAndPublishesNoOutputForUnresolvedIndirectTarget()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var outputPath = directory.Path("protected.elf");
        File.WriteAllBytes(inputPath, ElfFixture.ExactIndirectBranchFunctionPie(useIndirectCall: true));
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[]
            {
                "protect", inputPath,
                "--output", outputPath,
                "--function-address", "0x1200",
                "--pass", "control-flow-flattening",
                "--json", "-",
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Validation, exitCode);
        Assert.Empty(stderr.ToString());
        Assert.False(File.Exists(outputPath));
        using var document = JsonDocument.Parse(stdout.ToString());
        var root = document.RootElement;
        Assert.False(root.GetProperty("success").GetBoolean());
        var function = Assert.Single(root.GetProperty("functions").EnumerateArray());
        Assert.True(function.TryGetProperty("outcome", out var outcome));
        Assert.Equal("CandidateNeedsValidation", outcome.GetString());
        var diagnostic = Assert.Single(root.GetProperty("diagnostics").EnumerateArray());
        Assert.Equal("IndirectTargetUnresolved", diagnostic.GetProperty("code").GetString());
        Assert.Equal("Error", diagnostic.GetProperty("severity").GetString());
        Assert.Equal(
            "BLR target provenance requires a source-digest-bound closed-entry inventory covering incoming direct-control-flow and exception/unwind landing-pad transfers for the selected extent; current symbol/FDE and relocation evidence does not establish that inventory.",
            diagnostic.GetProperty("message").GetString());
        Assert.False(root.GetProperty("output").GetProperty("published").GetBoolean());
    }

    [Fact]
    [Trait("Category", "ProtectedImageCli")]
    public void ProtectImageReportsPreciseDiagnosticForExternalGotJumpTableNegativeFixture()
    {
        var fixturePath = Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures",
            "ExternalJumpTable",
            "host-context-external-jump-table-fixture.so");
        var source = File.ReadAllBytes(fixturePath);
        Assert.Equal(
            "c3584835e47f6a1bdd9c17f62bb83a145f7aa9af2ec6c5be877e2508f436f442",
            Convert.ToHexString(SHA256.HashData(source)).ToLowerInvariant());
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "urp_entry");
        Assert.Equal(4u, selected.TableIndex);
        Assert.Equal(720UL, selected.Value);
        Assert.Equal(72UL, selected.Size);

        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("source-image.bin");
        var artifactPath = directory.Path("protected-image.bin");
        var rolePath = directory.Path("protected-image.json");
        var manifestPath = directory.Path("producer-manifest.txt");
        var stagePath = directory.Path("stage.json");
        File.WriteAllBytes(inputPath, source);
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[]
            {
                "protect-image", inputPath,
                "--artifact", artifactPath,
                "--role", rolePath,
                "--manifest", manifestPath,
                "--stage", stagePath,
                "--unit", "runtime.indirect-control.jump-table.glibc.host-context-entry.negative-external-table",
                "--profile", "host-context-entry",
                "--producer-id", "gcc-aarch64-jump-table-negative-external-table",
                "--rehydrator", "urprotect.rehydrator.v1",
                "--source-sha256", Convert.ToHexString(SHA256.HashData(source)).ToLowerInvariant(),
                "--function-id", $"dynsym:{selected.TableIndex}",
                "--pass", "control-flow-flattening",
                "--json", "-",
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Validation, exitCode);
        Assert.Empty(stderr.ToString());
        Assert.False(File.Exists(artifactPath));
        using var report = JsonDocument.Parse(stdout.ToString());
        var root = report.RootElement;
        Assert.False(root.GetProperty("success").GetBoolean());
        var stage = root.GetProperty("stage");
        Assert.Equal("failed", stage.GetProperty("status").GetString());
        Assert.Equal(0, stage.GetProperty("transformedFunctionCount").GetInt32());
        Assert.False(stage.GetProperty("publicationComplete").GetBoolean());
        var diagnostic = Assert.Single(root.GetProperty("diagnostics").EnumerateArray(), candidate =>
            candidate.GetProperty("code").GetString() == "IndirectTargetUnresolved");
        Assert.Equal(
            "The indexed-load base is not preserved from one exact selected ADRP/ADD producer on the guarded path.",
            diagnostic.GetProperty("message").GetString());
        Assert.Equal(748UL, diagnostic.GetProperty("offset").GetUInt64());
    }

    [Fact]
    [Trait("Category", "ProtectCli")]
    public void ProtectJsonOmitsOutcomeForSuccessfulFunction()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var outputPath = directory.Path("protected.elf");
        File.WriteAllBytes(inputPath, ElfFixture.ExactIndirectBranchFunctionPie());
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[]
            {
                "protect", inputPath,
                "--output", outputPath,
                "--function-address", "0x1200",
                "--pass", "control-flow-flattening",
                "--json", "-",
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.Empty(stderr.ToString());
        Assert.True(File.Exists(outputPath));
        using var document = JsonDocument.Parse(stdout.ToString());
        Assert.True(document.RootElement.GetProperty("success").GetBoolean());
        var function = Assert.Single(document.RootElement.GetProperty("functions").EnumerateArray());
        Assert.False(function.TryGetProperty("outcome", out _));
    }

    [Fact]
    [Trait("Category", "ProtectCli")]
    public void ProtectCliAcceptsBoundedNoReturnCallWithExactImportOwnership()
    {
        var input = ReadNoReturnFixture();
        var parsed = ElfParser.Parse(input);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "selected_noreturn");

        var result = RunProtect(input, selected);

        Assert.Equal((int)ProductExitCode.Success, result.ExitCode);
        Assert.Empty(result.Stderr);
        Assert.True(result.OutputExists);
        using var document = JsonDocument.Parse(result.Stdout);
        Assert.True(document.RootElement.GetProperty("success").GetBoolean());
        Assert.True(document.RootElement.GetProperty("output").GetProperty("published").GetBoolean());
        var function = Assert.Single(document.RootElement.GetProperty("functions").EnumerateArray());
        Assert.Equal("selected_noreturn", function.GetProperty("name").GetString());
        Assert.True(function.GetProperty("transformed").GetBoolean());
    }

    [Fact]
    [Trait("Category", "ProtectCli")]
    public void ProtectCliAcceptsNoReturnCallOwnedOnlyByAnExactFde()
    {
        var input = ReadNoReturnFixture();
        var parsed = ElfParser.Parse(input);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "selected_fde_noreturn");
        var analysis = new Aarch64FunctionAnalyzer().Analyze(parsed.File, selected);
        Assert.True(analysis.IsComplete, string.Join(Environment.NewLine, analysis.Diagnostics));
        var target = Assert.IsType<ulong>(
            Assert.Single(analysis.Instructions).Decode.Instruction!.DirectTarget);
        Assert.DoesNotContain(parsed.File.FunctionSymbols, function =>
            function.SectionIndex != 0
            && function.Size > 0
            && target >= function.Value
            && function.TryGetEnd(out var end)
            && target < end);

        var result = RunProtect(input, selected);

        Assert.Equal((int)ProductExitCode.Success, result.ExitCode);
        Assert.Empty(result.Stderr);
        Assert.True(result.OutputExists);
        using var document = JsonDocument.Parse(result.Stdout);
        Assert.True(document.RootElement.GetProperty("success").GetBoolean());
        Assert.True(document.RootElement.GetProperty("output").GetProperty("published").GetBoolean());
        var function = Assert.Single(document.RootElement.GetProperty("functions").EnumerateArray());
        Assert.Equal("selected_fde_noreturn", function.GetProperty("name").GetString());
        Assert.True(function.GetProperty("transformed").GetBoolean());
    }

    [Fact]
    [Trait("Category", "ProtectCli")]
    public void ProtectCliDoesNotTreatAnUnapprovedImportAsNonReturning()
    {
        var input = ReadNoReturnFixture();
        var parsed = ElfParser.Parse(input);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "selected_unknown");

        var result = RunProtect(input, selected);

        Assert.Equal((int)ProductExitCode.Validation, result.ExitCode);
        Assert.False(result.OutputExists);
        using var document = JsonDocument.Parse(result.Stdout);
        Assert.False(document.RootElement.GetProperty("success").GetBoolean());
        Assert.Contains(document.RootElement.GetProperty("diagnostics").EnumerateArray(), diagnostic =>
            diagnostic.GetProperty("code").GetString() == "ProtectionUnsupportedInstruction");
    }

    [Fact]
    [Trait("Category", "ProtectCli")]
    public void ProtectCliRejectsNoReturnClaimWhenThePltStubDoesNotOwnTheImportSlot()
    {
        var input = ReadNoReturnFixture();
        var parsed = ElfParser.Parse(input);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var terminalExit = Assert.Single(parsed.File!.FunctionSymbols, function => function.Name == "terminal_exit");
        var terminalAnalysis = new Aarch64FunctionAnalyzer().Analyze(parsed.File, terminalExit);
        Assert.True(terminalAnalysis.IsComplete, string.Join(Environment.NewLine, terminalAnalysis.Diagnostics));
        var exitCall = Assert.Single(terminalAnalysis.Instructions, instruction =>
            instruction.Decode.Instruction?.ControlFlow == Aarch64ControlFlowKind.DirectCall);
        var exitStub = Assert.IsType<ulong>(exitCall.Decode.Instruction!.DirectTarget);
        Assert.True(parsed.File.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(exitStub + 3 * sizeof(uint)),
            sizeof(uint),
            out var stubBranchOffset));
        BinaryPrimitives.WriteUInt32LittleEndian(
            input.AsSpan(checked((int)stubBranchOffset.Value)),
            0xD503201Fu);
        var selected = Assert.Single(parsed.File.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "selected_noreturn");

        var result = RunProtect(input, selected);

        Assert.Equal((int)ProductExitCode.Validation, result.ExitCode);
        Assert.False(result.OutputExists);
        using var document = JsonDocument.Parse(result.Stdout);
        Assert.False(document.RootElement.GetProperty("success").GetBoolean());
        Assert.Contains(document.RootElement.GetProperty("diagnostics").EnumerateArray(), diagnostic =>
            diagnostic.GetProperty("code").GetString() == "ProtectionUnsupportedInstruction");
    }

    [Theory]
    [InlineData("valid", true)]
    [InlineData("provider", false)]
    [InlineData("version", false)]
    [InlineData("addend", false)]
    [InlineData("competing-slot", false)]
    [InlineData("stub", false)]
    [InlineData("adr", false)]
    [InlineData("overlap", false)]
    public void TerminalStackFailureRequiresExactImport(string mutation, bool accepted)
    {
        var input = StackFailureFixture();
        switch (mutation)
        {
            case "provider": input[0x340 + 0x98] = (byte)'X'; break;
            case "version": input[0x340 + 0xa2] = (byte)'X'; break;
            case "addend": input[0x518 + 16] = 1; break;
            case "competing-slot":
                // Move only the unrelated __gmon_start__ relocation to the same slot.
                BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(0x500), 0x1ffd0);
                break;
            case "stub": input[0x5ac] ^= 0x20; break;
            case "adr":
                // ADR X16, 0x1f004 has the expected page but the wrong base.
                BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(0x5a0), 0x100f5330);
                break;
            case "overlap":
                BinaryPrimitives.WriteUInt64LittleEndian(input.AsSpan(0x500), 0x1ffcc);
                break;
        }

        var parsed = ElfParser.Parse(input);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        Assert.Equal(accepted, ProvesStackFailure(parsed.File!));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "selected_unknown");
        var result = RunProtect(input, selected);
        Assert.Equal(accepted, result.OutputExists);
        Assert.Equal((int)(accepted ? ProductExitCode.Success : ProductExitCode.Validation), result.ExitCode);
        if (!accepted)
        {
            Assert.Contains("ProtectionUnsupportedInstruction", result.Stdout, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData(0x5a0u, false)]
    [InlineData(0x5a8u, false)]
    [InlineData(0x5b0u, true)]
    public void TerminalImportCannotOverwriteItsOwnStub(uint slot, bool accepted)
    {
        var bytes = StackFailureFixture();
        bytes[0x44] |= 2; // First PT_LOAD now permits both the slot write and stub execution.
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(0x518), slot);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x5a0), 0x90000010); // ADRP X16, page 0
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x5a4), 0xf9400211 | ((slot / 8) << 10));
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x5a8), 0x91000210 | (slot << 10));
        var parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        Assert.True(TlsStructuralAdapter.IsExactAarch64PltStub(file, 0x5a0, slot));
        Assert.Equal(accepted, ProvesStackFailure(file));
    }

    [Theory]
    [InlineData("ordinary", true)]
    [InlineData("pltgot-overlaps-got0-slot", false)]
    [InlineData("pltgot-overlaps-got1-slot", false)]
    [InlineData("pltgot-overlaps-got2-slot", false)]
    [InlineData("pltgot-overlaps-stub", false)]
    public void TerminalImportReservesAllThreeLoaderWrittenPltGotWords(string mutation, bool accepted)
    {
        var bytes = StackFailureFixture();
        var baseline = ElfParser.Parse(bytes);
        Assert.True(baseline.IsSuccess, string.Join(Environment.NewLine, baseline.Diagnostics));
        var approved = Assert.Single(baseline.File!.RelaRelocations, relocation =>
            relocation.IsPlt
            && relocation.Type == ElfConstants.RArm64JumpSlot
            && relocation.Offset == 0x1FFD0);

        switch (mutation)
        {
            case "ordinary":
                break;
            case "pltgot-overlaps-got0-slot":
                WriteDynamicTagValue(bytes, ElfConstants.DtPltGot, approved.Offset);
                break;
            case "pltgot-overlaps-got1-slot":
                WriteDynamicTagValue(bytes, ElfConstants.DtPltGot, approved.Offset - sizeof(ulong));
                break;
            case "pltgot-overlaps-got2-slot":
                WriteDynamicTagValue(bytes, ElfConstants.DtPltGot, approved.Offset - (2 * sizeof(ulong)));
                break;
            case "pltgot-overlaps-stub":
                bytes[0x44] |= (byte)ElfConstants.PfW;
                WriteDynamicTagValue(bytes, ElfConstants.DtPltGot, 0x5A0);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(mutation), mutation, null);
        }

        var parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        Assert.Equal(accepted, ProvesStackFailure(parsed.File!));
    }

    [Theory]
    [InlineData("ordinary", true)]
    [InlineData("unrelated-definition", true)]
    [InlineData("definition", false)]
    [InlineData("hidden-definition", false)]
    [InlineData("duplicate", false)]
    [InlineData("alias", false)]
    [InlineData("hidden-only", false)]
    [InlineData("hash", false)]
    public void TerminalVersionRequiresUniqueIndexAndHash(string mutation, bool accepted)
    {
        var bytes = StackFailureFixture();
        switch (mutation)
        {
            case "definition":
            case "hidden-definition":
            case "unrelated-definition":
                // Use spare DT_NULL rows and a mapped, unselected range for one VERDEF.
                Write64(0xfdc0 + 25 * 16, ElfConstants.DtVerdef);
                Write64(0xfdc8 + 25 * 16, 0x600);
                Write64(0xfdc0 + 26 * 16, ElfConstants.DtVerdefNum);
                Write64(0xfdc8 + 26 * 16, 1);
                bytes.AsSpan(0x600, 28).Clear();
                bytes[0x600] = 1;
                bytes[0x604] = mutation == "unrelated-definition" ? (byte)3 : (byte)2;
                bytes[0x605] = mutation == "hidden-definition" ? (byte)0x80 : (byte)0;
                bytes[0x606] = 1;
                bytes.AsSpan(0x418, 4).CopyTo(bytes.AsSpan(0x608));
                bytes[0x60c] = 20;
                bytes[0x614] = 0xa2;
                break;
            case "duplicate":
            case "alias":
                // Keep the original plain auxiliary and append a duplicate or high-bit alias.
                bytes[0x40a] = 2;
                bytes.AsSpan(0x418, 16).CopyTo(bytes.AsSpan(0x600));
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x424), 0x600 - 0x418);
                if (mutation == "alias")
                {
                    bytes[0x607] |= 0x80;
                }

                break;
            case "hidden-only": bytes[0x41f] |= 0x80; break;
            case "hash": bytes[0x418] ^= 1; break;
        }

        var parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        Assert.True(ElfParserUtilities.TryReadString(file.DynamicMetadata.StringTable, file.DynamicSymbols[7].Name, out var importName));
        Assert.Equal("__stack_chk_fail", importName);
        Assert.Equal("GLIBC_2.17", Assert.Single(file.SymbolVersions.NeededVersions).Auxiliaries[0].Name);
        Assert.True(TlsStructuralAdapter.IsExactAarch64PltStub(file, 0x5a0, 0x1ffd0));
        Assert.Equal(accepted, ProvesStackFailure(file));
        var selected = Assert.Single(file.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "selected_unknown");
        var result = RunProtect(bytes, selected);
        Assert.Equal(accepted, result.OutputExists);
        Assert.Equal((int)(accepted ? ProductExitCode.Success : ProductExitCode.Validation), result.ExitCode);
        if (!accepted)
        {
            Assert.Contains("ProtectionUnsupportedInstruction", result.Stdout, StringComparison.Ordinal);
        }

        void Write64(int offset, ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset), value);
    }

    [Theory]
    [InlineData("unrelated-single-relr", true, true)]
    [InlineData("duplicate-dt-relr", false, false)]
    [InlineData("duplicate-dt-relrsz", false, false)]
    [InlineData("duplicate-dt-relrsz-zero-first", false, false)]
    [InlineData("duplicate-dt-relrent", false, false)]
    [InlineData("duplicate-dt-android-relr", false, false)]
    [InlineData("duplicate-dt-android-relrsz", false, false)]
    [InlineData("duplicate-dt-android-relrent", false, false)]
    [InlineData("duplicate-dt-android-relrcount", false, false)]
    [InlineData("partial-relr-addr-only", false, false)]
    [InlineData("partial-relr-size-only", false, false)]
    [InlineData("partial-relr-ent-only", false, false)]
    [InlineData("partial-android-relr-addr-only", false, false)]
    [InlineData("partial-android-relr-size-only", false, false)]
    [InlineData("partial-android-relr-ent-only", false, false)]
    [InlineData("partial-android-relrcount-only", false, false)]
    [InlineData("mixed-relr-plus-partial-android-relr-addr", false, false)]
    [InlineData("mixed-relr-plus-partial-android-relr-size", false, false)]
    [InlineData("mixed-relr-plus-partial-android-relrcount", false, false)]
    [InlineData("mixed-relr-plus-empty-android-relr", false, true)]
    [InlineData("mixed-relr-plus-competing-android-relr", false, true)]
    [InlineData("mixed-relr-plus-unrelated-android-relr", false, true)]
    [InlineData("unrelated-android-relr", false, true)]
    [InlineData("mixed-android-relr-plus-partial-relr-addr", false, false)]
    [InlineData("mixed-android-relr-plus-empty-relr", false, true)]
    [InlineData("relr-empty", false, true)]
    [InlineData("duplicate-dt-rela", false, false)]
    [InlineData("partial-dt-rela-with-jmprel", false, false)]
    [InlineData("relacount-none-prefix", false, true)]
    [InlineData("duplicate-dt-relacount", false, true)]
    [InlineData("overlarge-dt-relacount", false, true)]
    public void TerminalImportRejectsDuplicateAndPartialRelrAndAndroidRelrMetadata(
        string mutation,
        bool accepted,
        bool expectParseSuccess)
    {
        var bytes = MutateStackFailureRelrMetadata(mutation);
        var parsed = ElfParser.Parse(bytes);
        Assert.Equal(expectParseSuccess, parsed.IsSuccess);
        if (!expectParseSuccess)
        {
            Assert.Contains(parsed.Diagnostics, diagnostic => diagnostic.Code == DiagnosticCode.RelocationTableMalformed);
        }

        Assert.Equal(accepted, ProvesStackFailure(parsed.File!));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, function =>
            function.IsDynamic && function.Name == "selected_unknown");
        var selectedSelector = FunctionSelector.ByIdentity(selected.Table, selected.TableIndex);
        var planning = new FunctionProtectionService().Plan(
            bytes,
            new FunctionProtectionOptions(
                new[] { selectedSelector },
                new[] { ProtectionPass.ControlFlowFlattening }));
        Assert.Equal(accepted, planning.IsSuccess);
        if (!accepted)
        {
            Assert.Null(planning.Plan);
            Assert.Contains(planning.Diagnostics, diagnostic => diagnostic.Code ==
                (expectParseSuccess ? DiagnosticCode.ProtectionUnsupportedInstruction : DiagnosticCode.RelocationTableMalformed));
        }

        var cli = RunProtect(bytes, selected);
        Assert.Equal(accepted, cli.OutputExists);
        Assert.Equal((int)(accepted ? ProductExitCode.Success : ProductExitCode.Validation), cli.ExitCode);

        var baseline = StackFailureFixture();
        var baselineRequest = new FunctionProtectionOptions(
            new[] { selectedSelector },
            new[] { ProtectionPass.ControlFlowFlattening });
        var baselineHash = Convert.ToHexString(SHA256.HashData(baseline)).ToLowerInvariant();
        var requestHash = ProtectedImageCodec.ComputeRequestSha256(baselineRequest.Selectors, baselineRequest.Passes);
        var baselineEmission = new ProtectedImageProducer().Emit(
            baseline,
            baselineRequest,
            new ProtectedImageProducerOptions(
                "cli.terminal-import.relr",
                ProtectedImageProfile.OuterExecveat,
                "cli.terminal-import.relr.producer",
                new string('a', 64),
                ProtectedImageAbiV1.DefaultRehydratorConsumerId,
                baselineHash,
                requestHash));
        Assert.True(baselineEmission.IsSuccess, string.Join(Environment.NewLine, baselineEmission.Diagnostics));

        if (accepted)
        {
            var positiveHash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
            var positiveEmission = new ProtectedImageProducer().Emit(
                bytes,
                baselineRequest,
                new ProtectedImageProducerOptions(
                    "cli.terminal-import.relr.positive",
                    ProtectedImageProfile.OuterExecveat,
                    "cli.terminal-import.relr.producer",
                    new string('a', 64),
                    ProtectedImageAbiV1.DefaultRehydratorConsumerId,
                    positiveHash,
                    requestHash));
            Assert.True(positiveEmission.IsSuccess, string.Join(Environment.NewLine, positiveEmission.Diagnostics));
            var rehydration = GenericRehydrationEngine.Rehydrate(
                bytes,
                positiveEmission.ArtifactBytes!,
                new RehydrationOptions(
                    positiveHash,
                    requestHash,
                    "cli.terminal-import.relr.positive",
                    ProtectedImageProfile.OuterExecveat,
                    "cli.terminal-import.relr.producer",
                    new string('a', 64),
                    ProtectedImageAbiV1.DefaultRehydratorConsumerId,
                    new string('b', 64)));
            Assert.True(rehydration.IsSuccess, string.Join(Environment.NewLine, rehydration.Diagnostics));
            Assert.NotNull(rehydration.NativeImage);
        }
        else
        {
            var mutatedHash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
            var baselineImage = ProtectedImageCodec.Decode(
                baselineEmission.ArtifactBytes!,
                baselineHash,
                requestHash).Image!;
            var rebound = ProtectedImageCodec.Encode(baselineImage with { SourceSha256 = mutatedHash });
            Assert.True(rebound.IsSuccess, string.Join(Environment.NewLine, rebound.Diagnostics));
            var rehydration = GenericRehydrationEngine.Rehydrate(
                bytes,
                rebound.ArtifactBytes!,
                new RehydrationOptions(
                    mutatedHash,
                    requestHash,
                    "cli.terminal-import.relr",
                    ProtectedImageProfile.OuterExecveat,
                    "cli.terminal-import.relr.producer",
                    new string('a', 64),
                    ProtectedImageAbiV1.DefaultRehydratorConsumerId,
                    new string('b', 64)));
            Assert.False(rehydration.IsSuccess);
            Assert.Null(rehydration.NativeImage);
        }
    }

    private static byte[] MutateStackFailureRelrMetadata(string mutation)
    {
        var bytes = StackFailureFixture();
        // Store RELR words after DT_NULL, then target the writable .got gap at 0x1ffd8,
        // outside DT_PLTGOT and the explicit PLT/dynamic relocation owners.
        const int firstRelrTableOffset = 0xff90;
        const ulong firstRelrTableAddress = 0x1ff90;
        const int secondRelrTableOffset = 0xff98;
        const ulong secondRelrTableAddress = 0x1ff98;
        const ulong unrelatedSlotAddress = 0x1ffd8;
        const ulong competingStubAddress = 0x5a0;
        const int dynamicStart = 0xfdc0;
        const int spareSlotStart = 25;

        switch (mutation)
        {
            case "unrelated-single-relr":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                AppendEntries(
                    (ElfConstants.DtRelr, firstRelrTableAddress),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-relr":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                Write64(secondRelrTableOffset, competingStubAddress);
                AppendEntries(
                    (ElfConstants.DtRelr, firstRelrTableAddress),
                    (ElfConstants.DtRelr, secondRelrTableAddress),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-relrsz":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                Write64(firstRelrTableOffset + sizeof(ulong), competingStubAddress);
                AppendEntries(
                    (ElfConstants.DtRelr, firstRelrTableAddress),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrSz, 2 * sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-relrsz-zero-first":
                Write64(firstRelrTableOffset, competingStubAddress);
                AppendEntries(
                    (ElfConstants.DtRelr, firstRelrTableAddress),
                    (ElfConstants.DtRelrSz, 0),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-relrent":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                AppendEntries(
                    (ElfConstants.DtRelr, firstRelrTableAddress),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, 2 * sizeof(ulong)));
                return bytes;
            case "duplicate-dt-android-relr":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                Write64(secondRelrTableOffset, competingStubAddress);
                AppendEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableAddress),
                    (ElfConstants.DtAndroidRelr, secondRelrTableAddress),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-android-relrsz":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                Write64(firstRelrTableOffset + sizeof(ulong), competingStubAddress);
                AppendEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableAddress),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrsz, 2 * sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-android-relrent":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                AppendEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableAddress),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, 2 * sizeof(ulong)));
                return bytes;
            case "duplicate-dt-android-relrcount":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                AppendEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableAddress),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrCount, 1),
                    (ElfConstants.DtAndroidRelrCount, 2));
                return bytes;
            case "partial-relr-addr-only":
                Write64(firstRelrTableOffset, competingStubAddress);
                AppendEntries((ElfConstants.DtRelr, firstRelrTableAddress));
                return bytes;
            case "partial-relr-size-only":
                AppendEntries((ElfConstants.DtRelrSz, sizeof(ulong)));
                return bytes;
            case "partial-relr-ent-only":
                AppendEntries((ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "partial-android-relr-addr-only":
                Write64(firstRelrTableOffset, competingStubAddress);
                AppendEntries((ElfConstants.DtAndroidRelr, firstRelrTableAddress));
                return bytes;
            case "partial-android-relr-size-only":
                AppendEntries((ElfConstants.DtAndroidRelrsz, sizeof(ulong)));
                return bytes;
            case "partial-android-relr-ent-only":
                AppendEntries((ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "partial-android-relrcount-only":
                AppendEntries((ElfConstants.DtAndroidRelrCount, 1));
                return bytes;
            case "mixed-relr-plus-partial-android-relr-addr":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                Write64(secondRelrTableOffset, competingStubAddress);
                AppendEntries(
                    (ElfConstants.DtRelr, firstRelrTableAddress),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelr, secondRelrTableAddress));
                return bytes;
            case "mixed-relr-plus-partial-android-relr-size":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                AppendEntries(
                    (ElfConstants.DtRelr, firstRelrTableAddress),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)));
                return bytes;
            case "mixed-relr-plus-partial-android-relrcount":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                AppendEntries(
                    (ElfConstants.DtRelr, firstRelrTableAddress),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrCount, 1));
                return bytes;
            case "mixed-relr-plus-empty-android-relr":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                Write64(secondRelrTableOffset, competingStubAddress);
                AppendEntries(
                    (ElfConstants.DtRelr, firstRelrTableAddress),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelr, secondRelrTableAddress),
                    (ElfConstants.DtAndroidRelrsz, 0));
                return bytes;
            case "mixed-relr-plus-competing-android-relr":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                Write64(secondRelrTableOffset, competingStubAddress);
                AppendEntries(
                    (ElfConstants.DtRelr, firstRelrTableAddress),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelr, secondRelrTableAddress),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)));
                return bytes;
            case "mixed-relr-plus-unrelated-android-relr":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                Write64(secondRelrTableOffset, 0x20000);
                AppendEntries(
                    (ElfConstants.DtRelr, firstRelrTableAddress),
                    (ElfConstants.DtRelrSz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelr, secondRelrTableAddress),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)));
                return bytes;
            case "unrelated-android-relr":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                AppendEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableAddress),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)));
                return bytes;
            case "mixed-android-relr-plus-partial-relr-addr":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                Write64(secondRelrTableOffset, competingStubAddress);
                AppendEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableAddress),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtAndroidRelrent, sizeof(ulong)),
                    (ElfConstants.DtRelr, secondRelrTableAddress));
                return bytes;
            case "mixed-android-relr-plus-empty-relr":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                Write64(secondRelrTableOffset, competingStubAddress);
                AppendEntries(
                    (ElfConstants.DtAndroidRelr, firstRelrTableAddress),
                    (ElfConstants.DtAndroidRelrsz, sizeof(ulong)),
                    (ElfConstants.DtRelr, secondRelrTableAddress),
                    (ElfConstants.DtRelrSz, 0));
                return bytes;
            case "relr-empty":
                Write64(firstRelrTableOffset, unrelatedSlotAddress);
                AppendEntries(
                    (ElfConstants.DtRelr, firstRelrTableAddress),
                    (ElfConstants.DtRelrSz, 0),
                    (ElfConstants.DtRelrEnt, sizeof(ulong)));
                return bytes;
            case "duplicate-dt-rela":
                AppendEntries((ElfConstants.DtRela, 0x428));
                return bytes;
            case "partial-dt-rela-with-jmprel":
                Write64(dynamicStart + (17 * 16), ElfConstants.DtRelCount);
                Write64(dynamicStart + (17 * 16) + 8, 0);
                return bytes;
            case "relacount-none-prefix":
                Write64(0x428, 0x1ffd0);
                Write64(0x430, ElfConstants.RArm64None);
                Write64(0x438, 0);
                return bytes;
            case "duplicate-dt-relacount":
                AppendEntries((ElfConstants.DtRelaCount, 3));
                return bytes;
            case "overlarge-dt-relacount":
                Write64(dynamicStart + (24 * 16) + 8, 8);
                return bytes;
            default:
                throw new ArgumentOutOfRangeException(nameof(mutation), mutation, null);
        }

        void Write64(int offset, ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset), value);

        void AppendEntries(params (ulong Tag, ulong Value)[] added)
        {
            for (var index = 0; index < added.Length; index++)
            {
                var entryOffset = dynamicStart + ((spareSlotStart + index) * 16);
                Write64(entryOffset, added[index].Tag);
                Write64(entryOffset + 8, added[index].Value);
            }

            var nullOffset = dynamicStart + ((spareSlotStart + added.Length) * 16);
            Write64(nullOffset, ElfConstants.DtNull);
            Write64(nullOffset + 8, 0);
        }
    }

    private static bool ProvesStackFailure(ElfFile file) =>
        new NonReturningCallEvidenceProvider(file, new AsmStoneAdapter(), new UnwindFdeOwnerEvidenceProvider(file))
            .TryResolveCall(0x6a0, 0x5a0, out _);

    internal static byte[] StackFailureFixture()
    {
        var input = ReadNoReturnFixture();
        // Reuse the suffix of a weak import string for dynsym 7 (puts).
        // Keep its GLIBC_2.17 requirement, slot and single-BL caller intact.
        "__stack_chk_fail\0"u8.CopyTo(input.AsSpan(0x340 + 0x33));
        BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(0x220 + 7 * 24), 0x33);
        return input;
    }

    private static void WriteDynamicTagValue(byte[] bytes, ulong tag, ulong value)
    {
        var parsed = ElfParser.Parse(bytes);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var dynamicHeader = Assert.Single(file.ProgramHeaders, header => header.Type == ElfConstants.PtDynamic);
        var dynamicIndex = file.DynamicEntries.ToList().FindIndex(entry => entry.Tag == tag);
        Assert.True(dynamicIndex >= 0);
        var valueOffset = checked((int)dynamicHeader.Offset
            + (dynamicIndex * ElfConstants.DynamicEntrySize64)
            + sizeof(ulong));
        BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(valueOffset), value);
    }

    private static byte[] ReadNoReturnFixture() =>
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, NoReturnFixturePath));

    private static (int ExitCode, bool OutputExists, string Stdout, string Stderr) RunProtect(
        byte[] input,
        ElfFunctionSymbol selected)
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var outputPath = directory.Path("protected.elf");
        File.WriteAllBytes(inputPath, input);
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[]
            {
                "protect", inputPath,
                "--output", outputPath,
                "--function-id", $"dynsym:{selected.TableIndex}",
                "--pass", "control-flow-flattening",
                "--json", "-",
            },
            stdout,
            stderr);

        return (exitCode, File.Exists(outputPath), stdout.ToString(), stderr.ToString());
    }

    [Fact]
    [Trait("Category", "ProtectCli")]
    public void ProtectCliRetainsFileBackedAdrpReferencesForCallFreeFunction()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var outputPath = directory.Path("protected.elf");
        var input = ElfFixture.AddressReferenceOnlyFunctionPie();
        File.WriteAllBytes(inputPath, input);
        var parse = ElfParser.Parse(input);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var tableName = selected.Table == ElfSymbolTableKind.Dynamic ? "dynsym" : "symtab";

        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var exitCode = CliApplication.Run(
            new[]
            {
                "protect", inputPath,
                "--output", outputPath,
                "--function-id", $"{tableName}:{selected.TableIndex}",
                "--pass", "control-flow-flattening",
                "--json", "-",
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.Empty(stderr.ToString());
        Assert.True(File.Exists(outputPath));
        Assert.False(input.AsSpan().SequenceEqual(File.ReadAllBytes(outputPath)));
        using var document = JsonDocument.Parse(stdout.ToString());
        var root = document.RootElement;
        Assert.True(root.GetProperty("success").GetBoolean());
        Assert.True(root.GetProperty("output").GetProperty("published").GetBoolean());
        var function = Assert.Single(root.GetProperty("functions").EnumerateArray());
        Assert.Equal(tableName, function.GetProperty("table").GetString());
        Assert.Equal(selected.TableIndex, function.GetProperty("tableIndex").GetUInt32());
        Assert.Equal(selected.Value, function.GetProperty("address").GetUInt64());
        Assert.True(function.GetProperty("transformed").GetBoolean());
    }

    [Fact]
    [Trait("Category", "ProtectCli")]
    public void ProtectCliResolvesBoundedSignedHalfwordJumpTable()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var outputPath = directory.Path("protected.elf");
        var input = ElfFixture.RelativeJumpTableFunctionPie(
            useSignedHalfwordScaledTable: true,
            useGuardedBranchToHalfwordTable: true);
        File.WriteAllBytes(inputPath, input);
        var parse = ElfParser.Parse(input);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var tableName = selected.Table == ElfSymbolTableKind.Dynamic ? "dynsym" : "symtab";

        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var exitCode = CliApplication.Run(
            new[]
            {
                "protect", inputPath,
                "--output", outputPath,
                "--function-id", $"{tableName}:{selected.TableIndex}",
                "--pass", "control-flow-flattening",
                "--json", "-",
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.Empty(stderr.ToString());
        Assert.True(File.Exists(outputPath));
        using var document = JsonDocument.Parse(stdout.ToString());
        var root = document.RootElement;
        Assert.True(root.GetProperty("success").GetBoolean());
        Assert.True(root.GetProperty("output").GetProperty("published").GetBoolean());
        var function = Assert.Single(root.GetProperty("functions").EnumerateArray());
        Assert.Equal(tableName, function.GetProperty("table").GetString());
        Assert.Equal(selected.TableIndex, function.GetProperty("tableIndex").GetUInt32());
        Assert.True(function.GetProperty("transformed").GetBoolean());
    }

    [Fact]
    [Trait("Category", "ProtectCli")]
    public void ProtectCliAcceptsASectionBackedRelativeGotOwner()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var outputPath = directory.Path("protected.elf");
        var input = ElfFixture.RelativeGotAddressReferencePie();
        File.WriteAllBytes(inputPath, input);
        var parse = ElfParser.Parse(input);
        Assert.True(parse.IsSuccess, string.Join(Environment.NewLine, parse.Diagnostics));
        var selected = Assert.Single(parse.File!.FunctionSymbols, function => function.Value == 0x1200);
        var tableName = selected.Table == ElfSymbolTableKind.Dynamic ? "dynsym" : "symtab";

        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var exitCode = CliApplication.Run(
            new[]
            {
                "protect", inputPath,
                "--output", outputPath,
                "--function-id", $"{tableName}:{selected.TableIndex}",
                "--pass", "control-flow-flattening",
                "--json", "-",
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.Empty(stderr.ToString());
        Assert.True(File.Exists(outputPath));
        Assert.False(input.AsSpan().SequenceEqual(File.ReadAllBytes(outputPath)));
        using var document = JsonDocument.Parse(stdout.ToString());
        Assert.True(document.RootElement.GetProperty("success").GetBoolean());
        Assert.True(document.RootElement.GetProperty("output").GetProperty("published").GetBoolean());
        var function = Assert.Single(document.RootElement.GetProperty("functions").EnumerateArray());
        Assert.Equal(tableName, function.GetProperty("table").GetString());
        Assert.Equal(selected.TableIndex, function.GetProperty("tableIndex").GetUInt32());
        Assert.True(function.GetProperty("transformed").GetBoolean());
    }

    [Fact]
    [Trait("Category", "ProtectedImageCli")]
    public void ProtectImageOptInPublishesPartialCandidateCoverage()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var artifactPath = directory.Path("protected-image.bin");
        var rolePath = directory.Path("protected-image.json");
        var manifestPath = directory.Path("SHA256SUMS");
        var stagePath = directory.Path("stage.json");
        var source = ElfFixture.VersionedFixtureWithRegisterPermutationCapableV2(
            File.ReadAllBytes(VersionedFixturePath));
        File.WriteAllBytes(inputPath, source);
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[]
            {
                "protect-image", inputPath,
                "--artifact", artifactPath,
                "--role", rolePath,
                "--manifest", manifestPath,
                "--stage", stagePath,
                "--unit", "partial-register-resource-candidate",
                "--profile", "outer-execveat",
                "--function", "urp_api_v1", "--function-id", "symtab:23", "--function", "urp_api_v2", "--function-id", "symtab:21",
                "--pass", "register-permutation",
                "--skip-insufficient-register-resources",
                "--json", "-",
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.Empty(stderr.ToString());
        Assert.True(File.Exists(artifactPath));
        using var document = JsonDocument.Parse(stdout.ToString());
        var stage = document.RootElement.GetProperty("stage");
        Assert.Equal(2, stage.GetProperty("schemaVersion").GetInt32());
        Assert.Equal("passed", stage.GetProperty("status").GetString());
        Assert.Equal("partial", stage.GetProperty("transformationStatus").GetString());
        Assert.Equal("skip-insufficient-register-resources", stage.GetProperty("fallbackPolicy").GetString());
        var coverage = stage.GetProperty("coverage");
        Assert.Equal("partial", coverage.GetProperty("status").GetString());
        Assert.Equal(2, coverage.GetProperty("requestedFunctionCount").GetInt32());
        Assert.Equal(1, coverage.GetProperty("transformedFunctionCount").GetInt32());
        Assert.Equal(1, coverage.GetProperty("skippedFunctionCount").GetInt32());
        Assert.Equal(2, stage.GetProperty("functions").GetArrayLength());
    }

    [Fact]
    [Trait("Category", "ProtectedImageCli")]
    public void ProtectImagePublishesFocusedRoleStageAndChecksumEvidence()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var artifactPath = directory.Path("protected-image.bin");
        var rolePath = directory.Path("protected-image.json");
        var manifestPath = directory.Path("SHA256SUMS");
        var stagePath = directory.Path("stage.json");
        var input = File.ReadAllBytes(VersionedFixturePath);
        File.WriteAllBytes(inputPath, input);
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[]
            {
                "protect-image", inputPath,
                "--artifact", artifactPath,
                "--role", rolePath,
                "--manifest", manifestPath,
                "--stage", stagePath,
                "--unit", "unit.fixture",
                "--profile", "outer-execveat",
                "--function-id", "symtab:23",
                "--pass", "control-flow-flattening",
                "--json", "-",
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.Empty(stderr.ToString());
        Assert.True(File.Exists(artifactPath));
        Assert.True(File.Exists(rolePath));
        Assert.True(File.Exists(manifestPath));
        Assert.True(File.Exists(stagePath));
        using var report = JsonDocument.Parse(stdout.ToString());
        Assert.True(report.RootElement.GetProperty("success").GetBoolean());
        Assert.Equal("protected-image", report.RootElement.GetProperty("role").GetProperty("artifactRole").GetString());
        Assert.Equal("passed", report.RootElement.GetProperty("stage").GetProperty("status").GetString());
        var stage = report.RootElement.GetProperty("stage");
        Assert.True(stage.GetProperty("analysisDurationMilliseconds").GetInt64() >= 0);
        Assert.True(stage.GetProperty("emissionDurationMilliseconds").GetInt64() >= 0);
        Assert.Contains("stage.json", File.ReadAllText(manifestPath), StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "ProtectedImageCli")]
    public void ProtectImageAcceptsAllPinnedProviderFlagsAndRejectsPartialProviderConfiguration()
    {
        using var directory = new TemporaryDirectory();
        var sourcePath = Path.Combine(AppContext.BaseDirectory, "Fixtures", "ExternalJumpTable", "liburprotect-external-table-consumer.so");
        var providerPath = Path.Combine(AppContext.BaseDirectory, "Fixtures", "ExternalJumpTable", "liburprotect-jump-table-provider.so.1");
        var source = File.ReadAllBytes(sourcePath);
        var provider = File.ReadAllBytes(providerPath);
        var artifactPath = directory.Path("external-protected.bin");
        var rolePath = directory.Path("external-protected.json");
        const string unitId = "external-provider-cli.fixture";
        const string producerId = "urprotect.tests.external-provider-producer";
        const string rehydratorId = "urprotect.tests.external-provider-rehydrator";
        var producerBuildSha256 = new string('1', 64);
        var sourceSha256 = Convert.ToHexString(SHA256.HashData(source)).ToLowerInvariant();
        var requestSha256 = UrProtect.Core.Application.Protection.ProtectedImageCodec.ComputeRequestSha256(
            new[] { UrProtect.Core.Application.Protection.FunctionSelector.ByName("urp_entry") },
            new[] { UrProtect.Core.Application.Protection.ProtectionPass.ControlFlowFlattening });
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var success = CliApplication.Run(
            new[]
            {
                "protect-image", sourcePath,
                "--artifact", artifactPath,
                "--role", rolePath,
                "--manifest", directory.Path("external.sha256"),
                "--stage", directory.Path("external-stage.json"),
                "--unit", unitId,
                "--profile", "outer-execveat",
                "--producer-id", producerId,
                "--producer-build-sha256", producerBuildSha256,
                "--rehydrator", rehydratorId,
                "--source-sha256", sourceSha256,
                "--request-sha256", requestSha256,
                "--function", "urp_entry",
                "--pass", "control-flow-flattening",
                "--provider-file", providerPath,
                "--provider-soname", "liburprotect-jump-table-provider.so.1",
                "--provider-build-id", "99ed42afaf9f2a6b87adebeffecb0ad95d4b5f66",
                "--provider-sha256", Convert.ToHexString(SHA256.HashData(provider)).ToLowerInvariant(),
            },
            stdout,
            stderr);

        Assert.True(
            success == (int)ProductExitCode.Success,
            $"Unexpected CLI failure ({success}). stdout: {stdout} stderr: {stderr}");
        Assert.Empty(stderr.ToString());
        Assert.True(File.Exists(artifactPath));
        Assert.True(File.Exists(rolePath));

        var nativeImagePath = directory.Path("external-native-image.so");
        var nativeRolePath = directory.Path("external-native-image.json");
        var recordPath = directory.Path("external-rehydration.json");
        using var rehydrateStdout = new StringWriter();
        using var rehydrateStderr = new StringWriter();
        var rehydrate = CliApplication.Run(
            new[]
            {
                "rehydrate-image", sourcePath,
                "--artifact", artifactPath,
                "--native-image", nativeImagePath,
                "--role", nativeRolePath,
                "--record", recordPath,
                "--unit", unitId,
                "--profile", "outer-execveat",
                "--source-sha256", sourceSha256,
                "--request-sha256", requestSha256,
                "--producer-id", producerId,
                "--producer-build-sha256", producerBuildSha256,
                "--consumer-id", rehydratorId,
                "--consumer-build-sha256", new string('2', 64),
                "--provider-file", providerPath,
                "--provider-soname", "liburprotect-jump-table-provider.so.1",
                "--provider-build-id", "99ed42afaf9f2a6b87adebeffecb0ad95d4b5f66",
                "--provider-sha256", Convert.ToHexString(SHA256.HashData(provider)).ToLowerInvariant(),
                "--json", "-",
            },
            rehydrateStdout,
            rehydrateStderr);
        Assert.True(
            rehydrate == (int)ProductExitCode.Success,
            $"Unexpected rehydration CLI failure ({rehydrate}). stdout: {rehydrateStdout} stderr: {rehydrateStderr}");
        Assert.Empty(rehydrateStderr.ToString());
        Assert.True(File.Exists(nativeImagePath));
        Assert.True(File.Exists(nativeRolePath));
        Assert.True(File.Exists(recordPath));
        using (var commandReport = JsonDocument.Parse(rehydrateStdout.ToString()))
        using (var retainedRecord = JsonDocument.Parse(File.ReadAllText(recordPath)))
        {
            var commandRecord = commandReport.RootElement.GetProperty("record");
            var retained = retainedRecord.RootElement;
            Assert.Equal(4, retained.GetProperty("layoutEvidence").GetProperty("schemaVersion").GetInt32());
            Assert.Equal(JsonSerializer.Serialize(retained), JsonSerializer.Serialize(commandRecord));
        }

        using var invalidStdout = new StringWriter();
        using var invalidStderr = new StringWriter();
        var partial = CliApplication.Run(
            new[]
            {
                "protect-image", sourcePath,
                "--artifact", directory.Path("partial.bin"),
                "--role", directory.Path("partial-role.json"),
                "--manifest", directory.Path("partial.sha256"),
                "--stage", directory.Path("partial-stage.json"),
                "--unit", "external-provider-cli.fixture",
                "--profile", "outer-execveat",
                "--function", "urp_entry",
                "--pass", "control-flow-flattening",
                "--provider-file", providerPath,
            },
            invalidStdout,
            invalidStderr);

        Assert.Equal((int)ProductExitCode.Usage, partial);
        Assert.Contains("must be supplied all together", invalidStderr.ToString(), StringComparison.Ordinal);
        Assert.False(File.Exists(directory.Path("partial.bin")));

        var partialNativeImage = directory.Path("partial-native.so");
        using var partialRehydrateStdout = new StringWriter();
        using var partialRehydrateStderr = new StringWriter();
        var partialRehydrate = CliApplication.Run(
            new[]
            {
                "rehydrate-image", sourcePath,
                "--artifact", artifactPath,
                "--native-image", partialNativeImage,
                "--role", directory.Path("partial-native-role.json"),
                "--record", directory.Path("partial-rehydration.json"),
                "--unit", unitId,
                "--profile", "outer-execveat",
                "--source-sha256", sourceSha256,
                "--request-sha256", requestSha256,
                "--producer-id", producerId,
                "--producer-build-sha256", producerBuildSha256,
                "--consumer-id", rehydratorId,
                "--consumer-build-sha256", new string('2', 64),
                "--provider-file", providerPath,
            },
            partialRehydrateStdout,
            partialRehydrateStderr);

        Assert.Equal((int)ProductExitCode.Usage, partialRehydrate);
        Assert.Contains("must be supplied all together", partialRehydrateStderr.ToString(), StringComparison.Ordinal);
        Assert.False(File.Exists(partialNativeImage));
    }

    [Fact]
    [Trait("Category", "ProtectedImageCli")]
    public void ProtectImageRedactsProviderPathFromDiagnosticsAndReportText()
    {
        using var directory = new TemporaryDirectory();
        const string sentinel = "DO_NOT_REPORT_PROVIDER_PATH_9C41E2";
        var sourcePath = Path.Combine(AppContext.BaseDirectory, "Fixtures", "ExternalJumpTable", "liburprotect-external-table-consumer.so");
        var providerFixturePath = Path.Combine(AppContext.BaseDirectory, "Fixtures", "ExternalJumpTable", "liburprotect-jump-table-provider.so.1");
        var providerPath = directory.Path($"{sentinel}.so");
        var source = File.ReadAllBytes(sourcePath);
        var provider = File.ReadAllBytes(providerFixturePath);
        var artifactPath = directory.Path("redacted.bin");
        var rolePath = directory.Path("redacted-role.json");
        var stagePath = directory.Path("redacted-stage.json");
        const string unitId = "external-provider-redaction.fixture";
        const string producerId = "urprotect.tests.external-provider-producer";
        const string rehydratorId = "urprotect.tests.external-provider-rehydrator";
        var producerBuildSha256 = new string('1', 64);
        var sourceSha256 = Convert.ToHexString(SHA256.HashData(source)).ToLowerInvariant();
        var requestSha256 = UrProtect.Core.Application.Protection.ProtectedImageCodec.ComputeRequestSha256(
            new[] { UrProtect.Core.Application.Protection.FunctionSelector.ByName("urp_entry") },
            new[] { UrProtect.Core.Application.Protection.ProtectionPass.ControlFlowFlattening });
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[]
            {
                "protect-image", sourcePath,
                "--artifact", artifactPath,
                "--role", rolePath,
                "--manifest", directory.Path("redacted.sha256"),
                "--stage", stagePath,
                "--unit", unitId,
                "--profile", "outer-execveat",
                "--producer-id", producerId,
                "--producer-build-sha256", producerBuildSha256,
                "--rehydrator", rehydratorId,
                "--source-sha256", sourceSha256,
                "--request-sha256", requestSha256,
                "--function", "urp_entry",
                "--pass", "control-flow-flattening",
                "--provider-file", providerPath,
                "--provider-soname", "liburprotect-jump-table-provider.so.1",
                "--provider-build-id", "99ed42afaf9f2a6b87adebeffecb0ad95d4b5f66",
                "--provider-sha256", Convert.ToHexString(SHA256.HashData(provider)).ToLowerInvariant(),
                "--json", "-",
            },
            stdout,
            stderr);

        Assert.NotEqual((int)ProductExitCode.Success, exitCode);
        var stageReport = File.ReadAllText(stagePath);
        var reportText = stdout.ToString() + stderr.ToString() + stageReport;
        Assert.Contains("The bounded input could not be read.", reportText, StringComparison.Ordinal);
        Assert.DoesNotContain(sentinel, reportText, StringComparison.Ordinal);
        Assert.False(File.Exists(artifactPath));
    }

    [Fact]
    [Trait("Category", "ProtectedImageCli")]
    public void ProtectImageRetainsFailureStageWithoutPublishingPartialEvidence()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var artifactPath = directory.Path("protected-image.bin");
        var rolePath = directory.Path("protected-image.json");
        var manifestPath = directory.Path("SHA256SUMS");
        var stagePath = directory.Path("stage.json");
        File.WriteAllBytes(inputPath, File.ReadAllBytes(VersionedFixturePath));
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[]
            {
                "protect-image", inputPath,
                "--artifact", artifactPath,
                "--role", rolePath,
                "--manifest", manifestPath,
                "--stage", stagePath,
                "--unit", "unit.fixture",
                "--profile", "outer-execveat",
                "--source-sha256", new string('f', 64),
                "--function-id", "symtab:23",
                "--pass", "control-flow-flattening",
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Validation, exitCode);
        Assert.True(File.Exists(stagePath));
        Assert.False(File.Exists(artifactPath));
        Assert.False(File.Exists(rolePath));
        Assert.False(File.Exists(manifestPath));
        using var stage = JsonDocument.Parse(File.ReadAllText(stagePath));
        Assert.Equal("failed", stage.RootElement.GetProperty("status").GetString());
        Assert.Contains("ProtectedImageSourceMismatch", File.ReadAllText(stagePath), StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Cli")]
    public void ReturnsUsageCodeForUnknownArguments()
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            UnknownArgumentArgs,
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Usage, exitCode);
        Assert.Contains("unknown argument", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Usage:", stderr.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Cli")]
    public void ThreadLifetimeFlagRequiresTheHostContextProfile()
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            ThreadLifetimeOuterArgs,
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Usage, exitCode);
        Assert.Contains("requires --profile host-context-entry", stderr.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Cli")]
    public void ReturnsFileSystemCodeForMissingInput()
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            MissingInputArgs,
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.FileSystem, exitCode);
        Assert.Contains("InputIoFailure", stderr.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Cli")]
    public void ReturnsUsageCodeWhenAnOptionValueIsMissing()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        File.WriteAllBytes(inputPath, ElfFixture.MinimalPie());
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[] { "validate", inputPath, "--json" },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Usage, exitCode);
        Assert.Contains("unknown argument", stderr.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait("Category", "Cli")]
    public void MapsUnexpectedOutputWriterFailureToInternalExitCode()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        File.WriteAllBytes(inputPath, ElfFixture.MinimalPie());
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[] { "validate", inputPath },
            new ThrowingWriter(),
            stderr);

        Assert.Equal((int)ProductExitCode.Internal, exitCode);
        Assert.Contains("InternalFailure", stderr.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "PackCli")]
    public void PacksWithJsonReportUsingTheExplicitLauncher()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var launcherPath = directory.Path("launcher.elf");
        var outputPath = directory.Path("wrapped.elf");
        var reportPath = directory.Path("pack.json");
        File.WriteAllBytes(inputPath, ElfFixture.MinimalPie());
        File.WriteAllBytes(launcherPath, ElfFixture.StaticPieLauncher());
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[]
            {
                "pack", inputPath, "--output", outputPath, "--launcher", launcherPath,
                "--json", reportPath,
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.True(File.Exists(outputPath));
        using var document = JsonDocument.Parse(File.ReadAllText(reportPath));
        Assert.True(document.RootElement.GetProperty("success").GetBoolean());
        Assert.Equal("deflate", document.RootElement.GetProperty("payload").GetProperty("compression").GetString());
        Assert.True(document.RootElement.GetProperty("output").GetProperty("published").GetBoolean());
        Assert.Equal(LauncherContract.AbiVersion, document.RootElement.GetProperty("payload").GetProperty("launcherAbiVersion").GetInt32());
        Assert.Equal(PayloadFrameCodec.FormatVersion, document.RootElement.GetProperty("payload").GetProperty("frameVersion").GetInt32());
        Assert.Equal("outer-execveat", document.RootElement.GetProperty("payload").GetProperty("profile").GetString());
        Assert.Equal(LauncherContract.Marker, document.RootElement.GetProperty("payload").GetProperty("launcherMarker").GetString());
        Assert.False(string.IsNullOrWhiteSpace(document.RootElement.GetProperty("payload").GetProperty("launcherSha256").GetString()));
    }

    [Fact]
    [Trait("Category", "PackCli")]
    public void UsesProfileAwareHumanSummaryWhenPackingDynamicEtExec()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input-exec.elf");
        var launcherPath = directory.Path("launcher.elf");
        var outputPath = directory.Path("wrapped-exec.elf");
        File.WriteAllBytes(inputPath, ElfFixture.DynamicExecPayload());
        File.WriteAllBytes(launcherPath, ElfFixture.StaticPieLauncher());
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[] { "pack", inputPath, "--output", outputPath, "--launcher", launcherPath },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.Empty(stderr.ToString());
        Assert.Contains("Packed AArch64 payload for outer-execveat", stdout.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "PackCli")]
    public void RequiresTheNativeLauncherForPack()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var outputPath = directory.Path("wrapped.elf");
        File.WriteAllBytes(inputPath, ElfFixture.MinimalPie());
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[] { "pack", inputPath, "--output", outputPath },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Validation, exitCode);
        Assert.Contains("LauncherUnavailable", stderr.ToString(), StringComparison.Ordinal);
        Assert.False(File.Exists(outputPath));
    }

    [Fact]
    [Trait("Category", "PackCli")]
    public void DoesNotPublishWrapperForInvalidPackInput()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("invalid.elf");
        var launcherPath = directory.Path("launcher.elf");
        var outputPath = directory.Path("wrapped.elf");
        File.WriteAllBytes(inputPath, new byte[] { 0x7F, (byte)'E', (byte)'L', (byte)'F' });
        File.WriteAllBytes(launcherPath, ElfFixture.StaticPieLauncher());
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[] { "pack", inputPath, "--output", outputPath, "--launcher", launcherPath },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Validation, exitCode);
        Assert.False(File.Exists(outputPath));
        Assert.Contains("InputTooSmall", stderr.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Report")]
    public void SerializesTheSameReportForRepeatedRuns()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        File.WriteAllBytes(inputPath, ElfFixture.MinimalPie());
        var first = RunJson(inputPath);
        var second = RunJson(inputPath);

        Assert.Equal(first, second);
    }

    private static string RunJson(string inputPath)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var exitCode = CliApplication.Run(
            new[] { "validate", inputPath, "--json", "-" },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        return stdout.ToString();
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("urprotect-cli-");

        public string Path(string fileName) => System.IO.Path.Combine(directory.FullName, fileName);

        public void Dispose() => directory.Delete(recursive: true);
    }

    private sealed class ThrowingWriter : StringWriter
    {
        public override void WriteLine(string? value) => throw new InvalidOperationException("synthetic writer failure");
    }
}
