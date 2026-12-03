using System.Text.Json;
using UrProtect.Cli.Commands;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Tests.Cli;

public sealed class ProtectionCliOwnershipTests
{
    private const string VersionedFixturePath = "Fixtures/SymbolVersions/liburp-versioned.so";
    private static readonly string[] DuplicateSelectorDisplayValues =
    [
        "table=symtab, index=21",
        "name=urp_api_v2, table=symtab, index=21",
    ];

    [Fact]
    [Trait("Category", "Protect")]
    public void CliProtectPreservesExecutableModeAndPublishesReportAtomically()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var outputPath = directory.Path("protected.elf");
        var reportPath = directory.Path("protected.json");
        var source = WithProgramHeaderSlot(ReadVersionedFixture());
        File.WriteAllBytes(inputPath, source);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(inputPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var exitCode = CliApplication.Run(
            new[]
            {
                "protect", inputPath, "--output", outputPath,
                "--function-id", "symtab:23", "--pass", "control-flow-flattening",
                "--json", reportPath,
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.True(File.Exists(outputPath));
        Assert.True(File.Exists(reportPath));
        if (!OperatingSystem.IsWindows())
        {
            Assert.True((File.GetUnixFileMode(outputPath) & UnixFileMode.UserExecute) != 0);
        }

        using var report = JsonDocument.Parse(File.ReadAllText(reportPath));
        Assert.True(report.RootElement.GetProperty("success").GetBoolean());
        Assert.Equal(
            "table=symtab, index=23",
            report.RootElement.GetProperty("selectors")[0].GetString());
        Assert.True(report.RootElement.GetProperty("output").GetProperty("published").GetBoolean());
        var functionReport = Assert.Single(report.RootElement.GetProperty("functions").EnumerateArray());
        Assert.True(functionReport.GetProperty("resourcePlan").GetProperty("sufficient").GetBoolean());
        Assert.Empty(Directory.GetFiles(directory.RootPath, "*.tmp"));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void CliProtectOptInPublishesPartialOutputWithFunctionAndCoverageEvidence()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var outputPath = directory.Path("protected.elf");
        var reportPath = directory.Path("protected.json");
        var source = WithProgramHeaderSlot(
            ElfFixture.VersionedFixtureWithRegisterPermutationCapableV2(ReadVersionedFixture()));
        File.WriteAllBytes(inputPath, source);
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[]
            {
                "protect", inputPath, "--output", outputPath,
                "--function", "urp_api_v1", "--function-id", "symtab:23", "--function", "urp_api_v2", "--function-id", "symtab:21",
                "--pass", "register-permutation", "--skip-insufficient-register-resources",
                "--json", reportPath,
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.Empty(stderr.ToString());
        Assert.True(File.Exists(outputPath));
        using var report = JsonDocument.Parse(File.ReadAllText(reportPath));
        var root = report.RootElement;
        Assert.True(root.GetProperty("success").GetBoolean());
        Assert.Equal("skip-insufficient-register-resources", root.GetProperty("fallbackPolicy").GetString());
        Assert.True(root.GetProperty("output").GetProperty("published").GetBoolean());
        var coverage = root.GetProperty("coverage");
        Assert.Equal("partial", coverage.GetProperty("status").GetString());
        Assert.Equal(2, coverage.GetProperty("requestedFunctionCount").GetInt32());
        Assert.Equal(1, coverage.GetProperty("transformedFunctionCount").GetInt32());
        Assert.Equal(1, coverage.GetProperty("skippedFunctionCount").GetInt32());
        var passCoverage = Assert.Single(coverage.GetProperty("passes").EnumerateArray());
        Assert.Equal("register-permutation", passCoverage.GetProperty("pass").GetString());
        Assert.Equal(2, passCoverage.GetProperty("requestedFunctionCount").GetInt32());
        Assert.Equal(2, passCoverage.GetProperty("attemptedFunctionCount").GetInt32());
        Assert.Equal(1, passCoverage.GetProperty("appliedFunctionCount").GetInt32());
        var functions = root.GetProperty("functions").EnumerateArray()
            .ToDictionary(function => function.GetProperty("tableIndex").GetUInt32());
        var skipped = functions[23];
        Assert.Equal("RetainedOriginal", skipped.GetProperty("disposition").GetString());
        Assert.Equal("PassUnsupported", skipped.GetProperty("outcome").GetString());
        Assert.Equal(
            "register-permutation",
            Assert.Single(skipped.GetProperty("attemptedPasses").EnumerateArray()).GetString());
        Assert.Empty(skipped.GetProperty("appliedPasses").EnumerateArray());
        Assert.Contains(skipped.GetProperty("diagnostics").EnumerateArray(), diagnostic =>
            diagnostic.GetProperty("code").GetString() == "FunctionResourceUnavailable");

        var transformed = functions[21];
        Assert.Equal("Transformed", transformed.GetProperty("disposition").GetString());
        Assert.Equal(
            "register-permutation",
            Assert.Single(transformed.GetProperty("appliedPasses").EnumerateArray()).GetString());
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void CliProtectCountsDuplicateSelectorsAsOneResolvedFunction()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var outputPath = directory.Path("protected.elf");
        var reportPath = directory.Path("protected.json");
        var source = WithProgramHeaderSlot(
            ElfFixture.VersionedFixtureWithRegisterPermutationCapableV2(ReadVersionedFixture()));
        File.WriteAllBytes(inputPath, source);
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[]
            {
                "protect", inputPath, "--output", outputPath,
                "--function-id", "symtab:21", "--function", "urp_api_v2",
                "--function-id", "symtab:21",
                "--pass", "register-permutation", "--json", reportPath,
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Success, exitCode);
        Assert.Empty(stderr.ToString());
        Assert.True(File.Exists(outputPath));
        using var report = JsonDocument.Parse(File.ReadAllText(reportPath));
        var root = report.RootElement;
        Assert.Equal(
            DuplicateSelectorDisplayValues,
            root.GetProperty("selectors").EnumerateArray().Select(selector => selector.GetString()!));
        var coverage = root.GetProperty("coverage");
        Assert.Equal("complete", coverage.GetProperty("status").GetString());
        Assert.Equal(1, coverage.GetProperty("requestedFunctionCount").GetInt32());
        Assert.Equal(1, coverage.GetProperty("attemptedFunctionCount").GetInt32());
        Assert.Equal(1, coverage.GetProperty("transformedFunctionCount").GetInt32());
        var passCoverage = Assert.Single(coverage.GetProperty("passes").EnumerateArray());
        Assert.Equal(1, passCoverage.GetProperty("requestedFunctionCount").GetInt32());
        Assert.Equal(1, passCoverage.GetProperty("attemptedFunctionCount").GetInt32());
        Assert.Equal(1, passCoverage.GetProperty("appliedFunctionCount").GetInt32());
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void CliProtectAllSkippedReportsZeroCoverageAndPublishesNoOutput()
    {
        using var directory = new TemporaryDirectory();
        var inputPath = directory.Path("input.elf");
        var outputPath = directory.Path("protected.elf");
        var reportPath = directory.Path("protected.json");
        File.WriteAllBytes(inputPath, WithProgramHeaderSlot(ReadVersionedFixture()));
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = CliApplication.Run(
            new[]
            {
                "protect", inputPath, "--output", outputPath,
                "--function-id", "symtab:23", "--pass", "register-permutation",
                "--skip-insufficient-register-resources", "--json", reportPath,
            },
            stdout,
            stderr);

        Assert.Equal((int)ProductExitCode.Validation, exitCode);
        Assert.False(File.Exists(outputPath));
        using var report = JsonDocument.Parse(File.ReadAllText(reportPath));
        var root = report.RootElement;
        Assert.False(root.GetProperty("success").GetBoolean());
        Assert.False(root.GetProperty("output").GetProperty("published").GetBoolean());
        var coverage = root.GetProperty("coverage");
        Assert.Equal("none", coverage.GetProperty("status").GetString());
        Assert.Equal(0, coverage.GetProperty("transformedFunctionCount").GetInt32());
        Assert.Equal(1, coverage.GetProperty("skippedFunctionCount").GetInt32());
    }

    private static byte[] ReadVersionedFixture() => File.ReadAllBytes(VersionedFixturePath);

    private static byte[] WithProgramHeaderSlot(byte[] source)
    {
        var result = source.ToArray();
        var noteHeaderOffset = UrProtect.Core.StructuralElf.ElfConstants.HeaderSize64
            + (3 * UrProtect.Core.StructuralElf.ElfConstants.ProgramHeaderSize64);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(
            result.AsSpan(noteHeaderOffset), UrProtect.Core.StructuralElf.ElfConstants.PtNull);
        return result;
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("urprotect-protect-");

        public string RootPath => directory.FullName;

        public string Path(string fileName) => System.IO.Path.Combine(directory.FullName, fileName);

        public void Dispose() => directory.Delete(recursive: true);
    }
}
