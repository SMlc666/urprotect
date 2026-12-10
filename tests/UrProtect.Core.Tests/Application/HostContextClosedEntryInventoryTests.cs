using System.Buffers.Binary;
using System.Text;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.ArtifactProtocol;
using UrProtect.Core.StructuralElf;
using UrProtect.Core.UnwindMetadata;

namespace UrProtect.Core.Tests.Application;

public sealed class HostContextClosedEntryInventoryTests
{
    [Fact]
    [Trait("Category", "Protect")]
    public void CfiFixtureWithExactFdeAndNoLsdaProvidesClosedEntryEvidenceForItsHostCallback()
    {
        var source = File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/HostContextCfi/host-context-cfi-fixture.so"));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var function = Assert.Single(file.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == "urp_entry");
        var unwind = UnwindMetadataParser.Parse(file);
        Assert.True(unwind.IsSuccess, string.Join(Environment.NewLine, unwind.Diagnostics));
        var fde = Assert.Single(unwind.Model!.Fdes);
        Assert.Equal(function.Value, fde.InitialLocation);
        Assert.Equal(function.Size, fde.AddressRange);
        Assert.All(unwind.Model.Cies, cie => Assert.Equal("zR", cie.Augmentation));
        Assert.True(fde.AugmentationData.IsEmpty);

        var proofContext = HostContextProofContextFactory.TryCreate(
            file,
            ProtectedImageProfile.HostContextEntry,
            "urp_entry");
        Assert.NotNull(proofContext);
        Assert.NotNull(proofContext!.ClosedEntryEvidence);
        var unwindProvider = new UnwindFdeOwnerEvidenceProvider(file);
        var ownerProvider = new IndirectCallFunctionOwnerEvidenceProvider(unwindProvider);
        var analysis = new Aarch64FunctionAnalyzer(
                new AsmStoneAdapter(),
                unwindProvider,
                ownerProvider)
            .Analyze(file, function, proofContext);

        Assert.True(analysis.IsComplete, string.Join(Environment.NewLine, analysis.Diagnostics));
        var callback = Assert.Single(analysis.RuntimeIndirectCallResolutions);
        Assert.Equal(Aarch64RuntimeIndirectCallOwnerKind.HostContextCallback, callback.OwnerKind);
        Assert.Equal(HostContextContract.EmitDiagnosticCallbackOffset, callback.HostContextFieldOffset);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void CfiFixtureWithMalformedLandingPadAugmentationRetainsParserFailureAndRemainsFailClosed()
    {
        var source = File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/HostContextCfi/host-context-cfi-fixture.so"));
        var marker = Encoding.ASCII.GetBytes("zR\0");
        var markerOffset = source.AsSpan().IndexOf(marker);
        Assert.True(markerOffset >= 0, "The fixture must carry its expected zR CIE augmentation.");
        source[markerOffset + 1] = (byte)'L';
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var function = Assert.Single(file.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == "urp_entry");
        var proofContext = HostContextProofContextFactory.TryCreate(
            file,
            ProtectedImageProfile.HostContextEntry,
            "urp_entry");
        Assert.NotNull(proofContext);
        Assert.Null(proofContext!.ClosedEntryEvidence);
        Assert.Equal(
            UrProtect.Core.Diagnostics.DiagnosticCode.UnwindMetadataMalformed,
            proofContext.ClosedEntryFailureDiagnostic?.Code);

        var analysis = new Aarch64FunctionAnalyzer().Analyze(file, function, proofContext);

        Assert.False(analysis.IsComplete);
        Assert.Contains(analysis.Diagnostics, diagnostic =>
            diagnostic.Code == UrProtect.Core.Diagnostics.DiagnosticCode.UnwindMetadataMalformed);

        var temporaryRoot = Path.Combine(Path.GetTempPath(), $"urp-host-context-{Guid.NewGuid():N}");
        Directory.CreateDirectory(temporaryRoot);
        try
        {
            var sourcePath = Path.Combine(temporaryRoot, "input.elf");
            var artifactPath = Path.Combine(temporaryRoot, "protected-image.bin");
            var rolePath = Path.Combine(temporaryRoot, "protected-image.json");
            var manifestPath = Path.Combine(temporaryRoot, "SHA256SUMS");
            var stagePath = Path.Combine(temporaryRoot, "stage.json");
            File.WriteAllBytes(sourcePath, source);
            var command = ProtectedImageCommandWorkflow.Execute(new ProtectedImageCommandRequest(
                sourcePath,
                artifactPath,
                rolePath,
                manifestPath,
                stagePath,
                null,
                "host-context-entry-malformed-landing-pad",
                ProtectedImageProfile.HostContextEntry,
                "host-context-proof-test",
                null,
                "urprotect.rehydrator.v1",
                null,
                null,
                new[] { FunctionSelector.ByIdentity(function.Table, function.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening },
                Array.Empty<string>(),
                "test"));

            Assert.False(command.IsSuccess);
            Assert.False(command.Published);
            Assert.Null(command.Role);
            Assert.False(File.Exists(artifactPath));
            Assert.False(File.Exists(rolePath));
            Assert.Contains(command.Diagnostics, diagnostic =>
                diagnostic.Code == UrProtect.Core.Diagnostics.DiagnosticCode.UnwindMetadataMalformed);
        }
        finally
        {
            Directory.Delete(temporaryRoot, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void MalformedEhFrameLengthRetainsTheParserDiagnosticAndPreventsPublication()
    {
        var source = File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/HostContextCfi/host-context-cfi-fixture.so"));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var stringTable = file.SectionHeaders[file.Header.SectionNameIndex];
        Assert.Equal(ElfConstants.ShtStrTab, stringTable.Type);
        var sectionNames = file.Bytes.Slice(checked((int)stringTable.Offset), checked((int)stringTable.Size));
        var ehFrame = Assert.Single(file.SectionHeaders, section =>
        {
            Assert.True(ElfParserUtilities.TryReadString(sectionNames, section.Name, out var name));
            return name == ".eh_frame";
        });

        // Match the hosted negative fixture: corrupt the initial .eh_frame
        // record length while leaving the ELF sections and HostContext entry intact.
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(checked((int)ehFrame.Offset)), 0xffff);
        var malformed = ElfParser.Parse(source);
        Assert.True(malformed.IsSuccess, string.Join(Environment.NewLine, malformed.Diagnostics));
        var malformedFile = malformed.File!;
        var entry = Assert.Single(malformedFile.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == "urp_entry");

        var temporaryRoot = Path.Combine(Path.GetTempPath(), $"urp-host-context-malformed-{Guid.NewGuid():N}");
        Directory.CreateDirectory(temporaryRoot);
        try
        {
            var sourcePath = Path.Combine(temporaryRoot, "input.elf");
            var artifactPath = Path.Combine(temporaryRoot, "protected-image.bin");
            var rolePath = Path.Combine(temporaryRoot, "protected-image.json");
            var manifestPath = Path.Combine(temporaryRoot, "SHA256SUMS");
            var stagePath = Path.Combine(temporaryRoot, "stage.json");
            File.WriteAllBytes(sourcePath, source);
            var command = ProtectedImageCommandWorkflow.Execute(new ProtectedImageCommandRequest(
                sourcePath,
                artifactPath,
                rolePath,
                manifestPath,
                stagePath,
                null,
                "host-context-malformed-eh-frame",
                ProtectedImageProfile.HostContextEntry,
                "host-context-cfi-negative-test",
                null,
                "urprotect.rehydrator.v1",
                null,
                null,
                new[] { FunctionSelector.ByIdentity(entry.Table, entry.TableIndex) },
                new[] { ProtectionPass.ControlFlowFlattening },
                Array.Empty<string>(),
                "test"));

            Assert.False(command.IsSuccess);
            Assert.False(command.Published);
            Assert.Null(command.Role);
            Assert.False(File.Exists(artifactPath));
            Assert.False(File.Exists(rolePath));
            Assert.Contains(command.Diagnostics, diagnostic =>
                diagnostic.Code == UrProtect.Core.Diagnostics.DiagnosticCode.UnwindMetadataMalformed
                && diagnostic.Severity == UrProtect.Core.Diagnostics.DiagnosticSeverity.Error);
        }
        finally
        {
            Directory.Delete(temporaryRoot, recursive: true);
        }
    }
}
