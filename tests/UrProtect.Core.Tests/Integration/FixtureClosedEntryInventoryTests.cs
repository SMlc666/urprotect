using System.Buffers.Binary;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Application.Protection;
using UrProtect.Core.ArtifactProtocol;
using UrProtect.Core.StructuralElf;
using UrProtect.Core.Tests.Structural;

namespace UrProtect.Core.Tests.Integration;

public sealed class FixtureClosedEntryInventoryTests
{
    [Fact]
    [Trait("Category", "Protect")]
    public void StaticCallbackPositiveVariantEstablishesProductionHostContextInventory()
    {
        var fixtureBytes = File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/StaticFunctionPointers/liburp-static-function-pointer.so"));
        var source = FixtureClosedEntryInventoryEvidenceProvider.CreateStaticFunctionPointerClosedEntryVariant(fixtureBytes);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;

        var proofContext = HostContextProofContextFactory.TryCreate(
            file,
            ProtectedImageProfile.HostContextEntry,
            "urp_entry");

        Assert.NotNull(proofContext);
        Assert.NotNull(proofContext!.ClosedEntryEvidence);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void StaticCallbackPositiveVariantDoesNotExposeItsSavedFrameSlotThroughX29()
    {
        var fixtureBytes = File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/StaticFunctionPointers/liburp-static-function-pointer.so"));
        var source = FixtureClosedEntryInventoryEvidenceProvider.CreateStaticFunctionPointerClosedEntryVariant(fixtureBytes);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var selected = Assert.Single(file.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == "urp_entry");
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(checked(selected.Value + sizeof(uint))),
            sizeof(uint),
            out var setupOffset));
        Assert.Equal(0xD503201Fu, BinaryPrimitives.ReadUInt32LittleEndian(
            source.AsSpan(checked((int)setupOffset.Value), sizeof(uint))));

        var provider = (FixtureClosedEntryInventoryEvidenceProvider)
            FixtureClosedEntryInventoryEvidenceProvider.CreateFactory()(file);
        Assert.True(provider.TryProveClosedFunctionEntry(
            file,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out _), provider.LastFailure);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void HostContextFixtureDeclaresACompleteExecutableInventory()
    {
        var source = ElfFixture.HostContextJoinCallbackIntactPie();
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var function = Assert.Single(parsed.File!.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == "urp_entry");
        var provider = (FixtureClosedEntryInventoryEvidenceProvider)
            FixtureClosedEntryInventoryEvidenceProvider.CreateFactory()(parsed.File);

        Assert.True(provider.TryProveClosedFunctionEntry(
            parsed.File,
            function,
            function.Value,
            checked(function.Value + function.Size),
            out var evidence), provider.LastFailure);
        Assert.NotNull(evidence);
    }

    [Theory]
    [InlineData("Fixtures/DynamicImports/liburp-glob-dat-indirect.so", "urp_entry")]
    [InlineData("Fixtures/StaticFunctionPointers/liburp-static-function-pointer.so", "urp_entry")]
    [Trait("Category", "Protect")]
    public void DeclaredFixtureExecutableInventoryProvesClosedFunctionEntry(string fixturePath, string symbolName)
    {
        var source = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, fixturePath));
        if (fixturePath.Contains("StaticFunctionPointers", StringComparison.Ordinal))
        {
            source = FixtureClosedEntryInventoryEvidenceProvider.CreateStaticFunctionPointerClosedEntryVariant(source);
        }
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var function = Assert.Single(parsed.File!.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == symbolName);
        var provider = (FixtureClosedEntryInventoryEvidenceProvider)
            FixtureClosedEntryInventoryEvidenceProvider.CreateFactory()(parsed.File);

        Assert.True(provider.TryProveClosedFunctionEntry(
            parsed.File,
            function,
            function.Value,
            checked(function.Value + function.Size),
            out var evidence), provider.LastFailure);
        Assert.NotNull(evidence);
        Assert.Equal(function.Value, evidence!.FunctionStart);
        Assert.Equal(checked(function.Value + function.Size), evidence.FunctionEnd);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(source)), evidence.SourceSha256);
        Assert.Matches("^[a-f0-9]{64}$", evidence.EntryInventoryIdentity);
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void DeclaredFixtureInventoryRejectsExternalBranchIntoSelectedFunctionInterior()
    {
        var fixtureBytes = File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/StaticFunctionPointers/liburp-static-function-pointer.so"));
        var source = FixtureClosedEntryInventoryEvidenceProvider.CreateStaticFunctionPointerClosedEntryVariant(fixtureBytes);
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var file = parsed.File!;
        var selected = Assert.Single(file.FunctionSymbols, symbol => symbol.IsDynamic && symbol.Name == "urp_entry");
        var observer = Assert.Single(file.FunctionSymbols, symbol => symbol.IsDynamic && symbol.Name == "urp_observer");
        Assert.True(file.LoadMap.TryVirtualAddressToFileOffset(
            new VirtualAddress(observer.Value),
            sizeof(uint),
            out var observerOffset));
        var branch = new Aarch64InstructionEncoder().TryCreate(new Aarch64InstructionBuildRequest(
            Aarch64InstructionEncodingFamily.Branch26,
            observer.Value,
            selected.Value + sizeof(uint)));
        Assert.True(branch.IsSuccess, branch.Diagnostic);
        BinaryPrimitives.WriteUInt32LittleEndian(source.AsSpan(checked((int)observerOffset.Value)), branch.Encoding);

        var changed = ElfParser.Parse(source);
        Assert.True(changed.IsSuccess, string.Join(Environment.NewLine, changed.Diagnostics));
        var changedSelected = Assert.Single(changed.File!.FunctionSymbols, symbol =>
            symbol.Table == selected.Table && symbol.TableIndex == selected.TableIndex);
        var provider = (FixtureClosedEntryInventoryEvidenceProvider)
            FixtureClosedEntryInventoryEvidenceProvider.CreateFactory()(changed.File);

        Assert.False(provider.TryProveClosedFunctionEntry(
            changed.File,
            changedSelected,
            changedSelected.Value,
            checked(changedSelected.Value + changedSelected.Size),
            out _));
    }

    [Fact]
    [Trait("Category", "Protect")]
    public void StaticFixtureInventoryRejectsUnboundedExternalIndirectTransfer()
    {
        var source = File.ReadAllBytes(Path.Combine(
            AppContext.BaseDirectory,
            "Fixtures/StaticFunctionPointers/liburp-static-function-pointer.so"));
        var parsed = ElfParser.Parse(source);
        Assert.True(parsed.IsSuccess, string.Join(Environment.NewLine, parsed.Diagnostics));
        var selected = Assert.Single(parsed.File!.FunctionSymbols, symbol =>
            symbol.IsDynamic && symbol.Name == "urp_entry");
        var provider = (FixtureClosedEntryInventoryEvidenceProvider)
            FixtureClosedEntryInventoryEvidenceProvider.CreateFactory()(parsed.File);

        Assert.False(provider.TryProveClosedFunctionEntry(
            parsed.File,
            selected,
            selected.Value,
            checked(selected.Value + selected.Size),
            out _));
        Assert.Contains("External indirect control flow", provider.LastFailure, StringComparison.Ordinal);
    }
}
