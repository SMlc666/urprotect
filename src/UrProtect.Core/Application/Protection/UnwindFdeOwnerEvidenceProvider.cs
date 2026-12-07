using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.StructuralElf;
using UrProtect.Core.UnwindMetadata;

namespace UrProtect.Core.Application.Protection;

/// <summary>
/// Composes unwind parsing with architecture analysis while keeping the
/// parser dependency in the Application layer.
/// </summary>
internal sealed class UnwindFdeOwnerEvidenceProvider : IAarch64UnwindFdeOwnerEvidenceProvider
{
    private readonly ElfFile file;
    private UnwindMetadataParseResult? parseResult;
    private bool parseAttempted;

    public UnwindFdeOwnerEvidenceProvider(ElfFile file)
    {
        this.file = file ?? throw new ArgumentNullException(nameof(file));
    }

    public bool TryResolve(ulong targetAddress, out Aarch64UnwindFdeOwnerEvidence? evidence)
    {
        evidence = null;
        if (!TryGetModel(out var model))
        {
            return false;
        }

        var coveringFdes = model.Fdes
            .Where(fde => fde.AddressRange > 0
                && fde.InitialLocation <= targetAddress
                && fde.InitialLocation <= ulong.MaxValue - fde.AddressRange
                && targetAddress < fde.InitialLocation + fde.AddressRange)
            .ToArray();
        if (coveringFdes.Length != 1)
        {
            return false;
        }

        var ownerFde = coveringFdes[0];
        if (ownerFde.InitialLocation != targetAddress
            || targetAddress > ulong.MaxValue - ownerFde.AddressRange
            || model.Fdes.Any(other =>
                other.EntryOffset != ownerFde.EntryOffset
                && other.AddressRange > 0
                && other.InitialLocation <= ulong.MaxValue - other.AddressRange
                && other.InitialLocation < targetAddress + ownerFde.AddressRange
                && targetAddress < other.InitialLocation + other.AddressRange))
        {
            return false;
        }

        evidence = new Aarch64UnwindFdeOwnerEvidence(
            ownerFde.InitialLocation,
            ownerFde.AddressRange);
        return true;
    }

    private bool TryGetModel(out UnwindMetadataModel model)
    {
        if (!parseAttempted)
        {
            parseResult = UnwindMetadataParser.Parse(file);
            parseAttempted = true;
        }

        model = parseResult is { IsSuccess: true, Model: { } parsedModel }
            ? parsedModel
            : null!;
        return model is not null;
    }
}
