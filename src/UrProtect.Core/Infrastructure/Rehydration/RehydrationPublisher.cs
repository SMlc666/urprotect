using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.StructuralElf;
using UrProtect.Core.Application.Protection;

using UrProtect.Core.ElfLayout;
using UrProtect.Core.ArtifactProtocol;
using UrProtect.Core.Application.Rehydration;
namespace UrProtect.Core.Infrastructure.Rehydration;

public sealed record RehydrationPublicationResult(
    bool Published,
    IReadOnlyList<Diagnostic> Diagnostics,
    NativeImageDescriptor? Descriptor = null);

/// <summary>Atomically publishes a successful Native Image and its hash-bound records.</summary>
public static class RehydrationPublisher
{
    private const int RehydrationLayoutEvidenceSchemaVersion = 4;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    static RehydrationPublisher()
    {
        JsonOptions.Converters.Add(new RehydrationLayoutEvidenceJsonConverter());
    }

    public static RehydrationPublicationResult Publish(
        RehydrationResult result,
        string nativeImagePath,
        string nativeImageRolePath,
        string recordPath)
    {
        ArgumentNullException.ThrowIfNull(result);
        var diagnostics = new DiagnosticBag();
        if (!ValidateRecord(result.Record, diagnostics))
        {
            return new RehydrationPublicationResult(false, diagnostics.ToArray());
        }

        if (!result.IsSuccess || result.NativeImage is null)
        {
            if (File.Exists(nativeImagePath) || File.Exists(nativeImageRolePath))
            {
                diagnostics.Error(DiagnosticCode.OutputIdentityMismatch, "A failed rehydration cannot retain a Native Image or successful role record.");
                return new RehydrationPublicationResult(false, diagnostics.ToArray());
            }

            return WriteFailureRecord(result.Record, recordPath, diagnostics);
        }

        var image = result.NativeImage;
        var bytes = image.Bytes;
        var imageHash = Sha256(bytes);
        if (bytes.Length is 0 or > RehydrationLimits.MaximumNativeImageBytes
            || !string.Equals(imageHash, result.Record.NativeImageSha256, StringComparison.Ordinal)
            || result.Record.NativeImageSize != bytes.LongLength
            || !string.Equals(imageHash, image.Descriptor.NativeImageSha256, StringComparison.Ordinal)
            || image.Descriptor.NativeImageSize != bytes.LongLength
            || string.Equals(imageHash, result.Record.SourceSha256, StringComparison.Ordinal)
            || string.Equals(imageHash, result.Record.ProtectedImageSha256, StringComparison.Ordinal))
        {
            diagnostics.Error(DiagnosticCode.OutputIdentityMismatch, "Native Image bytes do not match the rehydration result bindings.");
            return new RehydrationPublicationResult(false, diagnostics.ToArray());
        }

        if (result.Record.LayoutEvidence is { } layoutEvidence
            && !ValidateUnwindEdits(layoutEvidence, bytes, diagnostics))
        {
            return new RehydrationPublicationResult(false, diagnostics.ToArray());
        }

        var imageDescriptor = image.Descriptor;
        if (!string.Equals(image.WorkflowOwner, ProtectionWorkflowIdentity.Owner, StringComparison.Ordinal)
            || !string.Equals(imageDescriptor.WorkflowOwner, ProtectionWorkflowIdentity.Owner, StringComparison.Ordinal)
            || imageDescriptor.ArtifactRole != "native-image"
            || imageDescriptor.AbiId != "urprotect.native-image.v1"
            || imageDescriptor.AbiVersion != 1
            || imageDescriptor.Architecture != ProtectedImageAbiV1.Architecture
            || !string.Equals(imageDescriptor.UnitId, result.Record.UnitId, StringComparison.Ordinal)
            || !string.Equals(imageDescriptor.Profile, result.Record.Profile, StringComparison.Ordinal)
            || !string.Equals(imageDescriptor.SourceSha256, result.Record.SourceSha256, StringComparison.Ordinal)
            || !string.Equals(imageDescriptor.ProtectedImageSha256, result.Record.ProtectedImageSha256, StringComparison.Ordinal)
            || !string.Equals(imageDescriptor.ProducerId, result.Record.ProducerId, StringComparison.Ordinal)
            || !string.Equals(imageDescriptor.ProducerBuildSha256, result.Record.ProducerBuildSha256, StringComparison.Ordinal)
            || !string.Equals(imageDescriptor.ConsumerId, result.Record.ConsumerId, StringComparison.Ordinal)
            || !string.Equals(imageDescriptor.ConsumerBuildSha256, result.Record.ConsumerBuildSha256, StringComparison.Ordinal)
            || !string.Equals(imageDescriptor.WorkflowOwner, result.Record.WorkflowOwner, StringComparison.Ordinal)
            || !string.Equals(imageDescriptor.LoaderIdentity, result.Record.LoaderIdentity, StringComparison.Ordinal)
            || !string.Equals(imageDescriptor.ProfileValidationStatus, result.Record.ProfileValidationStatus, StringComparison.Ordinal)
            || !string.Equals(imageDescriptor.EntrySymbol, result.Record.EntrySymbol, StringComparison.Ordinal)
            || imageDescriptor.HostContextAbiVersion != result.Record.HostContextAbiVersion
            || imageDescriptor.RequiredCapabilities != result.Record.RequiredCapabilities
            || !string.Equals(image.LoaderIdentity, result.Record.LoaderIdentity, StringComparison.Ordinal)
            || !string.Equals(image.EntrySymbol, result.Record.EntrySymbol, StringComparison.Ordinal))
        {
            diagnostics.Error(DiagnosticCode.OutputIdentityMismatch, "Native Image role metadata does not match the rehydration evidence bindings.");
            return new RehydrationPublicationResult(false, diagnostics.ToArray());
        }

        try
        {
            var imageFullPath = Path.GetFullPath(nativeImagePath);
            var roleFullPath = Path.GetFullPath(nativeImageRolePath);
            var recordFullPath = Path.GetFullPath(recordPath);
            if (new[] { imageFullPath, roleFullPath, recordFullPath }.Distinct(GetPathComparer()).Count() != 3)
            {
                diagnostics.Error(DiagnosticCode.OutputPathConflict, "Native Image publication paths must be distinct.");
                return new RehydrationPublicationResult(false, diagnostics.ToArray());
            }

            EnsureParentDirectory(imageFullPath);
            EnsureParentDirectory(roleFullPath);
            EnsureParentDirectory(recordFullPath);
            var recordBytes = Serialize(result.Record);
            var recordHash = Sha256(recordBytes);
            var descriptor = image.Descriptor with { RehydrationRecordSha256 = recordHash };
            var roleBytes = Serialize(descriptor);
            var destinations = new[] { imageFullPath, roleFullPath, recordFullPath };
            var contents = new[] { bytes, roleBytes, recordBytes };
            var temporaryPaths = new List<string>(destinations.Length);
            var movedPaths = new List<string>(destinations.Length);
            try
            {
                for (var index = 0; index < destinations.Length; index++)
                {
                    var temporary = CreateTemporaryPath(destinations[index]);
                    temporaryPaths.Add(temporary);
                    WriteAndVerify(temporary, contents[index]);
                }

                for (var index = 0; index < destinations.Length; index++)
                {
                    File.Move(temporaryPaths[index], destinations[index], overwrite: false);
                    movedPaths.Add(destinations[index]);
                }

                return new RehydrationPublicationResult(true, diagnostics.ToArray(), descriptor);
            }
            finally
            {
                foreach (var temporary in temporaryPaths)
                {
                    TryDelete(temporary);
                }

                if (movedPaths.Count > 0 && movedPaths.Count < destinations.Length)
                {
                    foreach (var moved in movedPaths)
                    {
                        TryDelete(moved);
                    }
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            diagnostics.Error(DiagnosticCode.OutputIoFailure, exception.Message);
            return new RehydrationPublicationResult(false, diagnostics.ToArray());
        }
    }

    public static bool WriteFailureRecord(
        RehydrationRecord record,
        string recordPath,
        out IReadOnlyList<Diagnostic> diagnostics)
    {
        var bag = new DiagnosticBag();
        var result = WriteFailureRecord(record, recordPath, bag);
        diagnostics = bag.ToArray();
        return result.Published;
    }

    /// <summary>
    /// Builds the CLI report's record from the exact serializer projection used
    /// for the retained rehydration record, including bounded schema-v4 layout
    /// summaries.
    /// </summary>
    public static JsonElement CreateRecordJsonProjection(RehydrationRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        using var document = JsonDocument.Parse(Serialize(record));
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidOperationException("The serialized rehydration record must be a JSON object.");
        }

        return document.RootElement.Clone();
    }

    private static RehydrationPublicationResult WriteFailureRecord(
        RehydrationRecord record,
        string recordPath,
        DiagnosticBag diagnostics)
    {
        if (record.IsPassed || record.NativeImageSha256 is not null || record.NativeImageSize is not null)
        {
            diagnostics.Error(DiagnosticCode.OutputIdentityMismatch, "A failed rehydration record must not claim a successful Native Image.");
            return new RehydrationPublicationResult(false, diagnostics.ToArray());
        }

        try
        {
            var fullPath = Path.GetFullPath(recordPath);
            EnsureParentDirectory(fullPath);
            var temporary = CreateTemporaryPath(fullPath);
            try
            {
                WriteAndVerify(temporary, Serialize(record));
                File.Move(temporary, fullPath, overwrite: true);
            }
            finally
            {
                TryDelete(temporary);
            }

            return new RehydrationPublicationResult(true, diagnostics.ToArray());
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            diagnostics.Error(DiagnosticCode.OutputIoFailure, exception.Message);
            return new RehydrationPublicationResult(false, diagnostics.ToArray());
        }
    }

    public static bool ValidateRecord(RehydrationRecord record, DiagnosticBag diagnostics)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(diagnostics);
        var valid = true;
        void Invalid(string message)
        {
            diagnostics.Error(DiagnosticCode.RehydrationMalformed, message);
            valid = false;
        }

        if (record.SchemaVersion != RehydrationRecord.CurrentSchemaVersion
            || !string.Equals(record.Stage, RehydrationRecord.StageName, StringComparison.Ordinal)
            || record.Status is not (RehydrationRecord.PassedStatus or RehydrationRecord.FailedStatus)
            || record.MaterializationStatus is not ("passed" or "failed"))
        {
            Invalid("Rehydration record schema, stage, or status is unsupported.");
        }

        if (!string.Equals(record.WorkflowOwner, ProtectionWorkflowIdentity.Owner, StringComparison.Ordinal))
        {
            Invalid("Rehydration record is not bound to the current workflow owner.");
        }

        var isHostContext = string.Equals(
            record.Profile,
            ProtectedImageProfile.HostContextEntry.ToCliValue(),
            StringComparison.Ordinal);
        var isOuterExecveat = string.Equals(
            record.Profile,
            ProtectedImageProfile.OuterExecveat.ToCliValue(),
            StringComparison.Ordinal);
        var expectedLoaderIdentity = isHostContext
            ? "host-context.sealed-memfd.dlopen"
            : "kernel.execveat-at-empty-path";
        var expectedValidationStatus = isHostContext
            ? "host-context-entry-validated"
            : "outer-execveat-validated";
        if (!isHostContext && !isOuterExecveat)
        {
            Invalid("Rehydration record profile is unsupported.");
        }
        else if (record.LoaderIdentity != expectedLoaderIdentity
            || record.ProfileValidationStatus != (record.IsPassed ? expectedValidationStatus : "failed"))
        {
            Invalid("Rehydration record is missing current profile validation or loader identity evidence.");
        }

        foreach (var digest in new[]
                 {
                     record.SourceSha256,
                     record.RequestSha256,
                     record.ProtectedImageSha256,
                     record.ProducerBuildSha256,
                     record.ConsumerBuildSha256,
                 })
        {
            if (!IsDigest(digest))
            {
                Invalid("Rehydration record contains a malformed SHA-256 binding.");
                break;
            }
        }

        if (record.UnitId.Length is 0 or > 128
            || record.ProducerId.Length is 0 or > 128
            || record.ConsumerId.Length is 0 or > 128
            || record.Profile.Length is 0 or > 64
            || record.HandoffRecordPath != "handoff.json"
            || record.RawEvidenceManifestPath != "SHA256SUMS"
            || record.ProtectedImageSize is < 0 or > ProtectedImageLimits.MaximumArtifactBytes
            || record.DurationMilliseconds is < 0 or > 86_400_000
            || record.CpuMilliseconds is < 0 or > 86_400_000
            || record.WorkingSetBytes is < 0 or > (1L << 40)
            || record.Diagnostics is null
            || record.Diagnostics.Count > RehydrationLimits.MaximumDiagnostics)
        {
            Invalid("Rehydration record fields exceed their configured bounds.");
        }

        var recordDiagnostics = record.Diagnostics ?? Array.Empty<RehydrationDiagnostic>();
        if (record.Diagnostics is not null && recordDiagnostics.Any(diagnostic =>
                diagnostic.Message is null
                || diagnostic.Message.Length > RehydrationLimits.MaximumDiagnosticMessageBytes
                || diagnostic.Code is null
                || diagnostic.Code.Length > 128
                || diagnostic.Severity is null
                || diagnostic.Severity.Length > 16))
        {
            Invalid("Rehydration record diagnostics exceed their configured bounds.");
        }

        if (record.LayoutEvidence is not null)
        {
            var evidence = record.LayoutEvidence;
            if (evidence.SchemaVersion != ElfLayoutEvidence.CurrentSchemaVersion
                || !Enum.IsDefined(evidence.Strategy)
                || !IsDigest(evidence.SourceSha256)
                || !IsDigest(evidence.OutputSha256)
                || !IsDigest(evidence.PreservedMetadataSha256)
                || evidence.OutputLength is 0 or > RehydrationLimits.MaximumNativeImageBytes
                || evidence.Placements is null
                || evidence.Placements.Count > ElfLayoutLimits.DefaultMaximumEditCount
                || evidence.UnwindEdits is null
                || evidence.UnwindEdits.Count > ElfLayoutLimits.DefaultMaximumEditCount
                || evidence.AddressMap is null
                || evidence.AddressMap.Count > ElfLayoutLimits.DefaultMaximumEditCount
                || evidence.BranchDecisions is null
                || evidence.BranchDecisions.Count > ElfLayoutLimits.DefaultMaximumEditCount
                || !string.Equals(evidence.SourceSha256, record.SourceSha256, StringComparison.Ordinal)
                || !string.Equals(evidence.OutputSha256, record.NativeImageSha256, StringComparison.Ordinal)
                || record.NativeImageSize != (long)evidence.OutputLength
                || !string.Equals(record.LayoutStrategy, evidence.StrategyValue, StringComparison.Ordinal)
                || !ValidateLayoutEvidence(evidence, diagnostics))
            {
                Invalid("Rehydration layout evidence is malformed or not bound to the Native Image record.");
            }
        }
        else if (record.IsPassed)
        {
            Invalid("A passed rehydration record must retain bounded layout evidence.");
        }

        if (record.HandoffRecordSha256 is not null && !IsDigest(record.HandoffRecordSha256))
        {
            Invalid("Rehydration handoff record binding is malformed.");
        }

        if (record.HandoffStatus is not null && record.HandoffStatus is not ("passed" or "failed" or "not-run"))
        {
            Invalid("Rehydration handoff status is unsupported.");
        }

        if (record.PreHandoffRecordSha256 is not null && !IsDigest(record.PreHandoffRecordSha256))
        {
            Invalid("Rehydration pre-handoff record binding is malformed.");
        }
        if (record.IsPassed)
        {
            if (record.ProtectedImageSize == 0
                || !IsDigest(record.NativeImageSha256)
                || record.NativeImageSize is <= 0 or > RehydrationLimits.MaximumNativeImageBytes
                || record.FirstFailureStage is not null
                || record.MaterializationStatus != "passed"
                || recordDiagnostics.Any(diagnostic => diagnostic.Severity == nameof(DiagnosticSeverity.Error)))
            {
                Invalid("A passed rehydration record must bind a valid Native Image and no failure stage.");
            }
        }
        else if (record.NativeImageSha256 is not null
                 || record.NativeImageSize is not null
                 || record.FirstFailureStage != RehydrationRecord.StageName
                 || record.MaterializationStatus != "failed"
                 || recordDiagnostics.Count == 0)
        {
            Invalid("A failed rehydration record must retain diagnostics and omit Native Image bindings.");
        }

        return valid && !diagnostics.HasErrors;
    }

    private static bool ValidateLayoutEvidence(ElfLayoutEvidence evidence, DiagnosticBag diagnostics)
    {
        var valid = true;
        void Invalid(string message)
        {
            diagnostics.Error(DiagnosticCode.RehydrationMalformed, message);
            valid = false;
        }

        if (evidence.OutputLength == 0
            || !evidence.OldProgramHeaderTable.TryGetFileEnd(out _)
            || (evidence.OldProgramHeaderTable.HasVirtualAddress && !evidence.OldProgramHeaderTable.TryGetVirtualEnd(out _))
            || !evidence.NewProgramHeaderTable.TryGetFileEnd(out var newTableEnd)
            || (evidence.NewProgramHeaderTable.HasVirtualAddress && !evidence.NewProgramHeaderTable.TryGetVirtualEnd(out _))
            || newTableEnd.Value > evidence.OutputLength
            || evidence.OldProgramHeaderTable.Size == 0
            || evidence.NewProgramHeaderTable.Size == 0
            || evidence.Placements.Count == 0
            || !IsCanonicalIdentities(evidence.Placements.Select(placement => placement.Identity), Invalid)
            || !IsCanonicalIdentities(evidence.AddressMap.Select(entry => entry.Identity), Invalid)
            || !IsCanonicalIdentities(evidence.BranchDecisions.Select(decision => decision.Identity), Invalid))
        {
            Invalid("Rehydration layout evidence contains an invalid range or canonical identity projection.");
        }

        var placementByIdentity = new Dictionary<string, ElfLayoutPlacement>(StringComparer.Ordinal);
        foreach (var placement in evidence.Placements)
        {
            if (!IsLayoutIdentity(placement.Identity)
                || !IsLayoutIdentity(placement.SourceIdentity)
                || placement.Size == 0
                || placement.Permissions != (ElfConstants.PfR | ElfConstants.PfX)
                || !IsLayoutAlignment(placement.Alignment)
                || !placement.Range.TryGetFileEnd(out var fileEnd)
                || !placement.Range.TryGetVirtualEnd(out _)
                || fileEnd.Value > evidence.OutputLength
                || !placementByIdentity.TryAdd(placement.Identity, placement))
            {
                Invalid("Rehydration layout evidence contains an invalid placement.");
            }
        }

        foreach (var entry in evidence.AddressMap)
        {
            var hasValidSourceRange = entry.SourceRange is not { } sourceRangeForValidation
                || (sourceRangeForValidation.TryGetFileEnd(out _)
                    && (!sourceRangeForValidation.HasVirtualAddress
                        || sourceRangeForValidation.TryGetVirtualEnd(out _)));
            var isPlacementMapping = placementByIdentity.TryGetValue(entry.Identity, out var placement)
                && entry.OutputRange == placement.Range;
            var isCloneMapping = evidence.JumpTableClones.Any(clone =>
                string.Equals(clone.TableIdentity.Value, entry.Identity, StringComparison.Ordinal)
                && string.Equals(clone.TableIdentity.Value, entry.SourceIdentity, StringComparison.Ordinal)
                && entry.SourceRange is { } sourceRange
                && sourceRange.FileOffset == clone.SourceTableRange.FileOffset
                && sourceRange.VirtualAddress == clone.SourceTableRange.VirtualAddress
                && sourceRange.Size == clone.SourceTableRange.Size
                && entry.OutputRange == clone.OutputRange);
            var isTargetMapping = entry.SourceRange is { } targetSourceRange
                && entry.OutputRange.Size == sizeof(uint)
                && IsContainedInPlacement(entry.OutputRange, evidence.Placements)
                && evidence.JumpTableTargetBindings.Any(binding =>
                    (string.Equals(binding.TargetIdentity.Value, entry.Identity, StringComparison.Ordinal)
                        && targetSourceRange.VirtualAddress == binding.SourceTargetAddress
                        && entry.OutputRange.VirtualAddress == binding.OutputTargetAddress)
                    || (string.Equals(binding.TargetBaseIdentity.Value, entry.Identity, StringComparison.Ordinal)
                        && targetSourceRange.VirtualAddress == binding.SourceTargetBaseAddress
                        && entry.OutputRange.VirtualAddress == binding.OutputTargetBaseAddress));
            if (!IsLayoutIdentity(entry.Identity)
                || !IsLayoutIdentity(entry.SourceIdentity)
                || !hasValidSourceRange
                || !(isPlacementMapping || isCloneMapping || isTargetMapping))
            {
                Invalid("Rehydration layout evidence contains an invalid address-map entry.");
            }
        }

        foreach (var decision in evidence.BranchDecisions)
        {
            if (!IsLayoutIdentity(decision.Identity)
                || !IsLayoutIdentity(decision.SourceIdentity)
                || !IsLayoutIdentity(decision.TargetIdentity)
                || !Enum.IsDefined(decision.Decision)
                || decision.SourceRange.Size != sizeof(uint)
                || !decision.SourceRange.TryGetFileEnd(out var sourceEnd)
                || sourceEnd.Value > evidence.OutputLength
                || decision.TargetRange.Size == 0
                || !decision.TargetRange.TryGetFileEnd(out var targetEnd)
                || targetEnd.Value > evidence.OutputLength
                || (decision.TargetRange.HasVirtualAddress && !decision.TargetRange.TryGetVirtualEnd(out _))
                || decision.Decision is (ElfLayoutBranchDecision.Direct or ElfLayoutBranchDecision.NearVeneer)
                    && (decision.Displacement is not long displacement
                        || displacement < ElfLayoutLimits.Branch26MinimumDisplacement
                        || displacement >= ElfLayoutLimits.Branch26MaximumDisplacementExclusive
                        || (displacement & 3) != 0)
                || decision.Decision == ElfLayoutBranchDecision.LongAddress && decision.Displacement is not null
                || decision.VeneerIdentity is not null && !IsLayoutIdentity(decision.VeneerIdentity))
            {
                Invalid("Rehydration layout evidence contains an invalid branch decision.");
            }
        }

        return valid;
    }

    private static bool ValidateUnwindEdits(
        ElfLayoutEvidence evidence,
        byte[] nativeImageBytes,
        DiagnosticBag diagnostics)
    {
        var ranges = new List<(ulong Start, ulong End)>();
        foreach (var edit in evidence.UnwindEdits)
        {
            if (edit is null
                || edit.Kind != ElfLayoutEditKind.UnwindMetadata
                || edit.Bytes is null
                || edit.Bytes.Length == 0
                || edit.Offset.Value > (ulong)nativeImageBytes.LongLength
                || (ulong)edit.Bytes.LongLength > (ulong)nativeImageBytes.LongLength - edit.Offset.Value)
            {
                diagnostics.Error(
                    DiagnosticCode.RehydrationMalformed,
                    "Rehydration unwind edit is outside the bounded Native Image.");
                return false;
            }

            var start = edit.Offset.Value;
            var end = start + (ulong)edit.Bytes.LongLength;
            if (!nativeImageBytes.AsSpan(checked((int)start), edit.Bytes.Length).SequenceEqual(edit.Bytes))
            {
                diagnostics.Error(
                    DiagnosticCode.RehydrationMalformed,
                    "Rehydration unwind edit bytes differ from the retained Native Image.");
                return false;
            }
            ranges.Add((start, end));
        }

        var orderedRanges = ranges.OrderBy(range => range.Start).ToArray();
        for (var index = 1; index < orderedRanges.Length; index++)
        {
            if (orderedRanges[index].Start < orderedRanges[index - 1].End)
            {
                diagnostics.Error(
                    DiagnosticCode.RehydrationMalformed,
                    "Rehydration unwind edit ranges overlap.");
                return false;
            }
        }

        return true;
    }

    private static bool IsCanonicalIdentities(IEnumerable<string> identities, Action<string> invalid)
    {
        var values = identities.ToArray();
        if (values.Length > ElfLayoutLimits.DefaultMaximumEditCount
            || values.Distinct(StringComparer.Ordinal).Count() != values.Length
            || !values.SequenceEqual(values.OrderBy(value => value, StringComparer.Ordinal)))
        {
            invalid("Rehydration layout evidence identities are not bounded and canonical.");
            return false;
        }

        return true;
    }

    private static bool IsLayoutIdentity(string? value) =>
        value is { Length: > 0 and <= ElfLayoutLimits.MaximumIdentityBytes }
        && value.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '-' or '_' or '/' or ':');

    private static bool IsContainedInPlacement(
        ElfLayoutRange range,
        IReadOnlyList<ElfLayoutPlacement> placements)
    {
        if (range.Size == 0
            || !range.HasVirtualAddress
            || !range.TryGetFileEnd(out var rangeFileEnd)
            || !range.TryGetVirtualEnd(out var rangeVirtualEnd))
        {
            return false;
        }

        return placements.Count(placement =>
            range.FileOffset.Value >= placement.Range.FileOffset.Value
            && rangeFileEnd.Value <= placement.Range.FileOffset.Value + placement.Range.Size
            && range.VirtualAddress.Value >= placement.Range.VirtualAddress.Value
            && rangeVirtualEnd.Value <= placement.Range.VirtualAddress.Value + placement.Range.Size) == 1;
    }

    private static bool IsLayoutAlignment(ulong alignment) =>
        alignment is 0 or 1 || alignment <= ElfLayoutLimits.DefaultMaximumAlignment && (alignment & (alignment - 1)) == 0;

    private static byte[] Serialize<T>(T value) => Encoding.UTF8.GetBytes(JsonSerializer.Serialize(value, JsonOptions) + "\n");

    private sealed class RehydrationLayoutEvidenceJsonConverter : JsonConverter<ElfLayoutEvidence>
    {
        public override ElfLayoutEvidence? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            throw new NotSupportedException("Rehydration layout evidence is write-only.");

        public override void Write(Utf8JsonWriter writer, ElfLayoutEvidence value, JsonSerializerOptions options)
        {
            writer.WriteStartObject();
            writer.WriteNumber("schemaVersion", RehydrationLayoutEvidenceSchemaVersion);
            WriteProperty(writer, "strategy", value.Strategy, options);
            WriteProperty(writer, "sourceSha256", value.SourceSha256, options);
            WriteProperty(writer, "outputSha256", value.OutputSha256, options);
            WriteProperty(writer, "outputLength", value.OutputLength, options);
            WriteProperty(writer, "oldProgramHeaderTable", value.OldProgramHeaderTable, options);
            WriteProperty(writer, "newProgramHeaderTable", value.NewProgramHeaderTable, options);
            WriteProperty(writer, "preservedMetadataSha256", value.PreservedMetadataSha256, options);
            WriteProperty(writer, "placements", value.Placements, options);
            WriteProperty(writer, "addressMap", value.AddressMap, options);
            WriteProperty(writer, "branchDecisions", value.BranchDecisions, options);
            WriteProperty(writer, "tlsFixups", value.TlsFixups, options);
            writer.WritePropertyName("unwindEdits");
            writer.WriteStartArray();
            foreach (var edit in value.UnwindEdits)
            {
                writer.WriteStartObject();
                WriteProperty(writer, "offset", edit.Offset, options);
                writer.WriteNumber("kind", (int)edit.Kind);
                writer.WriteNumber("byteLength", edit.Bytes.Length);
                writer.WriteString("bytesSha256", Convert.ToHexString(SHA256.HashData(edit.Bytes)).ToLowerInvariant());
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            WriteProperty(writer, "jumpTableEdits", value.JumpTableEdits, options);
            WriteProperty(writer, "jumpTableTargetBindings", value.JumpTableTargetBindings, options);
            WriteProperty(writer, "jumpTableClones", value.JumpTableClones, options);
            WriteProperty(writer, "strategyValue", value.StrategyValue, options);
            writer.WriteEndObject();
        }

        private static void WriteProperty<T>(
            Utf8JsonWriter writer,
            string name,
            T value,
            JsonSerializerOptions options)
        {
            writer.WritePropertyName(name);
            JsonSerializer.Serialize(writer, value, options);
        }
    }

    private static void EnsureParentDirectory(string path)
    {
        var parent = Path.GetDirectoryName(path);
        if (string.IsNullOrEmpty(parent) || !Directory.Exists(parent))
        {
            throw new DirectoryNotFoundException($"Native Image output directory does not exist: {parent}");
        }
    }

    private static string CreateTemporaryPath(string path) => path + "." + Guid.NewGuid().ToString("N") + ".tmp";

    private static void WriteAndVerify(string path, byte[] bytes)
    {
        using (var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.SequentialScan))
        {
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
        }

        if (!File.ReadAllBytes(path).AsSpan().SequenceEqual(bytes))
        {
            throw new IOException("Native Image publication bytes changed before rename.");
        }
    }

    private static string Sha256(ReadOnlySpan<byte> bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    private static bool IsDigest(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
    private static StringComparer GetPathComparer() => OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
