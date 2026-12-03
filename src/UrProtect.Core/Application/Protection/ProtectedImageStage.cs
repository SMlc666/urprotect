using System.Text;
using UrProtect.Core.Diagnostics;

using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.SemanticPlanning;
using UrProtect.Core.ElfLayout;
using UrProtect.Core.ArtifactProtocol;
namespace UrProtect.Core.Application.Protection;

/// <summary>Bounded diagnostic projection retained with a Protected Image stage.</summary>
public sealed record ProtectedImageStageDiagnostic(
    string Severity,
    string Code,
    string Message,
    ulong? Offset)
{
    public static ProtectedImageStageDiagnostic From(Diagnostic diagnostic) =>
        new(diagnostic.Severity.ToString(), diagnostic.Code.ToString(), diagnostic.Message, diagnostic.Offset);
}

public sealed record ProtectedImageStageFunctionRecord(
    string Name,
    string Table,
    uint TableIndex,
    ulong Address,
    ulong Size,
    IReadOnlyList<string> AttemptedPasses,
    IReadOnlyList<string> AppliedPasses,
    string Disposition,
    string? Outcome,
    IReadOnlyList<ProtectedImageStageDiagnostic> Diagnostics)
{
    public static ProtectedImageStageFunctionRecord From(
        FunctionProtectionFunctionResult function,
        int maximumDiagnostics = ProtectedImageStageLimits.MaximumDiagnostics) =>
        new(
            BoundDisplayName(function.Function.Name),
            function.Function.IsDynamic ? "dynsym" : "symtab",
            function.Function.TableIndex,
            function.Function.Value,
            function.Function.Size,
            function.AttemptedPasses.Select(ProtectionPassOrdering.Describe).ToArray(),
            function.AppliedPasses.Select(ProtectionPassOrdering.Describe).ToArray(),
            function.Disposition.ToString(),
            function.Outcome?.ToString(),
            function.Diagnostics.Take(maximumDiagnostics)
                .Select(ProtectedImageStageDiagnostic.From)
                .ToArray());

    private static string BoundDisplayName(string name)
    {
        const string marker = "…";
        const int maximumBytes = ProtectedImageStageLimits.MaximumIdentityBytes;
        if (Encoding.UTF8.GetByteCount(name) <= maximumBytes)
        {
            return name;
        }

        var output = new StringBuilder();
        var remainingBytes = maximumBytes - Encoding.UTF8.GetByteCount(marker);
        foreach (var rune in name.EnumerateRunes())
        {
            var text = rune.ToString();
            var byteCount = Encoding.UTF8.GetByteCount(text);
            if (byteCount > remainingBytes)
            {
                break;
            }

            output.Append(text);
            remainingBytes -= byteCount;
        }

        return output.Append('…').ToString();
    }
}

/// <summary>
/// Product-owned evidence for the Protected Image producer stage. The record is
/// deliberately separate from ProductReport and from evaluator compatibility
/// records so the emission boundary can evolve without expanding the current CLI
/// report contract.
/// </summary>
public sealed record ProtectedImageStageRecord(
    int SchemaVersion,
    string Stage,
    string Status,
    string UnitId,
    string Profile,
    string? SourceSha256,
    string? RequestSha256,
    string ProducerId,
    string ProducerBuildSha256,
    string RehydratorConsumerId,
    string? ArtifactSha256,
    long? ArtifactSize,
    string CommandDigest,
    string EnvironmentDigest,
    string ArtifactPath,
    string RolePath,
    string RawEvidenceManifestPath,
    string TransformationStatus,
    int TransformedFunctionCount,
    IReadOnlyList<string> Selectors,
    IReadOnlyList<string> Passes,
    IReadOnlyList<ProtectedImageStageDiagnostic> Diagnostics,
    string? ArtifactRole = null,
    string? AbiId = null,
    ushort? AbiVersion = null,
    bool PublicationComplete = false,
    long? AnalysisDurationMilliseconds = null,
    long? EmissionDurationMilliseconds = null)
{
    public string WorkflowOwner { get; init; } = ProtectionWorkflowIdentity.Owner;

    public string FallbackPolicy { get; init; } = "none";

    public FunctionProtectionCoverage Coverage { get; init; } = new(
        FunctionProtectionCoverageStatus.Failed,
        0,
        0,
        0,
        0,
        0,
        Array.Empty<FunctionProtectionPassCoverage>());

    public IReadOnlyList<ProtectedImageStageFunctionRecord> Functions { get; init; } = Array.Empty<ProtectedImageStageFunctionRecord>();

    public string? FirstFailureStage { get; init; }

    public const int LegacySchemaVersion = 1;
    public const int CurrentSchemaVersion = 2;
    public const string ProducerStage = "protected-image-producer";
    public const string PassedStatus = "passed";
    public const string FailedStatus = "failed";

    public bool IsPassed => string.Equals(Status, PassedStatus, StringComparison.Ordinal);

    public static ProtectedImageStageRecord Create(
        string status,
        string unitId,
        ProtectedImageProfile profile,
        string? sourceSha256,
        string? requestSha256,
        string producerId,
        string producerBuildSha256,
        string rehydratorConsumerId,
        string? artifactSha256,
        long? artifactSize,
        string commandDigest,
        string environmentDigest,
        string artifactPath,
        string rolePath,
        string rawEvidenceManifestPath,
        string transformationStatus,
        int transformedFunctionCount,
        IReadOnlyList<string> selectors,
        IReadOnlyList<string> passes,
        IEnumerable<Diagnostic> diagnostics,
        bool publicationComplete,
        long? analysisDurationMilliseconds = null,
        long? emissionDurationMilliseconds = null,
        FunctionProtectionFallbackPolicy fallbackPolicy = FunctionProtectionFallbackPolicy.None,
        FunctionProtectionCoverage? coverage = null,
        IReadOnlyList<FunctionProtectionFunctionResult>? functions = null) =>
        new(
            CurrentSchemaVersion,
            ProducerStage,
            status,
            unitId,
            profile.ToCliValue(),
            sourceSha256,
            requestSha256,
            producerId,
            producerBuildSha256,
            rehydratorConsumerId,
            artifactSha256,
            artifactSize,
            commandDigest,
            environmentDigest,
            artifactPath,
            rolePath,
            rawEvidenceManifestPath,
            transformationStatus,
            transformedFunctionCount,
            selectors.ToArray(),
            passes.ToArray(),
            diagnostics
                .Take(ProtectedImageStageLimits.MaximumDiagnostics)
                .Select(ProtectedImageStageDiagnostic.From)
                .ToArray(),
            publicationComplete ? ProtectedImageAbiV1.ArtifactRole : null,
            publicationComplete ? ProtectedImageAbiV1.AbiId : null,
            publicationComplete ? ProtectedImageAbiV1.AbiVersion : null,
            publicationComplete,
            analysisDurationMilliseconds,
            emissionDurationMilliseconds)
        {
            WorkflowOwner = ProtectionWorkflowIdentity.Owner,
            FallbackPolicy = FunctionProtectionFallbackPolicyOrdering.Describe(fallbackPolicy),
            Coverage = coverage ?? new FunctionProtectionCoverage(
                FunctionProtectionCoverageStatus.Failed,
                selectors.Count,
                0,
                0,
                0,
                0,
                Array.Empty<FunctionProtectionPassCoverage>()),
            Functions = CreateFunctionRecords(functions),
            FirstFailureStage = status == FailedStatus ? ProducerStage : null,
        };

    public bool Validate(DiagnosticBag diagnostics)
    {
        ArgumentNullException.ThrowIfNull(diagnostics);
        var valid = true;
        if (SchemaVersion is not (LegacySchemaVersion or CurrentSchemaVersion))
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageRoleMismatch, "Protected Image stage schema version is unsupported.");
            valid = false;
        }

        if (!string.Equals(WorkflowOwner, ProtectionWorkflowIdentity.Owner, StringComparison.Ordinal))
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageRoleMismatch, "Protected Image stage workflow owner is unsupported.");
            valid = false;
        }

        if (!string.Equals(Stage, ProducerStage, StringComparison.Ordinal)
            || Status is not (PassedStatus or FailedStatus))
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageMalformed, "Protected Image stage identity or status is invalid.");
            valid = false;
        }

        var failureStageValid = IsPassed
            ? FirstFailureStage is null
            : FirstFailureStage is not null
                && (string.Equals(FirstFailureStage, ProducerStage, StringComparison.Ordinal)
                    || Enum.TryParse<ProtectionWorkflowStage>(FirstFailureStage, out _));
        if (!failureStageValid)
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageMalformed, "Protected Image stage first-failure binding is invalid.");
            valid = false;
        }

        valid &= ValidateBoundedString(UnitId, ProtectedImageStageLimits.MaximumIdentityBytes, "unit", diagnostics);
        valid &= ValidateBoundedString(Profile, ProtectedImageStageLimits.MaximumIdentityBytes, "profile", diagnostics);
        valid &= ValidateBoundedString(ProducerId, ProtectedImageStageLimits.MaximumIdentityBytes, "producer", diagnostics);
        valid &= ValidateBoundedString(RehydratorConsumerId, ProtectedImageStageLimits.MaximumIdentityBytes, "rehydrator", diagnostics);
        valid &= ValidateBoundedString(ArtifactPath, ProtectedImageStageLimits.MaximumPathBytes, "artifact path", diagnostics);
        valid &= ValidateBoundedString(RolePath, ProtectedImageStageLimits.MaximumPathBytes, "role path", diagnostics);
        valid &= ValidateBoundedString(RawEvidenceManifestPath, ProtectedImageStageLimits.MaximumPathBytes, "raw manifest path", diagnostics);
        valid &= ValidateBoundedString(TransformationStatus, ProtectedImageStageLimits.MaximumIdentityBytes, "transformation status", diagnostics);
        valid &= ValidateDigest(CommandDigest, "command", diagnostics);
        valid &= ValidateDigest(EnvironmentDigest, "environment", diagnostics);
        valid &= ValidateDigest(ProducerBuildSha256, "producer build", diagnostics);
        valid &= ValidateOptionalDigest(SourceSha256, "source", diagnostics);
        valid &= ValidateOptionalDigest(RequestSha256, "request", diagnostics);
        valid &= ValidateOptionalDigest(ArtifactSha256, "artifact", diagnostics);

        if (Selectors is null || Selectors.Count is 0 or > ProtectedImageLimits.MaximumSelectorCount)
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageLimitExceeded, "Protected Image stage selector count is outside the supported bounds.");
            valid = false;
        }
        else
        {
            foreach (var selector in Selectors)
            {
                valid &= ValidateBoundedString(selector, ProtectedImageLimits.MaximumSelectorBytes, "selector", diagnostics);
            }
        }

        if (Passes is null || Passes.Count is 0 or > 2)
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageLimitExceeded, "Protected Image stage pass count is outside the supported bounds.");
            valid = false;
        }

        if (Diagnostics is null || Diagnostics.Count > ProtectedImageStageLimits.MaximumDiagnostics)
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageLimitExceeded, "Protected Image stage diagnostic count is outside the supported bounds.");
            valid = false;
        }
        else
        {
            foreach (var diagnostic in Diagnostics)
            {
                valid &= ValidateBoundedString(diagnostic.Message, ProtectedImageStageLimits.MaximumDiagnosticMessageBytes, "diagnostic message", diagnostics);
                valid &= ValidateBoundedString(diagnostic.Code, ProtectedImageStageLimits.MaximumIdentityBytes, "diagnostic code", diagnostics);
                valid &= ValidateBoundedString(diagnostic.Severity, ProtectedImageStageLimits.MaximumIdentityBytes, "diagnostic severity", diagnostics);
            }
        }

        if (TransformedFunctionCount < 0 || TransformedFunctionCount > ProtectedImageLimits.MaximumRegions)
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageLimitExceeded, "Protected Image stage transformed-function count is outside the supported bounds.");
            valid = false;
        }

        if (SchemaVersion == CurrentSchemaVersion)
        {
            valid &= ValidateCoverage(diagnostics);
        }

        if (ArtifactSize is < 0 or > ProtectedImageLimits.MaximumArtifactBytes)
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageLimitExceeded, "Protected Image stage artifact size is outside the supported bounds.");
            valid = false;
        }

        if (AnalysisDurationMilliseconds is < 0 or > ProtectedImageStageLimits.MaximumDurationMilliseconds
            || EmissionDurationMilliseconds is < 0 or > ProtectedImageStageLimits.MaximumDurationMilliseconds)
        {
            diagnostics.Error(
                DiagnosticCode.ProtectedImageLimitExceeded,
                "Protected Image stage benchmark duration is outside the supported bounds.");
            valid = false;
        }
        if (IsPassed)
        {
            if (ArtifactSha256 is null || ArtifactSize is null || !PublicationComplete
                || !string.Equals(ArtifactRole, ProtectedImageAbiV1.ArtifactRole, StringComparison.Ordinal)
                || !string.Equals(AbiId, ProtectedImageAbiV1.AbiId, StringComparison.Ordinal)
                || AbiVersion != ProtectedImageAbiV1.AbiVersion)
            {
                diagnostics.Error(DiagnosticCode.ProtectedImageRoleMismatch, "A passed Protected Image stage must bind a published ABI artifact.");
                valid = false;
            }
        }
        else if (PublicationComplete)
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageRoleMismatch, "A failed Protected Image stage cannot claim complete publication.");
            valid = false;
        }

        return valid && !diagnostics.HasErrors;
    }

    private bool ValidateCoverage(DiagnosticBag diagnostics)
    {
        var valid = true;
        if (Coverage is null || Coverage.Passes is null || Selectors is null || Passes is null)
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageMalformed, "Protected Image stage coverage inputs are missing.");
            return false;
        }

        if (FallbackPolicy is not ("none" or "skip-insufficient-register-resources"))
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageMalformed, "Protected Image stage fallback policy is unsupported.");
            valid = false;
        }

        if (Coverage is null
            || Coverage.Status is not (FunctionProtectionCoverageStatus.Complete
                or FunctionProtectionCoverageStatus.Partial
                or FunctionProtectionCoverageStatus.None
                or FunctionProtectionCoverageStatus.Failed)
            || Coverage.RequestedFunctionCount != Selectors.Count
            || Coverage.AttemptedFunctionCount < 0
            || Coverage.AttemptedFunctionCount > Coverage.RequestedFunctionCount
            || Coverage.TransformedFunctionCount < 0
            || Coverage.SkippedFunctionCount < 0
            || Coverage.FailedFunctionCount < 0
            || Coverage.TransformedFunctionCount + Coverage.SkippedFunctionCount + Coverage.FailedFunctionCount
                != Coverage.AttemptedFunctionCount
            || Coverage.TransformedFunctionCount != TransformedFunctionCount
            || Coverage.Passes is null
            || Coverage.Passes.Count != Passes.Count
            || Coverage.Passes.Any(pass => pass is null)
            || Coverage.Passes.Select(pass => pass.Pass).Distinct(StringComparer.Ordinal).Count() != Passes.Count)
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageMalformed, "Protected Image stage coverage is inconsistent or outside its bounds.");
            valid = false;
        }

        if (Functions is null || Functions.Count > ProtectedImageLimits.MaximumSelectorCount)
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageLimitExceeded, "Protected Image stage function records exceed their bound.");
            return false;
        }

        if (Functions.Any(function => function is null)
            || Coverage!.Passes!.Any(pass => pass is null))
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageMalformed, "Protected Image stage coverage contains a missing record.");
            return false;
        }

        var dispositionCounts = new Dictionary<string, int>(StringComparer.Ordinal)
        {
            [FunctionProtectionDisposition.Transformed.ToString()] = 0,
            [FunctionProtectionDisposition.RetainedOriginal.ToString()] = 0,
            [FunctionProtectionDisposition.Failed.ToString()] = 0,
        };
        var functionDiagnosticCount = 0;
        foreach (var function in Functions)
        {
            valid &= ValidateBoundedString(function.Name, ProtectedImageStageLimits.MaximumIdentityBytes, "function name", diagnostics);
            if (function.Table is not ("symtab" or "dynsym")
                || !dispositionCounts.ContainsKey(function.Disposition)
                || function.AttemptedPasses is null
                || function.AppliedPasses is null
                || function.AttemptedPasses.Count > Passes.Count
                || function.AppliedPasses.Count > function.AttemptedPasses.Count
                || function.AttemptedPasses.Distinct(StringComparer.Ordinal).Count() != function.AttemptedPasses.Count
                || function.AppliedPasses.Distinct(StringComparer.Ordinal).Count() != function.AppliedPasses.Count
                || function.AttemptedPasses.Any(pass => !Passes.Contains(pass, StringComparer.Ordinal))
                || function.AppliedPasses.Any(pass => !function.AttemptedPasses.Contains(pass, StringComparer.Ordinal))
                || (function.Disposition != FunctionProtectionDisposition.Transformed.ToString()
                    && function.AppliedPasses.Count != 0)
                || (function.Disposition == FunctionProtectionDisposition.Transformed.ToString()
                    && function.AppliedPasses.Count == 0))
            {
                diagnostics.Error(DiagnosticCode.ProtectedImageMalformed, "Protected Image stage function pass or disposition data is inconsistent.");
                valid = false;
                continue;
            }

            dispositionCounts[function.Disposition]++;
            if (function.Outcome is not null
                && (!Enum.TryParse<FunctionProtectionOutcome>(function.Outcome, out var parsedOutcome)
                    || !Enum.IsDefined(parsedOutcome)))
            {
                diagnostics.Error(DiagnosticCode.ProtectedImageMalformed, "Protected Image stage function outcome is unsupported.");
                valid = false;
            }

            if (function.Diagnostics is null
                || function.Diagnostics.Count > ProtectedImageStageLimits.MaximumDiagnostics
                || function.Diagnostics.Any(diagnostic => diagnostic is null))
            {
                diagnostics.Error(DiagnosticCode.ProtectedImageLimitExceeded, "Protected Image stage function diagnostics exceed their bound.");
                valid = false;
                continue;
            }

            foreach (var diagnostic in function.Diagnostics)
            {
                functionDiagnosticCount++;
                valid &= ValidateBoundedString(diagnostic.Message, ProtectedImageStageLimits.MaximumDiagnosticMessageBytes, "function diagnostic message", diagnostics);
                valid &= ValidateBoundedString(diagnostic.Code, ProtectedImageStageLimits.MaximumIdentityBytes, "function diagnostic code", diagnostics);
                valid &= ValidateBoundedString(diagnostic.Severity, ProtectedImageStageLimits.MaximumIdentityBytes, "function diagnostic severity", diagnostics);
            }

            if (function.Disposition == FunctionProtectionDisposition.RetainedOriginal.ToString()
                && (FallbackPolicy != "skip-insufficient-register-resources"
                    || function.Outcome != FunctionProtectionOutcome.PassUnsupported.ToString()
                    || !function.Diagnostics.Any(diagnostic =>
                        diagnostic.Code == DiagnosticCode.FunctionResourceUnavailable.ToString())))
            {
                diagnostics.Error(
                    DiagnosticCode.ProtectedImageMalformed,
                    "A retained-original function must bind the opt-in resource policy and its resource diagnostic.");
                valid = false;
            }
        }

        if (functionDiagnosticCount > ProtectedImageStageLimits.MaximumDiagnostics)
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageLimitExceeded, "Protected Image stage aggregate function diagnostics exceed their bound.");
            valid = false;
        }

        if (Coverage is not null
            && (Coverage.AttemptedFunctionCount != Functions.Count
                || Coverage.TransformedFunctionCount != dispositionCounts[FunctionProtectionDisposition.Transformed.ToString()]
                || Coverage.SkippedFunctionCount != dispositionCounts[FunctionProtectionDisposition.RetainedOriginal.ToString()]
                || Coverage.FailedFunctionCount != dispositionCounts[FunctionProtectionDisposition.Failed.ToString()]
                || Coverage.Passes is null
                || Coverage.Passes.Any(pass => !Passes.Contains(pass.Pass, StringComparer.Ordinal)
                    || pass.RequestedFunctionCount != Selectors.Count
                    || pass.AttemptedFunctionCount != Functions.Count(function =>
                        function.AttemptedPasses.Contains(pass.Pass, StringComparer.Ordinal))
                    || pass.AppliedFunctionCount != Functions.Count(function =>
                        function.AppliedPasses.Contains(pass.Pass, StringComparer.Ordinal)))))
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageMalformed, "Protected Image stage coverage does not match its function records.");
            valid = false;
        }

        var coverage = Coverage!;
        var expectedPassedCoverageStatus = coverage.SkippedFunctionCount > 0
            || coverage.TransformedFunctionCount < coverage.RequestedFunctionCount
            ? FunctionProtectionCoverageStatus.Partial
            : FunctionProtectionCoverageStatus.Complete;
        if (IsPassed && (coverage.Status != expectedPassedCoverageStatus
                || coverage.TransformedFunctionCount == 0
                || coverage.FailedFunctionCount != 0))
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageRoleMismatch, "A passed Protected Image stage must contain transformed function coverage.");
            valid = false;
        }

        if (!IsPassed
            && (coverage.Status is FunctionProtectionCoverageStatus.Complete or FunctionProtectionCoverageStatus.Partial)
            && !string.Equals(TransformationStatus, "publication-failed", StringComparison.Ordinal))
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageRoleMismatch, "A failed Protected Image stage cannot claim successful function coverage before publication failure.");
            valid = false;
        }

        return valid;
    }

    private static List<ProtectedImageStageFunctionRecord> CreateFunctionRecords(
        IReadOnlyList<FunctionProtectionFunctionResult>? functions)
    {
        var source = functions ?? Array.Empty<FunctionProtectionFunctionResult>();
        var records = new List<ProtectedImageStageFunctionRecord>(
            Math.Min(source.Count, ProtectedImageLimits.MaximumSelectorCount));
        var remainingDiagnostics = ProtectedImageStageLimits.MaximumDiagnostics;
        foreach (var function in source.Take(ProtectedImageLimits.MaximumSelectorCount))
        {
            var record = ProtectedImageStageFunctionRecord.From(function, remainingDiagnostics);
            records.Add(record);
            remainingDiagnostics -= record.Diagnostics.Count;
        }

        return records;
    }

    private static bool ValidateBoundedString(
        string? value,
        int maximumBytes,
        string label,
        DiagnosticBag diagnostics)
    {
        if (string.IsNullOrEmpty(value))
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageMalformed, $"Protected Image stage {label} must not be empty.");
            return false;
        }

        try
        {
            if (StrictUtf8.GetByteCount(value) > maximumBytes)
            {
                diagnostics.Error(DiagnosticCode.ProtectedImageLimitExceeded, $"Protected Image stage {label} exceeds its UTF-8 byte limit.");
                return false;
            }
        }
        catch (EncoderFallbackException)
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageMalformed, $"Protected Image stage {label} is not valid UTF-8.");
            return false;
        }

        return true;
    }

    private static bool ValidateOptionalDigest(string? value, string label, DiagnosticBag diagnostics) =>
        value is null || ValidateDigest(value, label, diagnostics);

    private static bool ValidateDigest(string? value, string label, DiagnosticBag diagnostics)
    {
        if (value is null || value.Length != 64 || value.Any(character => !Uri.IsHexDigit(character)))
        {
            diagnostics.Error(DiagnosticCode.ProtectedImageMalformed, $"Protected Image stage {label} SHA-256 must contain exactly 64 hexadecimal characters.");
            return false;
        }

        return true;
    }

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
}

public static class ProtectedImageStageLimits
{
    public const int MaximumIdentityBytes = 128;
    public const int MaximumPathBytes = 1024;
    public const int MaximumDiagnosticMessageBytes = 4096;
    public const int MaximumDiagnostics = 128;
    public const int MaximumEnvironmentEntries = 4096;
    public const long MaximumDurationMilliseconds = 86_400_000;
}

