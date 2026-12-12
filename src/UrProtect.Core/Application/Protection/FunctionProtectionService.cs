using System.Buffers.Binary;
using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.SemanticPlanning;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.StructuralElf;

using UrProtect.Core.ElfLayout;
using UrProtect.Core.ArtifactProtocol;
namespace UrProtect.Core.Application.Protection;

public enum ProtectionPass
{
    ControlFlowFlattening,
    RegisterPermutation,
}

public enum FunctionProtectionOutcome
{
    InvalidInput,
    ProvenUnsafe,
    PassUnsupported,
    CandidateNeedsValidation,
    ValidationFailed,
    ValidatedWithinScope,
}

public enum FunctionProtectionFallbackPolicy
{
    None,
    SkipInsufficientRegisterResources,
}

public static class FunctionProtectionFallbackPolicyOrdering
{
    public static string Describe(FunctionProtectionFallbackPolicy policy) => policy switch
    {
        FunctionProtectionFallbackPolicy.None => "none",
        FunctionProtectionFallbackPolicy.SkipInsufficientRegisterResources => "skip-insufficient-register-resources",
        _ => "unknown",
    };
}

public enum FunctionProtectionDisposition
{
    Transformed,
    RetainedOriginal,
    Failed,
}

public static class FunctionProtectionCoverageStatus
{
    public const string Complete = "complete";
    public const string Partial = "partial";
    public const string None = "none";
    public const string Failed = "failed";
}

public static class ProtectionPassOrdering
{
    public static IReadOnlyList<ProtectionPass> Normalize(IReadOnlyList<ProtectionPass> passes)
    {
        ArgumentNullException.ThrowIfNull(passes);
        var normalized = new List<ProtectionPass>(2);
        if (passes.Contains(ProtectionPass.ControlFlowFlattening))
        {
            normalized.Add(ProtectionPass.ControlFlowFlattening);
        }

        if (passes.Contains(ProtectionPass.RegisterPermutation))
        {
            normalized.Add(ProtectionPass.RegisterPermutation);
        }

        return normalized;
    }

    public static string Describe(ProtectionPass pass) => pass switch
    {
        ProtectionPass.ControlFlowFlattening => "control-flow-flattening",
        ProtectionPass.RegisterPermutation => "register-permutation",
        _ => pass.ToString(),
    };
}

public sealed record FunctionProtectionOptions(
    IReadOnlyList<FunctionSelector> Selectors,
    IReadOnlyList<ProtectionPass> Passes)
{
    public FunctionProtectionFallbackPolicy FallbackPolicy { get; init; } = FunctionProtectionFallbackPolicy.None;
}

public sealed record FunctionProtectionFunctionResult(
    ElfFunctionSymbol Function,
    bool Selected,
    bool Transformed,
    IReadOnlyList<ProtectionPass> AppliedPasses,
    IReadOnlyList<Diagnostic> Diagnostics)
{
    public Aarch64RegisterResourcePlan? ResourcePlan { get; init; }

    public FunctionProtectionOutcome? Outcome { get; init; }

    public IReadOnlyList<ProtectionPass> AttemptedPasses { get; init; } = Array.Empty<ProtectionPass>();

    public FunctionProtectionDisposition Disposition { get; init; } = FunctionProtectionDisposition.Failed;
}

public sealed record FunctionProtectionPassCoverage(
    string Pass,
    int RequestedFunctionCount,
    int AttemptedFunctionCount,
    int AppliedFunctionCount);

public sealed record FunctionProtectionCoverage(
    string Status,
    int RequestedFunctionCount,
    int AttemptedFunctionCount,
    int TransformedFunctionCount,
    int SkippedFunctionCount,
    int FailedFunctionCount,
    IReadOnlyList<FunctionProtectionPassCoverage> Passes)
{
    public static int CountUniqueSelectedFunctions(IEnumerable<FunctionProtectionFunctionResult> functions)
    {
        ArgumentNullException.ThrowIfNull(functions);
        return functions
            .Where(function => function.Selected)
            .Select(function => (function.Function.Table, function.Function.TableIndex))
            .Distinct()
            .Count();
    }

    public static FunctionProtectionCoverage Create(
        int requestedFunctionCount,
        IReadOnlyList<ProtectionPass> requestedPasses,
        IReadOnlyList<FunctionProtectionFunctionResult> functions,
        bool outputAvailable)
    {
        ArgumentNullException.ThrowIfNull(requestedPasses);
        ArgumentNullException.ThrowIfNull(functions);
        var transformed = functions.Count(function => function.Disposition == FunctionProtectionDisposition.Transformed);
        var skipped = functions.Count(function => function.Disposition == FunctionProtectionDisposition.RetainedOriginal);
        var failed = functions.Count(function => function.Disposition == FunctionProtectionDisposition.Failed);
        var attempted = functions.Count;
        string status;
        if (failed > 0)
        {
            status = FunctionProtectionCoverageStatus.Failed;
        }
        else if (outputAvailable)
        {
            status = transformed == 0
                ? FunctionProtectionCoverageStatus.None
                : skipped > 0 || transformed < requestedFunctionCount
                    ? FunctionProtectionCoverageStatus.Partial
                    : FunctionProtectionCoverageStatus.Complete;
        }
        else
        {
            status = transformed == 0 && skipped > 0
                ? FunctionProtectionCoverageStatus.None
                : FunctionProtectionCoverageStatus.Failed;
        }

        var passCoverage = ProtectionPassOrdering.Normalize(requestedPasses)
            .Select(pass => new FunctionProtectionPassCoverage(
                ProtectionPassOrdering.Describe(pass),
                requestedFunctionCount,
                functions.Count(function => function.AttemptedPasses.Contains(pass)),
                functions.Count(function => function.AppliedPasses.Contains(pass))))
            .ToArray();
        return new FunctionProtectionCoverage(
            status,
            requestedFunctionCount,
            attempted,
            transformed,
            skipped,
            failed,
            passCoverage);
    }
}

public sealed record FunctionProtectionResult(
    byte[]? OutputBytes,
    IReadOnlyList<FunctionProtectionFunctionResult> Functions,
    IReadOnlyList<Diagnostic> Diagnostics)
{
    public ElfLayoutEvidence? LayoutEvidence { get; init; }

    public string WorkflowOwner { get; init; } = ProtectionWorkflowIdentity.Owner;

    public string? FirstFailureStage { get; init; }

    public bool IsSuccess => OutputBytes is not null
        && Diagnostics.All(diagnostic => !diagnostic.IsError);
}

public sealed partial class FunctionProtectionService
{
    private const byte StateRegister = 16;
    private static readonly IReadOnlyDictionary<byte, byte> RegisterPermutation =
        new Dictionary<byte, byte> { [9] = 10, [10] = 9 };

    private readonly AsmStoneAdapter decoder;
    private readonly IAarch64InstructionEncoder encoder;
    private readonly Func<ElfFile, IAarch64IndirectCallFunctionOwnerEvidenceProvider>? indirectCallOwnerEvidenceProviderFactory;

    public FunctionProtectionService(
        AsmStoneAdapter? decoder = null,
        IAarch64InstructionEncoder? encoder = null)
    {
        this.decoder = decoder ?? new AsmStoneAdapter();
        this.encoder = encoder ?? new Aarch64InstructionEncoder();
    }

    internal FunctionProtectionService(
        Func<ElfFile, IAarch64IndirectCallFunctionOwnerEvidenceProvider> indirectCallOwnerEvidenceProviderFactory,
        AsmStoneAdapter? decoder = null,
        IAarch64InstructionEncoder? encoder = null)
        : this(decoder, encoder)
    {
        this.indirectCallOwnerEvidenceProviderFactory = indirectCallOwnerEvidenceProviderFactory
            ?? throw new ArgumentNullException(nameof(indirectCallOwnerEvidenceProviderFactory));
    }

}
