using UrProtect.Core.Aarch64Semantics;
using UrProtect.Core.Diagnostics;
using UrProtect.Core.StructuralElf;

namespace UrProtect.Core.Application.Protection;

/// <summary>Immutable output of selected-function resolution and bounded analysis.</summary>
internal sealed record SelectedFunctionProtectionPlan(
    ElfFile File,
    IReadOnlyList<ElfFunctionSymbol> Functions,
    IReadOnlyList<Aarch64FunctionAnalysis> Analyses,
    IReadOnlyList<FunctionProtectionFunctionResult> FunctionResults,
    IReadOnlyList<Diagnostic> Diagnostics)
{
    public bool IsSuccess => !Diagnostics.Any(diagnostic => diagnostic.IsError);
}

/// <summary>
/// Owns request-to-function selection and selected-root semantic analysis. It
/// never emits bytes or chooses a physical ELF layout.
/// </summary>
internal sealed class SelectedFunctionProtectionPlanner
{
    private readonly AsmStoneAdapter decoder;
    private readonly Func<ElfFile, IAarch64IndirectCallFunctionOwnerEvidenceProvider>? indirectCallOwnerEvidenceProviderFactory;

    public SelectedFunctionProtectionPlanner(
        AsmStoneAdapter decoder,
        Func<ElfFile, IAarch64IndirectCallFunctionOwnerEvidenceProvider>? indirectCallOwnerEvidenceProviderFactory = null)
    {
        this.decoder = decoder ?? throw new ArgumentNullException(nameof(decoder));
        this.indirectCallOwnerEvidenceProviderFactory = indirectCallOwnerEvidenceProviderFactory;
    }

    public SelectedFunctionProtectionPlan Analyze(
        ReadOnlyMemory<byte> input,
        IReadOnlyList<FunctionSelector> selectors,
        IReadOnlyList<ProtectionPass> passes,
        Aarch64HostContextProofContext? proofContext = null,
        Aarch64ExternalJumpTableProviderFacts? externalProviderFacts = null,
        FunctionProtectionFallbackPolicy fallbackPolicy = FunctionProtectionFallbackPolicy.None)
    {
        ArgumentNullException.ThrowIfNull(selectors);
        ArgumentNullException.ThrowIfNull(passes);
        var diagnostics = new DiagnosticBag();
        var functions = new List<FunctionProtectionFunctionResult>();
        var source = input.ToArray();
        var parsed = ElfParser.Parse(source);
        diagnostics.AddRange(parsed.Diagnostics);
        if (parsed.File is null || diagnostics.HasErrors)
        {
            return new SelectedFunctionProtectionPlan(
                parsed.File!,
                Array.Empty<ElfFunctionSymbol>(),
                Array.Empty<Aarch64FunctionAnalysis>(),
                functions,
                diagnostics.ToArray());
        }

        var selection = FunctionSelectorResolver.Resolve(parsed.File, selectors);
        diagnostics.AddRange(selection.Diagnostics);
        if (!selection.IsSuccess)
        {
            return new SelectedFunctionProtectionPlan(
                parsed.File,
                Array.Empty<ElfFunctionSymbol>(),
                Array.Empty<Aarch64FunctionAnalysis>(),
                functions,
                diagnostics.ToArray());
        }

        var rangeDiagnostics = new DiagnosticBag();
        FunctionProtectionSelectionValidator.ValidateSelectedRanges(parsed.File, selection.Functions, rangeDiagnostics);
        if (rangeDiagnostics.HasErrors)
        {
            var selectedRangeErrors = rangeDiagnostics.ToArray();
            diagnostics.AddRange(selectedRangeErrors);
            foreach (var function in selection.Functions)
            {
                var functionErrors = selectedRangeErrors
                    .Where(diagnostic => diagnostic.Offset == function.Value)
                    .ToArray();
                if (functionErrors.Length == 0)
                {
                    continue;
                }

                functions.Add(new FunctionProtectionFunctionResult(
                    function,
                    true,
                    false,
                    Array.Empty<ProtectionPass>(),
                    functionErrors)
                {
                    Outcome = FunctionProtectionOutcome.InvalidInput,
                    Disposition = FunctionProtectionDisposition.Failed,
                });
            }

            return new SelectedFunctionProtectionPlan(
                parsed.File,
                selection.Functions,
                Array.Empty<Aarch64FunctionAnalysis>(),
                functions,
                diagnostics.ToArray());
        }

        var analyses = new List<Aarch64FunctionAnalysis>();
        var orderedPasses = ProtectionPassOrdering.Normalize(passes);
        var hasFlattening = orderedPasses.Contains(ProtectionPass.ControlFlowFlattening);
        var hasPermutation = orderedPasses.Contains(ProtectionPass.RegisterPermutation);
        var unwindFdeOwnerEvidenceProvider = new UnwindFdeOwnerEvidenceProvider(parsed.File);
        var indirectCallFunctionOwnerEvidenceProvider = indirectCallOwnerEvidenceProviderFactory?.Invoke(parsed.File)
            ?? new IndirectCallFunctionOwnerEvidenceProvider(unwindFdeOwnerEvidenceProvider);
        var nonReturningCallEvidenceProvider = new NonReturningCallEvidenceProvider(
            parsed.File,
            decoder,
            unwindFdeOwnerEvidenceProvider);
        foreach (var function in selection.Functions)
        {
            var functionProofContext = proofContext is not null && proofContext.MatchesEntry(function)
                ? proofContext
                : null;
            var analyzer = new Aarch64FunctionAnalyzer(
                decoder,
                unwindFdeOwnerEvidenceProvider,
                indirectCallFunctionOwnerEvidenceProvider);
            var analysis = externalProviderFacts is null
                ? analyzer.Analyze(parsed.File, function, functionProofContext)
                : analyzer.AnalyzeWithExternalProvider(parsed.File, function, externalProviderFacts, functionProofContext);
            if (analysis.IsComplete)
            {
                var nonReturningCalls = analysis.Blocks
                    .Where(block => block.Instructions.Count > 0
                        && block.Instructions[^1].Decode.Instruction?.ControlFlow == Aarch64ControlFlowKind.DirectCall
                        && block.Successors.Any(edge =>
                            edge.Kind == Aarch64ControlFlowEdgeKind.Fallthrough
                            && edge.TargetAddress is null))
                    .Select(block => block.Instructions[^1])
                    .Select(instruction => nonReturningCallEvidenceProvider.TryResolveCall(
                        instruction.Address,
                        instruction.Decode.Instruction?.DirectTarget,
                        out var resolution)
                            ? resolution
                            : null)
                    .Where(resolution => resolution is not null)
                    .Select(resolution => resolution!)
                    .OrderBy(resolution => resolution.SourceAddress)
                    .ToArray();
                analysis = analysis with
                {
                    NonReturningCallResolutions = Array.AsReadOnly(nonReturningCalls),
                };
            }

            if (!analysis.IsComplete)
            {
                var analysisErrors = analysis.Diagnostics
                    .Where(diagnostic => diagnostic.IsError)
                    .ToArray();
                Diagnostic classificationDiagnostic;
                if (analysisErrors.Length == 0)
                {
                    classificationDiagnostic = new Diagnostic(
                        DiagnosticSeverity.Error,
                        DiagnosticCode.FunctionAnalysisIncomplete,
                        $"Function '{function.Name}' cannot be transformed because analysis is incomplete.",
                        function.Value);
                    diagnostics.Add(classificationDiagnostic);
                }
                else
                {
                    classificationDiagnostic = analysisErrors[0];
                    diagnostics.AddRange(analysisErrors);
                }

                functions.Add(new FunctionProtectionFunctionResult(
                    function,
                    true,
                    false,
                    Array.Empty<ProtectionPass>(),
                    analysis.Diagnostics)
                {
                    Outcome = FunctionProtectionOutcomeClassifier.ForDiagnostic(classificationDiagnostic),
                    Disposition = FunctionProtectionDisposition.Failed,
                });
                continue;
            }

            var resourcePlan = Aarch64RegisterResourcePlanner.Plan(
                analysis,
                decoder,
                hasFlattening,
                hasPermutation);
            if (!resourcePlan.IsSufficient)
            {
                var resourceDiagnostic = new Diagnostic(
                    DiagnosticSeverity.Error,
                    DiagnosticCode.FunctionResourceUnavailable,
                    resourcePlan.FailureReason ?? "The selected function has insufficient register resources.",
                    function.Value);
                var skipResourceLimitedFunction = fallbackPolicy
                    == FunctionProtectionFallbackPolicy.SkipInsufficientRegisterResources;
                if (!skipResourceLimitedFunction)
                {
                    diagnostics.Add(resourceDiagnostic);
                }

                functions.Add(new FunctionProtectionFunctionResult(
                    function,
                    true,
                    false,
                    Array.Empty<ProtectionPass>(),
                    new[] { resourceDiagnostic })
                {
                    ResourcePlan = resourcePlan,
                    Outcome = FunctionProtectionOutcome.PassUnsupported,
                    AttemptedPasses = orderedPasses,
                    Disposition = skipResourceLimitedFunction
                        ? FunctionProtectionDisposition.RetainedOriginal
                        : FunctionProtectionDisposition.Failed,
                });
                continue;
            }

            analyses.Add(analysis);
        }

        return new SelectedFunctionProtectionPlan(
            parsed.File,
            selection.Functions,
            analyses,
            functions,
            diagnostics.ToArray());
    }
}

internal static class FunctionProtectionOutcomeClassifier
{
    internal static FunctionProtectionOutcome? ForDiagnostic(Diagnostic diagnostic)
    {
        if (diagnostic.Code == DiagnosticCode.IndirectTargetUnresolved)
        {
            return diagnostic.Message switch
            {
                "A signed relative jump-table entry resolves outside an executable PT_LOAD range."
                    => FunctionProtectionOutcome.ProvenUnsafe,
                "A signed relative jump-table entry resolves outside the selected function closure."
                    => FunctionProtectionOutcome.PassUnsupported,
                _ => FunctionProtectionOutcome.CandidateNeedsValidation,
            };
        }

        return diagnostic.Code switch
        {
            DiagnosticCode.AddressUnmapped when diagnostic.Message.Contains(
                "branch target outside its symbol range",
                StringComparison.Ordinal) => FunctionProtectionOutcome.PassUnsupported,
            DiagnosticCode.AddressUnmapped when diagnostic.Message.Contains(
                "basic-block boundary that is not an instruction",
                StringComparison.Ordinal) => FunctionProtectionOutcome.ProvenUnsafe,
            DiagnosticCode.AddressUnmapped when diagnostic.Message.Contains(
                "does not occupy",
                StringComparison.Ordinal) => FunctionProtectionOutcome.InvalidInput,
            DiagnosticCode.FunctionResourceUnavailable
                or DiagnosticCode.IndirectTargetUnsupported
                or DiagnosticCode.ProtectionUnsupportedInstruction
                or DiagnosticCode.UnknownInstruction
                => FunctionProtectionOutcome.PassUnsupported,
            DiagnosticCode.FunctionAnalysisIncomplete => FunctionProtectionOutcome.CandidateNeedsValidation,
            _ => null,
        };
    }

    internal static FunctionProtectionOutcome? ForDiagnostics(IEnumerable<Diagnostic> diagnostics)
    {
        ArgumentNullException.ThrowIfNull(diagnostics);
        foreach (var diagnostic in diagnostics)
        {
            if (!diagnostic.IsError)
            {
                continue;
            }

            var outcome = ForDiagnostic(diagnostic);
            if (outcome is not null)
            {
                return outcome;
            }
        }

        return null;
    }
}
