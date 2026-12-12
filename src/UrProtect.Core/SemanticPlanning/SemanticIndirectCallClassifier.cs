using UrProtect.Core.Aarch64Semantics;

namespace UrProtect.Core.SemanticPlanning;

/// <summary>
/// Recognizes indirect calls in the serialized semantic projection. The
/// decoder's call property is not a separate schema field, so link-register
/// writes and the architectural BLR mnemonic family are the retained-call
/// evidence. Publication re-decodes source bytes and checks the decoder's
/// explicit call property before accepting any owner.
/// </summary>
internal static class SemanticIndirectCallClassifier
{
    public static bool IsIndirectCall(SemanticInstruction instruction)
    {
        ArgumentNullException.ThrowIfNull(instruction);
        if (instruction.ControlFlow != Aarch64ControlFlowKind.IndirectBranch)
        {
            return false;
        }

        return instruction.Mnemonic.StartsWith("BLR", StringComparison.OrdinalIgnoreCase)
            || instruction.RegisterEffects.Any(effect => effect.IsImplicit
                && effect.Register.Class == Aarch64RegisterClass.General
                && effect.Register.Index == 30
                && effect.Register.Width == 64
                && effect.Kind is SemanticRegisterEffectKind.Write or SemanticRegisterEffectKind.ReadWrite);
    }
}
