namespace SecretScanner.Core;

/// <summary>A reportable result. It only ever carries the masked value.</summary>
public sealed record Finding(
    string Path, int Line, string RuleId, string Description, string MaskedValue, string SuggestedFix)
{
    /// <summary>True if a "secretscan:ignore" comment on the same line names this rule.</summary>
    public bool IsIgnored { get; init; }
}
