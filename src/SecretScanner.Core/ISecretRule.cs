namespace SecretScanner.Core;

/// <summary>Where a secret sits in the scanned text. Holds no secret value.</summary>
public readonly record struct SecretMatch(int Offset, int Length);

public interface ISecretRule
{
    string Id { get; }

    string Description { get; }

    /// <summary>Shown in pull request comments.</summary>
    string SuggestedFix { get; }

    /// <summary>How many leading characters may be shown. Use 0 for passwords.</summary>
    int VisibleCharacters { get; }

    /// <summary>Takes the whole file, not one line, so a rule can match multi-line secrets.</summary>
    IEnumerable<SecretMatch> Find(string text);
}
