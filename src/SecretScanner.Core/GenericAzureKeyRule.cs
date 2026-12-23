using System.Text.RegularExpressions;

namespace SecretScanner.Core;

/// <summary>
/// Finds text shaped like an Azure account key (86 Base64 characters plus "==")
/// with no name in front. SHA-512 hashes have the same shape, so labelled hashes are skipped.
/// </summary>
public sealed class GenericAzureKeyRule : ISecretRule
{
    // Long enough for a label plus the quotes, spaces and separator after it.
    private const int LabelWindow = 40;

    private static readonly Regex Pattern = new(
        "[A-Za-z0-9+/]{86}==",
        RegexOptions.NonBacktracking | RegexOptions.CultureInvariant);

    // "sha512" covers npm lock files and .deps.json; "contentHash" covers NuGet's packages.lock.json.
    private static readonly string[] HashLabels = ["sha512", "contentHash"];

    public string Id => "AZ-KEY-GENERIC";

    public string Description => "Possible Azure account key (matched by shape only)";

    public string SuggestedFix =>
        "If this is an account key, use a managed identity instead, or read the key from Key Vault.";

    public int VisibleCharacters => 4;

    public IEnumerable<SecretMatch> Find(string text)
    {
        foreach (Match match in Pattern.Matches(text))
        {
            if (!IsPartOfLongerText(text, match) && !HasHashLabel(text, match.Index))
            {
                yield return new SecretMatch(match.Index, match.Length);
            }
        }
    }

    private static bool IsPartOfLongerText(string text, Match match)
    {
        int end = match.Index + match.Length;

        // "=" is allowed before the key, because that is how "name=key" looks.
        bool continuesBefore = match.Index > 0
            && text[match.Index - 1] != '='
            && Base64Text.IsBase64Character(text[match.Index - 1]);
        bool continuesAfter = end < text.Length && Base64Text.IsBase64Character(text[end]);

        return continuesBefore || continuesAfter;
    }

    private static bool HasHashLabel(string text, int keyStart)
    {
        int windowStart = Math.Max(0, keyStart - LabelWindow);

        // Turns  "contentHash": "  into  "contentHash  so the label is at the end.
        ReadOnlySpan<char> before = text.AsSpan(windowStart, keyStart - windowStart).TrimEnd("\"'\\:=- \t\r\n");

        foreach (string label in HashLabels)
        {
            if (before.EndsWith(label, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
