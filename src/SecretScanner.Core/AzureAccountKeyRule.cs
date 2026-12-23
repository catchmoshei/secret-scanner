using System.Text.RegularExpressions;

namespace SecretScanner.Core;

/// <summary>
/// Finds Azure account keys: 64 bytes, which is 86 Base64 characters plus "==".
/// A SHA-512 hash has the same shape, so the AccountKey name must come first.
/// </summary>
public sealed class AzureAccountKeyRule : ISecretRule
{
    // (?i:AccountKey)   the name, in any case; also matches StorageAccountKey
    // ["']?             closing quote of a JSON property name
    // \s*[:=]\s*        "=" in connection strings, ":" in JSON and YAML
    // ["']?             opening quote of the value
    // (?<key>...)       the key itself
    private static readonly Regex Pattern = new(
        """(?i:AccountKey)["']?\s*[:=]\s*["']?(?<key>[A-Za-z0-9+/]{86}==)""",
        RegexOptions.NonBacktracking | RegexOptions.CultureInvariant);

    public string Id => "AZ-STORAGE-KEY";

    public string Description => "Azure account key (Storage or Cosmos DB)";

    public string SuggestedFix =>
        "Use a managed identity (DefaultAzureCredential) instead of an account key, or read the key from Key Vault.";

    public int VisibleCharacters => 4;

    public IEnumerable<SecretMatch> Find(string text)
    {
        foreach (Match match in Pattern.Matches(text))
        {
            Group key = match.Groups["key"];
            int end = key.Index + key.Length;

            // NonBacktracking doesn't support lookahead, so check the next character here.
            if (end < text.Length && Base64Text.IsBase64Character(text[end]))
            {
                continue;
            }

            yield return new SecretMatch(key.Index, key.Length);
        }
    }
}
