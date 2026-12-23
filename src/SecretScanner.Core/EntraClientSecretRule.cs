using System.Text.RegularExpressions;

namespace SecretScanner.Core;

/// <summary>
/// Finds client secrets by name plus format. Microsoft's public docs only describe the format
/// loosely (up to 40 letters, digits, - _ . ~), so a name like clientSecret is required.
/// </summary>
public sealed class EntraClientSecretRule : ISecretRule
{
    // name:       clientSecret, client_secret, AZURE_CLIENT_SECRET, AppSecret...
    // separator:  = or : (with optional quotes), or XML's  key="ClientSecret" value="..."
    // quote:      opening quote of the value, also in its escaped form \"
    private static readonly Regex Pattern = new(
        """(?:client|app)[-_]?secret\\?["']?(?:[ \t]*[:=][ \t]*|\s+value\s*=\s*)(?<quote>\\?["'])?(?<value>[a-z0-9\-_.~]{30,40})""",
        RegexOptions.NonBacktracking | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    // Code such as settings.ClientSecret: names joined by dots.
    private static readonly Regex CodeReference = new(
        @"^[a-z_]\w*(?:\.[a-z_]\w*)*$",
        RegexOptions.NonBacktracking | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    public string Id => "ENTRA-SECRET";

    public string Description => "Possible Microsoft Entra client secret";

    public string SuggestedFix =>
        "Use a managed identity or workload identity federation so no secret is needed, or read it from Key Vault.";

    public int VisibleCharacters => 4;

    public IEnumerable<SecretMatch> Find(string text)
    {
        foreach (Match match in Pattern.Matches(text))
        {
            Group value = match.Groups["value"];
            int end = value.Index + value.Length;
            char next = end < text.Length ? text[end] : '\0';

            // Part of something longer, so not this format.
            if (char.IsAsciiLetterOrDigit(next) || "-_.~+/=".Contains(next))
            {
                continue;
            }

            // Without quotes, clientSecret = options.Value; is code, not a secret.
            bool isQuoted = match.Groups["quote"].Success;
            if (!isQuoted && ";,()[]?!".Contains(next) && CodeReference.IsMatch(value.ValueSpan))
            {
                continue;
            }

            if (LooksRandom(value.ValueSpan))
            {
                yield return new SecretMatch(value.Index, value.Length);
            }
        }
    }

    /// <summary>
    /// Random text this long almost always mixes upper case, lower case and digits.
    /// GUIDs and placeholders such as your-client-secret-goes-here usually don't.
    /// </summary>
    private static bool LooksRandom(ReadOnlySpan<char> value) =>
        value.ContainsAnyInRange('A', 'Z')
        && value.ContainsAnyInRange('a', 'z')
        && value.ContainsAnyInRange('0', '9')
        && !Guid.TryParse(value, out _);
}
