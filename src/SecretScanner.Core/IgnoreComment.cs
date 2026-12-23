using System.Text.RegularExpressions;

namespace SecretScanner.Core;

/// <summary>
/// Handles comments such as "secretscan:ignore SQL-PASSWORD". The rule ID is required,
/// so a comment can't silence other rules by accident.
/// </summary>
internal static class IgnoreComment
{
    private static readonly Regex Pattern = new(
        @"secretscan:ignore[ \t]+(?<ids>[A-Z0-9-]+(?:[ \t]*,[ \t]*[A-Z0-9-]+)*)",
        RegexOptions.NonBacktracking | RegexOptions.CultureInvariant);

    /// <summary>Checks the line that contains the given offset.</summary>
    public static bool Covers(string text, int offset, string ruleId)
    {
        int start = text.AsSpan(0, offset).LastIndexOf('\n') + 1;
        int newLine = text.IndexOf('\n', offset);
        string line = text[start..(newLine < 0 ? text.Length : newLine)];

        return Pattern.Matches(line).Any(match =>
            match.Groups["ids"].Value.Split(',', StringSplitOptions.TrimEntries).Contains(ruleId));
    }
}
