using System.Text.RegularExpressions;

namespace SecretScanner.Core;

/// <summary>
/// Finds passwords in SQL connection strings. Passwords have no fixed shape, so the rule
/// needs a server name on the same line and a value that isn't empty or a placeholder.
/// Key names come from the public SqlConnection.ConnectionString documentation.
/// </summary>
public sealed class SqlPasswordRule : ISecretRule
{
    private const RegexOptions Options =
        RegexOptions.NonBacktracking | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;

    private static readonly Regex ServerKey = new(
        """(?:^|[;"'>=\s])(?:server|data source|address|addr|network address)[ \t]*=""", Options);

    // The match ends where the value starts.
    private static readonly Regex PasswordKey = new(
        """(?:^|[;"'>=\s])(?:password|pwd)[ \t]*=[ \t]*""", Options);

    private static readonly Regex Placeholder = new(
        "^(?:" + string.Join('|',
            @"(?:\$?\{+[^{}]*\}+)+",     // {pwd}  {0}  ${PWD}
            @"#\{[^{}]*\}#?",            // #{pwd}#
            @"\$\([^)]*\)",              // $(DbPwd) in Azure Pipelines
            @"<[^>]*>",                  // <password>
            @"&lt;[^;]*&gt;",            // <password> escaped in XML
            @"__\w+__",                  // __pwd__
            @"%\w+%",                    // %DB_PWD%
            @"\$env:\w+",                // $env:DB_PWD
            @"\*+",                      // ****
            @"x+",                       // xxxx
            @"your[-_ ]?password") + ")", Options);

    public string Id => "SQL-PASSWORD";

    public string Description => "Password in a SQL connection string";

    public string SuggestedFix =>
        "Use Microsoft Entra authentication with a managed identity, or read the connection string from Key Vault.";

    public int VisibleCharacters => 0;

    public IEnumerable<SecretMatch> Find(string text)
    {
        var matches = new List<SecretMatch>();
        int lineStart = 0;

        while (lineStart < text.Length)
        {
            int newLine = text.IndexOf('\n', lineStart);
            int lineEnd = newLine < 0 ? text.Length : newLine;
            FindInLine(text.AsSpan(lineStart, lineEnd - lineStart), lineStart, matches);
            lineStart = lineEnd + 1;
        }

        return matches;
    }

    private static void FindInLine(ReadOnlySpan<char> line, int lineStart, List<SecretMatch> matches)
    {
        if (!PasswordKey.IsMatch(line) || !ServerKey.IsMatch(line))
        {
            return;
        }

        var quotes = new QuoteTracker();
        foreach (ValueMatch key in PasswordKey.EnumerateMatches(line))
        {
            int valueStart = key.Index + key.Length;
            char openQuote = quotes.AdvanceTo(line, valueStart);

            if (TryReadPassword(line[valueStart..], openQuote, out int offset, out int length))
            {
                matches.Add(new SecretMatch(lineStart + valueStart + offset, length));
            }
        }
    }

    /// <param name="rest">The line from the start of the value onwards.</param>
    /// <param name="openQuote">The quote the connection string itself is inside, or '\0'.</param>
    private static bool TryReadPassword(ReadOnlySpan<char> rest, char openQuote, out int offset, out int length)
    {
        offset = 0;
        length = 0;

        string? delimiter = GetValueDelimiter(rest, openQuote);
        if (delimiter is not null)
        {
            ReadOnlySpan<char> inner = rest[delimiter.Length..];
            int close = inner.IndexOf(delimiter);
            if (close >= 0)
            {
                offset = delimiter.Length;
                length = close;
                return length > 0 && !IsPlaceholder(inner[..close], isQuoted: true);
            }
        }

        // Check first: {config["Db:Password"]} contains a quote that would cut the value short.
        if (IsPlaceholder(rest, isQuoted: false))
        {
            return false;
        }

        int end = openQuote == '\0' ? rest.IndexOfAny(";\"\r") : rest.IndexOfAny(';', openQuote, '\r');
        length = (end < 0 ? rest : rest[..end]).TrimEnd().Length;
        return length > 0;
    }

    /// <summary>Returns the quote around the password itself, as in Password='a;b', or null.</summary>
    private static string? GetValueDelimiter(ReadOnlySpan<char> rest, char openQuote)
    {
        // Inside a "..." literal, an inner quote is written \" or "" (or &quot; in XML).
        // A single " there ends the literal, as in "...;Password=" + pwd.
        string[] candidates = openQuote switch
        {
            '"' => ["\\\"", "\"\"", "&quot;", "'"],
            '\'' => ["\\'", "''", "&quot;", "\""],
            _ => ["&quot;", "\"", "'"],
        };

        foreach (string candidate in candidates)
        {
            if (rest.StartsWith(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    private static bool IsPlaceholder(ReadOnlySpan<char> value, bool isQuoted)
    {
        foreach (ValueMatch match in Placeholder.EnumerateMatches(value))
        {
            // The placeholder must be the whole value, so "xxxx1" still counts as a password.
            ReadOnlySpan<char> after = value[match.Length..].TrimStart();
            return after.IsEmpty || (!isQuoted && ";\"'\\<&`".Contains(after[0]));
        }

        return false;
    }

    /// <summary>Walks a line once and remembers which quote, if any, is currently open.</summary>
    private struct QuoteTracker
    {
        private int _position;
        private char _open;

        public char AdvanceTo(ReadOnlySpan<char> line, int end)
        {
            for (; _position < end; _position++)
            {
                char c = line[_position];
                if (c == '\\')
                {
                    _position++; // skip the escaped character
                }
                else if (_open != '\0')
                {
                    _open = c == _open ? '\0' : _open;
                }
                else if (c == '"' || (c == '\'' && !IsApostrophe(line, _position)))
                {
                    _open = c;
                }
            }

            return _open;
        }

        // The ' in "don't" doesn't open a string.
        private static bool IsApostrophe(ReadOnlySpan<char> line, int i) =>
            i > 0 && i + 1 < line.Length && char.IsLetter(line[i - 1]) && char.IsLetter(line[i + 1]);
    }
}
