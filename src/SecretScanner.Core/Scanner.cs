using System.Text;

namespace SecretScanner.Core;

public sealed record ScanResult(IReadOnlyList<Finding> Findings, int IgnoredCount, IReadOnlyList<string> Errors);

public sealed class Scanner(IReadOnlyList<ISecretRule> rules)
{
    private const int BinaryCheckLength = 8000;

    private static readonly HashSet<string> SkippedFolders =
        new(StringComparer.OrdinalIgnoreCase) { ".git", "bin", "obj" };

    public ScanResult ScanFolder(string root)
    {
        var findings = new List<Finding>();
        var errors = new List<string>();
        var pending = new Stack<string>();
        pending.Push(root);

        while (pending.TryPop(out string? folder))
        {
            try
            {
                foreach (string child in Directory.GetDirectories(folder))
                {
                    // Following links could loop forever or leave the root folder.
                    bool isLink = new DirectoryInfo(child).LinkTarget is not null;
                    if (!isLink && !SkippedFolders.Contains(Path.GetFileName(child)))
                    {
                        pending.Push(child);
                    }
                }

                foreach (string file in Directory.GetFiles(folder))
                {
                    ScanFile(root, file, findings, errors);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                errors.Add($"{Path.GetRelativePath(root, folder)}: {e.Message}");
            }
        }

        return CreateResult(findings, errors);
    }

    /// <summary>Scans only the given files, for example the files changed in a pull request.</summary>
    /// <remarks>bin and obj are not skipped here: a listed file was committed on purpose.</remarks>
    public ScanResult ScanFiles(string root, IEnumerable<string> relativePaths)
    {
        var findings = new List<Finding>();
        var errors = new List<string>();

        foreach (string relativePath in relativePaths)
        {
            string file = Path.GetFullPath(Path.Combine(root, relativePath));

            // Git lists submodules as folders, and a link could point outside the repo.
            if (Directory.Exists(file) || new FileInfo(file).LinkTarget is not null)
            {
                continue;
            }

            ScanFile(root, file, findings, errors);
        }

        return CreateResult(findings, errors);
    }

    /// <summary>If two rules find the same text, the rule listed first reports it.</summary>
    public IEnumerable<Finding> ScanText(string path, string text)
    {
        var reported = new HashSet<SecretMatch>();

        foreach (ISecretRule rule in rules)
        {
            foreach (SecretMatch match in rule.Find(text))
            {
                if (!reported.Add(match))
                {
                    continue;
                }

                // The raw value exists only here; it is masked before it leaves.
                ReadOnlySpan<char> secret = text.AsSpan(match.Offset, match.Length);
                yield return new Finding(
                    path,
                    GetLineNumber(text, match.Offset),
                    rule.Id,
                    rule.Description,
                    Masker.Mask(secret, rule.VisibleCharacters),
                    rule.SuggestedFix)
                {
                    IsIgnored = IgnoreComment.Covers(text, match.Offset, rule.Id),
                };
            }
        }
    }

    private static ScanResult CreateResult(List<Finding> findings, List<string> errors)
    {
        // Ignored findings are still counted, so the output shows that something was hidden.
        int ignoredCount = findings.RemoveAll(f => f.IsIgnored);

        // Folder order varies between machines, so sort to keep the output stable.
        findings.Sort((a, b) =>
        {
            int byPath = string.CompareOrdinal(a.Path, b.Path);
            return byPath != 0 ? byPath : a.Line.CompareTo(b.Line);
        });

        return new ScanResult(findings, ignoredCount, errors);
    }

    private void ScanFile(string root, string file, List<Finding> findings, List<string> errors)
    {
        string relativePath = Path.GetRelativePath(root, file);
        try
        {
            byte[] bytes = File.ReadAllBytes(file);
            if (TryDecode(bytes, out string text))
            {
                findings.AddRange(ScanText(relativePath, text));
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            errors.Add($"{relativePath}: {e.Message}");
        }
    }

    private static bool TryDecode(byte[] bytes, out string text)
    {
        // UTF-16 text is full of zero bytes, so look for its byte order mark
        // before treating zero bytes as a sign of a binary file.
        bool isUtf16 = bytes is [0xFF, 0xFE, ..] or [0xFE, 0xFF, ..];
        if (!isUtf16 && bytes.AsSpan(0, Math.Min(bytes.Length, BinaryCheckLength)).Contains((byte)0))
        {
            text = "";
            return false;
        }

        using var reader = new StreamReader(
            new MemoryStream(bytes), Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        text = reader.ReadToEnd();
        return true;
    }

    // Counting '\n' works for both "\n" and "\r\n" files.
    private static int GetLineNumber(string text, int offset) =>
        text.AsSpan(0, offset).Count('\n') + 1;
}
