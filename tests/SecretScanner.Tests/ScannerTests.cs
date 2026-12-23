using System.Text;
using SecretScanner.Core;

namespace SecretScanner.Tests;

public sealed class ScannerTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("secretscanner-").FullName;
    private readonly Scanner _scanner = new([new AzureAccountKeyRule()]);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public void Reports_the_line_of_the_key(string newLine)
    {
        string text = string.Join(newLine, "one", "two", FakeSecrets.ConnectionString, "four");
        Assert.Equal(3, Assert.Single(_scanner.ScanText("a.txt", text)).Line);
    }

    [Fact]
    public void Finding_never_contains_the_full_key()
    {
        Finding finding = Assert.Single(_scanner.ScanText("a.txt", FakeSecrets.ConnectionString));
        Assert.Equal(FakeSecrets.AccountKey[..4] + "****", finding.MaskedValue);
        Assert.DoesNotContain(FakeSecrets.AccountKey, finding.ToString());
    }

    [Fact]
    public void Specific_rule_wins_when_both_rules_find_the_same_key()
    {
        var scanner = new Scanner([new AzureAccountKeyRule(), new GenericAzureKeyRule()]);
        string text = $"{FakeSecrets.ConnectionString}\nvar x = \"{FakeSecrets.AccountKey}\";";

        Assert.Equal(
            ["AZ-STORAGE-KEY", "AZ-KEY-GENERIC"],
            scanner.ScanText("a.cs", text).Select(f => f.RuleId));
    }

    [Fact]
    public void Scans_subfolders_but_skips_git_bin_and_obj()
    {
        foreach (string folder in new[] { "src", ".git", "bin", "obj" })
        {
            Write(Path.Combine(folder, "app.config"), Encoding.UTF8.GetBytes(FakeSecrets.ConnectionString));
        }

        Finding finding = Assert.Single(_scanner.ScanFolder(_root).Findings);
        Assert.Equal(Path.Combine("src", "app.config"), finding.Path);
    }

    [Fact]
    public void Scans_only_the_listed_files()
    {
        byte[] content = Encoding.UTF8.GetBytes(FakeSecrets.ConnectionString);
        Write("changed.txt", content);
        Write("untouched.txt", content);
        Write(Path.Combine("sub", "a.txt"), content);

        ScanResult result = _scanner.ScanFiles(_root, ["changed.txt", "sub"]); // "sub" acts like a submodule

        Assert.Equal("changed.txt", Assert.Single(result.Findings).Path);
        Assert.Empty(result.Errors);
    }

    [Fact]
    public void Reports_a_listed_file_that_is_missing_as_an_error() =>
        Assert.Single(_scanner.ScanFiles(_root, ["missing.txt"]).Errors);

    [Fact]
    public void Skips_binary_files()
    {
        Write("data.bin", [0, 1, 2, .. Encoding.UTF8.GetBytes(FakeSecrets.ConnectionString)]);
        Assert.Empty(_scanner.ScanFolder(_root).Findings);
    }

    [Fact]
    public void Scans_utf16_files()
    {
        Write("a.txt", [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(FakeSecrets.ConnectionString)]);
        Assert.Single(_scanner.ScanFolder(_root).Findings);
    }

    [Fact]
    public void Reports_a_missing_folder_as_an_error() =>
        Assert.Single(_scanner.ScanFolder(Path.Combine(_root, "missing")).Errors);

    private void Write(string relativePath, byte[] content)
    {
        string path = Path.Combine(_root, relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, content);
    }
}
