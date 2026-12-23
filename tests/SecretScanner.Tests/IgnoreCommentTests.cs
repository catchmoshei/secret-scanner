using System.Text;
using SecretScanner.Core;

namespace SecretScanner.Tests;

public sealed class IgnoreCommentTests : IDisposable
{
    private static readonly string Code = $"var x = \"{FakeSecrets.ConnectionString}\";";

    private readonly string _root = Directory.CreateTempSubdirectory("secretscanner-").FullName;

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private ScanResult Scan(string text)
    {
        File.WriteAllText(Path.Combine(_root, "a.cs"), text, Encoding.UTF8);
        return new Scanner([new AzureAccountKeyRule(), new GenericAzureKeyRule()]).ScanFolder(_root);
    }

    [Theory]
    [InlineData("// secretscan:ignore AZ-STORAGE-KEY")]
    [InlineData("// fake key, secretscan:ignore SQL-PASSWORD, AZ-STORAGE-KEY")]
    public void Ignores_the_named_rule_but_still_counts_it(string comment)
    {
        ScanResult result = Scan($"{Code} {comment}\r\n");
        Assert.Empty(result.Findings);
        Assert.Equal(1, result.IgnoredCount);
    }

    [Theory]
    [InlineData(" // secretscan:ignore")]                      // no rule named
    [InlineData(" // secretscan:ignore SQL-PASSWORD")]         // another rule
    [InlineData(" // secretscan:ignore AZ-STORAGE-KEY-2")]     // only starts like the rule
    [InlineData("\n// secretscan:ignore AZ-STORAGE-KEY")]      // another line
    public void Still_reports_when_the_comment_does_not_apply(string comment)
    {
        ScanResult result = Scan(Code + comment);
        Assert.Single(result.Findings);
        Assert.Equal(0, result.IgnoredCount);
    }
}
