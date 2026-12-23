using SecretScanner.Core;

namespace SecretScanner.Tests;

public class AzureAccountKeyRuleTests
{
    private static readonly string Key = FakeSecrets.AccountKey;

    private static List<SecretMatch> Find(string text) => new AzureAccountKeyRule().Find(text).ToList();

    public static TheoryData<string> ShouldMatch => new()
    {
        FakeSecrets.ConnectionString,
        $"accountkey = {Key}",
        $"\"AccountKey\": \"{Key}\"",
        $"StorageAccountKey: '{Key}'",
        $"AccountEndpoint=https://fake.documents.azure.com:443/;AccountKey={Key};",
    };

    public static TheoryData<string> ShouldNotMatch => new()
    {
        "",
        "AccountKey=<your-key>",
        "AccountKey=",
        $"AccountKey={Key[1..]}",      // 85 characters + "=="
        $"AccountKey=A{Key}",          // 87 characters + "=="
        $"AccountKey={Key}=",          // extra padding
        $"AccountKey={Key}A",          // part of a longer string
        $"\"integrity\": \"sha512-{Key}\"",
        Key,                           // no name in front
    };

    [Theory]
    [MemberData(nameof(ShouldMatch))]
    public void Finds_exactly_the_key(string text)
    {
        SecretMatch match = Assert.Single(Find(text));
        Assert.Equal(Key, text.Substring(match.Offset, match.Length));
    }

    [Theory]
    [MemberData(nameof(ShouldNotMatch))]
    public void Ignores_text_that_is_not_a_key(string text) => Assert.Empty(Find(text));

    [Fact]
    public void Finds_every_key_in_a_file() =>
        Assert.Equal(2, Find($"AccountKey={Key};\nAccountKey={Key};").Count);
}
