using SecretScanner.Core;

namespace SecretScanner.Tests;

public class GenericAzureKeyRuleTests
{
    private static readonly string Key = FakeSecrets.AccountKey;

    private static List<SecretMatch> Find(string text) => new GenericAzureKeyRule().Find(text).ToList();

    public static TheoryData<string> ShouldMatch => new()
    {
        Key,
        $"var x = \"{Key}\";",
        $"<add key=\"AccountKey\" value=\"{Key}\" />",
        $"STORAGE={Key}",
        $"// sha512 is not used here\nvar x = \"{Key}\";",   // label nearby, but not on this value
    };

    public static TheoryData<string> ShouldNotMatch => new()
    {
        "",
        Key[1..],                                // 85 characters + "=="
        $"A{Key}",                               // 87 characters + "=="
        $"{Key}A",
        $"{Key}=",
        $"{new string('A', 200)}{Key}",          // end of a longer Base64 block
        $"\"integrity\": \"sha512-{Key}\"",      // npm
        $"\"sha512\": \"sha512-{Key}\"",         // .deps.json
        $"\"contentHash\": \"{Key}\"",           // NuGet packages.lock.json
        $"\"CONTENTHASH\" : \"{Key}\"",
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
    public void Ignores_hashes_and_other_text(string text) => Assert.Empty(Find(text));
}
