using SecretScanner.Core;

namespace SecretScanner.Tests;

public class EntraClientSecretRuleTests
{
    private static readonly string Secret = FakeSecrets.ClientSecret;

    private static List<SecretMatch> Find(string text) => new EntraClientSecretRule().Find(text).ToList();

    public static TheoryData<string> ShouldMatch => new()
    {
        $"var clientSecret = \"{Secret}\";",
        $"\"ClientSecret\": \"{Secret}\"",
        $"AZURE_CLIENT_SECRET={Secret}",
        $"client-secret: '{Secret}'",
        $"AzureAd__ClientSecret={Secret}",
        $"TenantId=fake;AppSecret={Secret};",
        $"<add key=\"ClientSecret\" value=\"{Secret}\" />",
        $"var json = \"{{\\\"clientSecret\\\": \\\"{Secret}\\\"}}\";",
    };

    public static TheoryData<string> ShouldNotMatch => new()
    {
        "",
        $"var id = \"{Secret}\";",                                         // no secret-like name
        $"\"ClientSecretName\": \"{Secret}\"",                             // name of a Key Vault entry
        $"clientSecret = \"{Secret}a\"",                                   // too long
        "clientSecret = \"short1A\"",
        "\"clientSecret\": \"0f8fad5b-d9cb-469f-a165-70867728950e\"",      // GUID
        "\"clientSecret\": \"0F8fad5b-d9cb-469f-a165-70867728950e\"",
        "\"clientSecret\": \"your-client-secret-goes-here-123\"",
        "\"clientSecret\": \"<your-client-secret-goes-here-A1>\"",
        "clientSecret = config[\"AzureAd:ClientSecret\"];",
        "clientSecret = settings.OAuth2Options.EntraClientSecret;",
        "clientSecret = GetClientSecretFromKeyVaultVersion2();",
        "ClientSecret=$(EntraClientSecretFromKeyVault1)",
    };

    [Theory]
    [MemberData(nameof(ShouldMatch))]
    public void Finds_exactly_the_secret(string text)
    {
        SecretMatch match = Assert.Single(Find(text));
        Assert.Equal(Secret, text.Substring(match.Offset, match.Length));
    }

    [Theory]
    [MemberData(nameof(ShouldNotMatch))]
    public void Ignores_ids_placeholders_and_code(string text) => Assert.Empty(Find(text));
}
