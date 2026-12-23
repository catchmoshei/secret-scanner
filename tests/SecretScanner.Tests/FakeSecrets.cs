namespace SecretScanner.Tests;

/// <summary>Built at runtime so no realistic secret is ever stored in the repo.</summary>
internal static class FakeSecrets
{
    public static string AccountKey { get; } =
        Convert.ToBase64String(Enumerable.Repeat((byte)0x41, 64).ToArray());

    public static string SqlPassword { get; } = string.Join('-', "Fake", "Pass", "123");

    /// <summary>40 characters, like the example in Microsoft's public docs.</summary>
    public static string ClientSecret { get; } = string.Concat(Enumerable.Repeat("Fa1~", 10));

    public static string ConnectionString { get; } =
        $"DefaultEndpointsProtocol=https;AccountName=fake;AccountKey={AccountKey};EndpointSuffix=core.windows.net";
}
