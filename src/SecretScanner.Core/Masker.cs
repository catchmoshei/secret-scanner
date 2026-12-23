namespace SecretScanner.Core;

public static class Masker
{
    private const int MaxVisible = 4;

    /// <summary>The mask has a fixed length so it doesn't reveal how long the secret is.</summary>
    public static string Mask(ReadOnlySpan<char> secret, int visibleCharacters)
    {
        int visible = Math.Clamp(visibleCharacters, 0, MaxVisible);

        // Showing 4 characters of a short secret would give too much of it away.
        if (secret.Length < visible * 4)
        {
            visible = 0;
        }

        return string.Concat(secret[..visible], "****");
    }
}
