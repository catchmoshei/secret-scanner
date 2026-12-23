using SecretScanner.Core;

namespace SecretScanner.Tests;

public class MaskerTests
{
    [Theory]
    [InlineData("abcdefghijklmnopqrst", 4, "abcd****")]
    [InlineData("abcdefghijklmnopqrst", 99, "abcd****")] // never more than 4
    [InlineData("abcdefghijklmnopqrst", 0, "****")]
    [InlineData("short", 4, "****")]
    [InlineData("", 4, "****")]
    public void Masks(string secret, int visible, string expected) =>
        Assert.Equal(expected, Masker.Mask(secret, visible));
}
