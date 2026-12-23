namespace SecretScanner.Core;

internal static class Base64Text
{
    public static bool IsBase64Character(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '=';
}
