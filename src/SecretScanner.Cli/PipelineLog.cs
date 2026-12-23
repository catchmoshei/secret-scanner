using SecretScanner.Core;

namespace SecretScanner.Cli;

public static class PipelineLog
{
    /// <summary>
    /// File names come from the pull request. Azure Pipelines runs commands it sees in the log
    /// ("##vso[...]"), so a crafted file name must not be able to create one.
    /// </summary>
    public static string Clean(string text) =>
        string.Concat(text.Select(c => char.IsControl(c) ? '?' : c)).Replace("##", "# #");

    /// <summary>Builds the logging command that shows a finding as an error on the build page.</summary>
    public static string ErrorCommand(Finding f) =>
        $"##vso[task.logissue type=error;sourcepath={Escape(f.Path)};linenumber={f.Line};code={f.RuleId}]"
        + $"{f.Description} ({f.MaskedValue}). {f.SuggestedFix}";

    private static string Escape(string value) => Clean(value)
        .Replace("%", "%AZP25")
        .Replace(";", "%3B")
        .Replace("]", "%5D");
}
