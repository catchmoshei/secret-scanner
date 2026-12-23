using System.Text.Json;
using SecretScanner.Cli;
using SecretScanner.Core;

const int Clean = 0;
const int FindingsFound = 1;
const int ScanError = 2;

string? folder = null;
string? changedFilesList = null;
bool addPrComments = false;

for (int i = 0; i < args.Length; i++)
{
    if (args[i] == "--changed-files" && i + 1 < args.Length)
    {
        changedFilesList = args[++i];
    }
    else if (args[i] == "--pr-comments")
    {
        addPrComments = true;
    }
    else if (folder is null && !args[i].StartsWith('-'))
    {
        folder = args[i];
    }
    else
    {
        return ShowUsage();
    }
}

if (folder is null)
{
    return ShowUsage();
}

if (!Directory.Exists(folder))
{
    Console.Error.WriteLine($"Folder not found: {folder}");
    return ScanError;
}

try
{
    // Order matters: specific rules go before generic ones.
    var scanner = new Scanner(
    [
        new AzureAccountKeyRule(),
        new GenericAzureKeyRule(),
        new SqlPasswordRule(),
        new EntraClientSecretRule(),
    ]);

    // "git diff -z" separates names with a zero character, which is safe for any file name.
    ScanResult result = changedFilesList is null
        ? scanner.ScanFolder(folder)
        : scanner.ScanFiles(
            folder, File.ReadAllText(changedFilesList).Split('\0', StringSplitOptions.RemoveEmptyEntries));

    foreach (Finding f in result.Findings)
    {
        Console.WriteLine($"{PipelineLog.Clean(f.Path)}:{f.Line} {f.RuleId} {f.MaskedValue} {f.Description}");
        if (addPrComments)
        {
            Console.WriteLine(PipelineLog.ErrorCommand(f));
        }
    }

    foreach (string error in result.Errors)
    {
        Console.Error.WriteLine($"error: {PipelineLog.Clean(error)}");
    }

    Console.Error.WriteLine($"{result.Findings.Count} finding(s), {result.IgnoredCount} ignored, {result.Errors.Count} error(s)");

    bool commentsFailed = addPrComments
        && result.Findings.Count > 0
        && !await TryAddCommentsAsync(result.Findings);

    // An incomplete scan must never look clean, so errors take priority.
    if (result.Errors.Count > 0 || commentsFailed)
    {
        return ScanError;
    }

    return result.Findings.Count > 0 ? FindingsFound : Clean;
}
catch (Exception e)
{
    // Print only the type: a message could contain scanned content.
    Console.Error.WriteLine($"Scan failed: {e.GetType().Name}");
    return ScanError;
}

static int ShowUsage()
{
    Console.Error.WriteLine("Usage: secretscan <folder> [--changed-files <list>] [--pr-comments]");
    return ScanError;
}

static async Task<bool> TryAddCommentsAsync(IReadOnlyList<Finding> findings)
{
    try
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        int added = await PullRequestCommenter.FromEnvironment(http).AddCommentsAsync(findings);
        Console.Error.WriteLine($"{added} new pull request comment(s)");
        return true;
    }
    catch (Exception e) when (e is HttpRequestException or InvalidOperationException
        or TaskCanceledException or JsonException or KeyNotFoundException)
    {
        Console.Error.WriteLine($"Could not add pull request comments: {PipelineLog.Clean(e.Message)}");
        return false;
    }
}
