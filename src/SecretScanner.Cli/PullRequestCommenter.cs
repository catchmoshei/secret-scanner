using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using SecretScanner.Core;

namespace SecretScanner.Cli;

/// <summary>Adds one comment per finding to an Azure DevOps pull request.</summary>
public sealed class PullRequestCommenter(HttpClient http, Uri threadsUrl, string accessToken)
{
    /// <summary>Uses the variables that Azure Pipelines sets for pull request builds.</summary>
    public static PullRequestCommenter FromEnvironment(HttpClient http)
    {
        string organization = Require("SYSTEM_COLLECTIONURI").TrimEnd('/');
        string project = Uri.EscapeDataString(Require("SYSTEM_TEAMPROJECT"));
        string repository = Uri.EscapeDataString(Require("BUILD_REPOSITORY_ID"));
        string pullRequest = Uri.EscapeDataString(Require("SYSTEM_PULLREQUEST_PULLREQUESTID"));

        var url = new Uri(
            $"{organization}/{project}/_apis/git/repositories/{repository}/pullRequests/{pullRequest}/threads?api-version=7.1");
        return new PullRequestCommenter(http, url, Require("SYSTEM_ACCESSTOKEN"));
    }

    /// <summary>Returns the number of comments added. Comments from earlier runs are not repeated.</summary>
    public async Task<int> AddCommentsAsync(IEnumerable<Finding> findings)
    {
        HashSet<(string, int, string)> existing = await GetExistingCommentsAsync();
        int added = 0;

        foreach (Finding finding in findings)
        {
            string path = "/" + finding.Path.Replace('\\', '/');
            string content = FormatComment(finding);
            if (!existing.Add((path, finding.Line, content)))
            {
                continue;
            }

            var thread = new
            {
                comments = new[] { new { parentCommentId = 0, content, commentType = 1 } },
                status = 1, // active
                threadContext = new
                {
                    filePath = path,
                    rightFileStart = new { line = finding.Line, offset = 1 },
                    rightFileEnd = new { line = finding.Line, offset = 2 },
                },
            };

            // StringContent sends a Content-Length; JsonContent sends chunks, which some proxies reject.
            using var body = new StringContent(JsonSerializer.Serialize(thread), Encoding.UTF8, "application/json");
            using HttpResponseMessage response = await SendAsync(HttpMethod.Post, body);
            added++;
        }

        return added;
    }

    public static string FormatComment(Finding f) =>
        $"""
        **{f.RuleId}**: {f.Description} (`{f.MaskedValue}`)

        **Suggested fix:** {f.SuggestedFix}

        If this is a real secret, rotate it now. Deleting the line is not enough, because it stays in the Git history.
        """.ReplaceLineEndings("\n");

    private async Task<HashSet<(string, int, string)>> GetExistingCommentsAsync()
    {
        using HttpResponseMessage response = await SendAsync(HttpMethod.Get, null);
        using JsonDocument json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        var existing = new HashSet<(string, int, string)>();
        foreach (JsonElement thread in json.RootElement.GetProperty("value").EnumerateArray())
        {
            // Threads that aren't on a line, such as votes, have no usable context.
            if (thread.TryGetProperty("threadContext", out JsonElement context)
                && context.ValueKind == JsonValueKind.Object
                && context.TryGetProperty("rightFileStart", out JsonElement start)
                && start.ValueKind == JsonValueKind.Object)
            {
                string path = context.GetProperty("filePath").GetString() ?? "";
                int line = start.GetProperty("line").GetInt32();
                foreach (JsonElement comment in thread.GetProperty("comments").EnumerateArray())
                {
                    if (comment.TryGetProperty("content", out JsonElement content))
                    {
                        existing.Add((path, line, content.GetString() ?? ""));
                    }
                }
            }
        }

        return existing;
    }

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, HttpContent? body)
    {
        using var request = new HttpRequestMessage(method, threadsUrl) { Content = body };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        HttpResponseMessage response = await http.SendAsync(request);

        // Require exactly 200: a bad token can produce a sign-in page with another 2xx code.
        if (response.StatusCode != HttpStatusCode.OK)
        {
            int status = (int)response.StatusCode;
            response.Dispose();
            throw new HttpRequestException(
                $"Azure DevOps returned {status}. Check that the build identity has 'Contribute to pull requests'.");
        }

        return response;
    }

    private static string Require(string name) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value
            ? value
            : throw new InvalidOperationException($"{name} is not set.");
}
