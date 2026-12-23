using System.Net;
using System.Text.Json;
using SecretScanner.Cli;
using SecretScanner.Core;

namespace SecretScanner.Tests;

public class PullRequestTests
{
    private static readonly Finding Sample =
        new(Path.Combine("src", "a.cs"), 7, "RULE", "Description", "abcd****", "Fix it.");

    [Fact]
    public async Task Adds_a_comment_on_the_right_file_and_line()
    {
        var server = new FakeAzureDevOps();
        Assert.Equal(1, await server.CreateCommenter().AddCommentsAsync([Sample]));

        JsonElement thread = JsonDocument.Parse(Assert.Single(server.Posted)).RootElement;
        JsonElement context = thread.GetProperty("threadContext");
        Assert.Equal("/src/a.cs", context.GetProperty("filePath").GetString());
        Assert.Equal(7, context.GetProperty("rightFileStart").GetProperty("line").GetInt32());
        Assert.Contains("Fix it.", thread.GetProperty("comments")[0].GetProperty("content").GetString());
        Assert.Equal("Bearer fake-token", server.Authorization);
    }

    [Fact]
    public async Task Does_not_repeat_a_comment_on_the_next_run()
    {
        var server = new FakeAzureDevOps();
        await server.CreateCommenter().AddCommentsAsync([Sample]);
        Assert.Equal(0, await server.CreateCommenter().AddCommentsAsync([Sample]));
        Assert.Single(server.Posted);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.NonAuthoritativeInformation)] // a sign-in page, not a real success
    public async Task Fails_when_azure_devops_refuses(HttpStatusCode status)
    {
        var server = new FakeAzureDevOps { Status = status };
        await Assert.ThrowsAsync<HttpRequestException>(() => server.CreateCommenter().AddCommentsAsync([Sample]));
    }

    [Fact]
    public void File_name_cannot_inject_a_pipeline_command()
    {
        Finding evil = Sample with { Path = "a\n##vso[task.complete result=Succeeded;]x" };
        string command = PipelineLog.ErrorCommand(evil);

        Assert.DoesNotContain('\n', command);
        Assert.Equal(0, command.LastIndexOf("##vso", StringComparison.Ordinal));
        Assert.DoesNotContain("##vso", PipelineLog.Clean(evil.Path));
    }

    /// <summary>Stores posted threads in memory and returns them, like the real service.</summary>
    private sealed class FakeAzureDevOps : HttpMessageHandler
    {
        public List<string> Posted { get; } = [];

        public string? Authorization { get; private set; }

        public HttpStatusCode Status { get; init; } = HttpStatusCode.OK;

        public PullRequestCommenter CreateCommenter() =>
            new(new HttpClient(this), new Uri("https://example.invalid/threads"), "fake-token");

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Authorization = request.Headers.Authorization?.ToString();
            string body = "{}";
            if (request.Method == HttpMethod.Post)
            {
                Posted.Add(await request.Content!.ReadAsStringAsync(cancellationToken));
            }
            else
            {
                // The first entry imitates a vote, which has no file or line.
                string[] threads = ["{\"threadContext\":null,\"comments\":[]}", .. Posted];
                body = $"{{\"value\":[{string.Join(',', threads)}]}}";
            }

            return new HttpResponseMessage(Status) { Content = new StringContent(body) };
        }
    }
}
