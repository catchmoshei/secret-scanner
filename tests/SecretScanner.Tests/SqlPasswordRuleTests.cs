using SecretScanner.Core;

namespace SecretScanner.Tests;

public class SqlPasswordRuleTests
{
    private static readonly string Pw = FakeSecrets.SqlPassword;
    private static readonly string PwWithSemicolon = Pw + ";x";

    private static List<SecretMatch> Find(string text) => new SqlPasswordRule().Find(text).ToList();

    public static TheoryData<string> ShouldMatch => new()
    {
        $"Server=fake;Database=db;User Id=sa;Password={Pw};",
        $"PWD = {Pw} ; DATA SOURCE = fake",                                 // case, spaces, order
        $"Network Address=fake;Pwd={Pw}",
        $"var cs = \"Server=fake;Password={Pw}\";",                         // C#
        $"\"Default\": \"Server=fake;Password={Pw};\"",                     // JSON
        $"<add name=\"a\" connectionString=\"Server=fake;Password={Pw}\" />", // XML
        $"DB=Server=fake;Password={Pw}",                                    // .env
        $"Server=fake;Password=\"{Pw}\"",
        $"var cs = \"Server=fake;Password=\\\"{Pw}\\\";\";",                // \" inside a C# string - secretscan:ignore SQL-PASSWORD
        $"var cs = @\"Server=fake;Password=\"\"{Pw}\"\";\";",               // "" inside a verbatim string
        $"// don't commit: \"Server=fake;Password='{Pw}'\"",
        $"Server=fake;Integrated Security=true;Password={Pw}",
    };

    public static TheoryData<string> ShouldNotMatch => new()
    {
        "",
        "Server=fake;Database=db;Integrated Security=true;",
        "Server=fake;Authentication=Active Directory Password;",
        "Server=fake;Password=;Database=db",
        "Server=fake;Password=''",
        $"password={Pw}",                                                   // no server
        $"Server=fake;\nPassword={Pw}",                                     // different lines
        "$\"Server=fake;Password={pwd};\"",
        "$\"Server=fake;Password={config[\"Db:Password\"]};\"",
        "\"Server=fake;Password=\" + pwd + \";Timeout=30\"", // secretscan:ignore SQL-PASSWORD
        "'Server=fake;Password=' + pwd + ';Timeout=30'", // secretscan:ignore SQL-PASSWORD
        "Server=fake;Password=$(DbPwd);",
        "Server=fake;Password=${DB_PWD}",
        "Server=fake;Password=<password>;",
        "connectionString=\"Server=fake;Password=&lt;password&gt;;\"",
        "Server=fake;Password=#{pwd}#;",
        "Server=fake;Password=__pwd__",
        "Server=fake;Password=%DB_PWD%",
        "Server=fake;Password=****;",
        "Server=fake;Password=your_password;",
        "Server=fake;Password='{pwd}'",
    };

    [Theory]
    [MemberData(nameof(ShouldMatch))]
    public void Finds_exactly_the_password(string text)
    {
        SecretMatch match = Assert.Single(Find(text));
        Assert.Equal(Pw, text.Substring(match.Offset, match.Length));
    }

    [Theory]
    [MemberData(nameof(ShouldNotMatch))]
    public void Ignores_missing_passwords_and_placeholders(string text) => Assert.Empty(Find(text));

    [Fact]
    public void Quoted_password_may_contain_a_semicolon()
    {
        string text = $"Server=fake;Password='{PwWithSemicolon}';Database=db";
        SecretMatch match = Assert.Single(Find(text));
        Assert.Equal(PwWithSemicolon, text.Substring(match.Offset, match.Length));
    }

    [Theory]
    [InlineData("xxxx")]
    [InlineData("****")]
    [InlineData("{a}")]
    public void Password_that_only_starts_like_a_placeholder_is_found(string start) =>
        Assert.Single(Find($"Server=fake;Password={start}1;")); // secretscan:ignore SQL-PASSWORD

    [Fact]
    public void Shows_none_of_the_password_and_the_right_line()
    {
        string text = $"one\r\ntwo\r\nServer=fake;Password={Pw}\r\n";
        Finding finding = Assert.Single(new Scanner([new SqlPasswordRule()]).ScanText("a.txt", text));
        Assert.Equal("****", finding.MaskedValue);
        Assert.Equal(3, finding.Line);
    }
}
