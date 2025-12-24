using dotnet_crypto_misuse_scanner.Core;
using dotnet_crypto_misuse_scanner.Rules;

namespace dotnet_crypto_misuse_scanner.Tests.Rules;

public class PasswordHashingMisuseRuleTests
{
    private readonly PasswordHashingMisuseRule _rule;

    public PasswordHashingMisuseRuleTests()
    {
        _rule = new PasswordHashingMisuseRule();
    }

    [Fact]
    public void RuleProperties_AreCorrect()
    {
        Assert.Equal("CRYPTO-002", _rule.RuleId);
        Assert.Equal(Severity.CRITICAL, _rule.Severity);
    }

    [Theory]
    [InlineData("var hash = SHA256.HashData(Encoding.UTF8.GetBytes(password));")]
    [InlineData("string passwordHash = SHA1.Create().ComputeHash(pass);")]
    public void Analyze_DetectsPasswordHashingWithWeakAlgorithms(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
        Assert.Equal("CRYPTO-002", findings[0].RuleId);
    }

    [Theory]
    [InlineData("var passwordHash = SHA256.HashData(pwd);")]
    [InlineData("MD5 hasher; string password = input;")]
    [InlineData("// Don't use SHA1 for password hashing")]
    public void Analyze_DetectsPasswordKeywordsNearHashAlgorithms(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
    }

    [Theory]
    [InlineData("var hash = SHA256.Create();")]
    [InlineData("var data = Encoding.UTF8.GetBytes(input);")]
    [InlineData("var hash = Rfc2898DeriveBytes(password, salt, 100000);")]
    public void Analyze_DoesNotDetectNonPasswordHashing(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }

    [Fact]
    public void Analyze_DetectsBothOrderings()
    {
        var code1 = "var hash = SHA256.HashData(password);";
        var code2 = "var password = input; var hash = SHA256.Create();";

        var findings1 = _rule.Analyze("test.cs", code1);
        var findings2 = _rule.Analyze("test.cs", code2);

        Assert.NotEmpty(findings1);
        Assert.NotEmpty(findings2);
    }

    [Fact]
    public void Analyze_CaseInsensitive()
    {
        var code = "var hash = sha256.hashdata(PASSWORD);";
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
    }
}
