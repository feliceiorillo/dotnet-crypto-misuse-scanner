using dotnet_crypto_misuse_scanner.Core;
using dotnet_crypto_misuse_scanner.Rules;

namespace dotnet_crypto_misuse_scanner.Tests.Rules;

public class HardcodedSecretRuleTests
{
    private readonly HardcodedSecretRule _rule;

    public HardcodedSecretRuleTests()
    {
        _rule = new HardcodedSecretRule();
    }

    [Fact]
    public void RuleProperties_AreCorrect()
    {
        Assert.Equal("CRYPTO-006", _rule.RuleId);
        Assert.Equal(Severity.CRITICAL, _rule.Severity);
    }

    [Theory]
    [InlineData("string apiKey = \"abcdef1234567890abcdef1234567890\";")]
    [InlineData("var secret = \"mysecretkey12345\";")]
    [InlineData("var token = \"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\";")]
    public void Analyze_DetectsHardcodedSecrets(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
        Assert.Equal("CRYPTO-006", findings[0].RuleId);
    }

    [Theory]
    [InlineData("string key = Configuration[\"ApiKey\"];")]
    [InlineData("var secret = Environment.GetEnvironmentVariable(\"SECRET\");")]
    [InlineData("var password = GetPassword();")]
    [InlineData("string token = \"\";")]
    public void Analyze_DoesNotDetectNonHardcodedSecrets(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }

    [Theory]
    [InlineData("string name = \"John\";")]
    [InlineData("var message = \"Hello World\";")]
    [InlineData("const string version = \"1.0.0\";")]
    public void Analyze_DoesNotDetectNonSecretStrings(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }

    [Fact]
    public void Analyze_DoesNotDetectInterpolatedStrings()
    {
        var code = "string apiKey = $\"{config.ApiKey}\";";
        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }

    [Fact]
    public void Analyze_CaseInsensitive()
    {
        var code = "string APIKEY = \"abcdef1234567890abcdef1234567890\";";
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
    }

    [Fact]
    public void Analyze_RequiresMinimumLength()
    {
        var code = "string key = \"short\";";
        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }
}
