using dotnet_crypto_misuse_scanner.Core;
using dotnet_crypto_misuse_scanner.Rules;

namespace dotnet_crypto_misuse_scanner.Tests.Rules;

public class InsecureRandomnessRuleTests
{
    private readonly InsecureRandomnessRule _rule;

    public InsecureRandomnessRuleTests()
    {
        _rule = new InsecureRandomnessRule();
    }

    [Fact]
    public void RuleProperties_AreCorrect()
    {
        Assert.Equal("CRYPTO-004", _rule.RuleId);
        Assert.Equal(Severity.CRITICAL, _rule.Severity);
    }

    [Theory]
    [InlineData("var random = new Random(); var key = random.Next();")]
    [InlineData("var token = new Random().Next().ToString();")]
    [InlineData("var secret = new Random().Next(1000);")]
    [InlineData("var salt = new Random().NextBytes(bytes);")]
    public void Analyze_DetectsRandomUsedForCryptographicPurposes(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
        Assert.Equal("CRYPTO-004", findings[0].RuleId);
    }

    [Theory]
    [InlineData("var random = new Random(); var iv = GenerateIV();")]
    [InlineData("var nonce = new Random().Next();")]
    [InlineData("byte[] key = new byte[32]; new Random().NextBytes(key);")]
    public void Analyze_DetectsVariousCryptoKeywords(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
    }

    [Theory]
    [InlineData("var random = new Random(); var index = random.Next();")]
    [InlineData("var number = new Random().Next(100);")]
    [InlineData("var randomValue = Random.Shared.Next();")]
    public void Analyze_DoesNotDetectNonCryptographicUsage(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }

    [Theory]
    [InlineData("var rng = RandomNumberGenerator.Create(); var key = new byte[32];")]
    [InlineData("RandomNumberGenerator.Fill(keyBytes);")]
    public void Analyze_DoesNotDetectSecureRandomUsage(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }

    [Fact]
    public void Analyze_CaseInsensitive()
    {
        var code = "var TOKEN = new random().Next();";
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
    }
}
