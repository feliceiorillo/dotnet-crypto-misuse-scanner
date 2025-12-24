using dotnet_crypto_misuse_scanner.Core;
using dotnet_crypto_misuse_scanner.Rules;

namespace dotnet_crypto_misuse_scanner.Tests.Rules;

public class WeakHashAlgorithmRuleTests
{
    private readonly WeakHashAlgorithmRule _rule;

    public WeakHashAlgorithmRuleTests()
    {
        _rule = new WeakHashAlgorithmRule();
    }

    [Fact]
    public void RuleProperties_AreCorrect()
    {
        Assert.Equal("CRYPTO-001", _rule.RuleId);
        Assert.Equal(Severity.CRITICAL, _rule.Severity);
        Assert.NotEmpty(_rule.Title);
        Assert.NotEmpty(_rule.Description);
        Assert.NotEmpty(_rule.Remediation);
    }

    [Theory]
    [InlineData("var hash = MD5.Create();")]
    [InlineData("var hash = new MD5CryptoServiceProvider();")]
    [InlineData("using var hasher = MD5.Create();")]
    public void Analyze_DetectsMD5Usage(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
        Assert.Equal("CRYPTO-001", findings[0].RuleId);
    }

    [Theory]
    [InlineData("var hash = SHA1.Create();")]
    [InlineData("var hash = new SHA1Managed();")]
    [InlineData("var hash = new SHA1CryptoServiceProvider();")]
    public void Analyze_DetectsSHA1Usage(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
    }

    [Theory]
    [InlineData("var hmac = new HMACSHA1();")]
    [InlineData("HMACSHA1 hmac = new HMACSHA1();")]
    public void Analyze_DetectsHMACSHA1Usage(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
    }

    [Theory]
    [InlineData("var des = TripleDES.Create();")]
    [InlineData("var des = new TripleDESCryptoServiceProvider();")]
    public void Analyze_DetectsTripleDESUsage(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
    }

    [Theory]
    [InlineData("var rc2 = RC2.Create();")]
    [InlineData("var rc2 = new RC2CryptoServiceProvider();")]
    public void Analyze_DetectsRC2Usage(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
    }

    [Theory]
    [InlineData("var hash = SHA256.Create();")]
    [InlineData("var hash = SHA384.Create();")]
    [InlineData("var hash = SHA512.Create();")]
    [InlineData("var hmac = new HMACSHA256();")]
    [InlineData("var hmac = new HMACSHA512();")]
    public void Analyze_DoesNotDetectStrongAlgorithms(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }

    [Fact]
    public void Analyze_ReportsCorrectLineNumber()
    {
        var code = @"
using System;
var hash = MD5.Create();
var safe = SHA256.Create();";

        var findings = _rule.Analyze("test.cs", code);

        Assert.Single(findings);
        Assert.Equal(3, findings[0].LineNumber);
    }

    [Fact]
    public void Analyze_CaseInsensitive()
    {
        var code = "var hash = md5.create();";
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
    }
}
