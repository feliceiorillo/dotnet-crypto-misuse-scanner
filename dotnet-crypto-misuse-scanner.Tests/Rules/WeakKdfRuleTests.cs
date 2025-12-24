using dotnet_crypto_misuse_scanner.Core;
using dotnet_crypto_misuse_scanner.Rules;

namespace dotnet_crypto_misuse_scanner.Tests.Rules;

public class WeakKdfRuleTests
{
    private readonly WeakKdfRule _rule;

    public WeakKdfRuleTests()
    {
        _rule = new WeakKdfRule();
    }

    [Fact]
    public void RuleProperties_AreCorrect()
    {
        Assert.Equal("CRYPTO-003", _rule.RuleId);
        Assert.Equal(Severity.HIGH, _rule.Severity);
    }

    [Theory]
    [InlineData("var kdf = new Rfc2898DeriveBytes(password, salt, 1000);", 1000)]
    [InlineData("var kdf = new Rfc2898DeriveBytes(pwd, salt, 10000);", 10000)]
    [InlineData("var kdf = new Rfc2898DeriveBytes(pwd, salt, 50000);", 50000)]
    [InlineData("var kdf = new Rfc2898DeriveBytes(pwd, salt, 99999);", 99999)]
    public void Analyze_DetectsLowIterationCount(string code, int iterations)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
        Assert.Contains(iterations.ToString(), findings[0].Description);
    }

    [Theory]
    [InlineData("var kdf = new Rfc2898DeriveBytes(password, salt, 100000);")]
    [InlineData("var kdf = new Rfc2898DeriveBytes(password, salt, 200000);")]
    [InlineData("var kdf = new Rfc2898DeriveBytes(password, salt, 600000);")]
    public void Analyze_DoesNotDetectSufficientIterations(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }

    [Theory]
    [InlineData("var salt = new byte[8]; var kdf = new Rfc2898DeriveBytes(password, salt, 100000);", 8)]
    [InlineData("var salt = new byte[12]; var kdf = new Rfc2898DeriveBytes(password, salt, 100000);", 12)]
    [InlineData("var salt = new byte[15]; var kdf = new Rfc2898DeriveBytes(password, salt, 100000);", 15)]
    public void Analyze_DetectsSmallSaltSize(string code, int saltSize)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
        Assert.Contains(saltSize.ToString(), findings[0].Description);
    }

    [Theory]
    [InlineData("var salt = new byte[16]; var kdf = new Rfc2898DeriveBytes(password, salt, 100000);")]
    [InlineData("var salt = new byte[32]; var kdf = new Rfc2898DeriveBytes(password, salt, 100000);")]
    [InlineData("var salt = new byte[64]; var kdf = new Rfc2898DeriveBytes(password, salt, 100000);")]
    public void Analyze_DoesNotDetectSufficientSaltSize(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }

    [Fact]
    public void Analyze_DetectsBothIssues()
    {
        var code = "var salt = new byte[8]; var kdf = new Rfc2898DeriveBytes(password, salt, 1000);";
        var findings = _rule.Analyze("test.cs", code);

        Assert.Equal(2, findings.Count);
    }

    [Fact]
    public void Analyze_ReportsCorrectLineNumbers()
    {
        var code = @"
using System;
var salt = new byte[8];
var kdf = new Rfc2898DeriveBytes(password, salt, 1000);";

        var findings = _rule.Analyze("test.cs", code);

        Assert.All(findings, f => Assert.True(f.LineNumber >= 3 && f.LineNumber <= 4));
    }
}
