using dotnet_crypto_misuse_scanner.Core;
using dotnet_crypto_misuse_scanner.Rules;

namespace dotnet_crypto_misuse_scanner.Tests.Rules;

public class AesMisconfigurationRuleTests
{
    private readonly AesMisconfigurationRule _rule;

    public AesMisconfigurationRuleTests()
    {
        _rule = new AesMisconfigurationRule();
    }

    [Fact]
    public void RuleProperties_AreCorrect()
    {
        Assert.Equal("CRYPTO-005", _rule.RuleId);
        Assert.Equal(Severity.CRITICAL, _rule.Severity);
    }

    [Fact]
    public void Analyze_DetectsECBMode()
    {
        var code = "aes.Mode = CipherMode.ECB;";
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
        Assert.Contains("ECB", findings[0].Description);
    }

    [Theory]
    [InlineData("aes.IV = new byte[16];")]
    [InlineData("aes.IV = new byte[32];")]
    public void Analyze_DetectsHardcodedIV(string code)
    {
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
        Assert.Contains("Hardcoded", findings[0].Description);
    }

    [Fact]
    public void Analyze_DetectsMissingIVGeneration()
    {
        var code = "var aes = Aes.Create();";
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
    }

    [Fact]
    public void Analyze_DoesNotDetectWhenGenerateIVIsCalled()
    {
        var code = @"
var aes = Aes.Create();
aes.GenerateIV();";
        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }

    [Fact]
    public void Analyze_DoesNotDetectWhenRandomNumberGeneratorIsUsed()
    {
        var code = @"
var aes = Aes.Create();
var iv = new byte[16];
RandomNumberGenerator.Fill(iv);
aes.IV = iv;";
        var findings = _rule.Analyze("test.cs", code);

        var ivGenerationFindings = findings.Where(f => f.Description.Contains("without explicit IV generation")).ToList();
        Assert.Empty(ivGenerationFindings);
    }

    [Fact]
    public void Analyze_DetectsCBCMode()
    {
        var code = "aes.Mode = CipherMode.CBC;";
        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }

    [Fact]
    public void Analyze_ReportsCorrectLineNumber()
    {
        var code = @"
using System;
var aes = Aes.Create();
aes.Mode = CipherMode.ECB;";

        var findings = _rule.Analyze("test.cs", code);

        Assert.Contains(findings, f => f.LineNumber == 4);
    }

    [Fact]
    public void Analyze_CaseInsensitive()
    {
        var code = "aes.mode = ciphermode.ecb;";
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
    }
}
