using dotnet_crypto_misuse_scanner.Core;
using dotnet_crypto_misuse_scanner.Rules;

namespace dotnet_crypto_misuse_scanner.Tests.Rules;

public class MissingAuthenticatedEncryptionRuleTests
{
    private readonly MissingAuthenticatedEncryptionRule _rule;

    public MissingAuthenticatedEncryptionRuleTests()
    {
        _rule = new MissingAuthenticatedEncryptionRule();
    }

    [Fact]
    public void RuleProperties_AreCorrect()
    {
        Assert.Equal("CRYPTO-007", _rule.RuleId);
        Assert.Equal(Severity.MEDIUM, _rule.Severity);
    }

    [Fact]
    public void Analyze_DetectsEncryptionWithoutHMAC()
    {
        var code = "var encryptor = aes.CreateEncryptor();";
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
        Assert.Equal("CRYPTO-007", findings[0].RuleId);
    }

    [Fact]
    public void Analyze_DoesNotDetectWhenHMACIsPresent()
    {
        var code = @"
var encryptor = aes.CreateEncryptor();
var hmac = new HMACSHA256();
var mac = hmac.ComputeHash(ciphertext);";

        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }

    [Fact]
    public void Analyze_DoesNotDetectWhenGCMIsPresent()
    {
        var code = @"
var encryptor = aes.CreateEncryptor();
// Using GCM mode for authenticated encryption";

        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }

    [Fact]
    public void Analyze_ChecksContextAroundEncryption()
    {
        var code = @"
var aes = Aes.Create();
var encryptor = aes.CreateEncryptor();
var ciphertext = EncryptData(data);";

        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
    }

    [Fact]
    public void Analyze_DoesNotDetectHMACBeforeEncryption()
    {
        var code = @"
var hmac = new HMACSHA256();
var tag = hmac.ComputeHash(plaintext);
var encryptor = aes.CreateEncryptor();";

        var findings = _rule.Analyze("test.cs", code);

        Assert.Empty(findings);
    }

    [Fact]
    public void Analyze_ReportsCorrectLineNumber()
    {
        var code = @"
using System;
var aes = Aes.Create();
var encryptor = aes.CreateEncryptor();";

        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
        Assert.Equal(4, findings[0].LineNumber);
    }

    [Fact]
    public void Analyze_CaseInsensitive()
    {
        var code = "var encryptor = aes.createencryptor();";
        var findings = _rule.Analyze("test.cs", code);

        Assert.NotEmpty(findings);
    }
}
