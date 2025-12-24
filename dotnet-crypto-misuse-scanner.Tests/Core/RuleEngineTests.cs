using dotnet_crypto_misuse_scanner.Core;

namespace dotnet_crypto_misuse_scanner.Tests.Core;

public class RuleEngineTests
{
    private readonly RuleEngine _ruleEngine;

    public RuleEngineTests()
    {
        _ruleEngine = new RuleEngine();
    }

    [Fact]
    public void ExecuteRules_WithMD5Usage_ReturnsFindings()
    {
        var content = "var hash = MD5.Create();";
        var findings = _ruleEngine.ExecuteRules("test.cs", content);

        Assert.NotEmpty(findings);
        Assert.Contains(findings, f => f.RuleId == "CRYPTO-001");
    }

    [Fact]
    public void ExecuteRules_WithCleanCode_ReturnsNoFindings()
    {
        var content = "var hash = SHA256.Create();";
        var findings = _ruleEngine.ExecuteRules("test.cs", content);

        Assert.Empty(findings);
    }

    [Fact]
    public void ExecuteRules_WithMultipleViolations_ReturnsMultipleFindings()
    {
        var content = @"
            var hash = MD5.Create();
            var sha1 = SHA1.Create();
            var password = ""test"";
            var hash2 = SHA256.HashData(Encoding.UTF8.GetBytes(password));
        ";
        var findings = _ruleEngine.ExecuteRules("test.cs", content);

        Assert.True(findings.Count >= 3);
    }

    [Fact]
    public void CalculateSecurityScore_NoFindings_Returns100()
    {
        var findings = new List<Finding>();
        var score = _ruleEngine.CalculateSecurityScore(findings);

        Assert.Equal(100, score);
    }

    [Fact]
    public void CalculateSecurityScore_OneCritical_Returns75()
    {
        var findings = new List<Finding>
        {
            new Finding
            {
                RuleId = "TEST-001",
                Title = "Test",
                Description = "Test",
                Remediation = "Test",
                Severity = Severity.CRITICAL,
                FilePath = "test.cs",
                LineNumber = 1,
                CodeSnippet = "test"
            }
        };
        var score = _ruleEngine.CalculateSecurityScore(findings);

        Assert.Equal(75, score);
    }

    [Fact]
    public void CalculateSecurityScore_OneHigh_Returns90()
    {
        var findings = new List<Finding>
        {
            new Finding
            {
                RuleId = "TEST-001",
                Title = "Test",
                Description = "Test",
                Remediation = "Test",
                Severity = Severity.HIGH,
                FilePath = "test.cs",
                LineNumber = 1,
                CodeSnippet = "test"
            }
        };
        var score = _ruleEngine.CalculateSecurityScore(findings);

        Assert.Equal(90, score);
    }

    [Fact]
    public void CalculateSecurityScore_OneMedium_Returns95()
    {
        var findings = new List<Finding>
        {
            new Finding
            {
                RuleId = "TEST-001",
                Title = "Test",
                Description = "Test",
                Remediation = "Test",
                Severity = Severity.MEDIUM,
                FilePath = "test.cs",
                LineNumber = 1,
                CodeSnippet = "test"
            }
        };
        var score = _ruleEngine.CalculateSecurityScore(findings);

        Assert.Equal(95, score);
    }

    [Fact]
    public void CalculateSecurityScore_MixedSeverities_CalculatesCorrectly()
    {
        var findings = new List<Finding>
        {
            new Finding { RuleId = "1", Title = "Test", Description = "Test", Remediation = "Test", Severity = Severity.CRITICAL, FilePath = "test.cs", LineNumber = 1, CodeSnippet = "test" },
            new Finding { RuleId = "2", Title = "Test", Description = "Test", Remediation = "Test", Severity = Severity.HIGH, FilePath = "test.cs", LineNumber = 2, CodeSnippet = "test" },
            new Finding { RuleId = "3", Title = "Test", Description = "Test", Remediation = "Test", Severity = Severity.MEDIUM, FilePath = "test.cs", LineNumber = 3, CodeSnippet = "test" }
        };
        var score = _ruleEngine.CalculateSecurityScore(findings);

        Assert.Equal(60, score); // 100 - 25 - 10 - 5 = 60
    }

    [Fact]
    public void CalculateSecurityScore_NeverGoesNegative()
    {
        var findings = new List<Finding>();
        for (int i = 0; i < 10; i++)
        {
            findings.Add(new Finding
            {
                RuleId = $"TEST-{i}",
                Title = "Test",
                Description = "Test",
                Remediation = "Test",
                Severity = Severity.CRITICAL,
                FilePath = "test.cs",
                LineNumber = i,
                CodeSnippet = "test"
            });
        }
        var score = _ruleEngine.CalculateSecurityScore(findings);

        Assert.Equal(0, score);
        Assert.True(score >= 0);
    }
}
