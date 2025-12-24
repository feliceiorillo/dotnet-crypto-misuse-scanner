using dotnet_crypto_misuse_scanner.Core;
using dotnet_crypto_misuse_scanner.Reporting;

namespace dotnet_crypto_misuse_scanner.Tests.Reporting;

public class MarkdownReporterTests
{
    private readonly MarkdownReporter _reporter;

    public MarkdownReporterTests()
    {
        _reporter = new MarkdownReporter();
    }

    [Fact]
    public void Generate_EmptyFindings_ReturnsSuccessMessage()
    {
        var findings = new List<Finding>();
        var report = _reporter.Generate(findings);

        Assert.Contains("No cryptographic misuses detected", report);
        Assert.Contains("100/100", report);
    }

    [Fact]
    public void Generate_IncludesMarkdownHeader()
    {
        var findings = new List<Finding>();
        var report = _reporter.Generate(findings);

        Assert.Contains("# Cryptographic Misuse Scanner", report);
    }

    [Fact]
    public void Generate_WithFindings_IncludesSummaryTable()
    {
        var findings = new List<Finding>
        {
            CreateFinding(Severity.CRITICAL),
            CreateFinding(Severity.HIGH)
        };
        var report = _reporter.Generate(findings);

        Assert.Contains("| Severity | Count |", report);
        Assert.Contains("| CRITICAL | 1 |", report);
        Assert.Contains("| HIGH | 1 |", report);
    }

    [Fact]
    public void Generate_WithFindings_IncludesSecurityScore()
    {
        var findings = new List<Finding>
        {
            CreateFinding(Severity.CRITICAL)
        };
        var report = _reporter.Generate(findings);

        Assert.Contains("**Security Score:** 75/100", report);
    }

    [Fact]
    public void Generate_WithFindings_IncludesScanDate()
    {
        var findings = new List<Finding>();
        var report = _reporter.Generate(findings);

        Assert.Contains("**Scan Date:**", report);
    }

    [Fact]
    public void Generate_WithFindings_FormatsAsMarkdown()
    {
        var finding = CreateFinding(Severity.HIGH);
        var findings = new List<Finding> { finding };
        var report = _reporter.Generate(findings);

        Assert.Contains("###", report);
        Assert.Contains("**Rule ID:**", report);
        Assert.Contains("**Severity:**", report);
        Assert.Contains("**Location:**", report);
        Assert.Contains("```csharp", report);
    }

    [Fact]
    public void Generate_WithFindings_IncludesCodeBlock()
    {
        var finding = CreateFinding(Severity.HIGH);
        var findings = new List<Finding> { finding };
        var report = _reporter.Generate(findings);

        Assert.Contains("```csharp", report);
        Assert.Contains(finding.CodeSnippet, report);
        Assert.Contains("```", report);
    }

    [Fact]
    public void Generate_WithFindings_IncludesEmojis()
    {
        var findings = new List<Finding>
        {
            CreateFinding(Severity.CRITICAL),
            CreateFinding(Severity.HIGH),
            CreateFinding(Severity.MEDIUM)
        };
        var report = _reporter.Generate(findings);

        Assert.Contains("??", report);
        Assert.Contains("??", report);
        Assert.Contains("??", report);
    }

    [Fact]
    public void Generate_OrdersBySeverity()
    {
        var findings = new List<Finding>
        {
            CreateFinding(Severity.MEDIUM, "Medium Finding"),
            CreateFinding(Severity.CRITICAL, "Critical Finding"),
            CreateFinding(Severity.HIGH, "High Finding")
        };
        var report = _reporter.Generate(findings);

        var criticalIndex = report.IndexOf("Critical Finding");
        var highIndex = report.IndexOf("High Finding");
        var mediumIndex = report.IndexOf("Medium Finding");

        Assert.True(criticalIndex < highIndex);
        Assert.True(highIndex < mediumIndex);
    }

    private Finding CreateFinding(Severity severity, string title = "Test Finding")
    {
        return new Finding
        {
            RuleId = "TEST-001",
            Title = title,
            Description = "Test description",
            Remediation = "Test remediation",
            Severity = severity,
            FilePath = "test.cs",
            LineNumber = 10,
            CodeSnippet = "var test = value;"
        };
    }
}
