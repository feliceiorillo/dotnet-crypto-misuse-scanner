using dotnet_crypto_misuse_scanner.Core;
using dotnet_crypto_misuse_scanner.Reporting;

namespace dotnet_crypto_misuse_scanner.Tests.Reporting;

public class ConsoleReporterTests
{
    private readonly ConsoleReporter _reporter;

    public ConsoleReporterTests()
    {
        _reporter = new ConsoleReporter();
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
    public void Generate_WithFindings_IncludesSecurityScore()
    {
        var findings = new List<Finding>
        {
            CreateFinding(Severity.CRITICAL)
        };
        var report = _reporter.Generate(findings);

        Assert.Contains("75/100", report);
    }

    [Fact]
    public void Generate_WithFindings_IncludesTotalCount()
    {
        var findings = new List<Finding>
        {
            CreateFinding(Severity.CRITICAL),
            CreateFinding(Severity.HIGH)
        };
        var report = _reporter.Generate(findings);

        Assert.Contains("Total Findings: 2", report);
    }

    [Fact]
    public void Generate_WithFindings_GroupsBySeverity()
    {
        var findings = new List<Finding>
        {
            CreateFinding(Severity.CRITICAL),
            CreateFinding(Severity.CRITICAL),
            CreateFinding(Severity.HIGH)
        };
        var report = _reporter.Generate(findings);

        Assert.Contains("[CRITICAL] 2 finding(s)", report);
        Assert.Contains("[HIGH] 1 finding(s)", report);
    }

    [Fact]
    public void Generate_WithFindings_IncludesAllDetails()
    {
        var finding = CreateFinding(Severity.HIGH);
        var findings = new List<Finding> { finding };
        var report = _reporter.Generate(findings);

        Assert.Contains(finding.RuleId, report);
        Assert.Contains(finding.Title, report);
        Assert.Contains(finding.FilePath, report);
        Assert.Contains(finding.LineNumber.ToString(), report);
        Assert.Contains(finding.Description, report);
        Assert.Contains(finding.Remediation, report);
        Assert.Contains(finding.CodeSnippet, report);
    }

    [Fact]
    public void Generate_IncludesHeader()
    {
        var findings = new List<Finding>();
        var report = _reporter.Generate(findings);

        Assert.Contains("Cryptographic Misuse Scanner", report);
    }

    [Fact]
    public void Generate_OrdersByseverity()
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
