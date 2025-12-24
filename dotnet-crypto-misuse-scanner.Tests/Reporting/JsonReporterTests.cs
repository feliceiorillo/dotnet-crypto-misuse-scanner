using System.Text.Json;
using dotnet_crypto_misuse_scanner.Core;
using dotnet_crypto_misuse_scanner.Reporting;

namespace dotnet_crypto_misuse_scanner.Tests.Reporting;

public class JsonReporterTests
{
    private readonly JsonReporter _reporter;

    public JsonReporterTests()
    {
        _reporter = new JsonReporter();
    }

    [Fact]
    public void Generate_ProducesValidJson()
    {
        var findings = new List<Finding>
        {
            CreateFinding(Severity.CRITICAL)
        };
        var report = _reporter.Generate(findings);

        var exception = Record.Exception(() => JsonDocument.Parse(report));
        Assert.Null(exception);
    }

    [Fact]
    public void Generate_EmptyFindings_IncludesSecurityScore100()
    {
        var findings = new List<Finding>();
        var report = _reporter.Generate(findings);

        using var doc = JsonDocument.Parse(report);
        var root = doc.RootElement;

        Assert.Equal(100, root.GetProperty("securityScore").GetInt32());
    }

    [Fact]
    public void Generate_WithFindings_IncludesCorrectSecurityScore()
    {
        var findings = new List<Finding>
        {
            CreateFinding(Severity.CRITICAL)
        };
        var report = _reporter.Generate(findings);

        using var doc = JsonDocument.Parse(report);
        var root = doc.RootElement;

        Assert.Equal(75, root.GetProperty("securityScore").GetInt32());
    }

    [Fact]
    public void Generate_IncludesTotalFindings()
    {
        var findings = new List<Finding>
        {
            CreateFinding(Severity.CRITICAL),
            CreateFinding(Severity.HIGH)
        };
        var report = _reporter.Generate(findings);

        using var doc = JsonDocument.Parse(report);
        var root = doc.RootElement;

        Assert.Equal(2, root.GetProperty("totalFindings").GetInt32());
    }

    [Fact]
    public void Generate_IncludesScanDate()
    {
        var findings = new List<Finding>();
        var report = _reporter.Generate(findings);

        using var doc = JsonDocument.Parse(report);
        var root = doc.RootElement;

        Assert.True(root.TryGetProperty("scanDate", out var scanDate));
        Assert.False(string.IsNullOrEmpty(scanDate.GetString()));
    }

    [Fact]
    public void Generate_IncludesSummary()
    {
        var findings = new List<Finding>
        {
            CreateFinding(Severity.CRITICAL),
            CreateFinding(Severity.CRITICAL),
            CreateFinding(Severity.HIGH)
        };
        var report = _reporter.Generate(findings);

        using var doc = JsonDocument.Parse(report);
        var root = doc.RootElement;
        var summary = root.GetProperty("summary");

        Assert.Equal(2, summary.GetArrayLength());
    }

    [Fact]
    public void Generate_IncludesFindingsArray()
    {
        var findings = new List<Finding>
        {
            CreateFinding(Severity.CRITICAL),
            CreateFinding(Severity.HIGH)
        };
        var report = _reporter.Generate(findings);

        using var doc = JsonDocument.Parse(report);
        var root = doc.RootElement;
        var findingsArray = root.GetProperty("findings");

        Assert.Equal(2, findingsArray.GetArrayLength());
    }

    [Fact]
    public void Generate_FindingIncludesAllProperties()
    {
        var finding = CreateFinding(Severity.HIGH);
        var findings = new List<Finding> { finding };
        var report = _reporter.Generate(findings);

        using var doc = JsonDocument.Parse(report);
        var root = doc.RootElement;
        var findingJson = root.GetProperty("findings")[0];

        Assert.Equal(finding.RuleId, findingJson.GetProperty("ruleId").GetString());
        Assert.Equal(finding.Title, findingJson.GetProperty("title").GetString());
        Assert.Equal(finding.Severity.ToString(), findingJson.GetProperty("severity").GetString());
        Assert.Equal(finding.Description, findingJson.GetProperty("description").GetString());
        Assert.Equal(finding.Remediation, findingJson.GetProperty("remediation").GetString());
        Assert.Equal(finding.FilePath, findingJson.GetProperty("location").GetProperty("filePath").GetString());
        Assert.Equal(finding.LineNumber, findingJson.GetProperty("location").GetProperty("lineNumber").GetInt32());
        Assert.Equal(finding.CodeSnippet, findingJson.GetProperty("codeSnippet").GetString());
    }

    [Fact]
    public void Generate_IsIndented()
    {
        var findings = new List<Finding>
        {
            CreateFinding(Severity.CRITICAL)
        };
        var report = _reporter.Generate(findings);

        Assert.Contains("\n", report);
        Assert.Contains("  ", report);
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

        using var doc = JsonDocument.Parse(report);
        var root = doc.RootElement;
        var findingsArray = root.GetProperty("findings");

        Assert.Equal("Critical Finding", findingsArray[0].GetProperty("title").GetString());
        Assert.Equal("High Finding", findingsArray[1].GetProperty("title").GetString());
        Assert.Equal("Medium Finding", findingsArray[2].GetProperty("title").GetString());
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
