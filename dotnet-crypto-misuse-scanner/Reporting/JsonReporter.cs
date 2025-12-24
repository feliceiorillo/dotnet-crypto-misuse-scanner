using System.Text;
using System.Text.Json;
using dotnet_crypto_misuse_scanner.Core;

namespace dotnet_crypto_misuse_scanner.Reporting;

public class JsonReporter : IReporter
{
    public string Generate(List<Finding> findings)
    {
        var ruleEngine = new RuleEngine();
        var score = ruleEngine.CalculateSecurityScore(findings);

        var report = new
        {
            scanDate = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
            securityScore = score,
            totalFindings = findings.Count,
            summary = findings.GroupBy(f => f.Severity)
                .OrderBy(g => g.Key)
                .Select(g => new { severity = g.Key.ToString(), count = g.Count() }),
            findings = findings.OrderBy(f => f.Severity).ThenBy(f => f.FilePath)
                .Select(f => new
                {
                    ruleId = f.RuleId,
                    title = f.Title,
                    severity = f.Severity.ToString(),
                    description = f.Description,
                    remediation = f.Remediation,
                    location = new
                    {
                        filePath = f.FilePath,
                        lineNumber = f.LineNumber
                    },
                    codeSnippet = f.CodeSnippet
                })
        };

        return JsonSerializer.Serialize(report, new JsonSerializerOptions
        {
            WriteIndented = true
        });
    }
}
