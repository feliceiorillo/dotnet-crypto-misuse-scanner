using System.Text;
using dotnet_crypto_misuse_scanner.Core;

namespace dotnet_crypto_misuse_scanner.Reporting;

public class MarkdownReporter : IReporter
{
    public string Generate(List<Finding> findings)
    {
        var sb = new StringBuilder();
        var ruleEngine = new RuleEngine();
        var score = ruleEngine.CalculateSecurityScore(findings);

        sb.AppendLine("# Cryptographic Misuse Scanner - Scan Results");
        sb.AppendLine();
        sb.AppendLine($"**Security Score:** {score}/100  ");
        sb.AppendLine($"**Total Findings:** {findings.Count}  ");
        sb.AppendLine($"**Scan Date:** {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine();

        sb.AppendLine("## Summary");
        sb.AppendLine();
        sb.AppendLine("| Severity | Count |");
        sb.AppendLine("|----------|-------|");

        var grouped = findings.GroupBy(f => f.Severity).OrderBy(g => g.Key);
        foreach (var group in grouped)
        {
            sb.AppendLine($"| {group.Key} | {group.Count()} |");
        }

        if (findings.Count == 0)
        {
            sb.AppendLine();
            sb.AppendLine("? **No cryptographic misuses detected!**");
            return sb.ToString();
        }

        sb.AppendLine();
        sb.AppendLine("## Detailed Findings");
        sb.AppendLine();

        foreach (var finding in findings.OrderBy(f => f.Severity).ThenBy(f => f.FilePath))
        {
            var emoji = finding.Severity switch
            {
                Severity.CRITICAL => "??",
                Severity.HIGH => "??",
                Severity.MEDIUM => "??",
                _ => "?"
            };

            sb.AppendLine($"### {emoji} {finding.Title}");
            sb.AppendLine();
            sb.AppendLine($"**Rule ID:** `{finding.RuleId}`  ");
            sb.AppendLine($"**Severity:** `{finding.Severity}`  ");
            sb.AppendLine($"**Location:** `{finding.FilePath}:{finding.LineNumber}`");
            sb.AppendLine();
            sb.AppendLine("**Code:**");
            sb.AppendLine("```csharp");
            sb.AppendLine(finding.CodeSnippet);
            sb.AppendLine("```");
            sb.AppendLine();
            sb.AppendLine($"**Description:** {finding.Description}");
            sb.AppendLine();
            sb.AppendLine($"**Remediation:** {finding.Remediation}");
            sb.AppendLine();
            sb.AppendLine("---");
            sb.AppendLine();
        }

        return sb.ToString();
    }
}
