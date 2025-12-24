using System.Text.RegularExpressions;
using dotnet_crypto_misuse_scanner.Core;

namespace dotnet_crypto_misuse_scanner.Rules;

public abstract class BaseRule : IRule
{
    public abstract string RuleId { get; }
    public abstract string Title { get; }
    public abstract string Description { get; }
    public abstract string Remediation { get; }
    public abstract Severity Severity { get; }

    protected abstract List<Regex> Patterns { get; }

    public virtual List<Finding> Analyze(string filePath, string content)
    {
        var findings = new List<Finding>();
        var lines = content.Split('\n');

        for (int i = 0; i < lines.Length; i++)
        {
            foreach (var pattern in Patterns)
            {
                if (pattern.IsMatch(lines[i]))
                {
                    findings.Add(new Finding
                    {
                        RuleId = RuleId,
                        Title = Title,
                        Description = Description,
                        Remediation = Remediation,
                        Severity = Severity,
                        FilePath = filePath,
                        LineNumber = i + 1,
                        CodeSnippet = lines[i].Trim()
                    });
                }
            }
        }

        return findings;
    }
}
