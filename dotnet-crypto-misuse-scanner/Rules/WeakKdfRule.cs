using System.Text.RegularExpressions;
using dotnet_crypto_misuse_scanner.Core;

namespace dotnet_crypto_misuse_scanner.Rules;

public class WeakKdfRule : IRule
{
    public string RuleId => "CRYPTO-003";
    public string Title => "Weak Key Derivation Function";
    public string Description => "Using Rfc2898DeriveBytes with insufficient iterations (<100,000) or salt size (<16 bytes).";
    public string Remediation => "Use at least 100,000 iterations and a salt of at least 16 bytes (128 bits) with Rfc2898DeriveBytes.";
    public Severity Severity => Core.Severity.HIGH;

    public List<Finding> Analyze(string filePath, string content)
    {
        var findings = new List<Finding>();
        var lines = content.Split('\n');

        var lowIterationPattern = new Regex(@"Rfc2898DeriveBytes.*?,\s*(\d+)\)", RegexOptions.IgnoreCase);
        var smallSaltPattern = new Regex(@"new\s+byte\[(\d+)\]", RegexOptions.IgnoreCase);

        for (int i = 0; i < lines.Length; i++)
        {
            var iterMatch = lowIterationPattern.Match(lines[i]);
            if (iterMatch.Success && int.TryParse(iterMatch.Groups[1].Value, out int iterations))
            {
                if (iterations < 100000)
                {
                    findings.Add(new Finding
                    {
                        RuleId = RuleId,
                        Title = Title,
                        Description = $"Rfc2898DeriveBytes using only {iterations} iterations (minimum recommended: 100,000).",
                        Remediation = Remediation,
                        Severity = Severity,
                        FilePath = filePath,
                        LineNumber = i + 1,
                        CodeSnippet = lines[i].Trim()
                    });
                }
            }

            if (lines[i].Contains("Rfc2898DeriveBytes", StringComparison.OrdinalIgnoreCase))
            {
                var saltMatch = smallSaltPattern.Match(lines[i]);
                if (saltMatch.Success && int.TryParse(saltMatch.Groups[1].Value, out int saltSize))
                {
                    if (saltSize < 16)
                    {
                        findings.Add(new Finding
                        {
                            RuleId = RuleId,
                            Title = Title,
                            Description = $"Salt size of {saltSize} bytes is too small (minimum recommended: 16 bytes).",
                            Remediation = Remediation,
                            Severity = Severity,
                            FilePath = filePath,
                            LineNumber = i + 1,
                            CodeSnippet = lines[i].Trim()
                        });
                    }
                }
            }
        }

        return findings;
    }
}
