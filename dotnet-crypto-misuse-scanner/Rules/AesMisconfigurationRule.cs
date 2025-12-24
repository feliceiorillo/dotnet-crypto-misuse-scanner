using System.Text.RegularExpressions;
using dotnet_crypto_misuse_scanner.Core;

namespace dotnet_crypto_misuse_scanner.Rules;

public class AesMisconfigurationRule : IRule
{
    public string RuleId => "CRYPTO-005";
    public string Title => "AES Misconfiguration";
    public string Description => "AES configured with insecure modes (ECB), hardcoded IVs, or missing IV generation.";
    public string Remediation => "Use CBC or GCM mode with randomly generated IVs. Never hardcode IVs. Use RandomNumberGenerator to generate unique IVs for each encryption operation.";
    public Severity Severity => Core.Severity.CRITICAL;

    public List<Finding> Analyze(string filePath, string content)
    {
        var findings = new List<Finding>();
        var lines = content.Split('\n');

        var ecbPattern = new Regex(@"\.Mode\s*=\s*CipherMode\.ECB", RegexOptions.IgnoreCase);
        var hardcodedIvPattern = new Regex(@"\.IV\s*=\s*new\s+byte\[\d+\]", RegexOptions.IgnoreCase);
        var aesCreatePattern = new Regex(@"Aes\.Create\(\)", RegexOptions.IgnoreCase);

        for (int i = 0; i < lines.Length; i++)
        {
            if (ecbPattern.IsMatch(lines[i]))
            {
                findings.Add(new Finding
                {
                    RuleId = RuleId,
                    Title = Title,
                    Description = "ECB mode is insecure as it doesn't provide semantic security. Identical plaintext blocks produce identical ciphertext blocks.",
                    Remediation = Remediation,
                    Severity = Severity,
                    FilePath = filePath,
                    LineNumber = i + 1,
                    CodeSnippet = lines[i].Trim()
                });
            }

            if (hardcodedIvPattern.IsMatch(lines[i]))
            {
                findings.Add(new Finding
                {
                    RuleId = RuleId,
                    Title = Title,
                    Description = "Hardcoded or zero-initialized IV detected. IVs must be unique and unpredictable for each encryption.",
                    Remediation = Remediation,
                    Severity = Severity,
                    FilePath = filePath,
                    LineNumber = i + 1,
                    CodeSnippet = lines[i].Trim()
                });
            }

            if (aesCreatePattern.IsMatch(lines[i]))
            {
                bool hasIvGeneration = false;
                for (int j = i; j < Math.Min(i + 10, lines.Length); j++)
                {
                    if (lines[j].Contains("GenerateIV", StringComparison.OrdinalIgnoreCase) ||
                        lines[j].Contains("RandomNumberGenerator", StringComparison.OrdinalIgnoreCase))
                    {
                        hasIvGeneration = true;
                        break;
                    }
                }

                if (!hasIvGeneration)
                {
                    findings.Add(new Finding
                    {
                        RuleId = RuleId,
                        Title = Title,
                        Description = "AES instance created without explicit IV generation. Ensure IV is generated using GenerateIV() or RandomNumberGenerator.",
                        Remediation = Remediation,
                        Severity = Core.Severity.HIGH,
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
