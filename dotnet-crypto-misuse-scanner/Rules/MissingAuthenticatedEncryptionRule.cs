using System.Text.RegularExpressions;
using dotnet_crypto_misuse_scanner.Core;

namespace dotnet_crypto_misuse_scanner.Rules;

public class MissingAuthenticatedEncryptionRule : BaseRule
{
    public override string RuleId => "CRYPTO-007";
    public override string Title => "Missing Authenticated Encryption";
    public override string Description => "Using encryption without authentication (HMAC). This is vulnerable to tampering and chosen-ciphertext attacks.";
    public override string Remediation => "Use authenticated encryption modes like AES-GCM or combine encryption with HMAC (Encrypt-then-MAC). Consider using higher-level APIs that provide authenticated encryption.";
    public override Severity Severity => Core.Severity.MEDIUM;

    protected override List<Regex> Patterns => new()
    {
        new Regex(@"\.CreateEncryptor\(.*\)(?!.*HMAC)(?!.*GCM)", RegexOptions.IgnoreCase),
        new Regex(@"CipherMode\.CBC(?!.*HMAC)", RegexOptions.IgnoreCase)
    };

    public override List<Finding> Analyze(string filePath, string content)
    {
        var findings = new List<Finding>();
        var lines = content.Split('\n');

        var encryptorPattern = new Regex(@"\.CreateEncryptor\(", RegexOptions.IgnoreCase);

        for (int i = 0; i < lines.Length; i++)
        {
            if (encryptorPattern.IsMatch(lines[i]))
            {
                bool hasHmac = false;
                for (int j = Math.Max(0, i - 5); j < Math.Min(i + 15, lines.Length); j++)
                {
                    if (lines[j].Contains("HMAC", StringComparison.OrdinalIgnoreCase) ||
                        lines[j].Contains("GCM", StringComparison.OrdinalIgnoreCase))
                    {
                        hasHmac = true;
                        break;
                    }
                }

                if (!hasHmac)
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
