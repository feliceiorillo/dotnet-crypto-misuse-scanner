using dotnet_crypto_misuse_scanner.Rules;

namespace dotnet_crypto_misuse_scanner.Core;

public class RuleEngine
{
    private readonly List<IRule> _rules;

    public RuleEngine()
    {
        _rules = new List<IRule>
        {
            new WeakHashAlgorithmRule(),
            new PasswordHashingMisuseRule(),
            new WeakKdfRule(),
            new InsecureRandomnessRule(),
            new AesMisconfigurationRule(),
            new HardcodedSecretRule(),
            new MissingAuthenticatedEncryptionRule()
        };
    }

    public List<Finding> ExecuteRules(string filePath, string content)
    {
        var findings = new List<Finding>();

        foreach (var rule in _rules)
        {
            var ruleFindings = rule.Analyze(filePath, content);
            findings.AddRange(ruleFindings);
        }

        return findings;
    }

    public int CalculateSecurityScore(List<Finding> findings)
    {
        int score = 100;

        foreach (var finding in findings)
        {
            score -= finding.Severity switch
            {
                Severity.CRITICAL => 25,
                Severity.HIGH => 10,
                Severity.MEDIUM => 5,
                _ => 0
            };
        }

        return Math.Max(0, score);
    }
}
