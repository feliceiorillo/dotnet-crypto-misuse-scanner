using System.Text.RegularExpressions;
using dotnet_crypto_misuse_scanner.Core;

namespace dotnet_crypto_misuse_scanner.Rules;

public class InsecureRandomnessRule : BaseRule
{
    public override string RuleId => "CRYPTO-004";
    public override string Title => "Insecure Randomness for Cryptographic Use";
    public override string Description => "Using System.Random for cryptographic purposes (keys, tokens, secrets) instead of cryptographically secure random number generators.";
    public override string Remediation => "Use RandomNumberGenerator.Create() or RandomNumberGenerator.Fill() for cryptographic random data generation.";
    public override Severity Severity => Core.Severity.CRITICAL;

    protected override List<Regex> Patterns => new()
    {
        new Regex(@"new\s+Random\(\).*\b(key|token|secret|salt|iv|nonce)\b", RegexOptions.IgnoreCase),
        new Regex(@"\b(key|token|secret|salt|iv|nonce)\b.*new\s+Random\(\)", RegexOptions.IgnoreCase),
        new Regex(@"Random\(\)\.Next.*\b(key|token|secret)\b", RegexOptions.IgnoreCase)
    };
}
