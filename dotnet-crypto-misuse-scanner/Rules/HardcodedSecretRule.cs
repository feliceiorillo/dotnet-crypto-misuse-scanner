using System.Text.RegularExpressions;
using dotnet_crypto_misuse_scanner.Core;

namespace dotnet_crypto_misuse_scanner.Rules;

public class HardcodedSecretRule : BaseRule
{
    public override string RuleId => "CRYPTO-006";
    public override string Title => "Hardcoded Secret";
    public override string Description => "String literals found near cryptographic keywords (key, secret, password, token), indicating possible hardcoded secrets.";
    public override string Remediation => "Store secrets in secure configuration (Azure Key Vault, environment variables, user secrets). Never commit secrets to source code.";
    public override Severity Severity => Core.Severity.CRITICAL;

    protected override List<Regex> Patterns => new()
    {
        new Regex(@"\b(key|secret|password|token|apikey|api_key)\s*=\s*[""'](?!.*\{.*\})[\w\d+/=]{8,}[""']", RegexOptions.IgnoreCase),
        new Regex(@"[""'](?!.*\{.*\})[\w\d+/=]{32,}[""']\s*;\s*//.*\b(key|secret|password|token)\b", RegexOptions.IgnoreCase)
    };
}
