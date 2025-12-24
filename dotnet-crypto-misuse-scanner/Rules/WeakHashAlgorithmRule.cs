using System.Text.RegularExpressions;
using dotnet_crypto_misuse_scanner.Core;

namespace dotnet_crypto_misuse_scanner.Rules;

public class WeakHashAlgorithmRule : BaseRule
{
    public override string RuleId => "CRYPTO-001";
    public override string Title => "Weak or Broken Hash Algorithm";
    public override string Description => "Use of cryptographically weak hash algorithms (MD5, SHA1, HMACSHA1, TripleDES, RC2) that are vulnerable to collision attacks.";
    public override string Remediation => "Use SHA-256, SHA-384, or SHA-512 from the SHA-2 family. For HMAC, use HMACSHA256 or stronger.";
    public override Severity Severity => Core.Severity.CRITICAL;

    protected override List<Regex> Patterns => new()
    {
        new Regex(@"\bMD5\.Create\(", RegexOptions.IgnoreCase),
        new Regex(@"\bMD5CryptoServiceProvider\b", RegexOptions.IgnoreCase),
        new Regex(@"\bSHA1\.Create\(", RegexOptions.IgnoreCase),
        new Regex(@"\bSHA1Managed\b", RegexOptions.IgnoreCase),
        new Regex(@"\bSHA1CryptoServiceProvider\b", RegexOptions.IgnoreCase),
        new Regex(@"\bHMACSHA1\b", RegexOptions.IgnoreCase),
        new Regex(@"\bTripleDES\b", RegexOptions.IgnoreCase),
        new Regex(@"\bTripleDESCryptoServiceProvider\b", RegexOptions.IgnoreCase),
        new Regex(@"\bRC2\b", RegexOptions.IgnoreCase),
        new Regex(@"\bRC2CryptoServiceProvider\b", RegexOptions.IgnoreCase)
    };
}
