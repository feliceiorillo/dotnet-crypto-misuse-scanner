using System.Text.RegularExpressions;
using dotnet_crypto_misuse_scanner.Core;

namespace dotnet_crypto_misuse_scanner.Rules;

public class PasswordHashingMisuseRule : BaseRule
{
    public override string RuleId => "CRYPTO-002";
    public override string Title => "Password Hashing Misuse";
    public override string Description => "Using weak hash algorithms (SHA-*, MD5) for password hashing instead of purpose-built password hashing functions.";
    public override string Remediation => "Use purpose-built password hashing functions like BCrypt, Argon2, or PBKDF2 (Rfc2898DeriveBytes) with high iteration counts.";
    public override Severity Severity => Core.Severity.CRITICAL;

    protected override List<Regex> Patterns => new()
    {
        new Regex(@"(SHA|MD5).*\b(password|pass|pwd)\b", RegexOptions.IgnoreCase),
        new Regex(@"\b(password|pass|pwd)\b.*\b(SHA|MD5)", RegexOptions.IgnoreCase)
    };
}
