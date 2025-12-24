# Cryptographic Misuse Scanner

A .NET 10 CLI tool that performs static analysis on C# source code to detect cryptographic misuses and security vulnerabilities.

## Features

- **Recursive Scanning**: Scans all `.cs` files while excluding `bin/`, `obj/`, and `.git/` directories
- **Regex-Based Rules**: Lightweight pattern matching (no Roslyn dependency)
- **Comprehensive Detection**:
  - ? Weak/broken algorithms (MD5, SHA1, HMACSHA1, TripleDES, RC2)
  - ? Password hashing misuse (SHA*/MD5 used with passwords)
  - ? Weak KDF usage (Rfc2898DeriveBytes with <100k iterations or salt <16 bytes)
  - ? Insecure randomness (Random() for cryptographic purposes)
  - ? AES misconfiguration (ECB mode, missing/hardcoded IVs)
  - ? Hardcoded secrets (string literals near sensitive keywords)
  - ? Missing authenticated encryption

## Architecture

```
CLI Layer (Program.cs)
    ?
Scanner Layer (CodeScanner.cs)
    ?
Rule Engine (IRule, RuleEngine.cs)
    ?
Reporters (IReporter, Console/Markdown/JSON)
```

### Components

- **Core Layer**: `Finding`, `IRule`, `RuleEngine`, `CodeScanner`
- **Rules**: Independent, stateless rule classes with severity levels
- **Reporting**: Console, Markdown, and JSON output formats

## Usage

### Basic Scanning

```bash
# Scan current directory
dotnet run

# Scan specific path
dotnet run -- --path ./src
```

### Output Formats

```bash
# Console output (default)
dotnet run -- --format console

# Generate Markdown report
dotnet run -- --format markdown --output report.md

# Generate JSON report
dotnet run -- --format json --output report.json
```

### CI/CD Integration

```bash
# Fail build on HIGH or CRITICAL findings
dotnet run -- --fail-on HIGH

# Fail only on CRITICAL findings
dotnet run -- --fail-on CRITICAL

# Fail on any findings (including MEDIUM)
dotnet run -- --fail-on MEDIUM
```

## Exit Codes

- `0`: No issues or severity below threshold
- `1`: Issues found matching or exceeding `--fail-on` severity
- `2`: Error during execution

## Security Score

Starts at 100 points and deducts based on severity:
- **CRITICAL**: -25 points
- **HIGH**: -10 points
- **MEDIUM**: -5 points

## Detection Rules

| Rule ID | Title | Severity | Description |
|---------|-------|----------|-------------|
| CRYPTO-001 | Weak Hash Algorithm | CRITICAL | Detects MD5, SHA1, HMACSHA1, TripleDES, RC2 |
| CRYPTO-002 | Password Hashing Misuse | CRITICAL | SHA*/MD5 used for password hashing |
| CRYPTO-003 | Weak KDF | HIGH | Rfc2898DeriveBytes with <100k iterations or small salt |
| CRYPTO-004 | Insecure Randomness | CRITICAL | Random() used for keys/tokens/secrets |
| CRYPTO-005 | AES Misconfiguration | CRITICAL | ECB mode, hardcoded/missing IVs |
| CRYPTO-006 | Hardcoded Secret | CRITICAL | String literals near crypto keywords |
| CRYPTO-007 | Missing Auth Encryption | MEDIUM | Encryption without HMAC/GCM |

## Building & Running

```bash
# Restore dependencies
dotnet restore

# Build
dotnet build

# Run
dotnet run

# Run with arguments
dotnet run -- --path ./src --format markdown --output report.md

# Run tests
dotnet test

# Run tests with detailed output
dotnet test --verbosity normal
```

## Testing

The project includes comprehensive unit tests covering:
- ? **138 unit tests** with 100% pass rate
- ? All 7 detection rules
- ? Scanner and rule engine logic
- ? All three output formats (Console, Markdown, JSON)

See [TESTING.md](TESTING.md) for detailed test documentation.

### Quick Test Commands
```bash
# Run all tests
dotnet test

# Run with coverage
dotnet test /p:CollectCoverage=true

# Run specific test class
dotnet test --filter "FullyQualifiedName~WeakHashAlgorithmRuleTests"
```

## Example Output

### Console
```
??????????????????????????????????????????????????????????????????
?       Cryptographic Misuse Scanner - Scan Results            ?
??????????????????????????????????????????????????????????????????

Security Score: 50/100
Total Findings: 2

[CRITICAL] 1 finding(s)
[HIGH] 1 finding(s)

???????????????????????????????????????????????????????????????

?? [CRITICAL] Weak or Broken Hash Algorithm
   Rule: CRYPTO-001
   Location: VulnerableCode.cs:10
   Code: var hash = MD5.Create();
   
   Description: Use of cryptographically weak hash algorithms...
   Remediation: Use SHA-256, SHA-384, or SHA-512...
```

### JSON
```json
{
  "scanDate": "2024-01-01 12:00:00",
  "securityScore": 75,
  "totalFindings": 1,
  "summary": [
    { "severity": "HIGH", "count": 1 }
  ],
  "findings": [...]
}
```

## Extending with Custom Rules

Create a new rule by implementing `IRule` or extending `BaseRule`:

```csharp
public class CustomRule : BaseRule
{
    public override string RuleId => "CUSTOM-001";
    public override string Title => "My Custom Rule";
    public override string Description => "Description...";
    public override string Remediation => "How to fix...";
    public override Severity Severity => Severity.HIGH;

    protected override List<Regex> Patterns => new()
    {
        new Regex(@"pattern-to-match", RegexOptions.IgnoreCase)
    };
}
```

Add it to `RuleEngine.cs` constructor.

## Limitations

- **Regex-based**: May produce false positives/negatives
- **No execution**: Static analysis only, no runtime verification
- **No auto-fix**: Detection only, manual remediation required
- **Line-by-line**: Complex multi-line patterns may be missed

## License

MIT License