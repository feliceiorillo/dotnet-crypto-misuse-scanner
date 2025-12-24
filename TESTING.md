# Unit Tests Summary

## Overview

The dotnet-crypto-misuse-scanner includes comprehensive unit tests covering all components of the application.

## Test Statistics

- **Total Tests**: 138
- **Passing**: 138 (100%)
- **Coverage Areas**: Core, Rules, Reporting

## Test Organization

### Core Tests (`Core/`)

#### `CodeScannerTests.cs` (7 tests)
- ? Empty directory scanning
- ? Vulnerable code detection
- ? Clean code verification
- ? Exclusion of `bin/` directory
- ? Exclusion of `obj/` directory
- ? Exclusion of `.git/` directory
- ? Recursive subdirectory scanning

#### `RuleEngineTests.cs` (9 tests)
- ? Finding detection with MD5 usage
- ? Clean code validation
- ? Multiple violations detection
- ? Security score calculation (100 for no findings)
- ? Security score for CRITICAL (75/100)
- ? Security score for HIGH (90/100)
- ? Security score for MEDIUM (95/100)
- ? Mixed severity scoring
- ? Score never goes negative

#### `FindingTests.cs` (3 tests)
- ? Finding creation with required properties
- ? Severity enum values validation
- ? Severity ordering correctness

### Rule Tests (`Rules/`)

#### `WeakHashAlgorithmRuleTests.cs` (12 tests)
- ? Rule properties validation
- ? MD5 detection (3 patterns)
- ? SHA1 detection (3 patterns)
- ? HMACSHA1 detection (2 patterns)
- ? TripleDES detection (2 patterns)
- ? RC2 detection (2 patterns)
- ? Strong algorithms not flagged (5 patterns)
- ? Correct line number reporting
- ? Case-insensitive matching

#### `PasswordHashingMisuseRuleTests.cs` (6 tests)
- ? Rule properties validation
- ? Password hashing with weak algorithms (2 patterns)
- ? Password keywords detection (3 patterns)
- ? Non-password hashing exclusion (3 patterns)
- ? Both ordering patterns detection
- ? Case-insensitive matching

#### `WeakKdfRuleTests.cs` (8 tests)
- ? Rule properties validation
- ? Low iteration count detection (4 patterns)
- ? Sufficient iteration validation (3 patterns)
- ? Small salt size detection (3 patterns)
- ? Sufficient salt validation (3 patterns)
- ? Multiple issues detection
- ? Correct line numbers reporting

#### `InsecureRandomnessRuleTests.cs` (8 tests)
- ? Rule properties validation
- ? Random for crypto detection (4 patterns)
- ? Various crypto keywords (3 patterns)
- ? Non-cryptographic usage exclusion (3 patterns)
- ? Secure random validation (2 patterns)
- ? Case-insensitive matching

#### `AesMisconfigurationRuleTests.cs` (10 tests)
- ? Rule properties validation
- ? ECB mode detection
- ? Hardcoded IV detection (2 patterns)
- ? Missing IV generation detection
- ? GenerateIV() validation
- ? RandomNumberGenerator usage validation
- ? CBC mode acceptance
- ? Correct line number reporting
- ? Case-insensitive matching

#### `HardcodedSecretRuleTests.cs` (8 tests)
- ? Rule properties validation
- ? Hardcoded secrets detection (3 patterns)
- ? Non-hardcoded secrets exclusion (4 patterns)
- ? Non-secret strings exclusion (3 patterns)
- ? Interpolated strings exclusion
- ? Case-insensitive matching
- ? Minimum length requirement

#### `MissingAuthenticatedEncryptionRuleTests.cs` (8 tests)
- ? Rule properties validation
- ? Encryption without HMAC detection
- ? HMAC presence validation
- ? GCM mode validation
- ? Context checking around encryption
- ? HMAC before encryption validation
- ? Correct line number reporting
- ? Case-insensitive matching

### Reporter Tests (`Reporting/`)

#### `ConsoleReporterTests.cs` (8 tests)
- ? Empty findings success message
- ? Security score inclusion
- ? Total findings count
- ? Grouping by severity
- ? All detail inclusion
- ? Header formatting
- ? Severity-based ordering

#### `MarkdownReporterTests.cs` (9 tests)
- ? Empty findings success message
- ? Markdown header formatting
- ? Summary table generation
- ? Security score display
- ? Scan date inclusion
- ? Markdown formatting validation
- ? Code block formatting
- ? Emoji indicators
- ? Severity-based ordering

#### `JsonReporterTests.cs` (10 tests)
- ? Valid JSON production
- ? Security score 100 for no findings
- ? Correct security score calculation
- ? Total findings inclusion
- ? Scan date inclusion
- ? Summary array structure
- ? Findings array structure
- ? All properties inclusion
- ? Indented formatting
- ? Severity-based ordering

## Running Tests

### Run All Tests
```bash
dotnet test
```

### Run with Detailed Output
```bash
dotnet test --verbosity normal
```

### Run Specific Test Class
```bash
dotnet test --filter "FullyQualifiedName~WeakHashAlgorithmRuleTests"
```

### Run Specific Test
```bash
dotnet test --filter "FullyQualifiedName~WeakHashAlgorithmRuleTests.Analyze_DetectsMD5Usage"
```

### Generate Coverage Report (with coverlet)
```bash
dotnet test /p:CollectCoverage=true /p:CoverletOutputFormat=opencover
```

## Test Framework

- **Framework**: xUnit 2.9.2
- **Test SDK**: Microsoft.NET.Test.Sdk 17.12.0
- **Coverage**: Coverlet.Collector 6.0.2

## Test Patterns

### Arrange-Act-Assert Pattern
All tests follow the AAA pattern for clarity:
```csharp
[Fact]
public void TestName()
{
    // Arrange
    var rule = new SomeRule();
    var code = "test code";
    
    // Act
    var findings = rule.Analyze("test.cs", code);
    
    // Assert
    Assert.NotEmpty(findings);
}
```

### Theory Tests for Multiple Scenarios
Using `[Theory]` with `[InlineData]` for testing multiple patterns:
```csharp
[Theory]
[InlineData("var hash = MD5.Create();")]
[InlineData("var hash = new MD5CryptoServiceProvider();")]
public void Analyze_DetectsMD5Usage(string code)
{
    // Test implementation
}
```

## Continuous Integration

Tests should be run as part of CI/CD pipeline:

```yaml
# Example GitHub Actions
- name: Run Tests
  run: dotnet test --verbosity normal --logger "trx;LogFileName=test-results.trx"
```

## Future Test Enhancements

- [ ] Integration tests for end-to-end scanning
- [ ] Performance benchmarks
- [ ] Mutation testing
- [ ] Additional edge case coverage
- [ ] Property-based testing for regex patterns
