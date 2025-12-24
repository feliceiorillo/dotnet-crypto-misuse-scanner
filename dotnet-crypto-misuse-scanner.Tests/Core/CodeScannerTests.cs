using dotnet_crypto_misuse_scanner.Core;
using dotnet_crypto_misuse_scanner.Rules;

namespace dotnet_crypto_misuse_scanner.Tests.Core;

public class CodeScannerTests : IDisposable
{
    private readonly CodeScanner _scanner;
    private readonly RuleEngine _ruleEngine;
    private readonly string _testDirectory;

    public CodeScannerTests()
    {
        _scanner = new CodeScanner();
        _ruleEngine = new RuleEngine();
        _testDirectory = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        Directory.CreateDirectory(_testDirectory);
    }

    [Fact]
    public void Scan_EmptyDirectory_ReturnsEmptyList()
    {
        var findings = _scanner.Scan(_testDirectory, _ruleEngine);

        Assert.Empty(findings);
    }

    [Fact]
    public void Scan_DirectoryWithVulnerableCode_ReturnsFindings()
    {
        var testFile = Path.Combine(_testDirectory, "test.cs");
        File.WriteAllText(testFile, "var hash = MD5.Create();");

        var findings = _scanner.Scan(_testDirectory, _ruleEngine);

        Assert.NotEmpty(findings);
        Assert.Contains(findings, f => f.RuleId == "CRYPTO-001");
    }

    [Fact]
    public void Scan_DirectoryWithCleanCode_ReturnsNoFindings()
    {
        var testFile = Path.Combine(_testDirectory, "test.cs");
        File.WriteAllText(testFile, "var hash = SHA256.Create();");

        var findings = _scanner.Scan(_testDirectory, _ruleEngine);

        Assert.Empty(findings);
    }

    [Fact]
    public void Scan_ExcludesBinDirectory()
    {
        var binDir = Path.Combine(_testDirectory, "bin");
        Directory.CreateDirectory(binDir);
        var testFile = Path.Combine(binDir, "test.cs");
        File.WriteAllText(testFile, "var hash = MD5.Create();");

        var findings = _scanner.Scan(_testDirectory, _ruleEngine);

        Assert.Empty(findings);
    }

    [Fact]
    public void Scan_ExcludesObjDirectory()
    {
        var objDir = Path.Combine(_testDirectory, "obj");
        Directory.CreateDirectory(objDir);
        var testFile = Path.Combine(objDir, "test.cs");
        File.WriteAllText(testFile, "var hash = MD5.Create();");

        var findings = _scanner.Scan(_testDirectory, _ruleEngine);

        Assert.Empty(findings);
    }

    [Fact]
    public void Scan_ExcludesGitDirectory()
    {
        var gitDir = Path.Combine(_testDirectory, ".git");
        Directory.CreateDirectory(gitDir);
        var testFile = Path.Combine(gitDir, "test.cs");
        File.WriteAllText(testFile, "var hash = MD5.Create();");

        var findings = _scanner.Scan(_testDirectory, _ruleEngine);

        Assert.Empty(findings);
    }

    [Fact]
    public void Scan_RecursivelyScansSubdirectories()
    {
        var subDir = Path.Combine(_testDirectory, "src");
        Directory.CreateDirectory(subDir);
        var testFile = Path.Combine(subDir, "test.cs");
        File.WriteAllText(testFile, "var hash = MD5.Create();");

        var findings = _scanner.Scan(_testDirectory, _ruleEngine);

        Assert.NotEmpty(findings);
    }

    public void Dispose()
    {
        if (Directory.Exists(_testDirectory))
        {
            Directory.Delete(_testDirectory, true);
        }
    }
}
