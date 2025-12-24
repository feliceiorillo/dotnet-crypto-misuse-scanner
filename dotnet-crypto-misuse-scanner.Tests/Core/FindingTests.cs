using dotnet_crypto_misuse_scanner.Core;

namespace dotnet_crypto_misuse_scanner.Tests.Core;

public class FindingTests
{
    [Fact]
    public void Finding_CanBeCreatedWithRequiredProperties()
    {
        var finding = new Finding
        {
            RuleId = "TEST-001",
            Title = "Test Finding",
            Description = "Test description",
            Remediation = "Test remediation",
            Severity = Severity.HIGH,
            FilePath = "test.cs",
            LineNumber = 10,
            CodeSnippet = "var test = value;"
        };

        Assert.Equal("TEST-001", finding.RuleId);
        Assert.Equal("Test Finding", finding.Title);
        Assert.Equal(Severity.HIGH, finding.Severity);
    }

    [Fact]
    public void Severity_HasCorrectValues()
    {
        Assert.Equal(0, (int)Severity.CRITICAL);
        Assert.Equal(1, (int)Severity.HIGH);
        Assert.Equal(2, (int)Severity.MEDIUM);
    }

    [Fact]
    public void Severity_OrdersCorrectly()
    {
        Assert.True(Severity.CRITICAL < Severity.HIGH);
        Assert.True(Severity.HIGH < Severity.MEDIUM);
    }
}
