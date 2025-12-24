namespace dotnet_crypto_misuse_scanner.Core;

public interface IRule
{
    string RuleId { get; }
    string Title { get; }
    string Description { get; }
    string Remediation { get; }
    Severity Severity { get; }
    List<Finding> Analyze(string filePath, string content);
}
