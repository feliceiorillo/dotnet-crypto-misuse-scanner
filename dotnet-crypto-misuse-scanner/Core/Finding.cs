namespace dotnet_crypto_misuse_scanner.Core;

public class Finding
{
    public required string RuleId { get; init; }
    public required string Title { get; init; }
    public required string Description { get; init; }
    public required string Remediation { get; init; }
    public required Severity Severity { get; init; }
    public required string FilePath { get; init; }
    public required int LineNumber { get; init; }
    public required string CodeSnippet { get; init; }
}

public enum Severity
{
    CRITICAL = 0,
    HIGH = 1,
    MEDIUM = 2
}
