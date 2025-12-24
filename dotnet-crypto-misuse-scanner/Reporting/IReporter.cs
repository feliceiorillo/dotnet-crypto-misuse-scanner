using dotnet_crypto_misuse_scanner.Core;

namespace dotnet_crypto_misuse_scanner.Reporting;

public interface IReporter
{
    string Generate(List<Finding> findings);
}
