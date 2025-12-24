using System.CommandLine;
using dotnet_crypto_misuse_scanner.Core;
using dotnet_crypto_misuse_scanner.Reporting;

namespace dotnet_crypto_misuse_scanner;

internal class Program
{
    static async Task<int> Main(string[] args)
    {
        var rootCommand = new RootCommand("Static analysis tool for detecting cryptographic misuses in C# code");

        var pathOption = new Option<string>(
            aliases: new[] { "--path", "-p" },
            getDefaultValue: () => Directory.GetCurrentDirectory(),
            description: "Path to scan for C# files");

        var formatOption = new Option<string>(
            aliases: new[] { "--format", "-f" },
            getDefaultValue: () => "console",
            description: "Output format: console, markdown, or json");

        var outputOption = new Option<string?>(
            aliases: new[] { "--output", "-o" },
            description: "Output file path (stdout if not specified)");

        var failOnOption = new Option<string?>(
            aliases: new[] { "--fail-on" },
            description: "Fail with exit code 1 if findings match or exceed severity: CRITICAL, HIGH, or MEDIUM");

        rootCommand.AddOption(pathOption);
        rootCommand.AddOption(formatOption);
        rootCommand.AddOption(outputOption);
        rootCommand.AddOption(failOnOption);

        rootCommand.SetHandler(async (string path, string format, string? output, string? failOn) =>
        {
            try
            {
                await ExecuteScanAsync(path, format, output, failOn);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Error: {ex.Message}");
                Environment.Exit(2);
            }
        }, pathOption, formatOption, outputOption, failOnOption);

        return await rootCommand.InvokeAsync(args);
    }

    static async Task ExecuteScanAsync(string path, string format, string? output, string? failOn)
    {
        if (!Directory.Exists(path))
        {
            throw new DirectoryNotFoundException($"Path not found: {path}");
        }

        var scanner = new CodeScanner();
        var ruleEngine = new RuleEngine();
        var findings = scanner.Scan(path, ruleEngine);

        var reporter = CreateReporter(format);
        var report = reporter.Generate(findings);

        if (string.IsNullOrEmpty(output))
        {
            Console.WriteLine(report);
        }
        else
        {
            await File.WriteAllTextAsync(output, report);
            Console.WriteLine($"Report written to: {output}");
        }

        var exitCode = DetermineExitCode(findings, failOn);
        Environment.Exit(exitCode);
    }

    static IReporter CreateReporter(string format)
    {
        return format.ToLowerInvariant() switch
        {
            "markdown" or "md" => new MarkdownReporter(),
            "json" => new JsonReporter(),
            _ => new ConsoleReporter()
        };
    }

    static int DetermineExitCode(List<Finding> findings, string? failOn)
    {
        if (string.IsNullOrEmpty(failOn))
        {
            return 0;
        }

        var threshold = Enum.Parse<Severity>(failOn, ignoreCase: true);
        var hasMatchingFindings = findings.Any(f => f.Severity <= threshold);

        return hasMatchingFindings ? 1 : 0;
    }
}
