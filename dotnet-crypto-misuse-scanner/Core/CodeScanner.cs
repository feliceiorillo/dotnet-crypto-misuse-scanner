namespace dotnet_crypto_misuse_scanner.Core;

public class CodeScanner
{
    private static readonly string[] ExcludedDirectories = { "bin", "obj", ".git" };

    public List<Finding> Scan(string rootPath, RuleEngine ruleEngine)
    {
        var findings = new List<Finding>();
        var files = GetCSharpFiles(rootPath);

        foreach (var file in files)
        {
            var content = File.ReadAllText(file);
            var fileFindings = ruleEngine.ExecuteRules(file, content);
            findings.AddRange(fileFindings);
        }

        return findings;
    }

    private List<string> GetCSharpFiles(string rootPath)
    {
        var files = new List<string>();

        try
        {
            foreach (var file in Directory.GetFiles(rootPath, "*.cs"))
            {
                files.Add(file);
            }

            foreach (var directory in Directory.GetDirectories(rootPath))
            {
                var dirName = Path.GetFileName(directory);
                if (!ExcludedDirectories.Contains(dirName, StringComparer.OrdinalIgnoreCase))
                {
                    files.AddRange(GetCSharpFiles(directory));
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
        }

        return files;
    }
}
