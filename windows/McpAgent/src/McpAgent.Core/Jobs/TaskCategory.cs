using System.Text;
using System.Text.RegularExpressions;

namespace McpAgent.Core.Jobs;

public sealed record TaskCategory(string Label, string Tooltip);

/// <summary>根据 MCP 工具名、Shell 与命令内容自动推断简短中文任务类型，用于任务表「类型」列展示。</summary>
public static class TaskCategoryBuilder
{
    private static readonly (string Label, Regex Pattern)[] KeywordRules =
    {
        ("ADB", new Regex(@"(?<![A-Za-z0-9_.])adb(?:\.exe)?(?![A-Za-z0-9_])", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        ("Python", new Regex(@"(?<![A-Za-z0-9_.])(?:python3|python|py)(?:\.exe)?(?![A-Za-z0-9_])", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        ("Gradle", new Regex(@"(?<![A-Za-z0-9_.])(?:gradlew|gradle)(?:\.(?:bat|cmd|sh|exe))?(?![A-Za-z0-9_])", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        ("Java/签名", new Regex(@"(?<![A-Za-z0-9_.])(?:javac|java|jarsigner|apksigner|zipalign|keytool)(?:\.(?:exe|bat|cmd))?(?![A-Za-z0-9_])", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (".NET", new Regex(@"(?<![A-Za-z0-9_.])dotnet(?:\.exe)?(?![A-Za-z0-9_])", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        ("Git", new Regex(@"(?<![A-Za-z0-9_.])git(?:\.exe)?(?![A-Za-z0-9_])", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        ("SSH", new Regex(@"(?<![A-Za-z0-9_.])(?:ssh|scp|sftp)(?:\.exe)?(?![A-Za-z0-9_])", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        ("网络", new Regex(@"(?<![A-Za-z0-9_.])(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod)(?:\.exe)?(?![A-Za-z0-9_])", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        ("Node", new Regex(@"(?<![A-Za-z0-9_.])(?:node|npm|npx)(?:\.(?:exe|cmd|bat))?(?![A-Za-z0-9_])", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
    };

    private static readonly Regex HeredocStart = new(@"<<-?\s*(['""\\]?)([A-Za-z_][A-Za-z0-9_]*)\1", RegexOptions.Compiled);
    private static readonly Regex PsHereSingleStart = new(@"@'\s*$", RegexOptions.Compiled);
    private static readonly Regex PsHereDoubleStart = new(@"@""\s*$", RegexOptions.Compiled);

    public static TaskCategory Classify(ManagedJob job)
        => Classify(job.ToolName, job.Shell, job.Command);

    public static TaskCategory Classify(string? toolName, string? shell, string? command)
    {
        var tn = (toolName ?? "").Trim();
        var sh = (shell ?? "").Trim();
        var cmd = command ?? "";
        var tooltip = $"MCP 工具: {tn}\nShell: {sh}\n命令: {cmd}";

        if (!string.Equals(tn, "run_command", StringComparison.OrdinalIgnoreCase))
        {
            var nonCmdLabel = tn.ToLowerInvariant() switch
            {
                "filebox_upload" => "文件上传",
                "filebox_download" => "文件下载",
                "apply_patch" => "文件修改",
                "read_file" => "读取文件",
                "list_dir" => "列目录",
                _ => string.IsNullOrEmpty(tn) ? "未知" : tn
            };
            return new TaskCategory(nonCmdLabel, tooltip);
        }

        var executable = StripNoiseAndHeredocs(cmd);
        int bestIndex = int.MaxValue;
        string? bestLabel = null;
        foreach (var (label, regex) in KeywordRules)
        {
            var m = regex.Match(executable);
            if (m.Success && m.Index < bestIndex)
            {
                bestIndex = m.Index;
                bestLabel = label;
            }
        }

        if (bestLabel is not null)
            return new TaskCategory(bestLabel, tooltip);

        var shellLabel = sh.ToLowerInvariant() switch
        {
            "powershell" or "pwsh" => "PowerShell",
            "bash" => "Bash",
            "cmd" => "CMD",
            _ => "Shell"
        };
        return new TaskCategory(shellLabel, tooltip);
    }

    /// <summary>剥离 heredoc / here-string 数据正文以及前置环境/噪声语句，只保留可执行命令文本。</summary>
    public static string StripNoiseAndHeredocs(string raw)
    {
        if (string.IsNullOrEmpty(raw)) return "";

        var lines = raw.Replace("\r\n", "\n").Replace("\r", "\n").Split('\n');
        var noHeredoc = new StringBuilder(raw.Length);
        string? heredocEnd = null;
        bool heredocStripTabs = false;
        string? psHereEnd = null;

        foreach (var line in lines)
        {
            if (heredocEnd is not null)
            {
                var check = heredocStripTabs ? line.TrimStart('\t') : line;
                if (check.TrimEnd() == heredocEnd)
                {
                    heredocEnd = null;
                    heredocStripTabs = false;
                }
                continue;
            }

            if (psHereEnd is not null)
            {
                if (line.TrimStart().StartsWith(psHereEnd, StringComparison.Ordinal))
                {
                    psHereEnd = null;
                }
                continue;
            }

            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith("#"))
                continue;

            var hd = HeredocStart.Match(line);
            if (hd.Success)
            {
                heredocEnd = hd.Groups[2].Value;
                heredocStripTabs = line.AsSpan(hd.Index).StartsWith("<<-");
                noHeredoc.AppendLine(line[..hd.Index]);
                continue;
            }

            if (PsHereSingleStart.IsMatch(line))
            {
                psHereEnd = "'@";
                noHeredoc.AppendLine(PsHereSingleStart.Replace(line, ""));
                continue;
            }

            if (PsHereDoubleStart.IsMatch(line))
            {
                psHereEnd = "\"@";
                noHeredoc.AppendLine(PsHereDoubleStart.Replace(line, ""));
                continue;
            }

            noHeredoc.AppendLine(line);
        }

        // 逐语句过滤前置噪声（保留其余可执行语句）
        var parts = Regex.Split(noHeredoc.ToString(), @"[\r\n;]+");
        var kept = new List<string>(parts.Length);
        foreach (var part in parts)
        {
            var s = part.Trim();
            if (s.Length == 0) continue;
            if (s.StartsWith("#")) continue;
            if (Regex.IsMatch(s, @"(?i)^\[Console\]::OutputEncoding\b")) continue;
            if (Regex.IsMatch(s, @"(?i)^\$OutputEncoding\s*=")) continue;
            if (Regex.IsMatch(s, @"(?i)^\$ErrorActionPreference\s*=")) continue;
            if (Regex.IsMatch(s, @"(?i)^\$env:[A-Za-z_][A-Za-z0-9_]*\s*=")) continue;
            if (Regex.IsMatch(s, @"(?i)^\$[A-Za-z_][A-Za-z0-9_]*\s*=")) continue;
            if (Regex.IsMatch(s, @"(?i)^(?:Set-Location|Push-Location|Pop-Location|cd)\b")) continue;
            if (Regex.IsMatch(s, @"(?i)^chcp\b")) continue;
            if (Regex.IsMatch(s, @"(?i)^export\s+[A-Za-z_][A-Za-z0-9_]*=(?:[^\s&|]+|'[^']*'|\""[^\""]*\"")\s*$")) continue;
            if (Regex.IsMatch(s, @"(?i)^[A-Za-z_][A-Za-z0-9_]*=(?:[^\s&|]+|'[^']*'|\""[^\""]*\"")\s*$")) continue;
            // 剥离行首 "export VAR=VAL && " 或 "VAR=VAL " 前缀
            s = Regex.Replace(s, @"^(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|""[^""]*""|[^\s&|;]+)\s*(?:&&\s*)?", "");
            if (s.Length > 0) kept.Add(s);
        }
        return string.Join("; ", kept);
    }
}
