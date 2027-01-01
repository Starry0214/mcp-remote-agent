using System.Text.RegularExpressions;

namespace McpAgent.Core.Security;

public sealed class PolicyViolationException : Exception
{
    public string Category { get; }
    public PolicyViolationException(string message, string category = "policy") : base(message)
        => Category = category;
}

public sealed record HighRiskMatch(string Label, string Keyword, int LineNumber, string LineText);

public static class SecurityRedactor
{
    private static readonly Regex BearerPattern = new(@"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s""',;]+", RegexOptions.Compiled);
    private static readonly Regex TokenPattern = new(@"\b(mcp_[a-z]{3}_[A-Za-z0-9_\-]{12,})\b", RegexOptions.Compiled);
    private static readonly Regex KvPattern = new(@"(?i)(token|password|secret|cookie|api[_-]?key)\s*([=:])\s*([^\s""',;]{6,})", RegexOptions.Compiled);

    public static string MaskToken(string? token)
    {
        if (string.IsNullOrEmpty(token)) return "";
        return token.Length <= 12 ? token[..Math.Min(3, token.Length)] + "***" : $"{token[..10]}...{token[^4..]}";
    }

    public static string Redact(string? input)
    {
        if (string.IsNullOrEmpty(input)) return "";
        var s = BearerPattern.Replace(input, "$1[REDACTED]");
        s = TokenPattern.Replace(s, m => MaskToken(m.Groups[1].Value));
        s = KvPattern.Replace(s, "$1$2[REDACTED]");
        return s;
    }

    public static string? DetectHighRiskCommand(string command)
        => AnalyzeHighRiskCommand(command)?.Label;

    public static HighRiskMatch? AnalyzeHighRiskCommand(string command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;

        var strippedLines = StripNonExecutableBlocks(command);
        var execOnly = string.Join("\n", strippedLines.Select(x => x.Text));

        var generalChecks = new (string Pattern, string Label)[]
        {
            (@"(?i)\bformat\s+[a-z]:", "格式化磁盘命令"),
            (@"(?i)\bdiskpart\b", "diskpart 分区工具"),
            (@"(?i)\b(del|erase|rd|rmdir)\b.*(c:\\windows|c:\\program files|system32)", "删除系统目录"),
            (@"(?i)\brm\s+-rf\s+/(?:etc|usr|var|bin|sbin|lib|boot|sys|proc|root|\s*$)", "递归删除系统目录"),
            (@"(?i)\breg\s+(add|delete|import|restore)\b", "修改 Windows 注册表"),
            (@"(?i)\b(runas|sudo|start-process\s+.*-verb\s+runas)\b", "提权执行"),
            (@"(?i)(?:^|\s)(-encodedcommand|-enc)\b", "PowerShell EncodedCommand 混淆参数"),
            (@"(?i)\b(invoke-expression|iex)\s*\(", "动态 Invoke-Expression 执行"),
            (@"(?i)(set-mppreference|add-mppreference).*disablerealtimemonitoring|exclusionpath", "篡改 Windows Defender"),
            (@"(?i)\bnetsh\s+advfirewall\s+set\s+.*state\s+off\b", "关闭系统防火墙"),
            (@"(?i)\b(mimikatz|procdump|lsass)\b", "疑似凭据转储"),
            (@"(?i)\bbcdedit\b", "修改启动配置 bcdedit"),
        };

        // 1. Check shutdown/reboot strictly at executable command position
        var shutdownMatch = FindShutdownCommandMatch(strippedLines);
        if (shutdownMatch is not null)
            return shutdownMatch;

        // 2. Check other rules against command with heredocs/here-strings stripped
        foreach (var (pat, label) in generalChecks)
        {
            var m = Regex.Match(execOnly, pat, RegexOptions.Singleline);
            if (m.Success)
            {
                var lineEntry = FindLineForIndex(strippedLines, execOnly, m.Index);
                return new HighRiskMatch(label, m.Value.Trim(), lineEntry.LineNumber, lineEntry.Text);
            }
        }
        return null;
    }

    private static (int LineNumber, string Text) FindLineForIndex(List<(int LineNumber, string Text)> lines, string joined, int index)
    {
        if (lines.Count == 0) return (1, "");
        int lineIdx = 0;
        for (int i = 0; i < index && i < joined.Length; i++)
        {
            if (joined[i] == '\n') lineIdx++;
        }
        lineIdx = Math.Clamp(lineIdx, 0, lines.Count - 1);
        return lines[lineIdx];
    }

    private static readonly Regex ShutdownCmdRegex = new(
        @"(?i)(?:^|[;&|{(]\s*|\b(?:sudo|doas)\s+|\bcmd(?:\.exe)?\s+/c\s+|\b(?:bash|sh)(?:\.exe)?\s+-c\s+[""']?|\b(?:powershell|pwsh)(?:\.exe)?\s+(?:-\w+\s+)*?-command\s+[""']?)(?<kw>(?:shutdown|reboot)(?:\.exe)?|restart-computer|stop-computer)\b",
        RegexOptions.Compiled);

    private static HighRiskMatch? FindShutdownCommandMatch(List<(int LineNumber, string Text)> lines)
    {
        foreach (var (lineNum, rawLine) in lines)
        {
            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0) continue;
            // Skip pure comment lines
            if (trimmed.StartsWith('#') || trimmed.StartsWith("//") || trimmed.StartsWith("REM ", StringComparison.OrdinalIgnoreCase))
                continue;

            // Remove quoted string arguments for echo/write-output style lines unless it's a shell -c wrapper
            var segments = SplitTopLevelSegments(trimmed);
            foreach (var seg in segments)
            {
                var s = seg.Trim();
                if (s.Length == 0) continue;
                // Skip echo / Write-Output / Write-Host printing literal words
                if (Regex.IsMatch(s, @"(?i)^(?:echo|write-output|write-host|printf)\b"))
                    continue;
                // Skip method calls like daemon.shutdown()
                var m = ShutdownCmdRegex.Match(s);
                if (m.Success)
                {
                    int kwIdx = m.Groups["kw"].Index;
                    if (kwIdx > 0 && s[kwIdx - 1] == '.') continue;
                    return new HighRiskMatch("关机或重启系统", m.Groups["kw"].Value, lineNum, rawLine);
                }
            }
        }
        return null;
    }

    private static List<string> SplitTopLevelSegments(string line)
    {
        var result = new List<string>();
        bool inSingle = false, inDouble = false;
        int start = 0;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '\\' && inDouble && i + 1 < line.Length) { i++; continue; }
            if (c == '\'' && !inDouble) { inSingle = !inSingle; continue; }
            if (c == '"' && !inSingle) { inDouble = !inDouble; continue; }
            if (!inSingle && !inDouble && (c == ';' || c == '|' || c == '&'))
            {
                result.Add(line[start..i]);
                if ((c == '|' || c == '&') && i + 1 < line.Length && line[i + 1] == c) i++;
                start = i + 1;
            }
        }
        if (start < line.Length) result.Add(line[start..]);
        return result;
    }

    private static readonly Regex HeredocStartRegex = new(
        @"<<-?\s*(?:\\(?<d1>[A-Za-z_][A-Za-z0-9_]*)|'(?<d2>[^']+)'|""(?<d3>[^""]+)""|(?<d4>[A-Za-z_][A-Za-z0-9_]*))",
        RegexOptions.Compiled);

    private static List<(int LineNumber, string Text)> StripNonExecutableBlocks(string command)
    {
        var rawLines = command.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
        var kept = new List<(int LineNumber, string Text)>(rawLines.Length);
        var pendingHeredocs = new Queue<string>();
        string? pendingHereStringEnd = null;

        for (int i = 0; i < rawLines.Length; i++)
        {
            string line = rawLines[i];
            int lineNum = i + 1;

            if (pendingHereStringEnd is not null)
            {
                if (line.StartsWith(pendingHereStringEnd, StringComparison.Ordinal))
                    pendingHereStringEnd = null;
                continue;
            }

            if (pendingHeredocs.Count > 0)
            {
                if (line.Trim() == pendingHeredocs.Peek())
                    pendingHeredocs.Dequeue();
                continue;
            }

            // Detect PowerShell here-string start at end of line: @' or @"
            var trimmedEnd = line.TrimEnd();
            if (trimmedEnd.EndsWith("@'", StringComparison.Ordinal))
                pendingHereStringEnd = "'@";
            else if (trimmedEnd.EndsWith("@\"", StringComparison.Ordinal))
                pendingHereStringEnd = "\"@";

            // Detect bash heredoc(s) on this line (skip <<< here-string)
            var matches = HeredocStartRegex.Matches(line);
            foreach (Match m in matches)
            {
                if (m.Index + 2 < line.Length && line.Substring(m.Index, 3) == "<<<")
                    continue;
                var delim = m.Groups["d1"].Success ? m.Groups["d1"].Value
                    : m.Groups["d2"].Success ? m.Groups["d2"].Value
                    : m.Groups["d3"].Success ? m.Groups["d3"].Value
                    : m.Groups["d4"].Value;
                if (!string.IsNullOrEmpty(delim))
                    pendingHeredocs.Enqueue(delim);
            }

            kept.Add((lineNum, line));
        }

        return kept;
    }
}

public sealed class WorkspaceGuard
{
    public string RootPath { get; }

    public WorkspaceGuard(string workspaceRoot)
    {
        RootPath = Path.GetFullPath(workspaceRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        Directory.CreateDirectory(RootPath);
    }

    public string ResolvePath(string? relativePath, bool allowRoot = true, bool mustExist = false, bool allowOutsideWorkspace = false)
    {
        var raw = (relativePath ?? ".").Trim();
        if (raw is "" or "." or "./" or ".\\")
        {
            if (!allowRoot) throw new PolicyViolationException("文件路径不能为工作区根目录", "path");
            return RootPath;
        }
        if (raw.Contains('\0'))
            throw new PolicyViolationException("路径包含非法空字节", "path");

        if (!allowOutsideWorkspace)
        {
            if (raw.StartsWith("\\\\") || raw.StartsWith("//") || raw.StartsWith("\\\\?\\") || raw.StartsWith("\\\\.\\"))
                throw new PolicyViolationException($"拒绝访问 UNC 或设备路径: {raw}", "path");
            if (Regex.IsMatch(raw, @"^[A-Za-z]:") || raw.StartsWith('/') || raw.StartsWith('\\'))
                throw new PolicyViolationException($"禁止使用绝对路径或跨盘符路径: {raw}", "path");

            var restricted = Path.GetFullPath(Path.Combine(RootPath, raw));
            var rootWithSep = RootPath + Path.DirectorySeparatorChar;
            if (!string.Equals(restricted, RootPath, StringComparison.OrdinalIgnoreCase) &&
                !restricted.StartsWith(rootWithSep, StringComparison.OrdinalIgnoreCase))
            {
                throw new PolicyViolationException($"路径越界被拒绝: {raw}", "path");
            }
            if (!allowRoot && IsVolumeOrShareRoot(restricted))
                throw new PolicyViolationException($"文件路径不能为盘符根目录或共享根目录: {raw}", "path");

            // Symlink / reparse-point check on existing components
            var current = restricted;
            while (current.Length >= RootPath.Length)
            {
                if (File.Exists(current) || Directory.Exists(current))
                {
                    var info = new FileInfo(current);
                    if (info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    {
                        var target = info.ResolveLinkTarget(true);
                        if (target is null)
                        {
                            throw new PolicyViolationException($"无法解析符号链接/重解析点目标，已拒绝访问: {raw}", "symlink");
                        }
                        var resolvedTarget = Path.GetFullPath(target.FullName);
                        if (!string.Equals(resolvedTarget, RootPath, StringComparison.OrdinalIgnoreCase) &&
                            !resolvedTarget.StartsWith(rootWithSep, StringComparison.OrdinalIgnoreCase))
                        {
                            throw new PolicyViolationException($"符号链接/重解析点指向工作区外部: {raw}", "symlink");
                        }
                    }
                }
                if (string.Equals(current, RootPath, StringComparison.OrdinalIgnoreCase)) break;
                var parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || parent == current) break;
                current = parent;
            }

            if (mustExist && !File.Exists(restricted) && !Directory.Exists(restricted))
                throw new PolicyViolationException($"路径不存在: {raw}", "path");

            return restricted;
        }

        // FullAccess：放行工作区外的绝对路径、UNC、.. 与外部符号链接，但仍拒绝设备命名空间。
        if (IsDeviceNamespacePath(raw))
            throw new PolicyViolationException($"拒绝访问设备命名空间路径: {raw}", "path");

        string combined;
        if (IsExplicitAbsolutePath(raw))
        {
            combined = Path.GetFullPath(raw);
        }
        else
        {
            combined = Path.GetFullPath(Path.Combine(RootPath, raw));
        }

        if (!allowRoot && IsVolumeOrShareRoot(combined))
            throw new PolicyViolationException($"文件路径不能为盘符根目录或共享根目录: {raw}", "path");

        if (mustExist && !File.Exists(combined) && !Directory.Exists(combined))
            throw new PolicyViolationException($"路径不存在: {raw}", "path");

        return combined;
    }

    private static bool IsDeviceNamespacePath(string raw)
    {
        return raw.StartsWith("\\\\?\\", StringComparison.OrdinalIgnoreCase)
            || raw.StartsWith("\\\\.\\", StringComparison.OrdinalIgnoreCase)
            || raw.StartsWith("//?/", StringComparison.OrdinalIgnoreCase)
            || raw.StartsWith("//./", StringComparison.OrdinalIgnoreCase)
            || raw.Equals("\\\\?", StringComparison.OrdinalIgnoreCase)
            || raw.Equals("\\\\.", StringComparison.OrdinalIgnoreCase)
            || raw.Equals("//?", StringComparison.OrdinalIgnoreCase)
            || raw.Equals("//.", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsExplicitAbsolutePath(string raw)
    {
        return raw.StartsWith("\\\\", StringComparison.Ordinal)
            || raw.StartsWith("//", StringComparison.Ordinal)
            || Regex.IsMatch(raw, @"^[A-Za-z]:")
            || raw.StartsWith('/')
            || raw.StartsWith('\\');
    }

    private static bool IsVolumeOrShareRoot(string fullPath)
    {
        var root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(root)) return false;
        return string.Equals(fullPath.TrimEnd('\\', '/'), root.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase);
    }

    public bool IsInsideWorkspace(string fullPath)
    {
        var full = Path.GetFullPath(fullPath);
        var rootWithSep = RootPath + Path.DirectorySeparatorChar;
        return string.Equals(full, RootPath, StringComparison.OrdinalIgnoreCase)
            || full.StartsWith(rootWithSep, StringComparison.OrdinalIgnoreCase);
    }

    public string RelativeDisplay(string fullPath)
    {
        var full = Path.GetFullPath(fullPath);
        if (!IsInsideWorkspace(full))
            return full;
        var rel = Path.GetRelativePath(RootPath, full);
        return string.IsNullOrEmpty(rel) ? "." : rel.Replace('\\', '/');
    }
}
