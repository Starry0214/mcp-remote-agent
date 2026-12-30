using System.Text.RegularExpressions;

namespace McpAgent.Core.Jobs;

/// <summary>生成简短、通俗的中文业务任务描述，供桌面任务列表与 MCP 任务状态展示。</summary>
public static class TaskDescriptionBuilder
{
    public const int MaxAutoDescriptionLength = 64;
    public const int MaxExplicitDescriptionLength = 80;

    public static string NormalizeExplicitDescription(string? description)
    {
        var cleaned = Regex.Replace((description ?? "").Trim(), @"\s+", " ");
        if (cleaned.Length == 0) return "";
        return Shorten(cleaned, MaxExplicitDescriptionLength);
    }

    public static string DescribeCommand(string? command)
    {
        var raw = (command ?? "").Trim();
        if (raw.Length == 0) return "运行命令";

        var stripped = StripNoise(raw);
        var compact = Regex.Replace(stripped, @"\s+", " ").Trim();
        if (compact.Length == 0) compact = Regex.Replace(raw, @"\s+", " ").Trim();
        var lower = compact.ToLowerInvariant();
        var rawLower = Regex.Replace(raw, @"\s+", " ").ToLowerInvariant();

        // 1. 项目高频脚本（优先级最高）
        if (rawLower.Contains("build-windows.ps1")) return "构建 Windows 桌面端（含便携 Bash）";
        if (rawLower.Contains("install-windows.ps1")) return "安装 McpAgent";
        if (rawLower.Contains("bundle-git-bash.ps1")) return "打包便携 Git Bash";

        // 2. .NET / 测试 / Python 测试
        if (Regex.IsMatch(rawLower, @"\bdotnet\s+test\b")) return "运行 C# 单元测试";
        if (Regex.IsMatch(rawLower, @"\bdotnet\s+publish\b")) return "发布 .NET 程序";
        if (Regex.IsMatch(rawLower, @"\bdotnet\s+build\b")) return "构建 .NET 程序";
        if (Regex.IsMatch(rawLower, @"\bdotnet\s+run\b")) return "运行 .NET 程序";
        if (Regex.IsMatch(rawLower, @"\bpython3?\s+-m\s+unittest\b|\bpytest\b|\btest_[a-z0-9_]+\.py\b"))
            return "运行 Python 单元测试";

        // 3. 远程 SSH / 文件传输
        var ssh = Regex.Match(compact, @"(?i)\bssh(?:\.exe)?\s+(?:-\S+(?:\s+\S+)?\s+)*?(?:[^\s@]+@)?([a-z0-9][a-z0-9.\-]*)\b");
        if (Regex.IsMatch(rawLower, @"(?:^|[;&|\s])ssh(?:\.exe)?\s+"))
        {
            if (ssh.Success && !ssh.Groups[1].Value.StartsWith("-"))
                return Shorten($"远程执行命令（{ssh.Groups[1].Value}）", MaxAutoDescriptionLength);
            return "连接远程服务器执行命令";
        }
        var xfer = Regex.Match(compact, @"(?i)\b(?:scp|sftp|rsync)(?:\.exe)?\s+.*?(?:[^\s@]+@)([a-z0-9][a-z0-9.\-]*):");
        if (Regex.IsMatch(rawLower, @"(?:^|[;&|\s])(?:scp|sftp|rsync)(?:\.exe)?\s+"))
        {
            if (xfer.Success)
                return Shorten($"传输文件（{xfer.Groups[1].Value}）", MaxAutoDescriptionLength);
            return "传输文件";
        }

        // 4. 网络请求
        if (Regex.IsMatch(rawLower, @"(?:^|[;&|\s])(?:curl(?:\.exe)?|invoke-webrequest|invoke-restmethod)\b"))
        {
            var host = Regex.Match(raw, @"(?i)https?://([a-z0-9.\-:]+)");
            if (host.Success)
                return Shorten($"访问网络：{host.Groups[1].Value}", MaxAutoDescriptionLength);
            return "发起网络请求";
        }
        if (Regex.IsMatch(rawLower, @"(?:^|[;&|\s])(?:ping|test-connection|test-netconnection)\b"))
            return "检测网络连通性";

        // 5. 等待类命令
        var sleep = Regex.Match(raw, @"(?i)\bStart-Sleep\s+(?:-Seconds|-s)\s+(\d+)");
        if (sleep.Success)
            return Shorten($"等待 {sleep.Groups[1].Value} 秒（等待后台任务）", MaxAutoDescriptionLength);

        // 6. Git 操作
        if (Regex.IsMatch(lower, @"(?:^|[;&|\s])git\s+status\b")) return "查看 Git 状态";
        if (Regex.IsMatch(lower, @"(?:^|[;&|\s])git\s+(?:diff|show|log)\b")) return "查看 Git 记录";
        if (Regex.IsMatch(lower, @"(?:^|[;&|\s])git\s+(?:pull|fetch)\b")) return "同步 Git 仓库";
        if (Regex.IsMatch(lower, @"(?:^|[;&|\s])git\s+push\b")) return "推送 Git 提交";
        if (Regex.IsMatch(lower, @"(?:^|[;&|\s])git\s+commit\b")) return "创建 Git 提交";
        if (Regex.IsMatch(lower, @"(?:^|[;&|\s])git\s+clone\b")) return "克隆 Git 仓库";
        if (Regex.IsMatch(lower, @"^git\b")) return Shorten("执行 Git 操作：" + compact, MaxAutoDescriptionLength);

        // 7. 前端 / 包管理
        if (Regex.IsMatch(rawLower, @"\bnpm\s+(?:install|i)\b")) return "安装 npm 依赖";
        if (Regex.IsMatch(rawLower, @"\bnpm\s+(?:run\s+)?test\b")) return "运行 npm 测试";
        if (Regex.IsMatch(rawLower, @"\bnpm\s+run\s+build\b")) return "构建前端项目";
        var npmScript = Regex.Match(rawLower, @"\bnpm\s+run\s+(\S+)");
        if (npmScript.Success) return Shorten("运行 npm 脚本：" + npmScript.Groups[1].Value, MaxAutoDescriptionLength);
        if (Regex.IsMatch(rawLower, @"\bpip3?\s+install\b")) return "安装 Python 依赖";

        // 8. 打包 / 校验和
        if (Regex.IsMatch(rawLower, @"\bcompress-archive\b|\bzipfile\.zipfile\b")) return "打包压缩文件";
        if (Regex.IsMatch(rawLower, @"\bget-filehash\b|\bsha256sum\b")) return "计算文件校验和";

        // 9. 其他脚本文件（.py / .ps1）
        var script = Regex.Match(compact, @"(?i)\b([a-z0-9_\-]+\.(?:py|ps1))\b");
        if (script.Success)
            return Shorten($"运行脚本：{script.Groups[1].Value}", MaxAutoDescriptionLength);

        // 10. 常见文件/检索命令
        if (Regex.IsMatch(lower, @"(?:^|[;&|\s])select-string\b|\brg\b|\bgrep\b")) return "检索代码";
        if (Regex.IsMatch(lower, @"^(?:ls|dir|get-childitem)\b")) return "查看文件列表";
        if (Regex.IsMatch(lower, @"^(?:cat|type|get-content)\b")) return "读取文件";
        if (Regex.IsMatch(lower, @"^(?:rm|del|erase|remove-item)\b")) return "删除文件或目录";
        if (Regex.IsMatch(lower, @"^(?:cp|copy|copy-item)\b")) return "复制文件或目录";
        if (Regex.IsMatch(lower, @"^(?:mv|move|move-item)\b")) return "移动或重命名文件";
        if (Regex.IsMatch(lower, @"^(?:mkdir|md|new-item)\b")) return "创建文件或目录";

        var echo = Regex.Match(compact, @"(?i)^(?:echo|Write-Output)\s+(.+)$");
        if (echo.Success)
            return Shorten("输出文本：" + echo.Groups[1].Value.Trim('"', '\''), MaxAutoDescriptionLength);

        // 11. 兜底：彻底剥离变量赋值噪声，绝不露出 $ErrorActionPreference / $root / $tmp 等
        var fallback = Regex.Replace(compact, @"\$[A-Za-z_][A-Za-z0-9_:]*\s*=\s*('[^']*'|""[^""]*""|[^;\r\n]+)", " ");
        fallback = Regex.Replace(fallback, @"\$[A-Za-z_][A-Za-z0-9_:]*", " ");
        fallback = Regex.Replace(fallback, @"[;{}\s]+", " ").Trim();
        if (fallback.Length == 0) return "运行命令";
        return Shorten($"运行命令（{Shorten(fallback, 40)}）", MaxAutoDescriptionLength);
    }

    private static string StripNoise(string raw)
    {
        var parts = Regex.Split(raw, @"[\r\n;]+");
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
            if (Regex.IsMatch(s, @"(?i)^try\s*\{?$")) continue;
            if (Regex.IsMatch(s, @"(?i)^if\s*\(\s*-not\s*\(\s*Test-Path\b")) continue;
            kept.Add(s);
        }
        return string.Join("; ", kept);
    }

    private static string Shorten(string text, int maxChars)
    {
        return text.Length <= maxChars ? text : text[..(maxChars - 1)] + "…";
    }
}
