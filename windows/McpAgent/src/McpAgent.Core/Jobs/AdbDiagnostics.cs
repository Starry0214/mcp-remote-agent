using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace McpAgent.Core.Jobs;

/// <summary>常见 POSIX 信号退出码（128 + signal）中文释义。</summary>
public static class ExitHints
{
    public static string? Describe(int? exitCode) => exitCode switch
    {
        137 => "SIGKILL（128+9）：被强制终止，常见于 Android LMK/内存不足/厂商后台清理，或 kill -9",
        139 => "SIGSEGV（128+11）：段错误，常见于原生崩溃（空指针/越界）",
        134 => "SIGABRT（128+6）：进程中止，常见于断言失败/未捕获的原生异常",
        143 => "SIGTERM（128+15）：收到终止信号",
        _ => null
    };

    public static string? SignalName(int? exitCode) => exitCode switch
    {
        137 => "SIGKILL",
        139 => "SIGSEGV",
        134 => "SIGABRT",
        143 => "SIGTERM",
        _ => null
    };
}

public sealed record AdbCommandResult(int ExitCode, string Stdout, string Stderr, bool TimedOut);

public delegate Task<AdbCommandResult> AdbCommandRunner(
    string adbExecutable,
    IReadOnlyList<string> args,
    TimeSpan timeout,
    CancellationToken ct);

public sealed record AdbDiagnosticsOutcome(
    bool Attempted,
    bool Collected,
    string? Diagnostics,
    string? StderrNotice);

/// <summary>ADB 命令异常退出（SIGKILL/SIGSEGV/SIGABRT/SIGTERM）自动诊断采集与 &amp; 后台运行提示。</summary>
public static class AdbDiagnostics
{
    public const int MaxTotalBytes = 32 * 1024;
    public static readonly TimeSpan PerCommandTimeout = TimeSpan.FromSeconds(8);
    public static readonly TimeSpan TotalBudget = TimeSpan.FromSeconds(24);

    public const string BackgroundAmpersandNote =
        "检测到 adb shell 内使用 & 后台运行：shell 退出时子进程可能被 SIGHUP/回收；建议 nohup <命令> > /data/local/tmp/<log> 2>&1 & 或改用 run_command background:true，并用 sleep + logcat 轮询日志。";

    private static readonly Regex AdbTokenRegex = new(@"\badb(?:\.exe)?\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex ShellTokenRegex = new(@"\bshell\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex StderrSignalRegex = new(@"(?:Killed|Fatal signal|SIGSEGV|SIGABRT)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex SerialRegex = new(@"\badb(?:\.exe)?\s+(?:[^\r\n]*?\s)?-s\s+[""']?([^\s""']+)[""']?", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex ComponentPkgRegex = new(@"-n\s+([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+)/", RegexOptions.Compiled);
    private static readonly Regex ForceStopPkgRegex = new(@"\bam\s+force-stop\s+([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+)\b", RegexOptions.Compiled);
    private static readonly Regex MonkeyPkgRegex = new(@"\bmonkey\b[^\r\n]*?\s-p\s+([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+)\b", RegexOptions.Compiled);
    private static readonly Regex AmStartPkgRegex = new(@"\bam\s+start\b[^\r\n]*?\s([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+)/", RegexOptions.Compiled);

    public static bool IsAdbShellCommand(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return false;
        return AdbTokenRegex.IsMatch(command) && ShellTokenRegex.IsMatch(command);
    }

    public static bool ShouldTrigger(
        bool autoAdbDiagnostics,
        bool cancelled,
        bool timedOut,
        int? exitCode,
        string? stderr,
        string? command)
    {
        if (!autoAdbDiagnostics || cancelled || timedOut)
            return false;
        if (!IsAdbShellCommand(command))
            return false;

        bool signalExit = exitCode is 134 or 137 or 139 or 143;
        bool stderrHit = !string.IsNullOrEmpty(stderr) && StderrSignalRegex.IsMatch(stderr);
        return signalExit || stderrHit;
    }

    public static string? DetectBackgroundAmpersandNote(string? command)
    {
        if (!IsAdbShellCommand(command))
            return null;

        var executable = TaskCategoryBuilder.StripNoiseAndHeredocs(command!);
        if (HasSingleBackgroundAmpersand(executable))
            return BackgroundAmpersandNote;
        return null;
    }

    private static bool HasSingleBackgroundAmpersand(string text)
    {
        if (string.IsNullOrEmpty(text)) return false;
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] != '&') continue;
            char prev = i > 0 ? text[i - 1] : '\0';
            char next = i + 1 < text.Length ? text[i + 1] : '\0';

            // 排除 &&
            if (prev == '&' || next == '&') continue;
            // 排除重定向 2>&1 / >&2 / <&0 / &>file
            if (prev == '>' || prev == '<' || next == '>') continue;
            // 排除 URL 查询参数（如 ?a=1&b=2，紧邻字母数字）
            if (char.IsLetterOrDigit(prev) && char.IsLetterOrDigit(next)) continue;

            // 单个 & 位于末尾、空白、引号闭合、分号或右括号前，视为后台运行符
            if (next == '\0' || char.IsWhiteSpace(next) || next == '"' || next == '\'' || next == ';' || next == ')')
                return true;
        }
        return false;
    }

    public static string? ExtractSerialFromCommand(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var m = SerialRegex.Match(command);
        return m.Success ? m.Groups[1].Value : null;
    }

    public static string? ExtractPackageName(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        foreach (var rx in new[] { ComponentPkgRegex, ForceStopPkgRegex, MonkeyPkgRegex, AmStartPkgRegex })
        {
            var m = rx.Match(command);
            if (m.Success) return m.Groups[1].Value;
        }
        return null;
    }

    public static string? ParseSingleOnlineDevice(string? adbDevicesStdout)
    {
        if (string.IsNullOrWhiteSpace(adbDevicesStdout)) return null;
        var devices = new List<string>();
        var lines = adbDevicesStdout.Replace("\r\n", "\n").Replace("\r", "\n").Split('\n');
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("List of devices", StringComparison.OrdinalIgnoreCase) || line.StartsWith("*"))
                continue;
            var parts = Regex.Split(line, @"\s+");
            if (parts.Length >= 2 && string.Equals(parts[1], "device", StringComparison.OrdinalIgnoreCase))
                devices.Add(parts[0]);
        }
        return devices.Count == 1 ? devices[0] : null;
    }

    public static string FilterEventsLines(string? eventsStdout)
    {
        if (string.IsNullOrWhiteSpace(eventsStdout)) return "";
        var kept = new List<string>();
        var lines = eventsStdout.Replace("\r\n", "\n").Replace("\r", "\n").Split('\n');
        foreach (var line in lines)
        {
            if (line.Contains("am_proc_died", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("am_kill", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("am_crash", StringComparison.OrdinalIgnoreCase))
            {
                kept.Add(line.TrimEnd());
            }
        }
        return string.Join("\n", kept);
    }

    private static string FormatExitLabel(int? exitCode)
    {
        if (!exitCode.HasValue) return "signal";
        var sig = ExitHints.SignalName(exitCode);
        return sig is not null ? $"exit {exitCode.Value} ({sig})" : $"exit {exitCode.Value}";
    }

    public static async Task<AdbDiagnosticsOutcome> CollectAsync(
        string command,
        int? exitCode,
        IReadOnlyDictionary<string, string>? env = null,
        string adbExecutable = "adb",
        AdbCommandRunner? runner = null,
        TimeSpan? perCommandTimeout = null,
        TimeSpan? totalBudget = null,
        int maxBytes = MaxTotalBytes)
    {
        var exec = runner ?? DefaultProcessRunnerAsync;
        var cmdTimeout = perCommandTimeout ?? PerCommandTimeout;
        var budget = totalBudget ?? TotalBudget;
        var sw = Stopwatch.StartNew();
        var exitLabel = FormatExitLabel(exitCode);

        TimeSpan RemainingBudget()
        {
            var rem = budget - sw.Elapsed;
            return rem <= TimeSpan.Zero ? TimeSpan.Zero : (rem < cmdTimeout ? rem : cmdTimeout);
        }

        // 1. 解析唯一设备 serial
        string? serial = ExtractSerialFromCommand(command);
        if (string.IsNullOrWhiteSpace(serial) && env is not null)
        {
            foreach (var kv in env)
            {
                if (string.Equals(kv.Key, "ANDROID_SERIAL", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(kv.Value))
                {
                    serial = kv.Value.Trim();
                    break;
                }
            }
        }
        if (string.IsNullOrWhiteSpace(serial))
        {
            var envSerial = Environment.GetEnvironmentVariable("ANDROID_SERIAL");
            if (!string.IsNullOrWhiteSpace(envSerial)) serial = envSerial.Trim();
        }

        if (string.IsNullOrWhiteSpace(serial))
        {
            var rem = RemainingBudget();
            if (rem > TimeSpan.Zero)
            {
                try
                {
                    var devRes = await exec(adbExecutable, new[] { "devices" }, rem, CancellationToken.None).ConfigureAwait(false);
                    if (!devRes.TimedOut && devRes.ExitCode == 0)
                        serial = ParseSingleOnlineDevice(devRes.Stdout);
                }
                catch { }
            }
        }

        if (string.IsNullOrWhiteSpace(serial))
        {
            return new AdbDiagnosticsOutcome(
                Attempted: true,
                Collected: false,
                Diagnostics: null,
                StderrNotice: $"[诊断] {exitLabel}：未能确定唯一 adb 设备或采集失败，跳过自动诊断");
        }

        var sections = new List<string>();
        bool anySucceeded = false;

        // 2.1 crash buffer
        var t1 = RemainingBudget();
        if (t1 > TimeSpan.Zero)
        {
            try
            {
                var r1 = await exec(adbExecutable, new[] { "-s", serial, "logcat", "-b", "crash", "-d", "-t", "150" }, t1, CancellationToken.None).ConfigureAwait(false);
                if (!r1.TimedOut && r1.ExitCode == 0)
                {
                    anySucceeded = true;
                    var text = (r1.Stdout ?? "").Trim();
                    if (text.Length > 0)
                        sections.Add($"[crash buffer]\n{text}");
                }
            }
            catch { }
        }

        // 2.2 exit-info（仅在解析出包名时尝试）
        var pkg = ExtractPackageName(command);
        if (!string.IsNullOrWhiteSpace(pkg))
        {
            var t2 = RemainingBudget();
            if (t2 > TimeSpan.Zero)
            {
                try
                {
                    var r2 = await exec(adbExecutable, new[] { "-s", serial, "shell", "dumpsys", "activity", "exit-info", pkg }, t2, CancellationToken.None).ConfigureAwait(false);
                    if (!r2.TimedOut && r2.ExitCode == 0)
                    {
                        anySucceeded = true;
                        var text = (r2.Stdout ?? "").Trim();
                        if (text.Length > 0)
                            sections.Add($"[exit info]\n{text}");
                    }
                }
                catch { }
            }
        }

        // 2.3 events buffer（过滤 am_proc_died / am_kill / am_crash）
        var t3 = RemainingBudget();
        if (t3 > TimeSpan.Zero)
        {
            try
            {
                var r3 = await exec(adbExecutable, new[] { "-s", serial, "logcat", "-b", "events", "-d", "-t", "100" }, t3, CancellationToken.None).ConfigureAwait(false);
                if (!r3.TimedOut && r3.ExitCode == 0)
                {
                    anySucceeded = true;
                    var filtered = FilterEventsLines(r3.Stdout);
                    if (filtered.Length > 0)
                        sections.Add($"[events filtered]\n{filtered}");
                }
            }
            catch { }
        }

        if (!anySucceeded)
        {
            return new AdbDiagnosticsOutcome(
                Attempted: true,
                Collected: false,
                Diagnostics: null,
                StderrNotice: $"[诊断] {exitLabel}：未能确定唯一 adb 设备或采集失败，跳过自动诊断");
        }

        var combined = sections.Count > 0 ? string.Join("\n\n", sections) : "[crash buffer]\n(无崩溃日志)";
        combined = TruncateUtf8(combined, maxBytes);

        return new AdbDiagnosticsOutcome(
            Attempted: true,
            Collected: true,
            Diagnostics: combined,
            StderrNotice: $"[诊断] {exitLabel}：已自动收集 crash buffer（详见 diagnostics）");
    }

    public static string TruncateUtf8(string text, int maxBytes)
    {
        if (string.IsNullOrEmpty(text) || maxBytes <= 0) return "";
        var utf8 = new UTF8Encoding(false);
        var bytes = utf8.GetBytes(text);
        if (bytes.Length <= maxBytes) return text;

        const string suffix = "\n... [已截断，超过 32 KiB 上限]";
        var suffixBytes = utf8.GetBytes(suffix);
        int keep = Math.Max(0, maxBytes - suffixBytes.Length);
        // 回退到完整 UTF-8 字符边界
        while (keep > 0 && (bytes[keep] & 0xC0) == 0x80)
            keep--;
        return utf8.GetString(bytes, 0, keep) + suffix;
    }

    public static async Task<AdbCommandResult> DefaultProcessRunnerAsync(
        string adbExecutable,
        IReadOnlyList<string> args,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = adbExecutable,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var proc = new Process { StartInfo = psi };
        try
        {
            proc.Start();
        }
        catch (Exception ex)
        {
            return new AdbCommandResult(-1, "", ex.Message, false);
        }

        var outTask = proc.StandardOutput.ReadToEndAsync();
        var errTask = proc.StandardError.ReadToEndAsync();

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(timeout);
        try
        {
            await proc.WaitForExitAsync(linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            return new AdbCommandResult(-1, "", "timeout", true);
        }

        string stdout = "";
        string stderr = "";
        try { stdout = await outTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        try { stderr = await errTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        return new AdbCommandResult(proc.ExitCode, stdout, stderr, false);
    }
}
