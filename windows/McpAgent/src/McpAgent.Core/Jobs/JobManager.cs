using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace McpAgent.Core.Jobs;

public sealed class ManagedJob : INotifyPropertyChanged
{
    private readonly object _sync = new();
    private readonly List<byte> _stdout = new();
    private readonly List<byte> _stderr = new();

    public string JobId { get; init; } = "";
    public string ToolName { get; init; } = "run_command";
    public string Description { get; init; } = "";
    public string ClientName { get; init; } = "unknown";
    public string Command { get; init; } = "";
    public string Cwd { get; init; } = ".";
    public string Shell { get; init; } = "powershell";
    public int TimeoutSeconds { get; init; }
    public int? Pid { get; set; }
    public string Status { get; set; } = "queued";
    public int? ExitCode { get; set; }
    public DateTimeOffset StartedAt { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? EndedAt { get; set; }
    public bool TimedOut { get; set; }
    public bool Cancelled { get; set; }
    public string SessionId { get; init; } = "";
    public string? LockKey { get; init; }
    public string? LeaseToken { get; init; }
    public string? ResultFileFullPath { get; init; }
    public string? ResultFileDisplay { get; init; }
    public bool ResultFilePreExists { get; init; }
    public DateTimeOffset? ResultFilePreMtimeUtc { get; init; }
    public long? ResultFilePreSize { get; init; }
    public string? ResultFilePreSha256 { get; init; }
    public string? ResultStatus { get; set; }
    public string? ResultContent { get; set; }
    public bool ResultTruncated { get; set; }
    public string? ResultError { get; set; }
    public string? PartialSideEffectHint { get; set; }
    public bool StdoutTruncated { get; private set; }
    public bool StderrTruncated { get; private set; }
    public long StdoutTotalBytes { get; private set; }
    public long StderrTotalBytes { get; private set; }
    public int MaxBufferBytes { get; init; } = 1024 * 1024;
    public TaskCompletionSource<bool> Done { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    internal Process? ProcessRef { get; set; }
    internal WindowsJobObject? JobObjectRef { get; set; }
    internal Func<bool>? ExternalCancelCallback { get; set; }
    internal Action? ReleaseLeaseCallback { get; set; }
    internal Action<ManagedJob>? PopulateResultFileCallback { get; set; }
    private readonly object _stateLock = new();
    private readonly object _resultLock = new();
    private int _leaseReleased;
    private bool _resultPopulated;

    internal bool TryMarkTerminalState(string status, int exitCode, string? partialSideEffectHint = null)
    {
        lock (_stateLock)
        {
            if (Status is "succeeded" or "failed" or "cancelled" or "timeout")
                return false;
            ExitCode = exitCode;
            EndedAt = DateTimeOffset.UtcNow;
            Status = status;
            if (!string.IsNullOrEmpty(partialSideEffectHint))
                PartialSideEffectHint = partialSideEffectHint;
            return true;
        }
    }

    internal void ReleaseLeaseOnce()
    {
        if (Interlocked.Exchange(ref _leaseReleased, 1) == 0)
        {
            try { ReleaseLeaseCallback?.Invoke(); } catch { }
        }
    }

    internal void PopulateResultOnce()
    {
        lock (_resultLock)
        {
            if (_resultPopulated) return;
            _resultPopulated = true;
            try { PopulateResultFileCallback?.Invoke(this); } catch { }
        }
    }

    public long DurationMs => Math.Max(0L, (long)(((EndedAt ?? DateTimeOffset.UtcNow) - StartedAt).TotalMilliseconds));
    public string CategoryLabel => TaskCategoryBuilder.Classify(this).Label;
    public string CategoryTooltip => TaskCategoryBuilder.Classify(this).Tooltip;
    public string? ExitHint => ExitHints.Describe(ExitCode);
    public string? Diagnostics { get; set; }
    public string? Notes { get; set; }
    internal int DiagnosticsTriggered;
    public string StartedAtText => FormatStartTime(StartedAt, DateTimeOffset.Now);
    public string DurationText => FormatDuration(DurationMs);
    public bool Truncated => StdoutTruncated || StderrTruncated;
    public int? RemainingSeconds
    {
        get
        {
            if (TimeoutSeconds <= 0 || EndedAt is not null) return null;
            double rem = TimeoutSeconds - (DateTimeOffset.UtcNow - StartedAt).TotalSeconds;
            return Math.Max(0, (int)Math.Ceiling(rem));
        }
    }
    public event PropertyChangedEventHandler? PropertyChanged;

    private static readonly string[] DisplayPropertyNames =
    {
        nameof(JobId), nameof(ToolName), nameof(CategoryLabel), nameof(CategoryTooltip),
        nameof(Description), nameof(ClientName),
        nameof(StartedAtText), nameof(DurationText), nameof(Command),
        nameof(Pid), nameof(Status), nameof(ExitCode), nameof(Truncated)
    };

    /// <summary>UI 定时刷新时调用：通知 DataGrid 重新读取显示属性，避免 Items.Refresh() 重置滚动位置。</summary>
    public void NotifyDisplayChanged()
    {
        var handler = PropertyChanged;
        if (handler is null) return;
        foreach (var name in DisplayPropertyNames)
            handler(this, new PropertyChangedEventArgs(name));
    }

    public static string FormatDuration(long ms)
    {
        if (ms < 0) ms = 0;
        if (ms < 60_000)
            return $"{ms / 1000.0:F1} 秒";
        long totalSeconds = ms / 1000;
        if (totalSeconds < 3_600)
            return $"{totalSeconds / 60} 分 {totalSeconds % 60:D2} 秒";
        long hours = totalSeconds / 3_600;
        long minutes = (totalSeconds % 3_600) / 60;
        return $"{hours} 时 {minutes:D2} 分";
    }

    public static string FormatStartTime(DateTimeOffset dt, DateTimeOffset now)
    {
        var localDt = dt.ToLocalTime();
        var localNow = now.ToLocalTime();
        return localDt.Date == localNow.Date
            ? localDt.ToString("HH:mm:ss")
            : localDt.ToString("MM-dd HH:mm:ss");
    }

    public void AppendStdout(string line) => Append(_stdout, Encoding.UTF8.GetBytes(line + Environment.NewLine), true);
    public void AppendStderr(string line) => Append(_stderr, Encoding.UTF8.GetBytes(line + Environment.NewLine), false);

    private void Append(List<byte> buf, byte[] data, bool isStdout)
    {
        lock (_sync)
        {
            if (isStdout) StdoutTotalBytes += data.Length;
            else StderrTotalBytes += data.Length;

            int remain = MaxBufferBytes - buf.Count;
            if (remain > 0)
            {
                int take = Math.Min(remain, data.Length);
                buf.AddRange(data.AsSpan(0, take).ToArray());
            }
            if (data.Length > Math.Max(0, remain))
            {
                if (isStdout) StdoutTruncated = true;
                else StderrTruncated = true;
            }
        }
    }

    public (string Stdout, string Stderr, string NextCursor, bool HasMore) ReadSlice(int outCursor, int errCursor, int maxChunk = 65536)
    {
        lock (_sync)
        {
            outCursor = Math.Clamp(outCursor, 0, _stdout.Count);
            errCursor = Math.Clamp(errCursor, 0, _stderr.Count);
            int outTake = Math.Min(maxChunk, _stdout.Count - outCursor);
            int errTake = Math.Min(maxChunk, _stderr.Count - errCursor);
            var outText = outTake > 0 ? Encoding.UTF8.GetString(_stdout.Skip(outCursor).Take(outTake).ToArray()) : "";
            var errText = errTake > 0 ? Encoding.UTF8.GetString(_stderr.Skip(errCursor).Take(errTake).ToArray()) : "";
            int nOut = outCursor + outTake;
            int nErr = errCursor + errTake;
            bool hasMore = nOut < _stdout.Count || nErr < _stderr.Count;
            return (outText, errText, $"{nOut}:{nErr}", hasMore);
        }
    }

    public (string Stdout, string Stderr, string NextCursor, int StdoutCursor, int StderrCursor, bool HasMore, bool StdoutTruncated, bool StderrTruncated) ReadSliceDetailed(int outCursor, int errCursor, int maxChunk = 65536)
    {
        lock (_sync)
        {
            outCursor = Math.Clamp(outCursor, 0, _stdout.Count);
            errCursor = Math.Clamp(errCursor, 0, _stderr.Count);
            int outTake = Math.Min(maxChunk, _stdout.Count - outCursor);
            int errTake = Math.Min(maxChunk, _stderr.Count - errCursor);
            var outText = outTake > 0 ? Encoding.UTF8.GetString(_stdout.Skip(outCursor).Take(outTake).ToArray()) : "";
            var errText = errTake > 0 ? Encoding.UTF8.GetString(_stderr.Skip(errCursor).Take(errTake).ToArray()) : "";
            int nOut = outCursor + outTake;
            int nErr = errCursor + errTake;
            bool hasMore = nOut < _stdout.Count || nErr < _stderr.Count;
            return (outText, errText, $"{nOut}:{nErr}", nOut, nErr, hasMore, StdoutTruncated, StderrTruncated);
        }
    }

    internal string ReadStderrSnapshot()
    {
        lock (_sync)
        {
            return _stderr.Count > 0 ? Encoding.UTF8.GetString(_stderr.ToArray()) : "";
        }
    }

    public object ToStatusDto() => new
    {
        job_id = JobId,
        tool_name = ToolName,
        description = Description,
        client_name = ClientName,
        command = Command,
        cwd = Cwd,
        shell = Shell,
        pid = Pid,
        status = Status,
        exit_code = ExitCode,
        exit_hint = ExitHint,
        diagnostics = Diagnostics,
        notes = Notes,
        started_at = StartedAt.ToString("O"),
        ended_at = EndedAt?.ToString("O"),
        duration_ms = DurationMs,
        stdout_bytes = StdoutTotalBytes,
        stderr_bytes = StderrTotalBytes,
        output_bytes = StdoutTotalBytes + StderrTotalBytes,
        truncated = Truncated,
        timed_out = TimedOut,
        cancelled = Cancelled,
        timeout_seconds = TimeoutSeconds,
        remaining_seconds = RemainingSeconds,
        session_id = string.IsNullOrEmpty(SessionId) ? null : SessionId,
        lock_key = LockKey,
        result_status = ResultStatus,
        partial_side_effect_hint = PartialSideEffectHint
    };
}

/// <summary>按行缓冲原始字节并执行 UTF-8 严格优先 -> 回退代码页(GBK/936) -> 替换字符 的自适应解码。</summary>
public sealed class OutputLineDecoder
{
    public const int MaxLineBytes = 64 * 1024;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly UTF8Encoding LossyUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false);

    private readonly Encoding _fallback;
    private readonly List<byte> _pending = new(256);

    static OutputLineDecoder()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    public OutputLineDecoder(Encoding? fallbackEncoding = null)
    {
        _fallback = fallbackEncoding ?? ResolveFallbackEncoding("auto");
    }

    public static Encoding ResolveFallbackEncoding(string? configured)
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        var val = (configured ?? "auto").Trim().ToLowerInvariant();
        if (val is "utf-8" or "utf8")
            return StrictUtf8;
        if (val is "gbk" or "936" or "cp936" or "gb2312")
        {
            try { return Encoding.GetEncoding(936, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback); }
            catch { return StrictUtf8; }
        }
        try
        {
            int oem = CultureInfo.CurrentCulture.TextInfo.OEMCodePage;
            if (oem > 0 && oem != 65001)
                return Encoding.GetEncoding(oem, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
        }
        catch { }
        try { return Encoding.GetEncoding(936, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback); }
        catch { return StrictUtf8; }
    }

    public static string DecodeLine(ReadOnlySpan<byte> rawLine, Encoding fallback)
    {
        if (rawLine.IsEmpty) return "";
        if (rawLine[^1] == (byte)'\r')
            rawLine = rawLine[..^1];
        if (rawLine.IsEmpty) return "";
        var arr = rawLine.ToArray();
        try
        {
            return StrictUtf8.GetString(arr);
        }
        catch (DecoderFallbackException)
        {
            try
            {
                return fallback.GetString(arr);
            }
            catch
            {
                return LossyUtf8.GetString(arr);
            }
        }
    }

    public List<string> Feed(ReadOnlySpan<byte> chunk)
    {
        var lines = new List<string>();
        int start = 0;
        for (int i = 0; i < chunk.Length; i++)
        {
            if (chunk[i] == (byte)'\n')
            {
                int len = i - start;
                if (len > 0)
                    _pending.AddRange(chunk.Slice(start, len).ToArray());
                lines.Add(DecodeLine(_pending.ToArray(), _fallback));
                _pending.Clear();
                start = i + 1;
            }
            else if (_pending.Count + (i - start) + 1 >= MaxLineBytes)
            {
                int len = i - start + 1;
                _pending.AddRange(chunk.Slice(start, len).ToArray());
                lines.Add(DecodeLine(_pending.ToArray(), _fallback));
                _pending.Clear();
                start = i + 1;
            }
        }
        if (start < chunk.Length)
            _pending.AddRange(chunk[start..].ToArray());
        return lines;
    }

    public string? Flush()
    {
        if (_pending.Count == 0) return null;
        var text = DecodeLine(_pending.ToArray(), _fallback);
        _pending.Clear();
        return text;
    }
}

public sealed class JobManager
{
    private readonly ConcurrentDictionary<string, ManagedJob> _jobs = new();
    private readonly object _startLock = new();
    private readonly int _maxOutputBytes;
    private static readonly System.Text.RegularExpressions.Regex SessionIdPattern =
        new(@"^[A-Za-z0-9._-]{1,128}\z", System.Text.RegularExpressions.RegexOptions.Compiled);

    public int MaxRunningJobs { get; set; } = 32;
    public int MaxCompletedJobsRetained { get; set; } = 200;

    public static bool IsValidSessionId(string? sessionId)
        => !string.IsNullOrEmpty(sessionId) && SessionIdPattern.IsMatch(sessionId);

    static JobManager()
    {
        // .NET on Windows needs the code-pages provider before Encoding.GetEncoding(936).
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    public JobManager(int maxOutputBytes = 1024 * 1024)
    {
        _maxOutputBytes = maxOutputBytes;
    }

    public const string DefaultMsysArgConvExcl = "/data/;/system/;/vendor/;/storage/;/sdcard/;/mnt/;/proc/;/sys/;/dev/;/apex/;/product/;/odm/;/root/;/init/";
    public const string DefaultJavaToolOptions = "-Dsun.stdout.encoding=UTF-8 -Dsun.stderr.encoding=UTF-8 -Dstdout.encoding=UTF-8 -Dstderr.encoding=UTF-8";

    public static int ResolveTimeoutSeconds(bool background, int? requested, int defaultTimeoutSeconds, int maxTimeoutSeconds)
    {
        int maxT = Math.Max(1, maxTimeoutSeconds);
        int defT = Math.Clamp(defaultTimeoutSeconds, 1, maxT);
        if (background)
        {
            if (!requested.HasValue || requested.Value <= 0)
                return 0;
            return Math.Clamp(requested.Value, 1, maxT);
        }
        if (!requested.HasValue || requested.Value <= 0)
            return defT;
        return Math.Clamp(requested.Value, 1, maxT);
    }

    public static string MergeMsysArgConvExcl(string? existing)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var parts = new List<string>();
        foreach (var src in new[] { existing, DefaultMsysArgConvExcl })
        {
            if (string.IsNullOrWhiteSpace(src)) continue;
            foreach (var token in src.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (seen.Add(token))
                    parts.Add(token);
            }
        }
        return string.Join(';', parts);
    }

    private static async Task PumpStreamAsync(Stream stream, OutputLineDecoder decoder, Action<string> onLine)
    {
        var buffer = new byte[8192];
        try
        {
            while (true)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length)).ConfigureAwait(false);
                if (read <= 0) break;
                var lines = decoder.Feed(buffer.AsSpan(0, read));
                foreach (var line in lines)
                    onLine(line);
            }
            var tail = decoder.Flush();
            if (tail is not null)
                onLine(tail);
        }
        catch { }
    }

    public string AdbExecutable { get; set; } = "adb";
    public AdbCommandRunner? AdbRunnerOverride { get; set; }

    public int ActiveCount => _jobs.Values.Count(j => j.Status == "running");
    public int QueuedCount => _jobs.Values.Count(j => j.Status == "queued");
    public IReadOnlyList<ManagedJob> ListAll() => _jobs.Values.OrderByDescending(j => j.StartedAt).ToList();
    public ManagedJob? GetJob(string jobId) => _jobs.TryGetValue(jobId, out var j) ? j : null;

    public (IReadOnlyList<ManagedJob> Jobs, bool SessionFilterApplied, string? Reason) ListJobs(
        string? sessionId,
        bool sessionOnly = true,
        string? status = "all",
        int limit = 20)
    {
        int clampedLimit = Math.Clamp(limit, 1, 100);
        var normalizedStatus = (status ?? "all").Trim().ToLowerInvariant();
        IEnumerable<ManagedJob> query = _jobs.Values;

        bool sessionFilterApplied = false;
        string? reason = null;
        if (sessionOnly)
        {
            if (IsValidSessionId(sessionId))
            {
                query = query.Where(j => string.Equals(j.SessionId, sessionId, StringComparison.Ordinal));
                sessionFilterApplied = true;
            }
            else
            {
                reason = "missing_session_id";
            }
        }

        if (normalizedStatus == "running")
        {
            query = query.Where(j => j.Status is "queued" or "running");
        }

        var list = query.OrderByDescending(j => j.StartedAt).Take(clampedLimit).ToList();
        return (list, sessionFilterApplied, reason);
    }

    private void PruneCompletedJobs()
    {
        if (MaxCompletedJobsRetained <= 0) return;
        var finished = _jobs.Values
            .Where(j => j.Status is "succeeded" or "failed" or "cancelled" or "timeout")
            .OrderBy(j => j.EndedAt ?? j.StartedAt)
            .ToList();
        int toRemove = finished.Count - MaxCompletedJobsRetained;
        for (int i = 0; i < toRemove; i++)
        {
            _jobs.TryRemove(finished[i].JobId, out _);
        }
    }

    public ManagedJob RegisterExternalJob(
        string toolName,
        string description,
        string command,
        string cwd,
        string clientName,
        Func<bool> cancelCallback)
    {
        var job = new ManagedJob
        {
            JobId = $"job_{Guid.NewGuid():N}"[..16],
            ToolName = toolName,
            Description = description,
            Command = command,
            Cwd = cwd,
            Shell = "filebox",
            ClientName = clientName,
            MaxBufferBytes = _maxOutputBytes,
            Status = "running",
            ExternalCancelCallback = cancelCallback
        };
        _jobs[job.JobId] = job;
        return job;
    }

    public void CompleteExternalJob(string jobId, string status, int exitCode, string? stdoutLine = null, string? stderrLine = null)
    {
        var job = GetJob(jobId);
        if (job is null) return;
        if (!string.IsNullOrEmpty(stdoutLine)) job.AppendStdout(stdoutLine);
        if (!string.IsNullOrEmpty(stderrLine)) job.AppendStderr(stderrLine);
        job.Cancelled = status == "cancelled";
        job.TryMarkTerminalState(status, exitCode);
        job.Done.TrySetResult(true);
        PruneCompletedJobs();
    }

    public ManagedJob StartCommand(
        string command,
        string cwdFullPath,
        string cwdDisplay,
        string shell,
        int timeoutSeconds,
        string clientName,
        string? description = null,
        IReadOnlyDictionary<string, string>? callerEnv = null,
        string? fallbackOutputEncoding = "auto",
        bool autoJavaUtf8 = true,
        bool autoAdbDiagnostics = true,
        string? sessionId = null,
        string? lockKey = null,
        string? leaseToken = null,
        string? resultFileFullPath = null,
        string? resultFileDisplay = null,
        bool resultFilePreExists = false,
        DateTimeOffset? resultFilePreMtimeUtc = null,
        long? resultFilePreSize = null,
        string? resultFilePreSha256 = null,
        Action? releaseLeaseCallback = null,
        Action<ManagedJob>? populateResultFileCallback = null)
    {
        int effectiveTimeout = timeoutSeconds <= 0 ? 0 : timeoutSeconds;
        var validSessionId = IsValidSessionId(sessionId) ? sessionId! : "";
        var (exe, args, resolvedShell, extraEnv, prependPaths) = ResolveShell(shell, command);
        var job = new ManagedJob
        {
            JobId = $"job_{Guid.NewGuid():N}"[..16],
            Command = command,
            Description = string.IsNullOrWhiteSpace(description) ? TaskDescriptionBuilder.DescribeCommand(command) : description!,
            Cwd = cwdDisplay,
            Shell = resolvedShell,
            TimeoutSeconds = effectiveTimeout,
            ClientName = clientName,
            SessionId = validSessionId,
            LockKey = lockKey,
            LeaseToken = leaseToken,
            ResultFileFullPath = resultFileFullPath,
            ResultFileDisplay = resultFileDisplay,
            ResultFilePreExists = resultFilePreExists,
            ResultFilePreMtimeUtc = resultFilePreMtimeUtc,
            ResultFilePreSize = resultFilePreSize,
            ResultFilePreSha256 = resultFilePreSha256,
            ReleaseLeaseCallback = releaseLeaseCallback,
            PopulateResultFileCallback = populateResultFileCallback,
            MaxBufferBytes = _maxOutputBytes,
            Status = "running",
            Notes = AdbDiagnostics.DetectBackgroundAmpersandNote(command)
        };
        lock (_startLock)
        {
            if (ActiveCount + QueuedCount >= MaxRunningJobs)
                throw new InvalidOperationException($"已达到最大并发运行任务数上限 ({MaxRunningJobs})，请等待现有任务完成或取消后再试。");
            _jobs[job.JobId] = job;
        }

        var psi = new ProcessStartInfo
        {
            FileName = exe,
            WorkingDirectory = cwdFullPath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        // 1. Strip sensitive inherited env vars
        foreach (var key in psi.Environment.Keys.ToList())
        {
            if (key.Contains("TOKEN", StringComparison.OrdinalIgnoreCase) ||
                key.Contains("SECRET", StringComparison.OrdinalIgnoreCase) ||
                key.Contains("PASSWORD", StringComparison.OrdinalIgnoreCase) ||
                key.Contains("COOKIE", StringComparison.OrdinalIgnoreCase))
            {
                psi.Environment.Remove(key);
            }
        }

        // 2. Defaults
        psi.Environment["PYTHONUTF8"] = "1";
        psi.Environment["PYTHONIOENCODING"] = "utf-8";
        bool callerOverridesJavaOpts = callerEnv is not null && callerEnv.Keys.Any(k => string.Equals(k, "JAVA_TOOL_OPTIONS", StringComparison.OrdinalIgnoreCase));
        if (autoJavaUtf8 && !callerOverridesJavaOpts &&
            (!psi.Environment.TryGetValue("JAVA_TOOL_OPTIONS", out var existingJavaOpts) || string.IsNullOrWhiteSpace(existingJavaOpts)))
        {
            psi.Environment["JAVA_TOOL_OPTIONS"] = DefaultJavaToolOptions;
        }

        // 3. Shell extraEnv (preserve & merge existing MSYS2_ARG_CONV_EXCL)
        foreach (var (k, v) in extraEnv)
        {
            if (string.Equals(k, "MSYS2_ARG_CONV_EXCL", StringComparison.OrdinalIgnoreCase))
            {
                psi.Environment.TryGetValue("MSYS2_ARG_CONV_EXCL", out var existingExcl);
                psi.Environment["MSYS2_ARG_CONV_EXCL"] = MergeMsysArgConvExcl(existingExcl);
            }
            else
            {
                psi.Environment[k] = v;
            }
        }

        // 4. Caller env (highest priority for user vars)
        if (callerEnv is not null)
        {
            foreach (var (k, v) in callerEnv)
                psi.Environment[k] = v;
        }

        // 5. Authoritative MCP_SESSION_ID (double-validated, never spoofable by callerEnv)
        if (!string.IsNullOrEmpty(validSessionId))
            psi.Environment["MCP_SESSION_ID"] = validSessionId;
        else
            psi.Environment.Remove("MCP_SESSION_ID");

        if (prependPaths.Count > 0)
        {
            var currentPath = psi.Environment.TryGetValue("PATH", out var pVal) && pVal is not null ? pVal : "";
            var prefix = string.Join(Path.PathSeparator, prependPaths);
            psi.Environment["PATH"] = string.IsNullOrEmpty(currentPath) ? prefix : $"{prefix}{Path.PathSeparator}{currentPath}";
        }

        var fallbackEnc = OutputLineDecoder.ResolveFallbackEncoding(fallbackOutputEncoding);
        var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        var jobObj = new WindowsJobObject();
        job.ProcessRef = proc;
        job.JobObjectRef = jobObj;

        try
        {
            proc.Start();
            job.Pid = proc.Id;
            jobObj.AssignProcess(proc);
        }
        catch (Exception ex)
        {
            job.AppendStderr($"启动进程失败: {ex.Message}");
            job.TryMarkTerminalState("failed", -1);
            job.ProcessRef = null;
            job.JobObjectRef = null;
            try { proc.Kill(entireProcessTree: true); } catch { }
            try { jobObj.Dispose(); } catch { }
            try { proc.Dispose(); } catch { }
            job.ReleaseLeaseOnce();
            job.Done.TrySetResult(true);
            PruneCompletedJobs();
            throw;
        }

        var outTask = PumpStreamAsync(proc.StandardOutput.BaseStream, new OutputLineDecoder(fallbackEnc), job.AppendStdout);
        var errTask = PumpStreamAsync(proc.StandardError.BaseStream, new OutputLineDecoder(fallbackEnc), job.AppendStderr);

        _ = Task.Run(async () =>
        {
            try
            {
                if (effectiveTimeout <= 0)
                {
                    await proc.WaitForExitAsync().ConfigureAwait(false);
                }
                else
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(effectiveTimeout));
                    await proc.WaitForExitAsync(cts.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                job.TimedOut = true;
                TerminateTree(job);
                using var killWaitCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                try { await proc.WaitForExitAsync(killWaitCts.Token).ConfigureAwait(false); } catch { }
            }
            finally
            {
                try { await Task.WhenAll(outTask, errTask).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); } catch { }
                int exitCode = -1;
                try { exitCode = proc.HasExited ? proc.ExitCode : -1; } catch { }
                var finalStatus = job.Cancelled ? "cancelled"
                    : job.TimedOut ? "timeout"
                    : exitCode == 0 ? "succeeded"
                    : "failed";
                string? sideEffectHint = job.TimedOut
                    ? "命令已超时并尝试终止进程树，但此前产生的磁盘/设备/外部副作用可能未回滚，重试前请先核对现场状态。"
                    : null;
                job.TryMarkTerminalState(finalStatus, exitCode, sideEffectHint);

                if (AdbDiagnostics.ShouldTrigger(autoAdbDiagnostics, job.Cancelled, job.TimedOut, job.ExitCode, job.ReadStderrSnapshot(), job.Command) &&
                    Interlocked.Exchange(ref job.DiagnosticsTriggered, 1) == 0)
                {
                    try
                    {
                        var diagOutcome = await AdbDiagnostics.CollectAsync(
                            job.Command,
                            job.ExitCode,
                            callerEnv,
                            AdbExecutable,
                            AdbRunnerOverride).ConfigureAwait(false);
                        job.Diagnostics = diagOutcome.Diagnostics;
                        if (!string.IsNullOrEmpty(diagOutcome.StderrNotice))
                            job.AppendStderr(diagOutcome.StderrNotice);
                    }
                    catch
                    {
                        // 诊断异常绝不影响主任务结果
                    }
                }

                job.PopulateResultOnce();
                job.ReleaseLeaseOnce();
                job.Done.TrySetResult(true);
                PruneCompletedJobs();
                try { jobObj.Dispose(); } catch { }
                try { proc.Dispose(); } catch { }
            }
        });

        return job;
    }

    public object CancelJob(string jobId)
    {
        var job = GetJob(jobId);
        if (job is null)
            return new { found = false, job_id = jobId, status = "not_found", already_finished = false, description = "任务不存在" };
        if (job.Status is "succeeded" or "failed" or "cancelled" or "timeout")
            return new { found = true, job_id = jobId, description = job.Description, status = job.Status, already_finished = true, cancelled = job.Cancelled };

        job.Cancelled = true;
        if (job.ExternalCancelCallback is not null)
        {
            try { job.ExternalCancelCallback(); } catch { }
            job.Done.Task.Wait(TimeSpan.FromSeconds(5));
            if (job.Status is "queued" or "running")
            {
                job.ExitCode = -1;
                job.EndedAt = DateTimeOffset.UtcNow;
                job.Status = "cancelled";
                job.Done.TrySetResult(true);
            }
            return new { found = true, job_id = jobId, description = job.Description, status = job.Status, already_finished = false, cancelled = true, exit_code = job.ExitCode };
        }

        TerminateTree(job);
        job.Done.Task.Wait(TimeSpan.FromSeconds(5));
        if (job.TryMarkTerminalState("cancelled", -1))
        {
            job.AppendStderr("取消任务时未检测到可结束的活动进程，已强制标记为已取消。");
            job.ProcessRef = null;
            job.JobObjectRef = null;
            job.PopulateResultOnce();
            job.ReleaseLeaseOnce();
            job.Done.TrySetResult(true);
            PruneCompletedJobs();
        }
        return new { found = true, job_id = jobId, description = job.Description, status = job.Status, already_finished = false, cancelled = true, exit_code = job.ExitCode };
    }

    public void CancelAll()
    {
        foreach (var j in _jobs.Values.Where(j => j.Status is "queued" or "running"))
            CancelJob(j.JobId);
    }

    private static void TerminateTree(ManagedJob job)
    {
        try
        {
            if (OperatingSystem.IsWindows())
                job.JobObjectRef?.Terminate(1);
            job.ProcessRef?.Kill(entireProcessTree: true);
        }
        catch { }
    }

    public static string? ResolveBashPath(string? baseDirectory = null)
    {
        var envPath = Environment.GetEnvironmentVariable("MCP_AGENT_BASH_PATH");
        if (!string.IsNullOrWhiteSpace(envPath) && File.Exists(envPath))
            return Path.GetFullPath(envPath);

        if (OperatingSystem.IsWindows())
        {
            var appBase = string.IsNullOrWhiteSpace(baseDirectory) ? AppContext.BaseDirectory : baseDirectory;
            var bundledCandidates = new[]
            {
                Path.Combine(appBase, "bash", "usr", "bin", "bash.exe"),
                Path.Combine(appBase, "bash", "bin", "bash.exe"),
            };
            foreach (var c in bundledCandidates)
            {
                if (File.Exists(c)) return Path.GetFullPath(c);
            }

            var knownCandidates = new List<string>
            {
                @"C:\Program Files\Git\bin\bash.exe",
                @"C:\Program Files (x86)\Git\bin\bash.exe",
            };
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                knownCandidates.Add(Path.Combine(localAppData, "Programs", "Git", "bin", "bash.exe"));
            }
            foreach (var c in knownCandidates)
            {
                if (File.Exists(c)) return Path.GetFullPath(c);
            }

            var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
            foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            {
                var trimmed = dir.Trim();
                var gitExe = Path.Combine(trimmed, "git.exe");
                if (File.Exists(gitExe))
                {
                    var parent = Directory.GetParent(trimmed)?.FullName;
                    if (parent is not null)
                    {
                        var derived = Path.Combine(parent, "bin", "bash.exe");
                        if (File.Exists(derived)) return Path.GetFullPath(derived);
                    }
                }
            }
            return null;
        }

        if (File.Exists("/bin/bash")) return "/bin/bash";
        if (File.Exists("/usr/bin/bash")) return "/usr/bin/bash";
        return null;
    }

    private static (string Exe, string[] Args, string Label, Dictionary<string, string> ExtraEnv, List<string> PrependPaths) ResolveShell(string shell, string command)
    {
        var s = (shell ?? "auto").Trim().ToLowerInvariant();
        var extraEnv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var prependPaths = new List<string>();

        if (OperatingSystem.IsWindows())
        {
            if (s == "bash")
            {
                var bashExe = ResolveBashPath();
                if (bashExe is null)
                    throw new FileNotFoundException("未找到可用的 Git Bash (bash.exe)。请设置 MCP_AGENT_BASH_PATH，或确认应用目录 bash\\bin\\bash.exe 存在，或安装 Git for Windows。");

                extraEnv["LANG"] = "C.UTF-8";
                extraEnv["LC_ALL"] = "C.UTF-8";
                extraEnv["CHERE_INVOKING"] = "1";
                extraEnv["MSYS2_ARG_CONV_EXCL"] = DefaultMsysArgConvExcl;

                var bashDir = Path.GetDirectoryName(bashExe);
                if (bashDir is not null)
                {
                    var parent = Directory.GetParent(bashDir)?.FullName;
                    if (parent is not null)
                    {
                        var parentName = Path.GetFileName(parent);
                        var gitRoot = string.Equals(parentName, "usr", StringComparison.OrdinalIgnoreCase)
                            ? Directory.GetParent(parent)?.FullName ?? parent
                            : parent;
                        var usrBin = Path.Combine(gitRoot, "usr", "bin");
                        var binDir = Path.Combine(gitRoot, "bin");
                        if (Directory.Exists(usrBin)) prependPaths.Add(usrBin);
                        if (Directory.Exists(binDir)) prependPaths.Add(binDir);
                    }
                }
                return (bashExe, new[] { "--noprofile", "--norc", "-c", command }, "bash", extraEnv, prependPaths);
            }

            if (s == "cmd")
            {
                return ("cmd.exe", new[] { "/d", "/c", $"chcp 65001 >nul & {command}" }, "cmd", extraEnv, prependPaths);
            }

            const string psUtf8Prelude = "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false); $OutputEncoding = [Console]::OutputEncoding; chcp 65001 > $null; ";
            if (s == "pwsh")
            {
                return ("pwsh.exe", new[] { "-NoProfile", "-NonInteractive", "-Command", psUtf8Prelude + command }, "pwsh", extraEnv, prependPaths);
            }

            return ("powershell.exe", new[] { "-NoProfile", "-NonInteractive", "-Command", psUtf8Prelude + command }, "powershell", extraEnv, prependPaths);
        }

        if (s == "bash")
        {
            extraEnv["LANG"] = "C.UTF-8";
            extraEnv["LC_ALL"] = "C.UTF-8";
            var bashExe = ResolveBashPath() ?? "/bin/bash";
            return (bashExe, new[] { "--noprofile", "--norc", "-c", command }, "bash", extraEnv, prependPaths);
        }
        return ("/bin/sh", new[] { "-c", command }, "sh", extraEnv, prependPaths);
    }
}
