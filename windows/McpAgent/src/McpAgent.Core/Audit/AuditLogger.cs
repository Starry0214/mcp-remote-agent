using System.Collections.Concurrent;
using System.Text.Json;
using McpAgent.Core.Security;

namespace McpAgent.Core.Audit;

public sealed class AuditEntry
{
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;
    public string Level { get; set; } = "INFO";
    public string Category { get; set; } = "system";
    public string RequestId { get; set; } = "";
    public string ToolName { get; set; } = "";
    public string Summary { get; set; } = "";
    public string Status { get; set; } = "";
    public long DurationMs { get; set; }
}

public sealed class AuditLogger
{
    private readonly string _logDir;
    private readonly long _maxBytes;
    private readonly int _backupCount;
    private readonly object _fileLock = new();
    private readonly ConcurrentQueue<AuditEntry> _recent = new();
    private const int MaxRecent = 1000;

    public string LogDir => _logDir;

    public AuditLogger(string logDir, long maxBytes = 10 * 1024 * 1024, int backupCount = 5)
    {
        _logDir = logDir;
        _maxBytes = maxBytes;
        _backupCount = Math.Max(1, backupCount);
        Directory.CreateDirectory(_logDir);
    }

    public IReadOnlyList<AuditEntry> GetRecent() => _recent.ToArray().Reverse().ToList();

    public void Log(string level, string category, string summary, string toolName = "", string requestId = "", string status = "", long durationMs = 0)
    {
        var entry = new AuditEntry
        {
            Timestamp = DateTimeOffset.UtcNow,
            Level = level,
            Category = category,
            RequestId = requestId,
            ToolName = toolName,
            Summary = SecurityRedactor.Redact(summary),
            Status = status,
            DurationMs = durationMs
        };

        _recent.Enqueue(entry);
        while (_recent.Count > MaxRecent) _recent.TryDequeue(out _);

        var line = JsonSerializer.Serialize(entry) + Environment.NewLine;
        var path = Path.Combine(_logDir, "audit.jsonl");
        lock (_fileLock)
        {
            RotateIfNeeded(path);
            File.AppendAllText(path, line);
        }
    }

    public long TotalLogBytes()
    {
        try
        {
            return Directory.EnumerateFiles(_logDir, "audit*.jsonl").Sum(f => new FileInfo(f).Length);
        }
        catch { return 0; }
    }

    private void RotateIfNeeded(string currentPath)
    {
        if (!File.Exists(currentPath)) return;
        if (new FileInfo(currentPath).Length < _maxBytes) return;

        for (int i = _backupCount - 1; i >= 1; i--)
        {
            var src = $"{currentPath}.{i}";
            var dst = $"{currentPath}.{i + 1}";
            if (File.Exists(src)) File.Move(src, dst, true);
        }
        File.Move(currentPath, $"{currentPath}.1", true);
    }
}
