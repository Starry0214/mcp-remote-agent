using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using McpAgent.Core.Config;
using McpAgent.Core.Metrics;

namespace McpAgent.Core.Transfer;

public sealed class FileTransferRecord
{
    public string Id { get; set; } = "";
    public string Direction { get; set; } = "upload"; // upload | download
    public string LocalPath { get; set; } = "";
    public string FileName { get; set; } = "";
    public long SizeBytes { get; set; }
    public string Sha256 { get; set; } = "";
    public string Status { get; set; } = "queued"; // queued | hashing | transferring | completed | failed | canceled
    public long BytesDone { get; set; }
    public double SpeedBytesPerSec { get; set; }
    public int ActiveChunks { get; set; }
    public int ConcurrencyLimit { get; set; }
    public int ChunksTotal { get; set; }
    public int ChunksDone { get; set; }
    public string? UploadId { get; set; }
    public string? Code { get; set; }
    public string? Link { get; set; }
    public string? ExpireStyle { get; set; }
    public int ExpireValue { get; set; }
    public string? ExpiresAt { get; set; }
    public string? Error { get; set; }
    public string Initiator { get; set; } = "ui"; // ui | mcp
    public string? ClientName { get; set; }
    public string? JobId { get; set; }
    public string CreatedAt { get; set; } = DateTimeOffset.UtcNow.ToString("O");
    public string? CompletedAt { get; set; }
    public bool Overwrite { get; set; }
    public string? RetryInfo { get; set; }
    public bool InstantUpload { get; set; }

    public FileTransferRecord Clone() => (FileTransferRecord)MemberwiseClone();

    [JsonIgnore]
    public double ProgressPercent => SizeBytes > 0 ? Math.Clamp(BytesDone * 100.0 / SizeBytes, 0, 100) : (Status == "completed" ? 100 : 0);

    [JsonIgnore]
    public string StatusDisplay => Status switch
    {
        "queued" => "排队中",
        "hashing" => "校验中",
        "transferring" => Direction == "upload" ? "上传中" : "下载中",
        "completed" => InstantUpload ? "秒传完成" : "已完成",
        "failed" => "失败",
        "canceled" => "已取消",
        _ => Status
    };

    [JsonIgnore]
    public string DirectionDisplay => Direction == "upload" ? "上传" : "下载";

    [JsonIgnore]
    public string InitiatorDisplay => Initiator == "mcp" ? "MCP" : "本机";

    [JsonIgnore]
    public string SizeDisplay => FormatBytes(SizeBytes);

    [JsonIgnore]
    public string ProgressDisplay => $"{ProgressPercent:0.0}%";

    [JsonIgnore]
    public string SpeedDisplay =>
        Status is "transferring" or "hashing" && SpeedBytesPerSec > 0
            ? MetricsCollector.FormatRate(SpeedBytesPerSec)
            : "--";

    [JsonIgnore]
    public string ConcurrencyDisplay =>
        ConcurrencyLimit > 0 ? $"{ActiveChunks}/{ConcurrencyLimit}" : "--";

    [JsonIgnore]
    public string ChunksDisplay =>
        ChunksTotal > 0 ? $"{ChunksDone}/{ChunksTotal}" : "--";

    [JsonIgnore]
    public string EtaDisplay
    {
        get
        {
            if (Status != "transferring" || SpeedBytesPerSec <= 0 || SizeBytes <= BytesDone) return "--";
            var sec = (SizeBytes - BytesDone) / SpeedBytesPerSec;
            if (sec > 86400 * 7) return "--";
            var ts = TimeSpan.FromSeconds(sec);
            return ts.TotalHours >= 1 ? $"{(int)ts.TotalHours}:{ts.Minutes:D2}:{ts.Seconds:D2}" : $"{ts.Minutes:D2}:{ts.Seconds:D2}";
        }
    }

    [JsonIgnore]
    public string ExpiresAtDisplay
    {
        get
        {
            if (ExpireStyle == "forever") return "永久";
            if (ExpireStyle == "count") return $"限 {ExpireValue} 次";
            if (string.IsNullOrWhiteSpace(ExpiresAt)) return "--";
            if (DateTimeOffset.TryParse(ExpiresAt, out var dt))
                return dt.ToLocalTime().ToString("MM-dd HH:mm");
            return ExpiresAt;
        }
    }

    [JsonIgnore]
    public bool IsActive => Status is "queued" or "hashing" or "transferring";

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        double kb = bytes / 1024.0;
        if (kb < 1024) return $"{kb:0.1} KB";
        double mb = kb / 1024.0;
        if (mb < 1024) return $"{mb:0.2} MB";
        double gb = mb / 1024.0;
        return $"{gb:0.2} GB";
    }
}

public sealed class FileTransferService
{
    public const int MaxPersistedRecords = 200;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private readonly object _listLock = new();
    private readonly object _saveLock = new();
    private readonly List<FileTransferRecord> _records = new();
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _activeCts = new();
    private readonly string _storagePath;
    private readonly Func<FileboxClient> _clientFactory;

    public event Action<FileTransferRecord>? TransferChanged;
    public event Action<FileTransferRecord>? TransferFinished;

    public FileTransferService(
        AgentConfig config,
        string? storagePath = null,
        Func<FileboxClient>? clientFactory = null)
    {
        _storagePath = string.IsNullOrWhiteSpace(storagePath) ? AgentConfig.DefaultTransfersPath : storagePath;
        _clientFactory = clientFactory ?? (() => new FileboxClient(config.FileboxBaseUrl, config.FileboxUseProxy));
        LoadFromDisk();
    }

    public IReadOnlyList<FileTransferRecord> ListAll()
    {
        lock (_listLock)
        {
            return _records.Select(r => r.Clone()).ToList();
        }
    }

    public FileTransferRecord? GetById(string id)
    {
        lock (_listLock)
        {
            var r = _records.FirstOrDefault(x => x.Id == id);
            return r?.Clone();
        }
    }

    public FileTransferRecord EnqueueUpload(
        string fullLocalPath,
        string expireStyle = "day",
        int expireValue = 7,
        string initiator = "ui",
        string? clientName = null,
        string? jobId = null,
        Action<FileTransferRecord>? onFinished = null)
    {
        if (!File.Exists(fullLocalPath))
            throw new FileboxException($"本地文件不存在：{fullLocalPath}");
        if (!FileboxClient.IsValidExpireStyle(expireStyle))
            throw new FileboxException($"不支持的有效期类型：{expireStyle}");

        var fi = new FileInfo(fullLocalPath);
        var rec = new FileTransferRecord
        {
            Id = NewTransferId(),
            Direction = "upload",
            LocalPath = fullLocalPath,
            FileName = fi.Name,
            SizeBytes = fi.Length,
            Status = "queued",
            ExpireStyle = expireStyle,
            ExpireValue = expireStyle == "forever" ? 0 : Math.Max(1, expireValue),
            Initiator = initiator,
            ClientName = clientName,
            JobId = jobId,
            CreatedAt = DateTimeOffset.UtcNow.ToString("O")
        };

        AddRecord(rec);
        var cts = new CancellationTokenSource();
        _activeCts[rec.Id] = cts;

        _ = Task.Run(async () =>
        {
            try
            {
                using var client = _clientFactory();
                var result = await client.UploadFileAsync(
                    fullLocalPath,
                    rec.ExpireStyle ?? "day",
                    rec.ExpireValue,
                    p => UpdateFromProgress(rec.Id, p),
                    cts.Token).ConfigureAwait(false);

                FinalizeRecord(rec.Id, r =>
                {
                    r.Status = "completed";
                    r.BytesDone = result.SizeBytes;
                    r.SizeBytes = result.SizeBytes;
                    r.FileName = result.FileName;
                    r.Sha256 = result.Sha256;
                    r.UploadId = result.UploadId;
                    r.Code = result.Code;
                    r.Link = result.Link;
                    r.ChunksTotal = result.ChunksTotal;
                    r.ChunksDone = result.ChunksDone;
                    r.ExpiresAt = result.ExpiresAt;
                    r.InstantUpload = result.InstantUpload;
                    r.SpeedBytesPerSec = 0;
                    r.ActiveChunks = 0;
                    r.CompletedAt = DateTimeOffset.UtcNow.ToString("O");
                    r.Error = null;
                }, onFinished);
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested)
            {
                FinalizeRecord(rec.Id, r =>
                {
                    r.Status = "canceled";
                    r.SpeedBytesPerSec = 0;
                    r.ActiveChunks = 0;
                    r.Error = "用户已取消传输";
                    r.CompletedAt = DateTimeOffset.UtcNow.ToString("O");
                }, onFinished);
            }
            catch (OperationCanceledException ex)
            {
                FinalizeRecord(rec.Id, r =>
                {
                    r.Status = "failed";
                    r.SpeedBytesPerSec = 0;
                    r.ActiveChunks = 0;
                    r.Error = $"传输请求超时，请重试：{ex.Message}";
                    r.CompletedAt = DateTimeOffset.UtcNow.ToString("O");
                }, onFinished);
            }
            catch (Exception ex)
            {
                FinalizeRecord(rec.Id, r =>
                {
                    r.Status = "failed";
                    r.SpeedBytesPerSec = 0;
                    r.ActiveChunks = 0;
                    r.Error = ex.Message;
                    r.CompletedAt = DateTimeOffset.UtcNow.ToString("O");
                }, onFinished);
            }
            finally
            {
                if (_activeCts.TryRemove(rec.Id, out var removed))
                    removed.Dispose();
            }
        });

        return rec.Clone();
    }

    public FileTransferRecord EnqueueDownload(
        string rawCode,
        Func<FileboxDownloadInfo, string> resolveDestPath,
        string initialLocalPathDisplay,
        bool overwrite = false,
        string initiator = "ui",
        string? clientName = null,
        string? jobId = null,
        Action<FileTransferRecord>? onFinished = null)
    {
        var code = FileboxClient.ValidateCode(rawCode);
        var rec = new FileTransferRecord
        {
            Id = NewTransferId(),
            Direction = "download",
            LocalPath = initialLocalPathDisplay,
            FileName = $"取件码 {code}",
            Status = "queued",
            Code = code,
            Overwrite = overwrite,
            Initiator = initiator,
            ClientName = clientName,
            JobId = jobId,
            CreatedAt = DateTimeOffset.UtcNow.ToString("O")
        };

        AddRecord(rec);
        var cts = new CancellationTokenSource();
        _activeCts[rec.Id] = cts;

        _ = Task.Run(async () =>
        {
            try
            {
                using var client = _clientFactory();
                var result = await client.DownloadFileAsync(
                    code,
                    info =>
                    {
                        var dest = resolveDestPath(info);
                        UpdateRecord(rec.Id, r =>
                        {
                            r.LocalPath = dest;
                            r.FileName = info.FileName;
                            if (info.SizeBytes > 0) r.SizeBytes = info.SizeBytes;
                            r.Link = client.BuildShareLink(code);
                        });
                        return dest;
                    },
                    overwrite,
                    p => UpdateFromProgress(rec.Id, p),
                    cts.Token).ConfigureAwait(false);

                FinalizeRecord(rec.Id, r =>
                {
                    r.Status = "completed";
                    r.LocalPath = result.DestPath;
                    r.FileName = result.FileName;
                    r.SizeBytes = result.SizeBytes;
                    r.BytesDone = result.SizeBytes;
                    r.Sha256 = result.Sha256;
                    r.ChunksTotal = result.ChunksTotal;
                    r.ChunksDone = result.ChunksDone;
                    r.SpeedBytesPerSec = 0;
                    r.ActiveChunks = 0;
                    r.CompletedAt = DateTimeOffset.UtcNow.ToString("O");
                    r.Error = null;
                }, onFinished);
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested)
            {
                FinalizeRecord(rec.Id, r =>
                {
                    r.Status = "canceled";
                    r.SpeedBytesPerSec = 0;
                    r.ActiveChunks = 0;
                    r.Error = "用户已取消传输";
                    r.CompletedAt = DateTimeOffset.UtcNow.ToString("O");
                }, onFinished);
            }
            catch (OperationCanceledException ex)
            {
                FinalizeRecord(rec.Id, r =>
                {
                    r.Status = "failed";
                    r.SpeedBytesPerSec = 0;
                    r.ActiveChunks = 0;
                    r.Error = $"传输请求超时，请重试：{ex.Message}";
                    r.CompletedAt = DateTimeOffset.UtcNow.ToString("O");
                }, onFinished);
            }
            catch (Exception ex)
            {
                FinalizeRecord(rec.Id, r =>
                {
                    r.Status = "failed";
                    r.SpeedBytesPerSec = 0;
                    r.ActiveChunks = 0;
                    r.Error = ex.Message;
                    r.CompletedAt = DateTimeOffset.UtcNow.ToString("O");
                }, onFinished);
            }
            finally
            {
                if (_activeCts.TryRemove(rec.Id, out var removed))
                    removed.Dispose();
            }
        });

        return rec.Clone();
    }

    public bool Cancel(string transferId)
    {
        if (_activeCts.TryGetValue(transferId, out var cts))
        {
            try { cts.Cancel(); } catch { }
            return true;
        }
        return false;
    }

    public bool CancelByJobId(string jobId)
    {
        string? id;
        lock (_listLock)
        {
            id = _records.FirstOrDefault(r => r.JobId == jobId && r.IsActive)?.Id;
        }
        return id is not null && Cancel(id);
    }

    public void CancelAll()
    {
        foreach (var kv in _activeCts)
        {
            try { kv.Value.Cancel(); } catch { }
        }
    }

    public FileTransferRecord? Retry(string transferId)
    {
        FileTransferRecord? snapshot;
        lock (_listLock)
        {
            snapshot = _records.FirstOrDefault(r => r.Id == transferId)?.Clone();
        }
        if (snapshot is null || snapshot.IsActive) return null;

        if (snapshot.Direction == "upload")
        {
            return EnqueueUpload(
                snapshot.LocalPath,
                snapshot.ExpireStyle ?? "day",
                snapshot.ExpireValue <= 0 ? 7 : snapshot.ExpireValue,
                initiator: "ui");
        }
        if (!string.IsNullOrWhiteSpace(snapshot.Code))
        {
            var dest = snapshot.LocalPath;
            return EnqueueDownload(
                snapshot.Code,
                info => Directory.Exists(dest) ? Path.Combine(dest, info.FileName) : dest,
                dest,
                snapshot.Overwrite,
                initiator: "ui");
        }
        return null;
    }

    public bool Remove(string transferId)
    {
        if (_activeCts.ContainsKey(transferId))
            Cancel(transferId);

        bool removed;
        lock (_listLock)
        {
            removed = _records.RemoveAll(r => r.Id == transferId) > 0;
        }
        if (removed) SaveToDisk();
        return removed;
    }

    public int ClearCompleted()
    {
        int count;
        lock (_listLock)
        {
            count = _records.RemoveAll(r => r.Status is "completed" or "failed" or "canceled");
        }
        if (count > 0) SaveToDisk();
        return count;
    }

    private void AddRecord(FileTransferRecord rec)
    {
        FileTransferRecord snap;
        lock (_listLock)
        {
            _records.Insert(0, rec);
            if (_records.Count > MaxPersistedRecords)
                _records.RemoveRange(MaxPersistedRecords, _records.Count - MaxPersistedRecords);
            snap = rec.Clone();
        }
        SaveToDisk();
        TransferChanged?.Invoke(snap);
    }

    private void UpdateRecord(string id, Action<FileTransferRecord> mutate)
    {
        FileTransferRecord? snap = null;
        lock (_listLock)
        {
            var rec = _records.FirstOrDefault(r => r.Id == id);
            if (rec is not null)
            {
                mutate(rec);
                snap = rec.Clone();
            }
        }
        if (snap is not null) TransferChanged?.Invoke(snap);
    }

    private void UpdateFromProgress(string id, FileboxProgress p)
    {
        UpdateRecord(id, r =>
        {
            if (!r.IsActive) return;
            r.Status = p.Status;
            r.BytesDone = p.BytesDone;
            if (p.TotalBytes > 0) r.SizeBytes = p.TotalBytes;
            r.SpeedBytesPerSec = p.SpeedBytesPerSec;
            r.ActiveChunks = p.ActiveChunks;
            r.ConcurrencyLimit = p.ConcurrencyLimit;
            if (p.ChunksTotal > 0) r.ChunksTotal = p.ChunksTotal;
            r.ChunksDone = p.ChunksDone;
            if (!string.IsNullOrEmpty(p.UploadId)) r.UploadId = p.UploadId;
            if (!string.IsNullOrEmpty(p.Sha256)) r.Sha256 = p.Sha256;
            if (!string.IsNullOrEmpty(p.FileName)) r.FileName = p.FileName;
            if (!string.IsNullOrEmpty(p.RetryInfo)) r.RetryInfo = p.RetryInfo;
        });
    }

    private void FinalizeRecord(string id, Action<FileTransferRecord> mutate, Action<FileTransferRecord>? onFinished)
    {
        FileTransferRecord? snap = null;
        lock (_listLock)
        {
            var rec = _records.FirstOrDefault(r => r.Id == id);
            if (rec is not null)
            {
                mutate(rec);
                snap = rec.Clone();
            }
        }
        if (snap is null) return;
        SaveToDisk();
        TransferChanged?.Invoke(snap);
        try { onFinished?.Invoke(snap); } catch { }
        try { TransferFinished?.Invoke(snap); } catch { }
    }

    private void LoadFromDisk()
    {
        try
        {
            if (!File.Exists(_storagePath)) return;
            var json = File.ReadAllText(_storagePath, Encoding.UTF8);
            var list = JsonSerializer.Deserialize<List<FileTransferRecord>>(json, JsonOpts);
            if (list is null) return;

            bool dirty = false;
            foreach (var r in list)
            {
                if (r.IsActive)
                {
                    r.Status = "failed";
                    r.SpeedBytesPerSec = 0;
                    r.ActiveChunks = 0;
                    r.Error = "程序重启，传输已中断";
                    r.CompletedAt = DateTimeOffset.UtcNow.ToString("O");
                    dirty = true;
                }
            }

            lock (_listLock)
            {
                _records.Clear();
                _records.AddRange(list.Take(MaxPersistedRecords));
            }
            if (dirty) SaveToDisk();
        }
        catch
        {
            // Corrupted history file should not crash startup
        }
    }

    private void SaveToDisk()
    {
        lock (_saveLock)
        {
            try
            {
                List<FileTransferRecord> snapshot;
                lock (_listLock)
                {
                    snapshot = _records.Take(MaxPersistedRecords).Select(r => r.Clone()).ToList();
                }
                var dir = Path.GetDirectoryName(_storagePath);
                if (!string.IsNullOrEmpty(dir))
                    Directory.CreateDirectory(dir);
                var tmp = _storagePath + $".tmp.{Guid.NewGuid():N}";
                var json = JsonSerializer.Serialize(snapshot, JsonOpts);
                File.WriteAllText(tmp, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                File.Move(tmp, _storagePath, overwrite: true);
            }
            catch
            {
                // Best-effort persistence
            }
        }
    }

    private static string NewTransferId() => $"tr_{Guid.NewGuid():N}"[..11];
}
