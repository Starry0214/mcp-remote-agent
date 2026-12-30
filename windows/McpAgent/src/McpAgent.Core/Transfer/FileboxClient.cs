using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace McpAgent.Core.Transfer;

public sealed class FileboxException : Exception
{
    public HttpStatusCode? HttpStatus { get; }
    public int? BusinessCode { get; }
    public bool IsRetryable { get; }

    public FileboxException(
        string message,
        HttpStatusCode? httpStatus = null,
        int? businessCode = null,
        bool isRetryable = false,
        Exception? inner = null) : base(message, inner)
    {
        HttpStatus = httpStatus;
        BusinessCode = businessCode;
        IsRetryable = isRetryable;
    }
}

public sealed record FileboxProgress
{
    public string Status { get; init; } = "transferring";
    public long BytesDone { get; init; }
    public long TotalBytes { get; init; }
    public double SpeedBytesPerSec { get; init; }
    public int ActiveChunks { get; init; }
    public int ConcurrencyLimit { get; init; }
    public int ChunksTotal { get; init; }
    public int ChunksDone { get; init; }
    public string? UploadId { get; init; }
    public string? Sha256 { get; init; }
    public string? FileName { get; init; }
    public string? RetryInfo { get; init; }
}

public sealed record FileboxUploadResult
{
    public required string Code { get; init; }
    public required string Link { get; init; }
    public required string FileName { get; init; }
    public required long SizeBytes { get; init; }
    public required string Sha256 { get; init; }
    public string? UploadId { get; init; }
    public int ChunksTotal { get; init; }
    public int ChunksDone { get; init; }
    public bool InstantUpload { get; init; }
    public string? ExpiresAt { get; init; }
    public int RetriesUsed { get; init; }
}

public sealed record FileboxDownloadInfo
{
    public required string DownloadUrl { get; init; }
    public required string FileName { get; init; }
    public required long SizeBytes { get; init; }
}

public sealed record FileboxDownloadResult
{
    public required string DestPath { get; init; }
    public required string FileName { get; init; }
    public required long SizeBytes { get; init; }
    public required string Sha256 { get; init; }
    public bool UsedRange { get; init; }
    public int ChunksTotal { get; init; }
    public int ChunksDone { get; init; }
}

internal sealed class SlidingWindowSpeedTracker
{
    private readonly object _lock = new();
    private readonly Queue<(DateTimeOffset Time, long Bytes)> _samples = new();
    private readonly TimeSpan _window;

    public SlidingWindowSpeedTracker(TimeSpan? window = null)
    {
        _window = window ?? TimeSpan.FromSeconds(4);
    }

    public void AddBytes(long bytes)
    {
        if (bytes <= 0) return;
        var now = DateTimeOffset.UtcNow;
        lock (_lock)
        {
            _samples.Enqueue((now, bytes));
            PruneLocked(now);
        }
    }

    public double GetSpeedBytesPerSec()
    {
        var now = DateTimeOffset.UtcNow;
        lock (_lock)
        {
            PruneLocked(now);
            if (_samples.Count == 0) return 0;
            long total = 0;
            foreach (var s in _samples) total += s.Bytes;
            var span = (now - _samples.Peek().Time).TotalSeconds;
            if (span < 0.2) span = 0.2;
            return total / span;
        }
    }

    private void PruneLocked(DateTimeOffset now)
    {
        var cutoff = now - _window;
        while (_samples.Count > 0 && _samples.Peek().Time < cutoff)
            _samples.Dequeue();
    }
}

public sealed class FileboxClient : IDisposable
{
    public const int DefaultChunkSizeBytes = 16 * 1024 * 1024;
    public const int DefaultRangeThresholdBytes = 4 * 1024 * 1024;
    public const int DefaultDownloadConcurrency = 8;
    public const int MaxUploadConcurrency = 8;
    public const int MaxChunkAttempts = 3;

    private static readonly Regex SafeCodeRegex = new("^[A-Za-z0-9_-]{1,64}$", RegexOptions.Compiled);
    private static readonly int[] DefaultOuter429DelaysSeconds = { 3, 6, 12, 20, 30 };

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly string _baseUrl;
    private readonly int _chunkSizeBytes;
    private readonly int _downloadConcurrency;
    private readonly int _rangeThresholdBytes;
    private readonly int[] _outer429DelaysSeconds;
    private readonly int _chunkRetryBaseDelayMs;
    private readonly TimeSpan _chunkTimeout;
    private readonly TimeSpan _completeTimeout;
    private readonly TimeSpan _controlTimeout;

    public string BaseUrl => _baseUrl;

    public FileboxClient(
        string baseUrl = "https://your-filebox.example.com",
        bool useProxy = false,
        HttpMessageHandler? handler = null,
        int chunkSizeBytes = DefaultChunkSizeBytes,
        int downloadConcurrency = DefaultDownloadConcurrency,
        int rangeThresholdBytes = DefaultRangeThresholdBytes,
        int chunkRetryBaseDelayMs = 600,
        int[]? outer429DelaysSeconds = null,
        TimeSpan? chunkTimeout = null,
        TimeSpan? completeTimeout = null,
        TimeSpan? controlTimeout = null)
    {
        _baseUrl = (string.IsNullOrWhiteSpace(baseUrl) ? "https://your-filebox.example.com" : baseUrl).TrimEnd('/');
        _chunkSizeBytes = Math.Max(1, chunkSizeBytes);
        _downloadConcurrency = Math.Clamp(downloadConcurrency, 1, 12);
        _rangeThresholdBytes = Math.Max(1, rangeThresholdBytes);
        _chunkRetryBaseDelayMs = Math.Max(0, chunkRetryBaseDelayMs);
        _outer429DelaysSeconds = outer429DelaysSeconds ?? DefaultOuter429DelaysSeconds;
        _chunkTimeout = chunkTimeout ?? TimeSpan.FromSeconds(300);
        _completeTimeout = completeTimeout ?? TimeSpan.FromSeconds(180);
        _controlTimeout = controlTimeout ?? TimeSpan.FromSeconds(60);

        if (handler is not null)
        {
            _http = new HttpClient(handler, disposeHandler: false)
            {
                Timeout = Timeout.InfiniteTimeSpan
            };
            _ownsHttp = true;
        }
        else
        {
            var defaultHandler = new HttpClientHandler
            {
                UseProxy = useProxy,
                AllowAutoRedirect = true
            };
            _http = new HttpClient(defaultHandler, disposeHandler: true)
            {
                Timeout = Timeout.InfiniteTimeSpan
            };
            _ownsHttp = true;
        }
    }

    public static bool IsValidExpireStyle(string? style) =>
        style is "minute" or "hour" or "day" or "forever" or "count";

    public static string ValidateCode(string? rawCode)
    {
        var code = (rawCode ?? "").Trim();
        if (string.IsNullOrEmpty(code) || !SafeCodeRegex.IsMatch(code))
            throw new FileboxException($"取件码格式不合法：{code}");
        return code;
    }

    public static string SanitizeFileName(string? rawName, string fallback = "download.bin")
    {
        var name = (rawName ?? "").Trim();
        if (string.IsNullOrEmpty(name)) return fallback;
        name = name.Replace('\\', '/');
        var idx = name.LastIndexOf('/');
        if (idx >= 0) name = name[(idx + 1)..];
        if (name.Length >= 2 && char.IsLetter(name[0]) && name[1] == ':')
            name = name[2..];
        var invalid = Path.GetInvalidFileNameChars();
        var sb = new StringBuilder(name.Length);
        foreach (var ch in name)
        {
            if (char.IsControl(ch) || Array.IndexOf(invalid, ch) >= 0)
                sb.Append('_');
            else
                sb.Append(ch);
        }
        var cleaned = sb.ToString().Trim().Trim('.');
        if (string.IsNullOrEmpty(cleaned) || cleaned is "." or "..")
            return fallback;
        return cleaned;
    }

    public static string? ComputeExpiresAt(DateTimeOffset startUtc, string expireStyle, int expireValue)
    {
        var val = Math.Max(1, expireValue);
        return expireStyle switch
        {
            "minute" => startUtc.AddMinutes(val).ToString("O"),
            "hour" => startUtc.AddHours(val).ToString("O"),
            "day" => startUtc.AddDays(val).ToString("O"),
            "forever" => null,
            "count" => null,
            _ => startUtc.AddDays(7).ToString("O")
        };
    }

    public async Task<FileboxUploadResult> UploadFileAsync(
        string localPath,
        string expireStyle = "day",
        int expireValue = 7,
        Action<FileboxProgress>? onProgress = null,
        CancellationToken ct = default)
    {
        if (!File.Exists(localPath))
            throw new FileboxException($"本地文件不存在：{localPath}");
        if (!IsValidExpireStyle(expireStyle))
            throw new FileboxException($"不支持的有效期类型：{expireStyle}");
        if (expireStyle != "forever" && expireValue <= 0)
            throw new FileboxException("有效期数值必须大于 0");

        var fi = new FileInfo(localPath);
        long fileSize = fi.Length;
        string fileName = fi.Name;

        onProgress?.Invoke(new FileboxProgress
        {
            Status = "hashing",
            BytesDone = 0,
            TotalBytes = fileSize,
            FileName = fileName
        });

        string fileHash = await ComputeSha256Async(localPath, fileSize, done =>
        {
            onProgress?.Invoke(new FileboxProgress
            {
                Status = "hashing",
                BytesDone = done,
                TotalBytes = fileSize,
                FileName = fileName
            });
        }, ct).ConfigureAwait(false);

        ct.ThrowIfCancellationRequested();

        // POST /chunk/upload/init/ — strictly 4 fields, no chunk_num
        var initBody = new
        {
            file_name = fileName,
            file_size = fileSize,
            chunk_size = _chunkSizeBytes,
            file_hash = fileHash
        };

        using var initDoc = await SendJsonWith429RetryAsync(
            HttpMethod.Post,
            $"{_baseUrl}/chunk/upload/init/",
            initBody,
            _controlTimeout,
            "初始化分片上传",
            ct).ConfigureAwait(false);

        var initRoot = initDoc.RootElement;
        var initDetail = initRoot.TryGetProperty("detail", out var dEl) ? dEl : default;

        // Instant upload check
        if (initDetail.ValueKind == JsonValueKind.Object)
        {
            bool existed = initDetail.TryGetProperty("existed", out var exEl) && exEl.ValueKind == JsonValueKind.True;
            string? directCode = initDetail.TryGetProperty("code", out var cEl) && cEl.ValueKind == JsonValueKind.String
                ? cEl.GetString()
                : null;
            if (existed || !string.IsNullOrWhiteSpace(directCode))
            {
                var instantCode = !string.IsNullOrWhiteSpace(directCode) ? directCode! : "";
                var instantExpires = ComputeExpiresAt(DateTimeOffset.UtcNow, expireStyle, expireValue);
                onProgress?.Invoke(new FileboxProgress
                {
                    Status = "completed",
                    BytesDone = fileSize,
                    TotalBytes = fileSize,
                    ChunksTotal = 1,
                    ChunksDone = 1,
                    Sha256 = fileHash,
                    FileName = fileName
                });
                return new FileboxUploadResult
                {
                    Code = instantCode,
                    Link = BuildShareLink(instantCode),
                    FileName = fileName,
                    SizeBytes = fileSize,
                    Sha256 = fileHash,
                    InstantUpload = true,
                    ChunksTotal = 1,
                    ChunksDone = 1,
                    ExpiresAt = instantExpires
                };
            }
        }

        if (initDetail.ValueKind != JsonValueKind.Object ||
            !initDetail.TryGetProperty("upload_id", out var uidEl) ||
            uidEl.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(uidEl.GetString()))
        {
            throw new FileboxException($"初始化上传响应缺少 upload_id：{TruncateText(initRoot.ToString(), 200)}");
        }

        string uploadId = uidEl.GetString()!;
        int effectiveChunkSize = _chunkSizeBytes;
        if (initDetail.TryGetProperty("chunk_size", out var csEl) && csEl.TryGetInt32(out var serverChunkSize) && serverChunkSize > 0)
            effectiveChunkSize = serverChunkSize;

        int totalChunks = fileSize == 0
            ? 1
            : (int)((fileSize + effectiveChunkSize - 1) / effectiveChunkSize);
        if (initDetail.TryGetProperty("total_chunks", out var tcEl) && tcEl.TryGetInt32(out var serverTotalChunks) && serverTotalChunks > 0)
            totalChunks = serverTotalChunks;

        var uploadedSet = new HashSet<int>();
        if (initDetail.TryGetProperty("uploaded_chunks", out var ucEl) && ucEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in ucEl.EnumerateArray())
            {
                if (item.TryGetInt32(out var idx) && idx >= 0 && idx < totalChunks)
                    uploadedSet.Add(idx);
            }
        }

        long resumedBytes = 0;
        foreach (var idx in uploadedSet)
            resumedBytes += GetChunkLength(fileSize, effectiveChunkSize, idx);

        var pendingQueue = new Queue<int>();
        for (int i = 0; i < totalChunks; i++)
        {
            if (!uploadedSet.Contains(i))
                pendingQueue.Enqueue(i);
        }

        var speedTracker = new SlidingWindowSpeedTracker();
        long bytesUploaded = resumedBytes;
        int chunksDone = uploadedSet.Count;
        int activeChunks = 0;
        int limit = Math.Min(4, Math.Max(1, totalChunks));
        int epoch = 0;
        int consecutiveSuccess = 0;
        int retriesUsed = 0;
        string? lastRetryInfo = null;
        FileboxException? fatalError = null;
        var stateLock = new object();

        using var dispatchCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var inflight = new List<Task>();
        var lastReportTicks = 0L;

        void EmitProgress(bool force = false)
        {
            if (onProgress is null) return;
            long nowTicks = Environment.TickCount64;
            if (!force && nowTicks - Interlocked.Read(ref lastReportTicks) < 250) return;
            Interlocked.Exchange(ref lastReportTicks, nowTicks);

            int snapActive, snapLimit, snapDone;
            long snapBytes;
            string? snapRetry;
            lock (stateLock)
            {
                snapActive = activeChunks;
                snapLimit = limit;
                snapDone = chunksDone;
                snapBytes = bytesUploaded;
                snapRetry = lastRetryInfo;
            }
            onProgress(new FileboxProgress
            {
                Status = "transferring",
                BytesDone = Math.Min(snapBytes, fileSize),
                TotalBytes = fileSize,
                SpeedBytesPerSec = speedTracker.GetSpeedBytesPerSec(),
                ActiveChunks = snapActive,
                ConcurrencyLimit = snapLimit,
                ChunksTotal = totalChunks,
                ChunksDone = snapDone,
                UploadId = uploadId,
                Sha256 = fileHash,
                FileName = fileName,
                RetryInfo = snapRetry
            });
        }

        EmitProgress(force: true);

        async Task UploadOneChunkAsync(int chunkIndex)
        {
            int chunkLen = GetChunkLength(fileSize, effectiveChunkSize, chunkIndex);
            long offset = (long)chunkIndex * effectiveChunkSize;
            byte[] buffer = new byte[chunkLen];
            if (chunkLen > 0)
            {
                using var fs = new FileStream(localPath, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, useAsync: true);
                fs.Seek(offset, SeekOrigin.Begin);
                int readTotal = 0;
                while (readTotal < chunkLen)
                {
                    int n = await fs.ReadAsync(buffer.AsMemory(readTotal, chunkLen - readTotal), dispatchCts.Token).ConfigureAwait(false);
                    if (n == 0) break;
                    readTotal += n;
                }
                if (readTotal != chunkLen)
                    Array.Resize(ref buffer, readTotal);
            }

            for (int attempt = 1; attempt <= MaxChunkAttempts; attempt++)
            {
                dispatchCts.Token.ThrowIfCancellationRequested();
                int startEpoch;
                lock (stateLock) startEpoch = epoch;

                try
                {
                    await UploadChunkOnceAsync(uploadId, chunkIndex, fileName, buffer, dispatchCts.Token).ConfigureAwait(false);

                    speedTracker.AddBytes(buffer.Length);
                    lock (stateLock)
                    {
                        bytesUploaded += buffer.Length;
                        chunksDone++;
                        if (startEpoch == epoch)
                        {
                            consecutiveSuccess++;
                            bool hasMore = pendingQueue.Count > 0 || activeChunks > 1;
                            if (consecutiveSuccess >= limit && hasMore && limit < MaxUploadConcurrency)
                            {
                                limit++;
                                consecutiveSuccess = 0;
                            }
                        }
                    }
                    EmitProgress();
                    return;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (FileboxException ex) when (ex.IsRetryable && attempt < MaxChunkAttempts)
                {
                    int delayMs = _chunkRetryBaseDelayMs * (1 << (attempt - 1));
                    lock (stateLock)
                    {
                        retriesUsed++;
                        limit = Math.Max(1, limit / 2);
                        consecutiveSuccess = 0;
                        epoch++;
                        lastRetryInfo = $"分片 {chunkIndex} 第 {attempt}/{MaxChunkAttempts} 次失败，降速至 {limit} 并发并重试：{ex.Message}";
                    }
                    EmitProgress(force: true);
                    if (delayMs > 0)
                        await Task.Delay(delayMs, dispatchCts.Token).ConfigureAwait(false);
                }
                catch (FileboxException ex)
                {
                    lock (stateLock)
                    {
                        fatalError ??= ex;
                        if (ex.IsRetryable)
                            lastRetryInfo = $"分片 {chunkIndex} 重试 {MaxChunkAttempts} 次后失败：{ex.Message}";
                    }
                    dispatchCts.Cancel();
                    throw;
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
                {
                    bool canRetry = attempt < MaxChunkAttempts && !ct.IsCancellationRequested;
                    var wrapped = new FileboxException($"分片 {chunkIndex} 网络错误：{ex.Message}", isRetryable: true, inner: ex);
                    if (!canRetry)
                    {
                        lock (stateLock) { fatalError ??= wrapped; }
                        dispatchCts.Cancel();
                        throw wrapped;
                    }
                    int delayMs = _chunkRetryBaseDelayMs * (1 << (attempt - 1));
                    lock (stateLock)
                    {
                        retriesUsed++;
                        limit = Math.Max(1, limit / 2);
                        consecutiveSuccess = 0;
                        epoch++;
                        lastRetryInfo = $"分片 {chunkIndex} 第 {attempt}/{MaxChunkAttempts} 次网络异常，降速至 {limit} 并发并重试";
                    }
                    EmitProgress(force: true);
                    if (delayMs > 0)
                        await Task.Delay(delayMs, dispatchCts.Token).ConfigureAwait(false);
                }
            }
        }

        while (true)
        {
            if (ct.IsCancellationRequested)
            {
                dispatchCts.Cancel();
                break;
            }

            lock (stateLock)
            {
                if (fatalError is not null) break;
                while (pendingQueue.Count > 0 && activeChunks < limit && !dispatchCts.IsCancellationRequested)
                {
                    int nextIdx = pendingQueue.Dequeue();
                    activeChunks++;
                    var task = Task.Run(async () =>
                    {
                        try
                        {
                            await UploadOneChunkAsync(nextIdx).ConfigureAwait(false);
                        }
                        catch
                        {
                            // Recorded in fatalError
                        }
                        finally
                        {
                            lock (stateLock) activeChunks--;
                        }
                    });
                    inflight.Add(task);
                }
            }

            inflight.RemoveAll(t => t.IsCompleted);
            if (inflight.Count == 0)
            {
                lock (stateLock)
                {
                    if (pendingQueue.Count == 0 || fatalError is not null) break;
                }
            }

            if (inflight.Count > 0)
            {
                await Task.WhenAny(inflight).ConfigureAwait(false);
                EmitProgress();
            }
        }

        if (inflight.Count > 0)
            await Task.WhenAll(inflight).ConfigureAwait(false);

        ct.ThrowIfCancellationRequested();
        if (fatalError is not null)
            throw fatalError;

        // POST /chunk/upload/complete/{upload_id}
        var completeBody = new
        {
            expire_value = expireValue,
            expire_style = expireStyle
        };

        using var completeDoc = await SendJsonWith429RetryAsync(
            HttpMethod.Post,
            $"{_baseUrl}/chunk/upload/complete/{Uri.EscapeDataString(uploadId)}",
            completeBody,
            _completeTimeout,
            "完成上传合并",
            ct).ConfigureAwait(false);

        var compDetail = completeDoc.RootElement.TryGetProperty("detail", out var cdEl) ? cdEl : default;
        if (compDetail.ValueKind != JsonValueKind.Object ||
            !compDetail.TryGetProperty("code", out var codeEl) ||
            codeEl.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(codeEl.GetString()))
        {
            throw new FileboxException($"合并上传响应缺少取件码：{TruncateText(completeDoc.RootElement.ToString(), 200)}");
        }

        string pickupCode = codeEl.GetString()!;
        string serverName = compDetail.TryGetProperty("name", out var nEl) && nEl.ValueKind == JsonValueKind.String
            ? nEl.GetString()!
            : fileName;
        string? expiresAt = ComputeExpiresAt(DateTimeOffset.UtcNow, expireStyle, expireValue);

        onProgress?.Invoke(new FileboxProgress
        {
            Status = "completed",
            BytesDone = fileSize,
            TotalBytes = fileSize,
            SpeedBytesPerSec = speedTracker.GetSpeedBytesPerSec(),
            ActiveChunks = 0,
            ConcurrencyLimit = limit,
            ChunksTotal = totalChunks,
            ChunksDone = totalChunks,
            UploadId = uploadId,
            Sha256 = fileHash,
            FileName = serverName,
            RetryInfo = lastRetryInfo
        });

        return new FileboxUploadResult
        {
            Code = pickupCode,
            Link = BuildShareLink(pickupCode),
            FileName = serverName,
            SizeBytes = fileSize,
            Sha256 = fileHash,
            UploadId = uploadId,
            ChunksTotal = totalChunks,
            ChunksDone = totalChunks,
            ExpiresAt = expiresAt,
            RetriesUsed = retriesUsed
        };
    }

    public async Task<FileboxDownloadInfo> SelectShareAsync(string rawCode, CancellationToken ct = default)
    {
        string code = ValidateCode(rawCode);
        JsonDocument? docHolder = null;
        for (int timeoutAttempt = 1; timeoutAttempt <= 2; timeoutAttempt++)
        {
            try
            {
                docHolder = await SendJsonWith429RetryAsync(
                    HttpMethod.Post,
                    $"{_baseUrl}/share/select/",
                    new { code },
                    _controlTimeout,
                    "查询取件码",
                    ct).ConfigureAwait(false);
                break;
            }
            catch (FileboxException ex) when (
                timeoutAttempt == 1 &&
                ex.IsRetryable &&
                ex.HttpStatus == HttpStatusCode.RequestTimeout &&
                !ct.IsCancellationRequested)
            {
                await Task.Delay(500, ct).ConfigureAwait(false);
            }
        }
        using var doc = docHolder!;

        var detail = doc.RootElement.TryGetProperty("detail", out var dEl) ? dEl : default;
        if (detail.ValueKind != JsonValueKind.Object)
            throw new FileboxException($"查询取件码返回异常：{TruncateText(doc.RootElement.ToString(), 200)}");

        string text = detail.TryGetProperty("text", out var tEl) && tEl.ValueKind == JsonValueKind.String
            ? tEl.GetString() ?? ""
            : "";
        if (string.IsNullOrWhiteSpace(text))
            throw new FileboxException("取件码响应缺少下载地址");

        string name = detail.TryGetProperty("name", out var nEl) && nEl.ValueKind == JsonValueKind.String
            ? nEl.GetString() ?? "download.bin"
            : "download.bin";
        long size = 0;
        if (detail.TryGetProperty("size", out var sEl) && sEl.TryGetInt64(out var parsedSize) && parsedSize >= 0)
            size = parsedSize;

        string downloadUrl = text.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                             text.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
            ? text
            : $"{_baseUrl}/{text.TrimStart('/')}";

        return new FileboxDownloadInfo
        {
            DownloadUrl = downloadUrl,
            FileName = SanitizeFileName(name),
            SizeBytes = size
        };
    }

    public async Task<FileboxDownloadResult> DownloadFileAsync(
        string rawCode,
        Func<FileboxDownloadInfo, string> resolveDestPath,
        bool overwrite = false,
        Action<FileboxProgress>? onProgress = null,
        CancellationToken ct = default)
    {
        var info = await SelectShareAsync(rawCode, ct).ConfigureAwait(false);
        string destPath = resolveDestPath(info);

        if (File.Exists(destPath) && !overwrite)
            throw new FileboxException($"目标文件已存在且未允许覆盖：{destPath}");

        string? parentDir = Path.GetDirectoryName(destPath);
        if (!string.IsNullOrEmpty(parentDir))
            Directory.CreateDirectory(parentDir);

        string partPath = destPath + ".part";
        var speedTracker = new SlidingWindowSpeedTracker();
        long totalBytes = info.SizeBytes;
        bool usedRange = false;
        int chunksTotal = 1;
        int chunksDone = 0;
        long lastReportTicks = 0L;

        void EmitProgress(long done, int active, int limit, int cDone, int cTotal, bool force = false, string? retryInfo = null)
        {
            if (onProgress is null) return;
            long nowTicks = Environment.TickCount64;
            if (!force && nowTicks - Interlocked.Read(ref lastReportTicks) < 250) return;
            Interlocked.Exchange(ref lastReportTicks, nowTicks);
            onProgress(new FileboxProgress
            {
                Status = "transferring",
                BytesDone = done,
                TotalBytes = totalBytes,
                SpeedBytesPerSec = speedTracker.GetSpeedBytesPerSec(),
                ActiveChunks = active,
                ConcurrencyLimit = limit,
                ChunksDone = cDone,
                ChunksTotal = cTotal,
                FileName = info.FileName,
                RetryInfo = retryInfo
            });
        }

        try
        {
            long rangeTotalSize = -1;
            if (info.SizeBytes >= _rangeThresholdBytes)
            {
                rangeTotalSize = await ProbeRangeSupportAsync(info.DownloadUrl, ct).ConfigureAwait(false);
                if (rangeTotalSize > 0)
                    totalBytes = rangeTotalSize;
            }

            if (rangeTotalSize >= _rangeThresholdBytes)
            {
                try
                {
                    int rangeChunkSize = _chunkSizeBytes;
                    chunksTotal = (int)((rangeTotalSize + rangeChunkSize - 1) / rangeChunkSize);
                    await DownloadWithRangeAsync(
                        info.DownloadUrl,
                        partPath,
                        rangeTotalSize,
                        rangeChunkSize,
                        _downloadConcurrency,
                        speedTracker,
                        (done, active, cDone) => EmitProgress(done, active, _downloadConcurrency, cDone, chunksTotal),
                        ct).ConfigureAwait(false);
                    usedRange = true;
                    chunksDone = chunksTotal;
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch
                {
                    TryDelete(partPath);
                    EmitProgress(0, 1, 1, 0, 1, force: true, retryInfo: "多线程分片下载失败，已回退为单流下载");
                    totalBytes = await DownloadSingleStreamAsync(
                        info.DownloadUrl,
                        partPath,
                        info.SizeBytes,
                        speedTracker,
                        (done, knownTotal) =>
                        {
                            if (knownTotal > 0) totalBytes = knownTotal;
                            EmitProgress(done, 1, 1, 0, 1);
                        },
                        ct).ConfigureAwait(false);
                    usedRange = false;
                    chunksTotal = 1;
                    chunksDone = 1;
                }
            }
            else
            {
                totalBytes = await DownloadSingleStreamAsync(
                    info.DownloadUrl,
                    partPath,
                    info.SizeBytes,
                    speedTracker,
                    (done, knownTotal) =>
                    {
                        if (knownTotal > 0) totalBytes = knownTotal;
                        EmitProgress(done, 1, 1, 0, 1);
                    },
                    ct).ConfigureAwait(false);
                usedRange = false;
                chunksTotal = 1;
                chunksDone = 1;
            }

            ct.ThrowIfCancellationRequested();

            onProgress?.Invoke(new FileboxProgress
            {
                Status = "hashing",
                BytesDone = totalBytes,
                TotalBytes = totalBytes,
                ChunksDone = chunksDone,
                ChunksTotal = chunksTotal,
                FileName = info.FileName
            });
            var actualSize = new FileInfo(partPath).Length;
            var sha256 = await ComputeSha256Async(partPath, actualSize, null, ct).ConfigureAwait(false);

            File.Move(partPath, destPath, overwrite);

            return new FileboxDownloadResult
            {
                DestPath = destPath,
                FileName = Path.GetFileName(destPath),
                SizeBytes = actualSize,
                Sha256 = sha256,
                UsedRange = usedRange,
                ChunksTotal = chunksTotal,
                ChunksDone = chunksDone
            };
        }
        catch
        {
            TryDelete(partPath);
            throw;
        }
    }

    public string BuildShareLink(string code) => $"{_baseUrl}/#/?code={Uri.EscapeDataString(code)}";

    private async Task<long> ProbeRangeSupportAsync(string url, CancellationToken ct)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Range = new RangeHeaderValue(0, 0);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(15));
            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            if (resp.StatusCode == HttpStatusCode.PartialContent && resp.Content.Headers.ContentRange?.Length is long len && len > 0)
                return len;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Fall back to single stream
        }
        return -1;
    }

    private async Task DownloadWithRangeAsync(
        string url,
        string partPath,
        long totalSize,
        int chunkSize,
        int concurrency,
        SlidingWindowSpeedTracker speedTracker,
        Action<long, int, int> progress,
        CancellationToken ct)
    {
        using (var prealloc = new FileStream(partPath, FileMode.Create, FileAccess.Write, FileShare.Write))
        {
            prealloc.SetLength(totalSize);
        }

        int totalChunks = (int)((totalSize + chunkSize - 1) / chunkSize);
        var queue = new ConcurrentQueue<int>();
        for (int i = 0; i < totalChunks; i++) queue.Enqueue(i);

        long bytesDone = 0;
        int chunksDone = 0;
        int active = 0;

        var workers = new Task[Math.Min(concurrency, totalChunks)];
        for (int w = 0; w < workers.Length; w++)
        {
            workers[w] = Task.Run(async () =>
            {
                while (queue.TryDequeue(out int idx))
                {
                    ct.ThrowIfCancellationRequested();
                    Interlocked.Increment(ref active);
                    try
                    {
                        long start = (long)idx * chunkSize;
                        long end = Math.Min(totalSize - 1, start + chunkSize - 1);
                        using var req = new HttpRequestMessage(HttpMethod.Get, url);
                        req.Headers.Range = new RangeHeaderValue(start, end);
                        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        cts.CancelAfter(_chunkTimeout);
                        using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
                        if (resp.StatusCode != HttpStatusCode.PartialContent)
                            throw new FileboxException($"分片下载未返回 206（实际 {(int)resp.StatusCode}）", resp.StatusCode, isRetryable: false);

                        using var stream = await resp.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false);
                        using var fs = new FileStream(partPath, FileMode.Open, FileAccess.Write, FileShare.Write, 64 * 1024, useAsync: true);
                        fs.Seek(start, SeekOrigin.Begin);
                        byte[] buf = new byte[64 * 1024];
                        while (true)
                        {
                            int n = await stream.ReadAsync(buf, cts.Token).ConfigureAwait(false);
                            if (n <= 0) break;
                            await fs.WriteAsync(buf.AsMemory(0, n), cts.Token).ConfigureAwait(false);
                            speedTracker.AddBytes(n);
                            long curDone = Interlocked.Add(ref bytesDone, n);
                            progress(curDone, Volatile.Read(ref active), Volatile.Read(ref chunksDone));
                        }
                        int curChunks = Interlocked.Increment(ref chunksDone);
                        progress(Volatile.Read(ref bytesDone), Volatile.Read(ref active), curChunks);
                    }
                    finally
                    {
                        Interlocked.Decrement(ref active);
                    }
                }
            }, ct);
        }

        await Task.WhenAll(workers).ConfigureAwait(false);
    }

    private async Task<long> DownloadSingleStreamAsync(
        string url,
        string partPath,
        long expectedSize,
        SlidingWindowSpeedTracker speedTracker,
        Action<long, long> progress,
        CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            var errText = await SafeReadBodyAsync(resp, ct).ConfigureAwait(false);
            throw new FileboxException($"下载失败：HTTP {(int)resp.StatusCode} {TruncateText(errText, 200)}", resp.StatusCode);
        }

        long total = resp.Content.Headers.ContentLength ?? expectedSize;
        long done = 0;
        using var netStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var fs = new FileStream(partPath, FileMode.Create, FileAccess.Write, FileShare.None, 64 * 1024, useAsync: true);
        byte[] buf = new byte[64 * 1024];
        while (true)
        {
            int n = await netStream.ReadAsync(buf, ct).ConfigureAwait(false);
            if (n <= 0) break;
            await fs.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
            done += n;
            speedTracker.AddBytes(n);
            progress(done, total);
        }
        await fs.FlushAsync(ct).ConfigureAwait(false);
        return Math.Max(done, total);
    }

    private async Task UploadChunkOnceAsync(string uploadId, int chunkIndex, string fileName, byte[] data, CancellationToken ct)
    {
        var url = $"{_baseUrl}/chunk/upload/chunk/{Uri.EscapeDataString(uploadId)}/{chunkIndex}";
        using var form = new MultipartFormDataContent();
        var byteContent = new ByteArrayContent(data);
        byteContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        form.Add(byteContent, "chunk", fileName);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(_chunkTimeout);

        HttpResponseMessage resp;
        try
        {
            resp = await _http.PostAsync(url, form, cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new FileboxException($"分片 {chunkIndex} 上传超时", isRetryable: true);
        }
        catch (HttpRequestException ex)
        {
            throw new FileboxException($"分片 {chunkIndex} 网络错误：{ex.Message}", isRetryable: true, inner: ex);
        }

        using (resp)
        {
            string body = await SafeReadBodyAsync(resp, ct).ConfigureAwait(false);
            int statusInt = (int)resp.StatusCode;
            if (!resp.IsSuccessStatusCode)
            {
                bool retryable = statusInt == 408 || statusInt == 429 || statusInt >= 500;
                throw new FileboxException(
                    $"分片 {chunkIndex} 上传失败：HTTP {statusInt} {TruncateText(body, 200)}",
                    resp.StatusCode,
                    isRetryable: retryable);
            }

            if (!string.IsNullOrWhiteSpace(body))
            {
                try
                {
                    using var doc = JsonDocument.Parse(body);
                    if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                        doc.RootElement.TryGetProperty("code", out var cEl) &&
                        cEl.TryGetInt32(out var bizCode) &&
                        bizCode != 200)
                    {
                        var detail = ExtractBusinessMessage(doc.RootElement);
                        throw new FileboxException(
                            $"分片 {chunkIndex} 业务失败：HTTP {statusInt} code={bizCode} {detail}",
                            resp.StatusCode,
                            bizCode,
                            isRetryable: false);
                    }
                }
                catch (JsonException)
                {
                    // Ignore non-JSON 2xx responses
                }
            }
        }
    }

    private async Task<JsonDocument> SendJsonWith429RetryAsync(
        HttpMethod method,
        string url,
        object payload,
        TimeSpan timeout,
        string actionLabel,
        CancellationToken ct)
    {
        int maxAttempts = _outer429DelaysSeconds.Length + 1;
        string jsonText = JsonSerializer.Serialize(payload);

        for (int attempt = 1; attempt <= maxAttempts; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            using var req = new HttpRequestMessage(method, url)
            {
                Content = new StringContent(jsonText, Encoding.UTF8, "application/json")
            };
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);

            HttpResponseMessage resp;
            string body;
            try
            {
                resp = await _http.SendAsync(req, cts.Token).ConfigureAwait(false);
                try
                {
                    body = await SafeReadBodyAsync(resp, cts.Token).ConfigureAwait(false);
                }
                catch
                {
                    resp.Dispose();
                    throw;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException ex)
            {
                int timeoutSec = Math.Max(1, (int)Math.Ceiling(timeout.TotalSeconds));
                throw new FileboxException(
                    $"{actionLabel}超时（{timeoutSec} 秒），请重试",
                    HttpStatusCode.RequestTimeout,
                    isRetryable: true,
                    inner: ex);
            }
            using var _respScope = resp;
            int statusInt = (int)resp.StatusCode;

            if (resp.StatusCode == HttpStatusCode.TooManyRequests && attempt < maxAttempts)
            {
                int delaySec = ResolveRetryAfterSeconds(resp, _outer429DelaysSeconds[attempt - 1]);
                await Task.Delay(TimeSpan.FromSeconds(delaySec), ct).ConfigureAwait(false);
                continue;
            }

            if (!resp.IsSuccessStatusCode)
            {
                throw new FileboxException(
                    $"{actionLabel}失败：HTTP {statusInt} {TruncateText(body, 200)}",
                    resp.StatusCode,
                    isRetryable: statusInt == 408 || statusInt == 429 || statusInt >= 500);
            }

            JsonDocument doc;
            try
            {
                doc = JsonDocument.Parse(body);
            }
            catch (JsonException ex)
            {
                throw new FileboxException($"{actionLabel}响应不是合法 JSON：{TruncateText(body, 200)}", resp.StatusCode, inner: ex);
            }

            if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("code", out var cEl) &&
                cEl.TryGetInt32(out var bizCode) &&
                bizCode != 200)
            {
                string msg = ExtractBusinessMessage(doc.RootElement);
                doc.Dispose();
                throw new FileboxException(
                    $"{actionLabel}失败：HTTP {statusInt} code={bizCode} {msg}",
                    resp.StatusCode,
                    bizCode,
                    isRetryable: false);
            }

            return doc;
        }

        throw new FileboxException($"{actionLabel}失败：触发 429 限流次数过多");
    }

    private static int ResolveRetryAfterSeconds(HttpResponseMessage resp, int fallbackSeconds)
    {
        if (resp.Headers.RetryAfter?.Delta is TimeSpan delta)
            return Math.Clamp((int)Math.Ceiling(delta.TotalSeconds), 2, 65);
        if (resp.Headers.TryGetValues("Retry-After", out var values))
        {
            var first = values.FirstOrDefault()?.Trim();
            if (int.TryParse(first, out var sec))
                return Math.Clamp(sec, 2, 65);
        }
        return fallbackSeconds;
    }

    private static string ExtractBusinessMessage(JsonElement root)
    {
        var parts = new List<string>();
        if (root.TryGetProperty("message", out var mEl) && mEl.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(mEl.GetString()))
            parts.Add(mEl.GetString()!);
        if (root.TryGetProperty("detail", out var dEl))
        {
            if (dEl.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(dEl.GetString()))
                parts.Add(dEl.GetString()!);
        }
        return parts.Count > 0 ? string.Join(" / ", parts) : "";
    }

    private static int GetChunkLength(long fileSize, int chunkSize, int index)
    {
        if (fileSize == 0) return 0;
        long offset = (long)index * chunkSize;
        if (offset >= fileSize) return 0;
        return (int)Math.Min(chunkSize, fileSize - offset);
    }

    private static async Task<string> ComputeSha256Async(string path, long totalSize, Action<long>? progress, CancellationToken ct)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 128 * 1024, useAsync: true);
        byte[] buf = new byte[128 * 1024];
        long done = 0;
        long lastReport = 0;
        while (true)
        {
            int n = await fs.ReadAsync(buf, ct).ConfigureAwait(false);
            if (n <= 0) break;
            sha.AppendData(buf, 0, n);
            done += n;
            if (progress is not null)
            {
                long now = Environment.TickCount64;
                if (now - lastReport >= 250 || done == totalSize)
                {
                    lastReport = now;
                    progress(done);
                }
            }
        }
        return Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
    }

    private static async Task<string> SafeReadBodyAsync(HttpResponseMessage resp, CancellationToken ct)
    {
        try { return await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false); }
        catch { return ""; }
    }

    private static string TruncateText(string text, int maxLen) =>
        text.Length <= maxLen ? text : text[..maxLen] + "...";

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
    }
}
