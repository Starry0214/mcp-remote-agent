using System.Net.Security;
using System.Net.WebSockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using McpAgent.Core.Config;
using McpAgent.Core.Metrics;
using McpAgent.Core.Security;
using McpAgent.Core.Tools;

[assembly: InternalsVisibleTo("McpAgent.Core.Tests")]

namespace McpAgent.Core.Protocol;

public sealed class BridgeClient
{
    private static readonly TimeSpan DefaultHeartbeatTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan DefaultSendTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan DefaultTlsProbeThrottle = TimeSpan.FromMinutes(10);
    internal const int DefaultIdempotencyCapacity = 256;
    internal const int DefaultIdempotencyTtlSeconds = 120;
    internal const int DefaultReplayTtlSeconds = 60;
    internal const int MaxReplayPayloadBytes = 1024 * 1024;
    internal const string OversizedReplayErrorMessage = "result exceeded replay limit";

    private sealed class IdempotencyEntry
    {
        public string Key { get; init; } = "";
        public bool IsCompleted { get; set; }
        public bool IsOversized { get; set; }
        public string? CachedPayloadJson { get; set; }
        public long CreatedMonoMs { get; init; }
        public long ExpiresMonoMs { get; set; }
        public TaskCompletionSource<string> Completion { get; init; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed class ReplayItem
    {
        public string BridgeReqId { get; init; } = "";
        public string PayloadJson { get; init; } = "";
        public long ExpiresMonoMs { get; init; }
    }

    private readonly AgentConfig _config;
    private readonly CredentialStore _credStore;
    private readonly ToolExecutor _executor;
    private readonly MetricsCollector _metrics;
    private readonly TimeSpan _heartbeatTimeout;
    private readonly TimeSpan _sendTimeout;
    private readonly TimeSpan _tlsProbeThrottle;
    private readonly int _idempotencyCapacity;
    private readonly long _idempotencyTtlMs;
    private readonly long _replayTtlMs;
    private CancellationTokenSource? _cts;
    private ClientWebSocket? _ws;
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly object _cacheLock = new();
    private readonly Dictionary<string, LinkedListNode<IdempotencyEntry>> _idempotencyMap = new(StringComparer.Ordinal);
    private readonly LinkedList<IdempotencyEntry> _idempotencyLru = new();
    private readonly object _replayLock = new();
    private readonly List<ReplayItem> _replayQueue = new();
    private long _lastRxMonoMs;
    private long _lastPongMonoMs;
    private long _lastTlsProbeUnixMs;
    private int _tlsProbeInFlight;
    internal int IdempotencyHitCount;

    public BridgeClient(AgentConfig config, CredentialStore credStore, ToolExecutor executor, MetricsCollector metrics)
        : this(config, credStore, executor, metrics, null, null, null)
    {
    }

    internal BridgeClient(
        AgentConfig config,
        CredentialStore credStore,
        ToolExecutor executor,
        MetricsCollector metrics,
        TimeSpan? heartbeatTimeout = null,
        TimeSpan? sendTimeout = null,
        TimeSpan? tlsProbeThrottle = null,
        int idempotencyCapacity = DefaultIdempotencyCapacity,
        TimeSpan? idempotencyTtl = null,
        TimeSpan? replayTtl = null)
    {
        _config = config;
        _credStore = credStore;
        _executor = executor;
        _metrics = metrics;
        _heartbeatTimeout = heartbeatTimeout ?? DefaultHeartbeatTimeout;
        _sendTimeout = sendTimeout ?? DefaultSendTimeout;
        _tlsProbeThrottle = tlsProbeThrottle ?? DefaultTlsProbeThrottle;
        _idempotencyCapacity = Math.Max(1, idempotencyCapacity);
        _idempotencyTtlMs = (long)(idempotencyTtl ?? TimeSpan.FromSeconds(DefaultIdempotencyTtlSeconds)).TotalMilliseconds;
        _replayTtlMs = (long)(replayTtl ?? TimeSpan.FromSeconds(DefaultReplayTtlSeconds)).TotalMilliseconds;
    }

    internal static void ApplyProxySettings(ClientWebSocket ws, bool useProxy)
    {
        if (!useProxy)
            ws.Options.Proxy = null;
    }

    internal static HttpClientHandler CreateHttpHandler(bool useProxy)
    {
        return new HttpClientHandler
        {
            UseProxy = useProxy
        };
    }

    internal static TimeSpan ComputeWatchdogInterval(TimeSpan heartbeatInterval)
    {
        var maxInterval = TimeSpan.FromSeconds(10);
        if (heartbeatInterval <= TimeSpan.Zero)
            return TimeSpan.FromMilliseconds(50);
        return heartbeatInterval < maxInterval ? heartbeatInterval : maxInterval;
    }

    internal static long NowMonotonicMs() => Environment.TickCount64;

    internal static string BuildOversizedReplayErrorJson(string bridgeReqId)
    {
        return JsonSerializer.Serialize(new
        {
            type = "bridge.rpc_result",
            bridge_req_id = bridgeReqId,
            error = new { code = -32000, message = OversizedReplayErrorMessage }
        });
    }

    internal static string RewriteBridgeReqId(string payloadJson, string bridgeReqId)
    {
        try
        {
            using var doc = JsonDocument.Parse(payloadJson);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return payloadJson;

            var dict = new Dictionary<string, object?>(StringComparer.Ordinal);
            foreach (var prop in root.EnumerateObject())
            {
                if (prop.Name == "bridge_req_id")
                    dict[prop.Name] = bridgeReqId;
                else
                    dict[prop.Name] = prop.Value.Clone();
            }
            if (!dict.ContainsKey("bridge_req_id"))
                dict["bridge_req_id"] = bridgeReqId;
            return JsonSerializer.Serialize(dict);
        }
        catch
        {
            return payloadJson;
        }
    }

    internal static string? ExtractIdempotencyKey(JsonElement root, JsonElement prms)
    {
        if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("idempotency_key", out var top) && top.ValueKind == JsonValueKind.String)
        {
            var s = top.GetString();
            if (!string.IsNullOrWhiteSpace(s)) return s.Trim();
        }
        if (prms.ValueKind == JsonValueKind.Object)
        {
            if (prms.TryGetProperty("idempotency_key", out var pk) && pk.ValueKind == JsonValueKind.String)
            {
                var s = pk.GetString();
                if (!string.IsNullOrWhiteSpace(s)) return s.Trim();
            }
            if (prms.TryGetProperty("arguments", out var args) && args.ValueKind == JsonValueKind.Object &&
                args.TryGetProperty("idempotency_key", out var ak) && ak.ValueKind == JsonValueKind.String)
            {
                var s = ak.GetString();
                if (!string.IsNullOrWhiteSpace(s)) return s.Trim();
            }
        }
        return null;
    }

    private void PruneIdempotencyCacheLocked(long nowMs)
    {
        var node = _idempotencyLru.Last;
        while (node is not null)
        {
            var prev = node.Previous;
            if (node.Value.IsCompleted && nowMs >= node.Value.ExpiresMonoMs)
            {
                _idempotencyLru.Remove(node);
                _idempotencyMap.Remove(node.Value.Key);
            }
            node = prev;
        }
        // First pass: prefer evicting completed entries to protect InProgress requests.
        var scan = _idempotencyLru.Last;
        while (_idempotencyLru.Count > _idempotencyCapacity && scan is not null)
        {
            var prev = scan.Previous;
            if (scan.Value.IsCompleted)
            {
                _idempotencyLru.Remove(scan);
                _idempotencyMap.Remove(scan.Value.Key);
            }
            scan = prev;
        }
        // Fallback: if all entries are InProgress at hard capacity, evict oldest to bound memory.
        while (_idempotencyLru.Count > _idempotencyCapacity)
        {
            var last = _idempotencyLru.Last;
            if (last is null) break;
            _idempotencyLru.RemoveLast();
            _idempotencyMap.Remove(last.Value.Key);
        }
    }

    internal async Task<string> ExecuteWithIdempotencyAsync(
        string bridgeReqId,
        string? idempotencyKey,
        Func<Task<string>> executeJsonAsync,
        long? nowMonoMs = null)
    {
        var key = !string.IsNullOrWhiteSpace(idempotencyKey) ? idempotencyKey!.Trim() : bridgeReqId;
        var nowMs = nowMonoMs ?? NowMonotonicMs();
        IdempotencyEntry entry;
        bool isOwner = false;

        lock (_cacheLock)
        {
            PruneIdempotencyCacheLocked(nowMs);
            if (_idempotencyMap.TryGetValue(key, out var existingNode))
            {
                entry = existingNode.Value;
                _idempotencyLru.Remove(existingNode);
                _idempotencyLru.AddFirst(existingNode);
                Interlocked.Increment(ref IdempotencyHitCount);

                if (entry.IsCompleted)
                {
                    var payload = entry.IsOversized || entry.CachedPayloadJson is null
                        ? BuildOversizedReplayErrorJson(bridgeReqId)
                        : RewriteBridgeReqId(entry.CachedPayloadJson, bridgeReqId);
                    return payload;
                }
            }
            else
            {
                entry = new IdempotencyEntry
                {
                    Key = key,
                    CreatedMonoMs = nowMs,
                    ExpiresMonoMs = nowMs + _idempotencyTtlMs
                };
                var node = new LinkedListNode<IdempotencyEntry>(entry);
                _idempotencyLru.AddFirst(node);
                _idempotencyMap[key] = node;
                PruneIdempotencyCacheLocked(nowMs);
                isOwner = true;
            }
        }

        if (!isOwner)
        {
            var sharedPayload = await entry.Completion.Task;
            return RewriteBridgeReqId(sharedPayload, bridgeReqId);
        }

        string producedJson;
        try
        {
            producedJson = await executeJsonAsync();
        }
        catch (Exception ex)
        {
            producedJson = JsonSerializer.Serialize(new
            {
                type = "bridge.rpc_result",
                bridge_req_id = bridgeReqId,
                error = new { code = -32000, message = SecurityRedactor.Redact(ex.Message) }
            });
        }

        var byteLen = Encoding.UTF8.GetByteCount(producedJson);
        var oversized = byteLen > MaxReplayPayloadBytes;
        var replaySafeJson = oversized ? BuildOversizedReplayErrorJson(bridgeReqId) : producedJson;

        lock (_cacheLock)
        {
            entry.IsCompleted = true;
            entry.IsOversized = oversized;
            entry.CachedPayloadJson = oversized ? null : producedJson;
            entry.ExpiresMonoMs = (nowMonoMs ?? NowMonotonicMs()) + _idempotencyTtlMs;
        }
        entry.Completion.TrySetResult(replaySafeJson);
        return producedJson;
    }

    internal int ReplayQueueCount
    {
        get
        {
            lock (_replayLock)
            {
                return _replayQueue.Count;
            }
        }
    }

    internal void EnqueueReplayResult(string bridgeReqId, string rawPayloadJson, long? nowMonoMs = null)
    {
        var nowMs = nowMonoMs ?? NowMonotonicMs();
        var bytes = Encoding.UTF8.GetByteCount(rawPayloadJson);
        var safeJson = bytes > MaxReplayPayloadBytes
            ? BuildOversizedReplayErrorJson(bridgeReqId)
            : rawPayloadJson;

        lock (_replayLock)
        {
            _replayQueue.RemoveAll(item => nowMs >= item.ExpiresMonoMs || item.BridgeReqId == bridgeReqId);
            _replayQueue.Add(new ReplayItem
            {
                BridgeReqId = bridgeReqId,
                PayloadJson = safeJson,
                ExpiresMonoMs = nowMs + _replayTtlMs
            });
            if (_replayQueue.Count > _idempotencyCapacity)
                _replayQueue.RemoveAt(0);
        }
    }

    internal async Task<int> FlushReplayQueueAsync(Func<string, Task> sendRawJsonAsync, long? nowMonoMs = null)
    {
        var nowMs = nowMonoMs ?? NowMonotonicMs();
        List<ReplayItem> pending;
        lock (_replayLock)
        {
            _replayQueue.RemoveAll(item => nowMs >= item.ExpiresMonoMs);
            if (_replayQueue.Count == 0)
                return 0;
            pending = new List<ReplayItem>(_replayQueue);
            _replayQueue.Clear();
        }

        int flushed = 0;
        for (int i = 0; i < pending.Count; i++)
        {
            var item = pending[i];
            if ((nowMonoMs ?? NowMonotonicMs()) >= item.ExpiresMonoMs)
                continue;
            try
            {
                await sendRawJsonAsync(item.PayloadJson);
                flushed++;
            }
            catch
            {
                lock (_replayLock)
                {
                    var curMs = nowMonoMs ?? NowMonotonicMs();
                    for (int j = pending.Count - 1; j >= i; j--)
                    {
                        if (curMs < pending[j].ExpiresMonoMs)
                            _replayQueue.Insert(0, pending[j]);
                    }
                }
                break;
            }
        }
        return flushed;
    }

    internal void MarkActivity(bool isPong = false, long? nowMonoMs = null)
    {
        var ms = nowMonoMs ?? NowMonotonicMs();
        Interlocked.Exchange(ref _lastRxMonoMs, ms);
        if (isPong)
            Interlocked.Exchange(ref _lastPongMonoMs, ms);
    }

    internal bool IsHeartbeatTimedOut(long? nowMonoMs = null)
    {
        return GetHeartbeatTimeoutReason(nowMonoMs ?? NowMonotonicMs()) is not null;
    }

    internal string? GetHeartbeatTimeoutReason(long nowMonoMs)
    {
        var timeoutMs = _heartbeatTimeout.TotalMilliseconds;
        var lastPong = Interlocked.Read(ref _lastPongMonoMs);
        var lastRx = Interlocked.Read(ref _lastRxMonoMs);

        if (lastPong > 0 && (nowMonoMs - lastPong) > timeoutMs)
            return $"心跳 pong 超时 ({(nowMonoMs - lastPong) / 1000.0:F1}s > {_heartbeatTimeout.TotalSeconds:F1}s)，主动断开重连";
        if (lastRx > 0 && (nowMonoMs - lastRx) > timeoutMs)
            return $"连接收帧超时 ({(nowMonoMs - lastRx) / 1000.0:F1}s > {_heartbeatTimeout.TotalSeconds:F1}s)，主动断开重连";
        return null;
    }

    internal bool TryBeginTlsProbe(DateTimeOffset now)
    {
        var lastMs = Interlocked.Read(ref _lastTlsProbeUnixMs);
        if (lastMs > 0 && now - DateTimeOffset.FromUnixTimeMilliseconds(lastMs) < _tlsProbeThrottle)
            return false;
        return Interlocked.CompareExchange(ref _tlsProbeInFlight, 1, 0) == 0;
    }

    internal void EndTlsProbe(bool succeeded, DateTimeOffset now)
    {
        if (succeeded)
            Interlocked.Exchange(ref _lastTlsProbeUnixMs, now.ToUnixTimeMilliseconds());
        Interlocked.Exchange(ref _tlsProbeInFlight, 0);
    }

    public void Start()
    {
        if (_cts is not null) return;
        _cts = new CancellationTokenSource();
        _ = Task.Run(() => RunLoopAsync(_cts.Token));
    }

    public void Stop()
    {
        _cts?.Cancel();
        _cts = null;
        try { _ws?.Dispose(); } catch { }
        _metrics.ConnectionState = "已断开";
    }

    public async Task<(bool Ok, string Message)> PairAsync(string pairingCode)
    {
        using var handler = CreateHttpHandler(_config.BridgeUseProxy);
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        var body = JsonSerializer.Serialize(new
        {
            pairing_code = pairingCode.Trim(),
            device_name = _config.DeviceName,
            agent_version = "1.0.0",
            protocol_version = "2025-03-26"
        });
        var resp = await http.PostAsync(_config.PairUrl, new StringContent(body, Encoding.UTF8, "application/json"));
        var text = await resp.Content.ReadAsStringAsync();
        if (!resp.IsSuccessStatusCode)
            return (false, $"配对失败 ({(int)resp.StatusCode}): {SecurityRedactor.Redact(text)}");

        using var doc = JsonDocument.Parse(text);
        var root = doc.RootElement;
        var cred = new DeviceCredential
        {
            DeviceId = root.GetProperty("device_id").GetString() ?? "",
            DeviceName = root.GetProperty("device_name").GetString() ?? _config.DeviceName,
            DeviceToken = root.GetProperty("device_token").GetString() ?? "",
            TokenPrefix = root.GetProperty("token_prefix").GetString() ?? "",
            ExpiresAtUnix = root.GetProperty("expires_at").GetInt64()
        };
        _credStore.Save(cred);
        return (true, $"配对成功：{cred.DeviceId}");
    }

    private async Task ProbeTlsMetadataAsync(CancellationToken ct)
    {
        if (!TryBeginTlsProbe(DateTimeOffset.UtcNow))
            return;

        bool succeeded = false;
        try
        {
            using var handler = CreateHttpHandler(_config.BridgeUseProxy);
            handler.ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
            {
                if (cert is X509Certificate2 c2)
                {
                    _metrics.TlsIssuer = c2.Issuer;
                    _metrics.TlsExpiresAt = c2.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd HH:mm UTC");
                    _metrics.TlsStatus = errors == SslPolicyErrors.None ? "有效 (公信 CA)" : $"警告: {errors}";
                }
                // Never bypass TLS certificate validation!
                return errors == SslPolicyErrors.None;
            };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
            await http.GetAsync($"{_config.PublicEndpoint.TrimEnd('/')}/{_config.PathPrefix.Trim('/')}/healthz", ct);
            succeeded = true;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Ignore shutdown cancellation during background TLS probe.
        }
        catch (Exception ex)
        {
            _metrics.TlsStatus = $"探测失败: {SecurityRedactor.Redact(ex.Message)}";
        }
        finally
        {
            EndTlsProbe(succeeded, DateTimeOffset.UtcNow);
        }
    }

    private async Task RunLoopAsync(CancellationToken ct)
    {
        int attempt = 0;
        var rng = new Random();
        while (!ct.IsCancellationRequested)
        {
            var cred = _credStore.Load();
            if (cred is null || string.IsNullOrEmpty(cred.DeviceToken))
            {
                _metrics.ConnectionState = "已断开";
                _metrics.LastError = "未配对：请在“会话与凭证”中输入配对码";
                await Task.Delay(2000, ct);
                continue;
            }

            bool shouldReconnect = await RunSessionAttemptAsync(async (sessionCt, abortSession) =>
            {
                _metrics.ConnectionState = "连接中";
                using var ws = new ClientWebSocket();
                _ws = ws;
                ApplyProxySettings(ws, _config.BridgeUseProxy);
                ws.Options.SetRequestHeader("Authorization", $"Bearer {cred.DeviceToken}");
                ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(Math.Max(1, _config.HeartbeatIntervalSeconds));

                await ws.ConnectAsync(new Uri(_config.BridgeWsUrl), ct);
                attempt = 0;
                _metrics.LastError = "";
                _metrics.ConnectionState = _executor.Paused ? "已暂停" : "已连接";
                MarkActivity(isPong: true);

                // Trigger TLS metadata probe asynchronously off the reconnect critical path (throttled to 10m).
                _ = Task.Run(() => ProbeTlsMetadataAsync(ct), CancellationToken.None);

                using var hbCts = CancellationTokenSource.CreateLinkedTokenSource(sessionCt);
                await SendJsonAsync(ws, new
                {
                    type = "bridge.hello",
                    agent_version = "1.0.0",
                    protocol_version = "2025-03-26",
                    paused = _executor.Paused
                }, sessionCt);

                // Replay any pending rpc_result frames queued during a previous disconnect.
                await FlushReplayQueueAsync(raw => SendRawJsonAsync(ws, raw, sessionCt));

                var hbTask = HeartbeatLoopAsync(ws, hbCts.Token, abortSession);
                var wdTask = WatchdogLoopAsync(ws, hbCts.Token, abortSession);
                try
                {
                    await ReceiveLoopAsync(ws, sessionCt);
                }
                finally
                {
                    hbCts.Cancel();
                    await AwaitBackgroundLoopQuietlyAsync(hbTask, hbCts.Token);
                    await AwaitBackgroundLoopQuietlyAsync(wdTask, hbCts.Token);
                }
            }, ct, () =>
            {
                try { _ws?.Abort(); } catch { }
            });

            if (ct.IsCancellationRequested)
                break;

            if (shouldReconnect)
            {
                double baseDelay = Math.Min(60.0, Math.Pow(2, attempt));
                double jitter = baseDelay * 0.25 * (rng.NextDouble() * 2 - 1);
                double delay = Math.Max(1.0, baseDelay + jitter);
                attempt++;
                for (double rem = delay; rem > 0 && !ct.IsCancellationRequested; rem -= 0.5)
                {
                    _metrics.NextReconnectInSeconds = rem;
                    await Task.Delay(TimeSpan.FromMilliseconds(500), ct);
                }
                _metrics.NextReconnectInSeconds = 0;
            }
        }
    }

    internal async Task<bool> RunSessionAttemptAsync(
        Func<CancellationToken, Action<string>, Task> sessionBodyAsync,
        CancellationToken outerCt,
        Action? onFirstAbort = null)
    {
        string? abortReason = null;
        int abortedFlag = 0;
        using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);

        void AbortSession(string reason)
        {
            var sanitized = SecurityRedactor.Redact(reason);
            if (Interlocked.CompareExchange(ref abortReason, sanitized, null) is null)
                _metrics.LastError = sanitized;
            if (Interlocked.Exchange(ref abortedFlag, 1) == 0)
            {
                try { sessionCts.Cancel(); } catch { }
                onFirstAbort?.Invoke();
            }
        }

        try
        {
            await sessionBodyAsync(sessionCts.Token, AbortSession);
            return false;
        }
        catch (OperationCanceledException) when (outerCt.IsCancellationRequested)
        {
            return false;
        }
        catch (Exception ex)
        {
            _metrics.ReconnectCount++;
            _metrics.LastError = abortReason ?? SecurityRedactor.Redact(ex.Message);
            _metrics.ConnectionState = "重连中";
            return true;
        }
    }

    internal static async Task AwaitBackgroundLoopQuietlyAsync(Task task, CancellationToken hbCt)
    {
        try
        {
            await task;
        }
        catch (OperationCanceledException) when (hbCt.IsCancellationRequested)
        {
            // Explicitly swallow cancellation raised by our own hbCts to avoid inflating ReconnectCount.
        }
    }

    internal async Task HeartbeatLoopAsync(ClientWebSocket ws, CancellationToken hbCt, Action<string> abortSession)
    {
        var interval = TimeSpan.FromSeconds(Math.Max(1, _config.HeartbeatIntervalSeconds));
        await HeartbeatLoopCoreAsync(interval, () => ws.State == WebSocketState.Open, async sendCt =>
        {
            await SendJsonAsync(ws, new { type = "bridge.ping", client_ts_ms = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() }, sendCt);
            await SendJsonAsync(ws, new
            {
                type = "bridge.status",
                paused = _executor.Paused,
                active_jobs = _executor.Jobs.ActiveCount,
                queued_jobs = _executor.Jobs.QueuedCount
            }, sendCt);
        }, abortSession, hbCt);
    }

    internal async Task HeartbeatLoopCoreAsync(
        TimeSpan interval,
        Func<bool> isOpen,
        Func<CancellationToken, Task> sendHeartbeatAsync,
        Action<string> abortSession,
        CancellationToken hbCt)
    {
        while (!hbCt.IsCancellationRequested && isOpen())
        {
            try
            {
                await Task.Delay(interval, hbCt);
            }
            catch (OperationCanceledException) when (hbCt.IsCancellationRequested)
            {
                break;
            }

            if (hbCt.IsCancellationRequested || !isOpen())
                break;

            using var sendCts = CancellationTokenSource.CreateLinkedTokenSource(hbCt);
            try
            {
                sendCts.CancelAfter(_sendTimeout);
                await sendHeartbeatAsync(sendCts.Token);
            }
            catch (OperationCanceledException) when (hbCt.IsCancellationRequested)
            {
                break;
            }
            catch (OperationCanceledException) when (sendCts.IsCancellationRequested)
            {
                var reason = $"心跳发包超时 (>{_sendTimeout.TotalSeconds:F1}s)";
                _metrics.LastError = reason;
                abortSession(reason);
                break;
            }
            catch (Exception ex)
            {
                var reason = SecurityRedactor.Redact(ex.Message);
                _metrics.LastError = reason;
                abortSession(reason);
                break;
            }
        }
    }

    internal async Task WatchdogLoopAsync(ClientWebSocket ws, CancellationToken hbCt, Action<string> abortSession)
    {
        var interval = ComputeWatchdogInterval(TimeSpan.FromSeconds(Math.Max(1, _config.HeartbeatIntervalSeconds)));
        await WatchdogLoopCoreAsync(interval, () => ws.State == WebSocketState.Open, abortSession, hbCt);
    }

    internal async Task WatchdogLoopCoreAsync(
        TimeSpan checkInterval,
        Func<bool> isOpen,
        Action<string> abortSession,
        CancellationToken hbCt)
    {
        while (!hbCt.IsCancellationRequested && isOpen())
        {
            try
            {
                await Task.Delay(checkInterval, hbCt);
            }
            catch (OperationCanceledException) when (hbCt.IsCancellationRequested)
            {
                break;
            }

            if (hbCt.IsCancellationRequested || !isOpen())
                break;

            var reason = GetHeartbeatTimeoutReason(NowMonotonicMs());
            if (reason is not null)
            {
                _metrics.LastError = reason;
                abortSession(reason);
                break;
            }
        }
    }

    private async Task ReceiveLoopAsync(ClientWebSocket ws, CancellationToken ct)
    {
        var buffer = new byte[64 * 1024];
        while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
        {
            using var ms = new MemoryStream();
            WebSocketReceiveResult result;
            do
            {
                result = await ws.ReceiveAsync(buffer, ct);
                if (result.MessageType == WebSocketMessageType.Close) return;
                ms.Write(buffer, 0, result.Count);
            } while (!result.EndOfMessage);

            MarkActivity(isPong: false);
            var rawBytes = ms.ToArray();
            _metrics.AddAppRx(rawBytes.Length);
            var text = Encoding.UTF8.GetString(rawBytes);
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            var type = root.TryGetProperty("type", out var t) ? t.GetString() ?? "" : "";

            if (type == "bridge.welcome" && root.TryGetProperty("gateway_version", out var gv))
                _metrics.GatewayVersion = gv.GetString() ?? "-";
            else if (type == "bridge.pong")
            {
                var now = DateTimeOffset.UtcNow;
                _metrics.LastHeartbeat = now;
                MarkActivity(isPong: true);
                if (root.TryGetProperty("client_ts_ms", out var ts))
                    _metrics.LastRttMs = now.ToUnixTimeMilliseconds() - ts.GetInt64();
            }
            else if (type == "bridge.rpc_request")
            {
                var reqId = root.GetProperty("bridge_req_id").GetString() ?? "";
                var method = root.GetProperty("method").GetString() ?? "";
                var prms = root.TryGetProperty("params", out var p) ? p.Clone() : default;
                var idemKey = ExtractIdempotencyKey(root, prms);
                var clientObj = root.TryGetProperty("client", out var c) ? c : default;
                var clientName = clientObj.ValueKind == JsonValueKind.Object && clientObj.TryGetProperty("name", out var cn) ? cn.GetString() ?? "unknown" : "unknown";
                var sessionId = clientObj.ValueKind == JsonValueKind.Object && clientObj.TryGetProperty("session_id", out var sid) ? sid.GetString() ?? "" : "";
                _ = Task.Run(async () =>
                {
                    Interlocked.Increment(ref _metrics.RequestsTotal);
                    var rawResult = await ExecuteWithIdempotencyAsync(reqId, idemKey, async () =>
                    {
                        try
                        {
                            object res = method == "tools/list"
                                ? _executor.GetToolsList()
                                : method == "tools/call"
                                    ? await _executor.CallToolAsync(prms.GetProperty("name").GetString() ?? "", prms.TryGetProperty("arguments", out var a) ? a : default, clientName, reqId, sessionId)
                                    : throw new InvalidOperationException($"不支持的方法: {method}");
                            Interlocked.Increment(ref _metrics.RequestsSucceeded);
                            return JsonSerializer.Serialize(new { type = "bridge.rpc_result", bridge_req_id = reqId, result = res });
                        }
                        catch (Exception ex)
                        {
                            Interlocked.Increment(ref _metrics.RequestsFailed);
                            return JsonSerializer.Serialize(new { type = "bridge.rpc_result", bridge_req_id = reqId, error = new { code = -32000, message = SecurityRedactor.Redact(ex.Message) } });
                        }
                    });

                    try
                    {
                        await SendRawJsonAsync(ws, rawResult, ct);
                    }
                    catch
                    {
                        // Do not bind to old ws; queue raw payload (or lightweight >1 MiB error) for next reconnect.
                        EnqueueReplayResult(reqId, rawResult);
                    }
                }, CancellationToken.None);
            }
        }
    }

    private async Task SendJsonAsync(ClientWebSocket ws, object payload, CancellationToken ct)
    {
        await SendRawJsonAsync(ws, JsonSerializer.Serialize(payload), ct);
    }

    private async Task SendRawJsonAsync(ClientWebSocket ws, string rawJson, CancellationToken ct)
    {
        var bytes = Encoding.UTF8.GetBytes(rawJson);
        await _sendLock.WaitAsync(ct);
        try
        {
            if (ws.State != WebSocketState.Open)
                throw new InvalidOperationException("WebSocket 当前未处于连接状态");
            _metrics.AddAppTx(bytes.Length);
            await ws.SendAsync(bytes, WebSocketMessageType.Text, true, ct);
        }
        finally
        {
            _sendLock.Release();
        }
    }
}
