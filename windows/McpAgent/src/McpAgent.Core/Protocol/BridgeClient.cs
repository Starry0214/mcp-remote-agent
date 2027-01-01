using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using McpAgent.Core.Config;
using McpAgent.Core.Metrics;
using McpAgent.Core.Security;
using McpAgent.Core.Tools;

namespace McpAgent.Core.Protocol;

public sealed class BridgeClient
{
    private readonly AgentConfig _config;
    private readonly CredentialStore _credStore;
    private readonly ToolExecutor _executor;
    private readonly MetricsCollector _metrics;
    private CancellationTokenSource? _cts;
    private ClientWebSocket? _ws;
    private readonly SemaphoreSlim _sendLock = new(1, 1);

    public BridgeClient(AgentConfig config, CredentialStore credStore, ToolExecutor executor, MetricsCollector metrics)
    {
        _config = config;
        _credStore = credStore;
        _executor = executor;
        _metrics = metrics;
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
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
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
        try
        {
            using var handler = new HttpClientHandler();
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
        }
        catch (Exception ex)
        {
            _metrics.TlsStatus = $"探测失败: {SecurityRedactor.Redact(ex.Message)}";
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

            try
            {
                _metrics.ConnectionState = "连接中";
                await ProbeTlsMetadataAsync(ct);
                using var ws = new ClientWebSocket();
                _ws = ws;
                ws.Options.SetRequestHeader("Authorization", $"Bearer {cred.DeviceToken}");
                ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(_config.HeartbeatIntervalSeconds);

                await ws.ConnectAsync(new Uri(_config.BridgeWsUrl), ct);
                attempt = 0;
                _metrics.LastError = "";
                _metrics.ConnectionState = _executor.Paused ? "已暂停" : "已连接";

                await SendJsonAsync(ws, new
                {
                    type = "bridge.hello",
                    agent_version = "1.0.0",
                    protocol_version = "2025-03-26",
                    paused = _executor.Paused
                }, ct);

                using var hbCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                var hbTask = HeartbeatLoopAsync(ws, hbCts.Token);
                await ReceiveLoopAsync(ws, ct);
                hbCts.Cancel();
                await hbTask;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _metrics.ReconnectCount++;
                _metrics.LastError = SecurityRedactor.Redact(ex.Message);
                _metrics.ConnectionState = "重连中";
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

    private async Task HeartbeatLoopAsync(ClientWebSocket ws, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
        {
            await Task.Delay(TimeSpan.FromSeconds(_config.HeartbeatIntervalSeconds), ct);
            if (ws.State != WebSocketState.Open) break;
            await SendJsonAsync(ws, new { type = "bridge.ping", client_ts_ms = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() }, ct);
            await SendJsonAsync(ws, new
            {
                type = "bridge.status",
                paused = _executor.Paused,
                active_jobs = _executor.Jobs.ActiveCount,
                queued_jobs = _executor.Jobs.QueuedCount
            }, ct);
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
                _metrics.LastHeartbeat = DateTimeOffset.UtcNow;
                if (root.TryGetProperty("client_ts_ms", out var ts))
                    _metrics.LastRttMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - ts.GetInt64();
            }
            else if (type == "bridge.rpc_request")
            {
                var reqId = root.GetProperty("bridge_req_id").GetString() ?? "";
                var method = root.GetProperty("method").GetString() ?? "";
                var prms = root.TryGetProperty("params", out var p) ? p.Clone() : default;
                var clientObj = root.TryGetProperty("client", out var c) ? c : default;
                var clientName = clientObj.ValueKind == JsonValueKind.Object && clientObj.TryGetProperty("name", out var cn) ? cn.GetString() ?? "unknown" : "unknown";
                var sessionId = clientObj.ValueKind == JsonValueKind.Object && clientObj.TryGetProperty("session_id", out var sid) ? sid.GetString() ?? "" : "";
                _ = Task.Run(async () =>
                {
                    Interlocked.Increment(ref _metrics.RequestsTotal);
                    try
                    {
                        object res = method == "tools/list"
                            ? _executor.GetToolsList()
                            : method == "tools/call"
                                ? await _executor.CallToolAsync(prms.GetProperty("name").GetString() ?? "", prms.TryGetProperty("arguments", out var a) ? a : default, clientName, reqId, sessionId)
                                : throw new InvalidOperationException($"不支持的方法: {method}");
                        Interlocked.Increment(ref _metrics.RequestsSucceeded);
                        await SendJsonAsync(ws, new { type = "bridge.rpc_result", bridge_req_id = reqId, result = res }, ct);
                    }
                    catch (Exception ex)
                    {
                        Interlocked.Increment(ref _metrics.RequestsFailed);
                        await SendJsonAsync(ws, new { type = "bridge.rpc_result", bridge_req_id = reqId, error = new { code = -32000, message = SecurityRedactor.Redact(ex.Message) } }, ct);
                    }
                }, ct);
            }
        }
    }

    private async Task SendJsonAsync(ClientWebSocket ws, object payload, CancellationToken ct)
    {
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload));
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
