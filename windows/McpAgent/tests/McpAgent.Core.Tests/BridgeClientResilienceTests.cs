using System.Net.WebSockets;
using System.Text.Json;
using McpAgent.Core.Config;
using McpAgent.Core.Metrics;
using McpAgent.Core.Protocol;
using McpAgent.Core.Security;
using McpAgent.Core.Tools;
using Xunit;

namespace McpAgent.Core.Tests;

public sealed class BridgeClientResilienceTests : IDisposable
{
    private readonly string _tempDir;
    private readonly AgentConfig _config;
    private readonly CredentialStore _credStore;
    private readonly ToolExecutor _executor;
    private readonly MetricsCollector _metrics;

    public BridgeClientResilienceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"mcp_agent_resilience_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        var wsDir = Path.Combine(_tempDir, "ws");
        var bkDir = Path.Combine(_tempDir, "backups");
        Directory.CreateDirectory(wsDir);
        Directory.CreateDirectory(bkDir);

        _config = new AgentConfig
        {
            WorkspaceRoot = wsDir,
            PublicEndpoint = "https://example.invalid",
            PathPrefix = "/agent-mcp",
            HeartbeatIntervalSeconds = 1
        };
        _credStore = new CredentialStore(Path.Combine(_tempDir, "cred.json"));
        _metrics = new MetricsCollector();
        _executor = new ToolExecutor(_config, new Audit.AuditLogger(Path.Combine(_tempDir, "audit.log"), 1024 * 1024, 2));
    }

    public void Dispose()
    {
        try { _executor.Jobs.CancelAll(); } catch { }
        try { Directory.Delete(_tempDir, true); } catch { }
    }

    [Fact]
    public void BridgeUseProxy_DefaultsToTrue_AndBackwardCompatibleWithLegacyConfig()
    {
        var fresh = new AgentConfig();
        Assert.True(fresh.BridgeUseProxy);

        var legacyPath = Path.Combine(_tempDir, "legacy_config.json");
        var legacyJson = JsonSerializer.Serialize(new
        {
            PublicEndpoint = "https://example.invalid",
            PathPrefix = "/agent-mcp",
            WorkspaceRoot = _config.WorkspaceRoot
        });
        File.WriteAllText(legacyPath, legacyJson);

        var loaded = AgentConfig.LoadOrCreate(legacyPath);
        Assert.True(loaded.BridgeUseProxy);
    }

    [Fact]
    public void ProxySettings_DisableProxyOnWebSocketAndHttpHandler_WhenFalse()
    {
        using var wsDirect = new ClientWebSocket();
        BridgeClient.ApplyProxySettings(wsDirect, useProxy: false);
        Assert.Null(wsDirect.Options.Proxy);

        using var handlerDirect = BridgeClient.CreateHttpHandler(useProxy: false);
        Assert.False(handlerDirect.UseProxy);

        using var handlerDefault = BridgeClient.CreateHttpHandler(useProxy: true);
        Assert.True(handlerDefault.UseProxy);
    }

    [Fact]
    public void WatchdogInterval_IsClampedToTenSeconds()
    {
        Assert.Equal(TimeSpan.FromSeconds(5), BridgeClient.ComputeWatchdogInterval(TimeSpan.FromSeconds(5)));
        Assert.Equal(TimeSpan.FromSeconds(10), BridgeClient.ComputeWatchdogInterval(TimeSpan.FromSeconds(20)));
        Assert.Equal(TimeSpan.FromSeconds(10), BridgeClient.ComputeWatchdogInterval(TimeSpan.FromSeconds(60)));
    }

    [Fact]
    public void PongTimeout_IsIndependentOfBusinessRxFrames()
    {
        var client = new BridgeClient(
            _config,
            _credStore,
            _executor,
            _metrics,
            heartbeatTimeout: TimeSpan.FromMilliseconds(200),
            sendTimeout: TimeSpan.FromSeconds(1),
            tlsProbeThrottle: TimeSpan.FromMinutes(10));

        long t0 = 1_000_000;
        client.MarkActivity(isPong: true, nowMonoMs: t0);
        // Simulate continuous non-pong business frames while pong stays stale.
        client.MarkActivity(isPong: false, nowMonoMs: t0 + 250);

        var reason = client.GetHeartbeatTimeoutReason(t0 + 260);
        Assert.NotNull(reason);
        Assert.Contains("pong 超时", reason);
    }

    [Fact]
    public async Task Watchdog_TriggersAbort_WhenHalfOpenConnectionExceedsTimeout()
    {
        var client = new BridgeClient(
            _config,
            _credStore,
            _executor,
            _metrics,
            heartbeatTimeout: TimeSpan.FromMilliseconds(150),
            sendTimeout: TimeSpan.FromSeconds(1),
            tlsProbeThrottle: TimeSpan.FromMinutes(10));

        client.MarkActivity(isPong: true);
        Assert.False(client.IsHeartbeatTimedOut());

        int aborted = 0;
        using var hbCts = new CancellationTokenSource();
        await client.WatchdogLoopCoreAsync(
            checkInterval: TimeSpan.FromMilliseconds(40),
            isOpen: () => true,
            abortSession: _ =>
            {
                Interlocked.Increment(ref aborted);
                hbCts.Cancel();
            },
            hbCt: hbCts.Token);

        Assert.Equal(1, aborted);
        Assert.Contains("超时", _metrics.LastError);
    }

    [Fact]
    public async Task HeartbeatLoop_SwallowsOwnCancellation_AndAbortsOnSendFailure()
    {
        var client = new BridgeClient(
            _config,
            _credStore,
            _executor,
            _metrics,
            heartbeatTimeout: TimeSpan.FromSeconds(60),
            sendTimeout: TimeSpan.FromMilliseconds(120),
            tlsProbeThrottle: TimeSpan.FromMinutes(10));

        // 1. Own hbCts cancellation must be swallowed cleanly without incrementing ReconnectCount.
        using (var hbCts = new CancellationTokenSource())
        {
            var hbTask = client.HeartbeatLoopCoreAsync(
                interval: TimeSpan.FromSeconds(30),
                isOpen: () => true,
                sendHeartbeatAsync: _ => Task.CompletedTask,
                abortSession: _ => { },
                hbCt: hbCts.Token);

            hbCts.Cancel();
            await BridgeClient.AwaitBackgroundLoopQuietlyAsync(hbTask, hbCts.Token);
            Assert.Equal(0, _metrics.ReconnectCount);
        }

        // 2. Heartbeat send failure must abort the session promptly.
        int aborted = 0;
        using (var hbCts = new CancellationTokenSource())
        {
            await client.HeartbeatLoopCoreAsync(
                interval: TimeSpan.FromMilliseconds(20),
                isOpen: () => true,
                sendHeartbeatAsync: _ => throw new IOException("simulated broken pipe"),
                abortSession: _ => Interlocked.Increment(ref aborted),
                hbCt: hbCts.Token);
        }

        Assert.Equal(1, aborted);
        Assert.Contains("simulated broken pipe", _metrics.LastError);
    }

    [Fact]
    public async Task HeartbeatLoop_TimesOutHungSend_AndAbortsSession()
    {
        var client = new BridgeClient(
            _config,
            _credStore,
            _executor,
            _metrics,
            heartbeatTimeout: TimeSpan.FromSeconds(60),
            sendTimeout: TimeSpan.FromMilliseconds(80),
            tlsProbeThrottle: TimeSpan.FromMinutes(10));

        string? abortMsg = null;
        int aborted = 0;
        using var hbCts = new CancellationTokenSource();
        await client.HeartbeatLoopCoreAsync(
            interval: TimeSpan.FromMilliseconds(20),
            isOpen: () => true,
            sendHeartbeatAsync: async ct => await Task.Delay(TimeSpan.FromSeconds(5), ct),
            abortSession: reason =>
            {
                abortMsg = reason;
                Interlocked.Increment(ref aborted);
            },
            hbCt: hbCts.Token);

        Assert.Equal(1, aborted);
        Assert.NotNull(abortMsg);
        Assert.Contains("发包超时", abortMsg);
        Assert.Contains("发包超时", _metrics.LastError);
    }

    [Fact]
    public async Task AwaitBackgroundLoopQuietlyAsync_DoesNotSwallowFatalExceptions()
    {
        using var hbCts = new CancellationTokenSource();
        hbCts.Cancel();
        var faulted = Task.FromException(new InvalidOperationException("fatal loop crash"));

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => BridgeClient.AwaitBackgroundLoopQuietlyAsync(faulted, hbCts.Token));
        Assert.Equal("fatal loop crash", ex.Message);
    }

    [Fact]
    public async Task ReconnectCatch_PreservesOriginalAbortReason_AndIncrementsReconnectCountOnce()
    {
        var client = new BridgeClient(
            _config,
            _credStore,
            _executor,
            _metrics,
            heartbeatTimeout: TimeSpan.FromSeconds(60),
            sendTimeout: TimeSpan.FromSeconds(10),
            tlsProbeThrottle: TimeSpan.FromMinutes(10));

        using var outerCts = new CancellationTokenSource();
        bool triggered = await client.RunSessionAttemptAsync(async (sessionCt, abortSession) =>
        {
            abortSession("心跳 pong 超时 (61.2s > 60.0s)");
            // Secondary abort attempt must NOT overwrite the first reason.
            abortSession("secondary noise");
            await Task.Delay(TimeSpan.FromSeconds(5), sessionCt);
        }, outerCts.Token);

        Assert.True(triggered);
        Assert.Equal(1, _metrics.ReconnectCount);
        Assert.Equal("心跳 pong 超时 (61.2s > 60.0s)", _metrics.LastError);
    }

    [Fact]
    public void TlsProbe_IsThrottledWithinTenMinutes()
    {
        var client = new BridgeClient(
            _config,
            _credStore,
            _executor,
            _metrics,
            heartbeatTimeout: TimeSpan.FromSeconds(60),
            sendTimeout: TimeSpan.FromSeconds(10),
            tlsProbeThrottle: TimeSpan.FromMinutes(10));

        var t0 = DateTimeOffset.UtcNow;
        Assert.True(client.TryBeginTlsProbe(t0));
        // Concurrent probe while in flight is blocked.
        Assert.False(client.TryBeginTlsProbe(t0.AddSeconds(1)));

        client.EndTlsProbe(succeeded: true, now: t0);
        // Subsequent probe within 10 minutes is skipped.
        Assert.False(client.TryBeginTlsProbe(t0.AddMinutes(9)));
        // After 10 minutes it is allowed again.
        Assert.True(client.TryBeginTlsProbe(t0.AddMinutes(10).AddSeconds(1)));
        client.EndTlsProbe(succeeded: true, now: t0.AddMinutes(10).AddSeconds(1));
    }

    [Fact]
    public async Task Idempotency_CoalescesInProgress_AndServesCompletedFromCache()
    {
        var client = new BridgeClient(_config, _credStore, _executor, _metrics);
        int executions = 0;
        var gate = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);

        var t1 = client.ExecuteWithIdempotencyAsync("req-1", "idem-abc", async () =>
        {
            Interlocked.Increment(ref executions);
            return await gate.Task;
        });
        var t2 = client.ExecuteWithIdempotencyAsync("req-2", "idem-abc", async () =>
        {
            Interlocked.Increment(ref executions);
            return await gate.Task;
        });

        await Task.Delay(30);
        gate.SetResult(JsonSerializer.Serialize(new { type = "bridge.rpc_result", bridge_req_id = "req-1", result = new { ok = true } }));

        var r1 = await t1;
        var r2 = await t2;
        Assert.Equal(1, executions);
        Assert.Contains("\"req-1\"", r1);
        Assert.Contains("\"req-2\"", r2);
        Assert.Equal(1, client.IdempotencyHitCount);

        // Third call after completion hits Completed cache without re-executing.
        var r3 = await client.ExecuteWithIdempotencyAsync("req-3", "idem-abc", () =>
        {
            Interlocked.Increment(ref executions);
            return Task.FromResult("{}");
        });
        Assert.Equal(1, executions);
        Assert.Contains("\"req-3\"", r3);
        Assert.Equal(2, client.IdempotencyHitCount);
    }

    [Fact]
    public async Task OversizedResult_DegradesToLightweightReplayError_AndKeepsCompletedMarker()
    {
        var client = new BridgeClient(_config, _credStore, _executor, _metrics);
        int executions = 0;
        var bigPayload = new string('X', BridgeClient.MaxReplayPayloadBytes + 128);
        var fullJson = JsonSerializer.Serialize(new
        {
            type = "bridge.rpc_result",
            bridge_req_id = "req-big-1",
            result = new { data = bigPayload }
        });

        var first = await client.ExecuteWithIdempotencyAsync("req-big-1", "idem-big", () =>
        {
            Interlocked.Increment(ref executions);
            return Task.FromResult(fullJson);
        });
        Assert.Equal(1, executions);
        Assert.True(System.Text.Encoding.UTF8.GetByteCount(first) > BridgeClient.MaxReplayPayloadBytes);

        // Repeat call hits Completed + Oversized marker -> returns lightweight error without re-running.
        var second = await client.ExecuteWithIdempotencyAsync("req-big-2", "idem-big", () =>
        {
            Interlocked.Increment(ref executions);
            return Task.FromResult("{}");
        });
        Assert.Equal(1, executions);
        Assert.Contains(BridgeClient.OversizedReplayErrorMessage, second);
        Assert.Contains("-32000", second);

        // Enqueue oversized result into replay queue -> degraded error frame queued.
        client.EnqueueReplayResult("req-big-1", fullJson);
        Assert.Equal(1, client.ReplayQueueCount);
        var replayed = new List<string>();
        int flushed = await client.FlushReplayQueueAsync(json =>
        {
            replayed.Add(json);
            return Task.CompletedTask;
        });
        Assert.Equal(1, flushed);
        Assert.Equal(0, client.ReplayQueueCount);
        Assert.Contains(BridgeClient.OversizedReplayErrorMessage, replayed[0]);
        Assert.Contains("\"req-big-1\"", replayed[0]);
    }

    [Fact]
    public async Task ReplayQueue_FlushesOnReconnect_AndDropsExpired()
    {
        var client = new BridgeClient(_config, _credStore, _executor, _metrics, replayTtl: TimeSpan.FromMilliseconds(500));
        long t0 = 5_000_000;
        client.EnqueueReplayResult("req-old", "{\"type\":\"bridge.rpc_result\",\"bridge_req_id\":\"req-old\",\"result\":1}", nowMonoMs: t0 - 1000);
        client.EnqueueReplayResult("req-live", "{\"type\":\"bridge.rpc_result\",\"bridge_req_id\":\"req-live\",\"result\":2}", nowMonoMs: t0);

        var sent = new List<string>();
        int flushed = await client.FlushReplayQueueAsync(json =>
        {
            sent.Add(json);
            return Task.CompletedTask;
        }, nowMonoMs: t0 + 100);

        Assert.Equal(1, flushed);
        Assert.Single(sent);
        Assert.Contains("req-live", sent[0]);
        Assert.Equal(0, client.ReplayQueueCount);
    }

    [Fact]
    public async Task LruEviction_ProtectsInProgress_AndReplayQueueUsesInstanceCapacity()
    {
        var client = new BridgeClient(_config, _credStore, _executor, _metrics, idempotencyCapacity: 2);
        var gate = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);

        // Start 1st request (stays InProgress, oldest in LRU).
        var inflightTask = client.ExecuteWithIdempotencyAsync("inprog-1", "k-inprog", () => gate.Task);
        // Add 2nd request (Completed, newer in LRU).
        await client.ExecuteWithIdempotencyAsync("done-1", "k-done", () =>
            Task.FromResult("{\"type\":\"bridge.rpc_result\",\"bridge_req_id\":\"done-1\",\"result\":1}"));
        // Add 3rd request (Completed) -> must evict Completed 'k-done', NOT InProgress 'k-inprog'.
        await client.ExecuteWithIdempotencyAsync("done-2", "k-done-2", () =>
            Task.FromResult("{\"type\":\"bridge.rpc_result\",\"bridge_req_id\":\"done-2\",\"result\":2}"));

        // Duplicate of k-inprog must still coalesce into the existing InProgress task.
        int reExec = 0;
        var coalesced = client.ExecuteWithIdempotencyAsync("inprog-dup", "k-inprog", () =>
        {
            Interlocked.Increment(ref reExec);
            return Task.FromResult("{}");
        });
        gate.SetResult("{\"type\":\"bridge.rpc_result\",\"bridge_req_id\":\"inprog-1\",\"result\":99}");
        var r1 = await inflightTask;
        var r2 = await coalesced;
        Assert.Equal(0, reExec);
        Assert.Contains("99", r1);
        Assert.Contains("inprog-dup", r2);

        // Replay queue respects custom instance capacity (2).
        client.EnqueueReplayResult("r1", "{\"type\":\"bridge.rpc_result\",\"bridge_req_id\":\"r1\",\"result\":1}");
        client.EnqueueReplayResult("r2", "{\"type\":\"bridge.rpc_result\",\"bridge_req_id\":\"r2\",\"result\":2}");
        client.EnqueueReplayResult("r3", "{\"type\":\"bridge.rpc_result\",\"bridge_req_id\":\"r3\",\"result\":3}");
        Assert.Equal(2, client.ReplayQueueCount);
    }
}
