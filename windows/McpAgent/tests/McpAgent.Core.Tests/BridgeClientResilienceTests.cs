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

        client.MarkActivity(DateTimeOffset.UtcNow, isPong: true);
        Assert.False(client.IsHeartbeatTimedOut(DateTimeOffset.UtcNow));

        int aborted = 0;
        using var hbCts = new CancellationTokenSource();
        await client.WatchdogLoopCoreAsync(
            checkInterval: TimeSpan.FromMilliseconds(40),
            isOpen: () => true,
            abortSession: () =>
            {
                Interlocked.Increment(ref aborted);
                hbCts.Cancel();
            },
            hbCt: hbCts.Token);

        Assert.Equal(1, aborted);
        Assert.Contains("心跳超时", _metrics.LastError);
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
                abortSession: () => { },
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
                abortSession: () => Interlocked.Increment(ref aborted),
                hbCt: hbCts.Token);
        }

        Assert.Equal(1, aborted);
        Assert.Contains("simulated broken pipe", _metrics.LastError);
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
}
