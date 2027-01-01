using System.Text.Json;
using McpAgent.Core.Audit;
using McpAgent.Core.Config;
using McpAgent.Core.Tools;
using Xunit;

namespace McpAgent.Core.Tests;

public sealed class JobWaitAndResultFileTests : IDisposable
{
    private readonly string _root;
    private readonly ToolExecutor _exec;

    public JobWaitAndResultFileTests()
    {
        _root = Path.Combine(Path.GetTempPath(), $"mcp_jw_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_root);
        var cfg = new AgentConfig { WorkspaceRoot = _root, Mode = PermissionMode.WorkspaceAuto };
        var audit = new AuditLogger(Path.Combine(_root, ".audit"));
        _exec = new ToolExecutor(cfg, audit);
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private async Task<JsonDocument> CallAsync(string tool, object args, string sessionId = "")
    {
        var el = JsonDocument.Parse(JsonSerializer.Serialize(args)).RootElement;
        var res = await _exec.CallToolAsync(tool, el, "unit-test", "req-1", sessionId);
        return JsonDocument.Parse(JsonSerializer.Serialize(res));
    }

    [Fact]
    public async Task ListJobs_SessionFilteringAndFallback()
    {
        using var r1 = await CallAsync("run_command", new { command = "echo sessA", shell = "cmd", background = true }, "sess_a");
        using var r2 = await CallAsync("run_command", new { command = "echo sessB", shell = "cmd", background = true }, "sess_b");
        var j1 = r1.RootElement.GetProperty("structuredContent").GetProperty("job_id").GetString()!;
        var j2 = r2.RootElement.GetProperty("structuredContent").GetProperty("job_id").GetString()!;

        using var w1 = await CallAsync("job_wait", new { job_id = j1, wait_seconds = 10 });
        using var w2 = await CallAsync("job_wait", new { job_id = j2, wait_seconds = 10 });
        Assert.Equal("succeeded", w1.RootElement.GetProperty("structuredContent").GetProperty("status").GetString());
        Assert.Equal("succeeded", w2.RootElement.GetProperty("structuredContent").GetProperty("status").GetString());

        using var listA = await CallAsync("list_jobs", new { session_only = true }, "sess_a");
        var scA = listA.RootElement.GetProperty("structuredContent");
        Assert.True(scA.GetProperty("session_filter_applied").GetBoolean());
        Assert.Equal(1, scA.GetProperty("count").GetInt32());

        using var listNoSid = await CallAsync("list_jobs", new { session_only = true }, "");
        var scN = listNoSid.RootElement.GetProperty("structuredContent");
        Assert.False(scN.GetProperty("session_filter_applied").GetBoolean());
        Assert.Equal("missing_session_id", scN.GetProperty("reason").GetString());
        Assert.Equal(2, scN.GetProperty("count").GetInt32());
    }

    [Fact]
    public async Task RunCommand_ResultFileAndLockKey_WorkEndToEnd()
    {
        var cmd = "echo {ok:true}> out.json";
        using var res = await CallAsync("run_command", new
        {
            command = cmd,
            shell = "cmd",
            result_file = "out.json",
            lock_key = "test:e2e",
            lock_timeout_seconds = 2
        }, "sess_rf");
        var sc = res.RootElement.GetProperty("structuredContent");
        Assert.Equal("succeeded", sc.GetProperty("status").GetString());
        Assert.Equal("ok", sc.GetProperty("result_status").GetString());
        Assert.Contains("{ok:true}", sc.GetProperty("result_content").GetString());

        // Missing job_wait returns JOB_NOT_FOUND with structuredContent
        using var miss = await CallAsync("job_wait", new { job_id = "job_does_not_exist" });
        Assert.True(miss.RootElement.GetProperty("isError").GetBoolean());
        Assert.Equal("JOB_NOT_FOUND", miss.RootElement.GetProperty("structuredContent").GetProperty("error_code").GetString());
    }

    [Fact]
    public async Task BackgroundRunCommand_WithResultFile_ReturnsPendingAndStructuredLockBusy()
    {
        using var bg = await CallAsync("run_command", new
        {
            command = "ping -n 3 127.0.0.1 >nul && echo done> bg_out.txt",
            shell = "cmd",
            background = true,
            result_file = "bg_out.txt",
            lock_key = "test:bg_lock"
        }, "sess_bg");
        var bgSc = bg.RootElement.GetProperty("structuredContent");
        Assert.Equal("running", bgSc.GetProperty("status").GetString());
        Assert.Equal("pending", bgSc.GetProperty("result_status").GetString());
        var jid = bgSc.GetProperty("job_id").GetString()!;

        // Competing acquire returns structuredContent.error_code == LOCK_BUSY
        using var busy = await CallAsync("run_command", new
        {
            command = "echo hi",
            shell = "cmd",
            lock_key = "test:bg_lock",
            lock_timeout_seconds = 0
        }, "sess_bg2");
        Assert.True(busy.RootElement.GetProperty("isError").GetBoolean());
        Assert.Equal("LOCK_BUSY", busy.RootElement.GetProperty("structuredContent").GetProperty("error_code").GetString());

        await CallAsync("job_cancel", new { job_id = jid });
    }
}
