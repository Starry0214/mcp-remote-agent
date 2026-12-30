using System.Text;
using System.Text.Json;
using McpAgent.Core.Audit;
using McpAgent.Core.Config;
using McpAgent.Core.Jobs;
using McpAgent.Core.Tools;
using Xunit;

namespace McpAgent.Core.Tests;

public sealed class BashAndEncodingTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _oldDataDir;
    private readonly ToolExecutor _executor;

    public BashAndEncodingTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"mcp_bash_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _oldDataDir = Environment.GetEnvironmentVariable("MCP_AGENT_DATA_DIR") ?? "";
        Environment.SetEnvironmentVariable("MCP_AGENT_DATA_DIR", Path.Combine(_tempDir, ".data"));
        var cfg = new AgentConfig
        {
            WorkspaceRoot = _tempDir,
            Mode = PermissionMode.WorkspaceAuto,
            DefaultTimeoutSeconds = 15,
            DefaultShell = "auto"
        };
        var audit = new AuditLogger(Path.Combine(_tempDir, ".audit"), 1024 * 1024, 1);
        _executor = new ToolExecutor(cfg, audit);
    }

    public void Dispose()
    {
        _executor.Jobs.CancelAll();
        Environment.SetEnvironmentVariable("MCP_AGENT_DATA_DIR", string.IsNullOrEmpty(_oldDataDir) ? null : _oldDataDir);
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, true); } catch { }
    }

    private async Task<JsonElement> CallAsync(string tool, object args)
    {
        var json = JsonSerializer.Serialize(args);
        using var doc = JsonDocument.Parse(json);
        var res = await _executor.CallToolAsync(tool, doc.RootElement, "xunit");
        var resJson = JsonSerializer.Serialize(res);
        using var outDoc = JsonDocument.Parse(resJson);
        return outDoc.RootElement.Clone();
    }

    [Fact]
    public void ToolSchema_IncludesBashInShellEnum()
    {
        var list = JsonSerializer.Serialize(_executor.GetToolsList());
        Assert.Contains("\"bash\"", list);
        Assert.Contains("\"powershell\"", list);
        Assert.Contains("\"pwsh\"", list);
        Assert.Contains("\"cmd\"", list);
        Assert.Contains("\"auto\"", list);
        Assert.Contains("write_file", list);
    }

    [Fact]
    public async Task Bash_EchoVarsQuotesChinesePrintfPipeAndSshVersion()
    {
        var bash = JobManager.ResolveBashPath();
        Assert.NotNull(bash);

        var r = await CallAsync("run_command", new
        {
            command = "MYVAR='你好，世界'; echo \"$MYVAR\"; printf '单引号:%s\\n' 'a b'; echo -e 'x\\ny\\nz' | wc -l; ssh -V 2>&1",
            shell = "bash"
        });
        Assert.False(r.GetProperty("isError").GetBoolean());
        var sc = r.GetProperty("structuredContent");
        Assert.Equal(0, sc.GetProperty("exit_code").GetInt32());
        var stdout = sc.GetProperty("stdout").GetString() ?? "";
        Assert.Contains("你好，世界", stdout);
        Assert.Contains("单引号:a b", stdout);
        Assert.Contains("3", stdout);
        Assert.Contains("OpenSSH", stdout);
        Assert.DoesNotContain("\uFFFD", stdout);
    }

    [Fact]
    public async Task WriteFile_ShUsesUtf8NoBomAndLf()
    {
        var r = await CallAsync("write_file", new
        {
            path = "中文测试.sh",
            content = "#!/usr/bin/env bash\r\necho \"来自脚本: 你好世界\"\r\n"
        });
        Assert.False(r.GetProperty("isError").GetBoolean());

        var raw = await File.ReadAllBytesAsync(Path.Combine(_tempDir, "中文测试.sh"));
        Assert.False(raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF, "Must not have UTF-8 BOM");
        Assert.DoesNotContain((byte)'\r', raw);

        var exec = await CallAsync("run_command", new
        {
            command = "bash ./中文测试.sh",
            shell = "bash"
        });
        Assert.False(exec.GetProperty("isError").GetBoolean());
        var sc = exec.GetProperty("structuredContent");
        Assert.Equal(0, sc.GetProperty("exit_code").GetInt32());
        var stdout = sc.GetProperty("stdout").GetString() ?? "";
        Assert.Contains("来自脚本: 你好世界", stdout);
        Assert.DoesNotContain("\uFFFD", stdout);
    }

    [Fact]
    public async Task Bash_BackgroundJobAndCancel()
    {
        var bg = await CallAsync("run_command", new
        {
            command = "echo 'BG_START_你好'; sleep 30; echo 'BG_END'",
            shell = "bash",
            background = true
        });
        Assert.False(bg.GetProperty("isError").GetBoolean());
        var jobId = bg.GetProperty("structuredContent").GetProperty("job_id").GetString()!;
        Assert.False(string.IsNullOrEmpty(jobId));

        await Task.Delay(400);
        var outRes = await CallAsync("job_output", new { job_id = jobId, cursor = "0:0" });
        var stdout = outRes.GetProperty("structuredContent").GetProperty("stdout").GetString() ?? "";
        Assert.Contains("BG_START_你好", stdout);

        var cancelRes = await CallAsync("job_cancel", new { job_id = jobId });
        var status = cancelRes.GetProperty("structuredContent").GetProperty("status").GetString();
        Assert.Equal("cancelled", status);
    }

    [Fact]
    public async Task PowerShell_ChineseEchoFilenameAndErrorWithoutGarbling()
    {
        if (!OperatingSystem.IsWindows()) return;

        var cnFile = Path.Combine(_tempDir, "测试中文文件.txt");
        await File.WriteAllTextAsync(cnFile, "内容你好", new UTF8Encoding(false));

        var r = await CallAsync("run_command", new
        {
            command = "Write-Output '你好，PowerShell'; Get-ChildItem -Name '测试中文文件.txt'",
            shell = "powershell"
        });
        Assert.False(r.GetProperty("isError").GetBoolean());
        var stdout = r.GetProperty("structuredContent").GetProperty("stdout").GetString() ?? "";
        Assert.Contains("你好，PowerShell", stdout);
        Assert.Contains("测试中文文件.txt", stdout);
        Assert.DoesNotContain("\uFFFD", stdout);

        // Intentional error
        var errRes = await CallAsync("run_command", new
        {
            command = "Get-Item '不存在的中文文件XYZ.txt' -ErrorAction Stop",
            shell = "powershell"
        });
        var sc = errRes.GetProperty("structuredContent");
        Assert.NotEqual(0, sc.GetProperty("exit_code").GetInt32());
        var stderr = sc.GetProperty("stderr").GetString() ?? "";
        Assert.Contains("不存在的中文文件XYZ.txt", stderr);
        Assert.DoesNotContain("\uFFFD", stderr);
    }

    [Fact]
    public async Task Pwsh7_ChineseOutputIfInstalled()
    {
        if (!OperatingSystem.IsWindows()) return;
        var pwshPath = @"C:\Program Files\PowerShell\7\pwsh.exe";
        if (!File.Exists(pwshPath)) return;

        var cnFile = Path.Combine(_tempDir, "pwsh中文.txt");
        await File.WriteAllTextAsync(cnFile, "ok", new UTF8Encoding(false));

        var r = await CallAsync("run_command", new
        {
            command = "Write-Output '你好，PWSH7'; Get-ChildItem -Name 'pwsh中文.txt'",
            shell = "pwsh"
        });
        Assert.False(r.GetProperty("isError").GetBoolean());
        var stdout = r.GetProperty("structuredContent").GetProperty("stdout").GetString() ?? "";
        Assert.Contains("你好，PWSH7", stdout);
        Assert.Contains("pwsh中文.txt", stdout);
        Assert.DoesNotContain("\uFFFD", stdout);
    }

    [Fact]
    public async Task Cmd_ChineseEchoWithoutGarbling()
    {
        if (!OperatingSystem.IsWindows()) return;
        var r = await CallAsync("run_command", new
        {
            command = "echo 你好CMD测试",
            shell = "cmd"
        });
        Assert.False(r.GetProperty("isError").GetBoolean());
        var stdout = r.GetProperty("structuredContent").GetProperty("stdout").GetString() ?? "";
        Assert.Contains("你好CMD测试", stdout);
        Assert.DoesNotContain("\uFFFD", stdout);
    }
}
