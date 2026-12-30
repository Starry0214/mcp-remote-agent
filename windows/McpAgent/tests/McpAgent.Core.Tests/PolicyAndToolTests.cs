using System.Text.Json;
using McpAgent.Core.Audit;
using McpAgent.Core.Config;
using McpAgent.Core.Jobs;
using McpAgent.Core.Security;
using McpAgent.Core.Tools;
using Xunit;

namespace McpAgent.Core.Tests;

public sealed class PolicyAndToolTests
{
    [Fact]
    public void WorkspaceGuard_RejectsTraversalAndUnc()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"mcp_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var guard = new WorkspaceGuard(tempDir);
            Assert.Throws<PolicyViolationException>(() => guard.ResolvePath("../outside.txt"));
            Assert.Throws<PolicyViolationException>(() => guard.ResolvePath(@"\\server\share\a.txt"));
            Assert.Throws<PolicyViolationException>(() => guard.ResolvePath(@"C:\Windows\System32\cmd.exe"));
            var safe = guard.ResolvePath("sub/hello.txt");
            Assert.StartsWith(guard.RootPath, safe, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void Redactor_MasksBearerAndMcpTokens()
    {
        var input = "Authorization: Bearer mcp_cli_1234567890abcdefghij";
        var redacted = SecurityRedactor.Redact(input);
        Assert.DoesNotContain("1234567890abcdefghij", redacted);
    }

    [Fact]
    public void HighRiskDetector_CatchesDangerousPatterns()
    {
        Assert.NotNull(SecurityRedactor.DetectHighRiskCommand("powershell -EncodedCommand ZQBjAGgAbwA="));
        Assert.NotNull(SecurityRedactor.DetectHighRiskCommand("format C: /q"));
        Assert.NotNull(SecurityRedactor.DetectHighRiskCommand("reg add HKLM\\Software\\Test"));
        Assert.Null(SecurityRedactor.DetectHighRiskCommand("git status"));
    }

    [Fact]
    public async Task ConfirmEvery_RequiresApprovalForOrdinaryCommand()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"mcp_confirm_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var oldDataDir = Environment.GetEnvironmentVariable("MCP_AGENT_DATA_DIR");
        Environment.SetEnvironmentVariable("MCP_AGENT_DATA_DIR", Path.Combine(tempDir, ".data"));
        try
        {
            var cfg = new AgentConfig
            {
                WorkspaceRoot = tempDir,
                Mode = PermissionMode.ConfirmEvery,
                DefaultTimeoutSeconds = 5
            };
            var audit = new AuditLogger(Path.Combine(tempDir, ".audit"), 1024 * 1024, 1);
            var executor = new ToolExecutor(cfg, audit);
            int confirmations = 0;
            executor.ConfirmCallback = (_, _, _) =>
            {
                confirmations++;
                return false;
            };
            using var argsDoc = JsonDocument.Parse("{\"command\":\"echo hello\"}");
            var result = await executor.CallToolAsync("run_command", argsDoc.RootElement, "test");
            Assert.Equal(1, confirmations);
            Assert.Contains("\"isError\":true", JsonSerializer.Serialize(result));
        }
        finally
        {
            Environment.SetEnvironmentVariable("MCP_AGENT_DATA_DIR", oldDataDir);
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void TaskDescription_ReturnsShortChineseSummary()
    {
        Assert.Equal("查看 Git 状态", TaskDescriptionBuilder.DescribeCommand("git status"));
        Assert.Contains("输出文本", TaskDescriptionBuilder.DescribeCommand("echo hello"));
        var sleep = TaskDescriptionBuilder.DescribeCommand("Write-Output 'JOB_START'; Start-Sleep -Seconds 25; Write-Output 'JOB_DONE'");
        Assert.Contains("等待 25 秒", sleep);
        Assert.Contains("运行命令", TaskDescriptionBuilder.DescribeCommand("custom-tool --flag"));
        Assert.True(TaskDescriptionBuilder.DescribeCommand(new string('a', 200)).Length <= 64);

        var noisyDotnet = "$ErrorActionPreference = 'Stop'; $root = 'E:\\demo'; Set-Location $root; dotnet test McpAgent.sln -c Release";
        Assert.Equal("运行 C# 单元测试", TaskDescriptionBuilder.DescribeCommand(noisyDotnet));

        var noisyBuild = "$ErrorActionPreference = 'Stop'\n$root = 'E:\\demo'\npowershell -ExecutionPolicy Bypass -File build-windows.ps1 -Configuration Release";
        Assert.Equal("构建 Windows 桌面端（含便携 Bash）", TaskDescriptionBuilder.DescribeCommand(noisyBuild));

        Assert.Equal("远程执行命令（107.example.com）", TaskDescriptionBuilder.DescribeCommand("ssh root@107.example.com ls"));
        Assert.Equal("访问网络：your-filebox.example.com", TaskDescriptionBuilder.DescribeCommand("curl.exe -I https://your-filebox.example.com/"));

        var noisyFallback = "$ErrorActionPreference = 'Stop'; $root = 'E:\\demo'; $tmp = 'C:\\temp'; my-custom-bin --do-something";
        var fb = TaskDescriptionBuilder.DescribeCommand(noisyFallback);
        Assert.DoesNotContain("$ErrorActionPreference", fb);
        Assert.DoesNotContain("$root", fb);
        Assert.DoesNotContain("$tmp", fb);
        Assert.True(fb.Length <= 64);

        var explicitLong = new string('测', 120);
        Assert.Equal(80, TaskDescriptionBuilder.NormalizeExplicitDescription(explicitLong).Length);
    }

    [Fact]
    public void StartCommand_UsesExplicitDescriptionWhenProvided()
    {
        var jm = new JobManager();
        var cmd = OperatingSystem.IsWindows() ? "echo ok" : "echo ok";
        var cwd = Path.GetTempPath();
        var job = jm.StartCommand(cmd, cwd, cwd, "auto", 10, "unit-test", "检查服务健康状态");
        Assert.Equal("检查服务健康状态", job.Description);
        job.Done.Task.Wait(TimeSpan.FromSeconds(10));
    }
}
