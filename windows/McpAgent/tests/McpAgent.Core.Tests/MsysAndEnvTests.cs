using System.Text.Json;
using McpAgent.Core.Jobs;
using McpAgent.Core.Security;
using McpAgent.Core.Tools;
using Xunit;

namespace McpAgent.Core.Tests;

public class MsysAndEnvTests
{
    [Fact]
    public void MergeMsysArgConvExcl_PreservesExistingAndAppendsDefaultsWithoutDuplicates()
    {
        var merged = JobManager.MergeMsysArgConvExcl("/custom/;/data/");
        Assert.Contains("/custom/", merged);
        Assert.Contains("/data/", merged);
        Assert.Contains("/system/", merged);
        Assert.Contains("/sdcard/", merged);
        var countData = merged.Split(';').Count(x => x.Equals("/data/", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(1, countData);
    }

    [Fact]
    public void ValidateAndParseEnv_ValidAndInvalidInputs()
    {
        using var validDoc = JsonDocument.Parse("{\"MSYS_NO_PATHCONV\":\"1\",\"MY_KEY\":\"abc\"}");
        var parsed = ToolExecutor.ValidateAndParseEnv(validDoc.RootElement);
        Assert.NotNull(parsed);
        Assert.Equal("1", parsed!["MSYS_NO_PATHCONV"]);

        using var badType = JsonDocument.Parse("{\"NUM\":123}");
        Assert.Throws<PolicyViolationException>(() => ToolExecutor.ValidateAndParseEnv(badType.RootElement));

        using var badKey = JsonDocument.Parse("{\"A=B\":\"1\"}");
        Assert.Throws<PolicyViolationException>(() => ToolExecutor.ValidateAndParseEnv(badKey.RootElement));

        using var tooMany = JsonDocument.Parse("{" + string.Join(",", Enumerable.Range(0, 33).Select(i => $"\"K{i}\":\"V\"")) + "}");
        Assert.Throws<PolicyViolationException>(() => ToolExecutor.ValidateAndParseEnv(tooMany.RootElement));
    }

    [Fact]
    public async Task StartCommand_CallerEnvOverridesDefault()
    {
        var jm = new JobManager();
        var cwd = Path.GetTempPath();
        var cmd = OperatingSystem.IsWindows() ? "Write-Output $env:MY_OVERRIDE" : "echo $MY_OVERRIDE";
        var env = new Dictionary<string, string> { ["MY_OVERRIDE"] = "override-ok" };
        var job = jm.StartCommand(cmd, cwd, cwd, "auto", 10, "unit-test", "env-test", env);
        await job.Done.Task.WaitAsync(TimeSpan.FromSeconds(10));
        var slice = job.ReadSlice(0, 0);
        Assert.Contains("override-ok", slice.Stdout);
    }
}
