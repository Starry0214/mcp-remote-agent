using McpAgent.Core.Jobs;
using Xunit;

namespace McpAgent.Core.Tests;

public class JobTimeoutPolicyTests
{
    [Theory]
    [InlineData(true, null, 30, 600, 0)]
    [InlineData(true, 0, 30, 600, 0)]
    [InlineData(true, -5, 30, 600, 0)]
    [InlineData(true, 30, 30, 600, 30)]
    [InlineData(true, 9999, 30, 600, 600)]
    [InlineData(false, null, 30, 600, 30)]
    [InlineData(false, 0, 30, 600, 30)]
    [InlineData(false, 120, 30, 600, 120)]
    [InlineData(false, 9999, 30, 600, 600)]
    public void ResolveTimeoutSeconds_MatchesBatch1Rules(bool bg, int? req, int def, int max, int expected)
    {
        Assert.Equal(expected, JobManager.ResolveTimeoutSeconds(bg, req, def, max));
    }

    [Fact]
    public async Task StartCommand_UnlimitedTimeout_ReportsZeroAndNullRemaining_AndCompletes()
    {
        var jm = new JobManager();
        var cwd = Path.GetTempPath();
        var job = jm.StartCommand("echo hello", cwd, cwd, "auto", 0, "unit-test", "unlimited-short");
        Assert.Equal(0, job.TimeoutSeconds);
        Assert.Null(job.RemainingSeconds);
        await job.Done.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal("succeeded", job.Status);
        var slice = job.ReadSlice(0, 0);
        Assert.Contains("hello", slice.Stdout);
    }

    [Fact]
    public async Task StartCommand_ExplicitOneSecondTimeout_TimesOut()
    {
        var jm = new JobManager();
        var cwd = Path.GetTempPath();
        var cmd = OperatingSystem.IsWindows() ? "Start-Sleep -Seconds 5" : "sleep 5";
        var job = jm.StartCommand(cmd, cwd, cwd, "auto", 1, "unit-test", "explicit-timeout");
        Assert.Equal(1, job.TimeoutSeconds);
        await job.Done.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal("timeout", job.Status);
        Assert.True(job.TimedOut);
    }
}
