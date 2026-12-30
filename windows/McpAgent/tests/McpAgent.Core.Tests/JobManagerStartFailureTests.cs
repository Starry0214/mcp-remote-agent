using System.ComponentModel;
using McpAgent.Core.Jobs;
using Xunit;

namespace McpAgent.Core.Tests;

public class JobManagerStartFailureTests
{
    [Fact]
    public void StartCommand_TooLongCommand_MarksJobFailedAndCompletesDone()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var jm = new JobManager();
        var hugeCmd = "echo " + new string('A', 40000);
        var cwd = Path.GetTempPath();

        Assert.Throws<Win32Exception>(() =>
            jm.StartCommand(hugeCmd, cwd, cwd, "powershell", 10, "unit-test", "too-long-test"));

        Assert.Equal(0, jm.ActiveCount);
        var job = Assert.Single(jm.ListAll());
        Assert.Equal("failed", job.Status);
        Assert.Null(job.Pid);
        Assert.Equal(-1, job.ExitCode);
        Assert.NotNull(job.EndedAt);
        Assert.True(job.Done.Task.IsCompleted);

        var slice = job.ReadSlice(0, 0);
        Assert.Contains("启动进程失败", slice.Stderr);
    }

    [Fact]
    public void CancelJob_OrphanRunningWithoutProcess_TransitionsToCancelled()
    {
        var jm = new JobManager();
        var reg = jm.RegisterExternalJob("run_command", "orphan-test", "echo x", ".", "unit-test", null!);

        var res = jm.CancelJob(reg.JobId);
        Assert.NotNull(res);
        Assert.Equal("cancelled", reg.Status);
        Assert.Equal(-1, reg.ExitCode);
        Assert.NotNull(reg.EndedAt);
        Assert.True(reg.Done.Task.IsCompleted);
        Assert.Equal(0, jm.ActiveCount);
    }
}