using McpAgent.Core.Jobs;
using Xunit;

namespace McpAgent.Core.Tests;

public sealed class JobSelectionPolicyTests
{
    private static ManagedJob MakeJob(string id, string status) => new()
    {
        JobId = id,
        Status = status
    };

    [Fact]
    public void AutoMode_PrefersFirstRunningOrQueued_EvenWhenNewestIsSucceeded()
    {
        var j1 = MakeJob("job_1", "succeeded");
        var j2 = MakeJob("job_2", "running");
        var j3 = MakeJob("job_3", "running");
        var (target, pinned) = JobSelectionPolicy.ResolveTarget(new[] { j1, j2, j3 }, null);
        Assert.Same(j2, target);
        Assert.False(pinned);
    }

    [Fact]
    public void AutoMode_FallsBackToFirst_WhenAllFinished()
    {
        var j1 = MakeJob("job_1", "succeeded");
        var j2 = MakeJob("job_2", "failed");
        var (target, pinned) = JobSelectionPolicy.ResolveTarget(new[] { j1, j2 }, null);
        Assert.Same(j1, target);
        Assert.False(pinned);
    }

    [Fact]
    public void PinMode_KeepsPinnedJob_EvenWhenFinishedOrNewRunningArrives()
    {
        var jNew = MakeJob("job_new", "running");
        var jOld = MakeJob("job_old", "succeeded");
        var (target, pinned) = JobSelectionPolicy.ResolveTarget(new[] { jNew, jOld }, "job_old");
        Assert.Same(jOld, target);
        Assert.True(pinned);

        // 清 pin 回落自动，选中新 running
        var (autoTarget, autoPinned) = JobSelectionPolicy.ResolveTarget(new[] { jNew, jOld }, null);
        Assert.Same(jNew, autoTarget);
        Assert.False(autoPinned);
    }

    [Fact]
    public void PinMode_FallsBackToAuto_WhenPinnedJobMissing()
    {
        var j1 = MakeJob("job_1", "succeeded");
        var j2 = MakeJob("job_2", "queued");
        var (target, pinned) = JobSelectionPolicy.ResolveTarget(new[] { j1, j2 }, "job_missing");
        Assert.Same(j2, target);
        Assert.False(pinned);
    }

    [Fact]
    public void AutoMode_SwitchesToNextRunning_WhenCurrentRunningFinishes()
    {
        var j1 = MakeJob("job_1", "succeeded");
        var j2 = MakeJob("job_2", "running");
        var (target, pinned) = JobSelectionPolicy.ResolveTarget(new[] { j1, j2 }, null);
        Assert.Same(j2, target);
        Assert.False(pinned);
    }

    [Fact]
    public void EmptyList_ReturnsNull()
    {
        var (target, pinned) = JobSelectionPolicy.ResolveTarget(Array.Empty<ManagedJob>(), "job_1");
        Assert.Null(target);
        Assert.False(pinned);
    }
}
