using McpAgent.Core.Jobs;
using Xunit;

namespace McpAgent.Core.Tests;

public sealed class ResourceLeaseTests
{
    [Theory]
    [InlineData("adb:emulator-5554", true)]
    [InlineData("build_win-1.0", true)]
    [InlineData("bad key", false)]
    [InlineData("", false)]
    public void IsValidLockKey_ValidatesPattern(string key, bool expected)
    {
        Assert.Equal(expected, ResourceLeaseManager.IsValidLockKey(key));
    }

    [Fact]
    public void ComputeTtl_ReturnsNullForUnlimitedJobs()
    {
        Assert.Null(ResourceLeaseManager.ComputeTtl(0));
        Assert.Null(ResourceLeaseManager.ComputeTtl(-1));
        Assert.Equal(TimeSpan.FromSeconds(90), ResourceLeaseManager.ComputeTtl(30));
    }

    [Fact]
    public async Task AcquireRelease_PreventsEmptySessionSameHolder_And_AbaRelease()
    {
        var mgr = new ResourceLeaseManager();
        var r1 = await mgr.AcquireAsync("device:1", "", "job_1", TimeSpan.FromSeconds(30), TimeSpan.Zero);
        Assert.True(r1.Acquired);
        Assert.NotNull(r1.LeaseToken);

        // Empty session "" MUST NOT re-enter / bypass lock held by ""
        var r2 = await mgr.AcquireAsync("device:1", "", "job_2", TimeSpan.FromSeconds(30), TimeSpan.Zero);
        Assert.False(r2.Acquired);
        Assert.Equal("LOCK_BUSY", r2.ErrorCode);
        Assert.Equal("job_1", r2.HolderJobId);

        // Wrong token cannot release (ABA protection)
        Assert.False(mgr.Release("device:1", "wrong-token"));
        Assert.True(mgr.Release("device:1", r1.LeaseToken!));
        Assert.False(mgr.Release("device:1", r1.LeaseToken!));

        // Now r3 acquires cleanly
        var r3 = await mgr.AcquireAsync("device:1", "sess-a", "job_3", TimeSpan.FromSeconds(30), TimeSpan.Zero);
        Assert.True(r3.Acquired);
        mgr.BindJobId("device:1", r3.LeaseToken!, "job_real_3");
        Assert.True(mgr.Release("device:1", r3.LeaseToken!));
    }

    [Fact]
    public async Task CanceledHeadWaiter_DoesNotBlockSubsequentAcquire_And_HandoffRelays()
    {
        var mgr = new ResourceLeaseManager();
        var r1 = await mgr.AcquireAsync("device:fifo", "s1", "j1", TimeSpan.FromSeconds(30), TimeSpan.Zero);
        Assert.True(r1.Acquired);

        // B-1: Waiter 1 times out quickly; waiter 2 arrives and waits; release must hand off to waiter 2
        using var cts = new CancellationTokenSource();
        var w1 = mgr.AcquireAsync("device:fifo", "s2", "j2", TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(5), cts.Token);
        await Task.Delay(50);
        var w2 = mgr.AcquireAsync("device:fifo", "s3", "j3", TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(5));
        await Task.Delay(50);

        // Cancel head waiter before release
        cts.Cancel();
        var resW1 = await w1;
        Assert.False(resW1.Acquired);

        // Release holder -> must wake and hand off cleanly to w2
        Assert.True(mgr.Release("device:fifo", r1.LeaseToken!));
        var resW2 = await w2;
        Assert.True(resW2.Acquired);
        Assert.NotNull(resW2.LeaseToken);

        // Release w2 -> subsequent immediate acquire succeeds (no ghost lock / leaked slot)
        Assert.True(mgr.Release("device:fifo", resW2.LeaseToken!));
        var r4 = await mgr.AcquireAsync("device:fifo", "s4", "j4", TimeSpan.FromSeconds(30), TimeSpan.Zero);
        Assert.True(r4.Acquired);
        Assert.True(mgr.Release("device:fifo", r4.LeaseToken!));
    }
}
