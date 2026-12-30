using McpAgent.Core.Jobs;
using Xunit;

namespace McpAgent.Core.Tests;

public class JobDurationTests
{
    [Theory]
    [InlineData(-50, "0.0 秒")]
    [InlineData(0, "0.0 秒")]
    [InlineData(999, "1.0 秒")]
    [InlineData(1234, "1.2 秒")]
    [InlineData(59900, "59.9 秒")]
    [InlineData(65000, "1 分 05 秒")]
    [InlineData(3720000, "1 时 02 分")]
    public void FormatDuration_FormatsExpectedChineseUnits(long ms, string expected)
    {
        Assert.Equal(expected, ManagedJob.FormatDuration(ms));
    }

    [Fact]
    public void FormatStartTime_SameDayAndCrossDay()
    {
        var now = new DateTimeOffset(2026, 12, 28, 18, 30, 0, TimeSpan.FromHours(8));
        var sameDay = new DateTimeOffset(2026, 12, 28, 9, 5, 12, TimeSpan.FromHours(8));
        var prevDay = new DateTimeOffset(2026, 12, 27, 23, 59, 59, TimeSpan.FromHours(8));

        Assert.Equal(sameDay.ToLocalTime().ToString("HH:mm:ss"), ManagedJob.FormatStartTime(sameDay, now));
        Assert.Equal(prevDay.ToLocalTime().ToString("MM-dd HH:mm:ss"), ManagedJob.FormatStartTime(prevDay, now));
    }

    [Fact]
    public async Task DurationText_GrowsWhileRunningAndFreezesAfterEnded()
    {
        var job = new ManagedJob
        {
            JobId = "job_dur_test",
            StartedAt = DateTimeOffset.UtcNow.AddMilliseconds(-200),
            Status = "running"
        };
        var d1 = job.DurationMs;
        await Task.Delay(80);
        var d2 = job.DurationMs;
        Assert.True(d2 >= d1 + 40, $"Expected running DurationMs to grow: d1={d1}, d2={d2}");

        job.EndedAt = job.StartedAt.AddSeconds(3.4);
        job.Status = "succeeded";
        var frozen = job.DurationText;
        Assert.Equal("3.4 秒", frozen);
        await Task.Delay(60);
        Assert.Equal(frozen, job.DurationText);
    }
}
