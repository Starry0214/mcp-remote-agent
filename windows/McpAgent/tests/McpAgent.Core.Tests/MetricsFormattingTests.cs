using McpAgent.Core.Metrics;
using McpAgent.Core.Transfer;
using Xunit;

namespace McpAgent.Core.Tests;

public class MetricsFormattingTests
{
    [Theory]
    [InlineData(0, "0 B/s")]
    [InlineData(-10, "0 B/s")]
    [InlineData(512, "512.0 B/s")]
    [InlineData(1024, "1.0 KB/s")]
    [InlineData(1536, "1.5 KB/s")]
    [InlineData(1024 * 1024, "1.00 MB/s")]
    [InlineData(1024L * 1024 * 1024, "1.00 GB/s")]
    [InlineData(1024L * 1024 * 1024 * 1024, "1.00 TB/s")]
    [InlineData(double.NaN, "0 B/s")]
    [InlineData(double.PositiveInfinity, "0 B/s")]
    public void FormatRateSwitchesUnitsDynamically(double bps, string expected)
    {
        Assert.Equal(expected, MetricsCollector.FormatRate(bps));
    }

    [Theory]
    [InlineData(0, "0 B")]
    [InlineData(512, "512 B")]
    [InlineData(1024, "1.0 KB")]
    [InlineData(34396, "33.6 KB")]
    [InlineData(2525, "2.5 KB")]
    [InlineData(1024 * 1024, "1.00 MB")]
    [InlineData(1024L * 1024 * 1024, "1.00 GB")]
    [InlineData(1024L * 1024 * 1024 * 1024, "1.00 TB")]
    public void FormatBytesSwitchesUnitsDynamically(long bytes, string expected)
    {
        Assert.Equal(expected, MetricsCollector.FormatBytes(bytes));
    }

    [Fact]
    public void TransferSpeedUsesDynamicUnits()
    {
        var record = new FileTransferRecord { Status = "transferring", SpeedBytesPerSec = 1536 };
        Assert.Equal("1.5 KB/s", record.SpeedDisplay);
        record.SpeedBytesPerSec = 2.5 * 1024 * 1024;
        Assert.Equal("2.50 MB/s", record.SpeedDisplay);
    }
}
