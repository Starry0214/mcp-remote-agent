using McpAgent.Core.Jobs;
using Xunit;

namespace McpAgent.Core.Tests;

public sealed class ExitHintAndAdbDiagnosticsTests
{
    [Theory]
    [InlineData(137, "SIGKILL")]
    [InlineData(139, "SIGSEGV")]
    [InlineData(134, "SIGABRT")]
    [InlineData(143, "SIGTERM")]
    public void ExitHints_Describe_KnownSignalCodes(int code, string expectedSignal)
    {
        var hint = ExitHints.Describe(code);
        Assert.NotNull(hint);
        Assert.Contains(expectedSignal, hint);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void ExitHints_Describe_OtherCodesReturnNull(int? code)
    {
        Assert.Null(ExitHints.Describe(code));
    }

    [Fact]
    public void ShouldTrigger_ChecksAllConditions()
    {
        Assert.True(AdbDiagnostics.ShouldTrigger(true, false, false, 137, "", "adb shell ./demo"));
        Assert.False(AdbDiagnostics.ShouldTrigger(true, false, false, 137, "", "python3 test.py"));
        Assert.False(AdbDiagnostics.ShouldTrigger(true, true, false, 137, "", "adb shell ./demo"));
        Assert.False(AdbDiagnostics.ShouldTrigger(true, false, true, 137, "", "adb shell ./demo"));
        Assert.False(AdbDiagnostics.ShouldTrigger(false, false, false, 137, "", "adb shell ./demo"));
        Assert.True(AdbDiagnostics.ShouldTrigger(true, false, false, 1, "Fatal signal 11 (SIGSEGV)", "adb.exe shell ./demo"));
        Assert.False(AdbDiagnostics.ShouldTrigger(true, false, false, 1, "normal error", "adb shell ./demo"));
    }

    [Fact]
    public void DetectBackgroundAmpersandNote_DetectsSingleAmpersand_IgnoresLogicalAndAndRedirects()
    {
        Assert.NotNull(AdbDiagnostics.DetectBackgroundAmpersandNote("adb shell \"./server &\""));
        Assert.NotNull(AdbDiagnostics.DetectBackgroundAmpersandNote("adb shell ./server &"));
        Assert.Null(AdbDiagnostics.DetectBackgroundAmpersandNote("adb shell \"cmd1 && cmd2\""));
        Assert.Null(AdbDiagnostics.DetectBackgroundAmpersandNote("adb shell \"cmd > /tmp/a.log 2>&1\""));
        Assert.Null(AdbDiagnostics.DetectBackgroundAmpersandNote("echo hi &"));
    }

    [Fact]
    public async Task CollectAsync_MockRunner_VerifiesOrderArgsFilteringPackageTruncation()
    {
        var calls = new List<string>();
        AdbCommandRunner mockRunner = (exe, args, timeout, ct) =>
        {
            var joined = string.Join(" ", args);
            calls.Add(joined);
            if (joined.Contains("logcat -b crash"))
                return Task.FromResult(new AdbCommandResult(0, "FATAL EXCEPTION: main\nSIGKILL line", "", false));
            if (joined.Contains("dumpsys activity exit-info"))
                return Task.FromResult(new AdbCommandResult(0, "ApplicationExitInfo reason=LMK", "", false));
            if (joined.Contains("logcat -b events"))
                return Task.FromResult(new AdbCommandResult(0, "noise line\nam_proc_died: 1234\nother line\nam_kill: 5678\nam_crash: 9999", "", false));
            return Task.FromResult(new AdbCommandResult(0, "", "", false));
        };

        var outcome = await AdbDiagnostics.CollectAsync(
            "adb -s SER123 shell am start -n com.example.app/.MainActivity",
            137,
            runner: mockRunner);

        Assert.True(outcome.Collected);
        Assert.Equal(3, calls.Count);
        Assert.Equal("-s SER123 logcat -b crash -d -t 150", calls[0]);
        Assert.Equal("-s SER123 shell dumpsys activity exit-info com.example.app", calls[1]);
        Assert.Equal("-s SER123 logcat -b events -d -t 100", calls[2]);

        Assert.NotNull(outcome.Diagnostics);
        Assert.Contains("[crash buffer]", outcome.Diagnostics);
        Assert.Contains("[exit info]", outcome.Diagnostics);
        Assert.Contains("[events filtered]", outcome.Diagnostics);
        Assert.Contains("am_proc_died", outcome.Diagnostics);
        Assert.Contains("am_kill", outcome.Diagnostics);
        Assert.Contains("am_crash", outcome.Diagnostics);
        Assert.DoesNotContain("noise line", outcome.Diagnostics);
        Assert.Contains("[诊断] exit 137 (SIGKILL)", outcome.StderrNotice);
    }

    [Fact]
    public async Task CollectAsync_TruncatesTo32KiB_AndHandlesNoDeviceAndMultiDevice()
    {
        // 32 KiB 截断
        var huge = new string('A', 40 * 1024);
        var truncOutcome = await AdbDiagnostics.CollectAsync(
            "adb -s SER1 shell ./run",
            137,
            runner: (_, args, _, _) => Task.FromResult(new AdbCommandResult(0, string.Join(" ", args).Contains("crash") ? huge : "", "", false)));

        Assert.True(truncOutcome.Collected);
        Assert.NotNull(truncOutcome.Diagnostics);
        Assert.True(System.Text.Encoding.UTF8.GetByteCount(truncOutcome.Diagnostics!) <= AdbDiagnostics.MaxTotalBytes);
        Assert.Contains("已截断", truncOutcome.Diagnostics);

        // 多设备跳过
        var multiOutcome = await AdbDiagnostics.CollectAsync(
            "adb shell ./run",
            137,
            runner: (_, _, _, _) => Task.FromResult(new AdbCommandResult(0, "List of devices attached\nDEV1\tdevice\nDEV2\tdevice\n", "", false)));
        Assert.False(multiOutcome.Collected);
        Assert.Null(multiOutcome.Diagnostics);
        Assert.Contains("跳过自动诊断", multiOutcome.StderrNotice);

        // 无设备跳过
        var zeroOutcome = await AdbDiagnostics.CollectAsync(
            "adb shell ./run",
            137,
            runner: (_, _, _, _) => Task.FromResult(new AdbCommandResult(0, "List of devices attached\n\n", "", false)));
        Assert.False(zeroOutcome.Collected);
        Assert.Contains("跳过自动诊断", zeroOutcome.StderrNotice);
    }

    [Fact]
    public async Task CollectAsync_RespectsTimeoutBudget()
    {
        int callCount = 0;
        var outcome = await AdbDiagnostics.CollectAsync(
            "adb -s SER1 shell ./run",
            137,
            runner: async (_, _, timeout, _) =>
            {
                callCount++;
                await Task.Delay(80);
                return new AdbCommandResult(-1, "", "timeout", true);
            },
            perCommandTimeout: TimeSpan.FromMilliseconds(50),
            totalBudget: TimeSpan.FromMilliseconds(60));

        Assert.False(outcome.Collected);
        Assert.Equal(1, callCount);
        Assert.Contains("跳过自动诊断", outcome.StderrNotice);
    }

    [Fact]
    public async Task JobManager_Integration_FakeAdbCmd_CollectsDiagnosticsOnceOnExit137()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "mcp_adb_int_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            var fakeAdb = Path.Combine(tempDir, "adb.cmd");
            File.WriteAllText(fakeAdb,
                "@echo off\r\n" +
                "if \"%1\"==\"devices\" (\r\n" +
                "  echo List of devices attached\r\n" +
                "  echo FAKE_SERIAL_01\tdevice\r\n" +
                "  exit /b 0\r\n" +
                ")\r\n" +
                "if \"%3\"==\"logcat\" (\r\n" +
                "  if \"%5\"==\"crash\" (\r\n" +
                "    echo FAKE_CRASH_LINE_137_SIGKILL\r\n" +
                "    exit /b 0\r\n" +
                "  )\r\n" +
                "  if \"%5\"==\"events\" (\r\n" +
                "    echo 12-28 10:00:00 I am_proc_died: [0,999,com.demo]\r\n" +
                "    exit /b 0\r\n" +
                "  )\r\n" +
                ")\r\n" +
                "if \"%1\"==\"shell\" (\r\n" +
                "  exit /b 137\r\n" +
                ")\r\n" +
                "exit /b 0\r\n");

            var jm = new JobManager(1024 * 1024) { AdbExecutable = fakeAdb };
            var job = jm.StartCommand(
                "adb.cmd shell ./crash_demo",
                tempDir,
                ".",
                "cmd",
                15,
                "test",
                autoAdbDiagnostics: true);

            await job.Done.Task.WaitAsync(TimeSpan.FromSeconds(15));
            Assert.Equal(137, job.ExitCode);
            Assert.NotNull(job.ExitHint);
            Assert.Contains("SIGKILL", job.ExitHint);
            Assert.NotNull(job.Diagnostics);
            Assert.Contains("FAKE_CRASH_LINE_137_SIGKILL", job.Diagnostics);
            Assert.Contains("am_proc_died", job.Diagnostics);

            var (_, stderr, _, _) = job.ReadSlice(0, 0, 65536);
            Assert.Contains("[诊断]", stderr);
            Assert.Single(System.Text.RegularExpressions.Regex.Matches(stderr, @"\[诊断\]"));
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }
}
