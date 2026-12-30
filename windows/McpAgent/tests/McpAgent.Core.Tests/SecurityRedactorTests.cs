using McpAgent.Core.Security;
using Xunit;

namespace McpAgent.Core.Tests;

public class SecurityRedactorTests
{
    [Theory]
    [InlineData("shutdown /s /t 0")]
    [InlineData("shutdown.exe /r /f")]
    [InlineData("Restart-Computer -Force")]
    [InlineData("Stop-Computer")]
    [InlineData("sudo reboot")]
    [InlineData("reboot")]
    [InlineData("cmd /c shutdown /r")]
    [InlineData("bash -c \"reboot\"")]
    [InlineData("if ($true) { Restart-Computer -Force }")]
    [InlineData("$(reboot)")]
    [InlineData("( shutdown /s )")]
    public void AnalyzeHighRiskCommand_RealShutdownCommands_MustHit(string cmd)
    {
        var m = SecurityRedactor.AnalyzeHighRiskCommand(cmd);
        Assert.NotNull(m);
        Assert.Equal("关机或重启系统", m!.Label);
        Assert.True(m.LineNumber >= 1);
        Assert.False(string.IsNullOrWhiteSpace(m.Keyword));
    }

    [Fact]
    public void AnalyzeHighRiskCommand_JavaHeredocWithShutdownWord_MustNotHit()
    {
        var cmd = """
            cat << 'EOF' > /c/temp/SfHostLauncher.java
            public class SfHostLauncher {
                // handle graceful shutdown and reboot recovery
                void run() { daemon.shutdown(); }
            }
            EOF
            echo "done"
            """;
        Assert.Null(SecurityRedactor.AnalyzeHighRiskCommand(cmd));
    }

    [Fact]
    public void AnalyzeHighRiskCommand_PowerShellHereStringWithShutdown_MustNotHit()
    {
        var cmd = """
            $code = @'
            // trigger shutdown or reboot in tests
            shutdown();
            '@
            Write-Output $code
            """;
        Assert.Null(SecurityRedactor.AnalyzeHighRiskCommand(cmd));
    }

    [Theory]
    [InlineData("echo \"shutdown\" > note.txt")]
    [InlineData("daemon.shutdown()")]
    [InlineData("# comment mentioning shutdown and reboot")]
    [InlineData("// comment mentioning reboot")]
    public void AnalyzeHighRiskCommand_BenignMentions_MustNotHit(string cmd)
    {
        Assert.Null(SecurityRedactor.AnalyzeHighRiskCommand(cmd));
    }

    [Fact]
    public void AnalyzeHighRiskCommand_MultipleHeredocs_ThenRealReboot_ReportsCorrectLine()
    {
        var cmd = "cat << EOF > a.txt\nshutdown\nEOF\ncat << 'END' > b.txt\nreboot\nEND\nreboot";
        var m = SecurityRedactor.AnalyzeHighRiskCommand(cmd);
        Assert.NotNull(m);
        Assert.Equal("关机或重启系统", m!.Label);
        Assert.Equal(7, m.LineNumber);
    }

    [Fact]
    public void DetectHighRiskCommand_OtherRulesStillHit()
    {
        Assert.NotNull(SecurityRedactor.DetectHighRiskCommand("format D: /q"));
        Assert.NotNull(SecurityRedactor.DetectHighRiskCommand("bcdedit /set test signing on"));
        Assert.NotNull(SecurityRedactor.DetectHighRiskCommand("reg add HKLM\\Software\\Test"));
    }
}
