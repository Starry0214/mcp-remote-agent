using McpAgent.Core.Jobs;
using Xunit;

namespace McpAgent.Core.Tests;

public sealed class TaskCategoryTests
{
    [Theory]
    [InlineData("run_command", "bash", "adb install -r app.apk", "ADB")]
    [InlineData("run_command", "bash", "adb push a.bin /sdcard/", "ADB")]
    [InlineData("run_command", "bash", "adb shell logcat -d", "ADB")]
    [InlineData("run_command", "bash", "for f in a b; do adb push $f /data/local/tmp/; done", "ADB")]
    [InlineData("run_command", "bash", "python3 << 'EOF'\ngradle assembleDebug\nEOF", "Python")]
    [InlineData("run_command", "bash", "javac Main.java", "Java/签名")]
    [InlineData("run_command", "bash", "jarsigner -verify app.apk", "Java/签名")]
    [InlineData("run_command", "powershell", "dotnet test McpAgent.sln -c Release", ".NET")]
    [InlineData("run_command", "bash", "git status -sb", "Git")]
    [InlineData("run_command", "bash", "curl -sS https://example.com", "网络")]
    [InlineData("run_command", "bash", "ssh root@10.0.0.1 uname -a", "SSH")]
    [InlineData("run_command", "bash", "node x.js", "Node")]
    [InlineData("run_command", "powershell", "$ErrorActionPreference='Stop'; Set-Location .; Get-Process", "PowerShell")]
    [InlineData("run_command", "bash", "echo hi", "Bash")]
    [InlineData("run_command", "cmd", "dir /b", "CMD")]
    [InlineData("run_command", "", "echo hi", "Shell")]
    [InlineData("filebox_upload", "filebox", "upload demo.zip", "文件上传")]
    [InlineData("filebox_download", "filebox", "download 12345", "文件下载")]
    [InlineData("run_command", "bash", "python3 x.py && adb push out.bin /sdcard/", "Python")]
    public void Classify_ReturnsExpectedLabel(string tool, string shell, string cmd, string expected)
    {
        var cat = TaskCategoryBuilder.Classify(tool, shell, cmd);
        Assert.Equal(expected, cat.Label);
        Assert.Contains($"MCP 工具: {tool}", cat.Tooltip);
        Assert.Contains($"Shell: {shell}", cat.Tooltip);
        Assert.Contains($"命令: {cmd}", cat.Tooltip);
    }
}
