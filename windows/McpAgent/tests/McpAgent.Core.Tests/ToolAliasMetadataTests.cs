using System.Text.Json;
using McpAgent.Core.Audit;
using McpAgent.Core.Config;
using McpAgent.Core.Tools;
using Xunit;

namespace McpAgent.Core.Tests;

public sealed class ToolAliasMetadataTests
{
    private static (ToolExecutor Executor, string Workspace) CreateExecutor(PermissionMode mode = PermissionMode.WorkspaceAuto)
    {
        var dir = Path.Combine(Path.GetTempPath(), "mcp_alias_test_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        var cfg = new AgentConfig { WorkspaceRoot = dir, Mode = mode };
        var audit = new AuditLogger(Path.Combine(dir, "audit.log"));
        return (new ToolExecutor(cfg, audit), dir);
    }

    [Fact]
    public void GetToolsList_Has11Tools_WithTitlesAnnotationsAndIdenticalWriteSchemas()
    {
        var (exec, dir) = CreateExecutor();
        try
        {
            var json = JsonSerializer.Serialize(exec.GetToolsList());
            using var doc = JsonDocument.Parse(json);
            var tools = doc.RootElement.GetProperty("tools").EnumerateArray().ToList();

            Assert.Equal(16, tools.Count);
            var expectedOrder = new[]
            {
                "run_command", "job_wait", "list_jobs", "list_skills", "read_skill", "import_skill",
                "job_status", "job_output", "job_cancel",
                "list_dir", "read_file", "write_file", "agent_write_file",
                "apply_patch", "filebox_upload", "filebox_download"
            };
            Assert.Equal(expectedOrder, tools.Select(t => t.GetProperty("name").GetString()).ToArray());

            foreach (var t in tools)
            {
                var title = t.GetProperty("title").GetString();
                Assert.False(string.IsNullOrWhiteSpace(title));
                var ann = t.GetProperty("annotations");
                Assert.Equal(JsonValueKind.True, ann.GetProperty("readOnlyHint").ValueKind == JsonValueKind.True || ann.GetProperty("readOnlyHint").ValueKind == JsonValueKind.False ? JsonValueKind.True : JsonValueKind.Null);
                Assert.True(ann.GetProperty("destructiveHint").ValueKind is JsonValueKind.True or JsonValueKind.False);
                Assert.True(ann.GetProperty("idempotentHint").ValueKind is JsonValueKind.True or JsonValueKind.False);
                Assert.True(ann.GetProperty("openWorldHint").ValueKind is JsonValueKind.True or JsonValueKind.False);
            }

            var writeTool = tools.Single(t => t.GetProperty("name").GetString() == "write_file");
            var aliasTool = tools.Single(t => t.GetProperty("name").GetString() == "agent_write_file");
            Assert.Equal(writeTool.GetProperty("inputSchema").GetRawText(), aliasTool.GetProperty("inputSchema").GetRawText());
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public async Task AgentWriteFile_WritesAndCreatesBackup_SameAsWriteFile()
    {
        var (exec, dir) = CreateExecutor();
        try
        {
            var args1 = JsonDocument.Parse("""{"path":"demo.txt","content":"hello v1"}""").RootElement;
            var res1Json = JsonSerializer.Serialize(await exec.CallToolAsync("agent_write_file", args1, "test"));
            using (var d1 = JsonDocument.Parse(res1Json))
            {
                Assert.False(d1.RootElement.GetProperty("isError").GetBoolean());
                Assert.Equal(8, d1.RootElement.GetProperty("structuredContent").GetProperty("bytes_written").GetInt32());
            }
            Assert.Equal("hello v1", File.ReadAllText(Path.Combine(dir, "demo.txt")));

            var args2 = JsonDocument.Parse("""{"path":"demo.txt","content":"hello v2\n中文"}""").RootElement;
            var res2Json = JsonSerializer.Serialize(await exec.CallToolAsync("agent_write_file", args2, "test"));
            using (var d2 = JsonDocument.Parse(res2Json))
            {
                Assert.False(d2.RootElement.GetProperty("isError").GetBoolean());
                var backup = d2.RootElement.GetProperty("structuredContent").GetProperty("backup_path").GetString();
                Assert.False(string.IsNullOrWhiteSpace(backup));
                Assert.True(File.Exists(backup));
            }
            Assert.Equal("hello v2\n中文", File.ReadAllText(Path.Combine(dir, "demo.txt")));

            // write_file 行为不回归
            var args3 = JsonDocument.Parse("""{"path":"orig.txt","content":"from write_file"}""").RootElement;
            var res3Json = JsonSerializer.Serialize(await exec.CallToolAsync("write_file", args3, "test"));
            using (var d3 = JsonDocument.Parse(res3Json))
            {
                Assert.False(d3.RootElement.GetProperty("isError").GetBoolean());
            }
            Assert.Equal("from write_file", File.ReadAllText(Path.Combine(dir, "orig.txt")));
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    [Fact]
    public async Task AgentWriteFile_RespectsReadOnly_AndConfirmEvery_AndUnknownToolStillErrors()
    {
        var (roExec, dir1) = CreateExecutor(PermissionMode.ReadOnly);
        try
        {
            var args = JsonDocument.Parse("""{"path":"blocked.txt","content":"no"}""").RootElement;
            var resJson = JsonSerializer.Serialize(await roExec.CallToolAsync("agent_write_file", args, "test"));
            using var d = JsonDocument.Parse(resJson);
            Assert.True(d.RootElement.GetProperty("isError").GetBoolean());
            Assert.Contains("agent_write_file", d.RootElement.GetProperty("content")[0].GetProperty("text").GetString());
            Assert.False(File.Exists(Path.Combine(dir1, "blocked.txt")));
        }
        finally
        {
            try { Directory.Delete(dir1, true); } catch { }
        }

        var (confirmExec, dir2) = CreateExecutor(PermissionMode.ConfirmEvery);
        try
        {
            string? confirmedTool = null;
            confirmExec.ConfirmCallback = (tool, _, _) => { confirmedTool = tool; return false; };
            var args = JsonDocument.Parse("""{"path":"denied.txt","content":"no"}""").RootElement;
            var resJson = JsonSerializer.Serialize(await confirmExec.CallToolAsync("agent_write_file", args, "test"));
            using var d = JsonDocument.Parse(resJson);
            Assert.Equal("agent_write_file", confirmedTool);
            Assert.True(d.RootElement.GetProperty("isError").GetBoolean());
            Assert.Contains("agent_write_file", d.RootElement.GetProperty("content")[0].GetProperty("text").GetString());
            Assert.False(File.Exists(Path.Combine(dir2, "denied.txt")));

            var unknownJson = JsonSerializer.Serialize(await confirmExec.CallToolAsync("no_such_tool", JsonDocument.Parse("{}").RootElement, "test"));
            using var du = JsonDocument.Parse(unknownJson);
            Assert.True(du.RootElement.GetProperty("isError").GetBoolean());
            Assert.Contains("未知工具", du.RootElement.GetProperty("content")[0].GetProperty("text").GetString());
        }
        finally
        {
            try { Directory.Delete(dir2, true); } catch { }
        }
    }
}
