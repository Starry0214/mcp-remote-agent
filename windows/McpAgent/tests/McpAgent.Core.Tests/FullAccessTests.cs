using System.Text.Json;
using System.Text.RegularExpressions;
using McpAgent.Core.Audit;
using McpAgent.Core.Config;
using McpAgent.Core.Security;
using McpAgent.Core.Tools;
using Xunit;

namespace McpAgent.Core.Tests;

public sealed class FullAccessTests
{
    private static string NewTempRoot(string tag)
    {
        var root = Path.Combine(Path.GetTempPath(), $"mcp_fullaccess_{tag}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        return root;
    }

    private static string? EnterDataDir(string root)
    {
        var old = Environment.GetEnvironmentVariable("MCP_AGENT_DATA_DIR");
        Environment.SetEnvironmentVariable("MCP_AGENT_DATA_DIR", Path.Combine(root, ".data"));
        return old;
    }

    private static void RestoreDataDir(string? old)
        => Environment.SetEnvironmentVariable("MCP_AGENT_DATA_DIR", old);

    private static void DeleteTree(string dir)
    {
        try
        {
            if (!Directory.Exists(dir)) return;
            var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 };
            foreach (var f in Directory.EnumerateFiles(dir, "*", options))
            {
                try { File.SetAttributes(f, FileAttributes.Normal); } catch { }
            }
            foreach (var d in Directory.EnumerateDirectories(dir, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 }))
            {
                try
                {
                    if (new DirectoryInfo(d).Attributes.HasFlag(FileAttributes.ReparsePoint))
                        Directory.Delete(d);
                }
                catch { }
            }
            Directory.Delete(dir, true);
        }
        catch { }
    }

    private static ToolExecutor CreateExecutor(string root, PermissionMode mode, out AgentConfig cfg, out AuditLogger audit)
    {
        var ws = Path.Combine(root, "ws");
        Directory.CreateDirectory(ws);
        cfg = new AgentConfig
        {
            WorkspaceRoot = ws,
            Mode = mode,
            DefaultTimeoutSeconds = 10,
            MaxTimeoutSeconds = 30
        };
        audit = new AuditLogger(Path.Combine(root, ".audit"), 1024 * 1024, 1);
        return new ToolExecutor(cfg, audit);
    }

    private static async Task<JsonElement> CallAsync(ToolExecutor exec, string tool, object args)
    {
        var json = args as string ?? JsonSerializer.Serialize(args);
        using var doc = JsonDocument.Parse(json);
        var result = await exec.CallToolAsync(tool, doc.RootElement, "test");
        using var resultDoc = JsonDocument.Parse(JsonSerializer.Serialize(result));
        return resultDoc.RootElement.Clone();
    }

    private static bool IsError(JsonElement root) => root.GetProperty("isError").GetBoolean();
    private static JsonElement Structured(JsonElement root) => root.GetProperty("structuredContent");
    private static string ResultText(JsonElement root) => root.GetProperty("content")[0].GetProperty("text").GetString() ?? "";

    [Fact]
    public void PermissionMode_FullAccessIs3_ConfigRoundTrips_AndInvalidValueFallsBack()
    {
        Assert.Equal(3, (int)PermissionMode.FullAccess);
        var root = NewTempRoot("config");
        try
        {
            var ws = Path.Combine(root, "ws");
            var configPath = Path.Combine(root, "config.json");
            new AgentConfig { WorkspaceRoot = ws, Mode = PermissionMode.FullAccess }.Save(configPath);

            var loaded = AgentConfig.LoadOrCreate(configPath);
            Assert.Equal(PermissionMode.FullAccess, loaded.Mode);
            Assert.Equal(ws, loaded.WorkspaceRoot);

            File.WriteAllText(configPath, JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["WorkspaceRoot"] = ws,
                ["Mode"] = 99
            }));
            var invalid = AgentConfig.LoadOrCreate(configPath);
            Assert.Equal(PermissionMode.WorkspaceAuto, invalid.Mode);

            File.WriteAllText(configPath, JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["WorkspaceRoot"] = ws,
                ["Mode"] = -5
            }));
            var negative = AgentConfig.LoadOrCreate(configPath);
            Assert.Equal(PermissionMode.WorkspaceAuto, negative.Mode);

            // 旧配置缺省 Mode 时仍默认 WorkspaceAuto
            File.WriteAllText(configPath, JsonSerializer.Serialize(new Dictionary<string, object> { ["WorkspaceRoot"] = ws }));
            var missing = AgentConfig.LoadOrCreate(configPath);
            Assert.Equal(PermissionMode.WorkspaceAuto, missing.Mode);
        }
        finally
        {
            DeleteTree(root);
        }
    }

    [Fact]
    public void WorkspaceGuard_FullAccess_AllowsAbsoluteUncTraversalAndOutsideSymlink()
    {
        var root = NewTempRoot("guard");
        try
        {
            var ws = Path.Combine(root, "ws");
            var outside = Path.Combine(root, "outside");
            Directory.CreateDirectory(ws);
            Directory.CreateDirectory(outside);
            var externalFile = Path.Combine(outside, "ext.txt");
            File.WriteAllText(externalFile, "external-v1");

            var guard = new WorkspaceGuard(ws);

            var abs = guard.ResolvePath(externalFile, allowRoot: false, mustExist: true, allowOutsideWorkspace: true);
            Assert.Equal(Path.GetFullPath(externalFile), abs, ignoreCase: true);

            var uncRaw = @"\\server\share\dir\a.txt";
            var unc = guard.ResolvePath(uncRaw, allowOutsideWorkspace: true);
            Assert.Equal(Path.GetFullPath(uncRaw), unc, ignoreCase: true);

            var traversal = guard.ResolvePath(Path.Combine("..", "outside", "ext.txt"), allowRoot: false, mustExist: true, allowOutsideWorkspace: true);
            Assert.Equal(Path.GetFullPath(externalFile), traversal, ignoreCase: true);

            // 默认模式仍然保持原有拒绝规则
            Assert.Throws<PolicyViolationException>(() => guard.ResolvePath(externalFile));
            Assert.Throws<PolicyViolationException>(() => guard.ResolvePath(Path.Combine("..", "outside", "ext.txt")));
            Assert.Throws<PolicyViolationException>(() => guard.ResolvePath(uncRaw));

            // 用无需管理员权限的目录联接（junction，属于重解析点）覆盖“符号链接指向工作区外”场景。
            var linkDir = Path.Combine(ws, "ext-link");
            bool linkCreated;
            if (OperatingSystem.IsWindows())
            {
                var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{linkDir}\" \"{outside}\"")
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };
                using var proc = System.Diagnostics.Process.Start(psi)!;
                proc.WaitForExit(10000);
                linkCreated = proc.HasExited && proc.ExitCode == 0 && Directory.Exists(linkDir);
            }
            else
            {
                try
                {
                    Directory.CreateSymbolicLink(linkDir, outside);
                    linkCreated = true;
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PlatformNotSupportedException)
                {
                    linkCreated = false;
                }
            }
            Assert.True(linkCreated, "无法创建指向工作区外的链接/联接");

            var linkResolved = guard.ResolvePath("ext-link", allowRoot: false, mustExist: true, allowOutsideWorkspace: true);
            Assert.Equal(Path.GetFullPath(linkDir), linkResolved, ignoreCase: true);
            var throughLink = guard.ResolvePath(Path.Combine("ext-link", "ext.txt"), allowRoot: false, mustExist: true, allowOutsideWorkspace: true);
            Assert.Equal("external-v1", File.ReadAllText(throughLink));
            Assert.Throws<PolicyViolationException>(() => guard.ResolvePath("ext-link", allowRoot: false, mustExist: true));
            Assert.Throws<PolicyViolationException>(() => guard.ResolvePath(Path.Combine("ext-link", "ext.txt"), allowRoot: false, mustExist: true));
        }
        finally
        {
            DeleteTree(root);
        }
    }

    [Fact]
    public void WorkspaceGuard_FullAccess_RejectsDeviceNamespacesAndRootPaths()
    {
        var root = NewTempRoot("roots");
        try
        {
            var guard = new WorkspaceGuard(Path.Combine(root, "ws"));
            var devicePaths = new[]
            {
                @"\\?\C:\Windows\win.ini",
                @"\\.\pipe\agent_test",
                @"\\.\PhysicalDrive0",
                "//?/C:/Windows/win.ini",
                "//./pipe/agent_test",
                "safe\0evil"
            };
            foreach (var raw in devicePaths)
            {
                Assert.Throws<PolicyViolationException>(() =>
                    guard.ResolvePath(raw, allowRoot: true, mustExist: false, allowOutsideWorkspace: true));
            }

            Assert.Throws<PolicyViolationException>(() =>
                guard.ResolvePath(@"C:\", allowRoot: false, mustExist: false, allowOutsideWorkspace: true));
            Assert.Throws<PolicyViolationException>(() =>
                guard.ResolvePath(@"\\server\share", allowRoot: false, mustExist: false, allowOutsideWorkspace: true));
            Assert.Throws<PolicyViolationException>(() =>
                guard.ResolvePath(@"\\server\share\", allowRoot: false, mustExist: false, allowOutsideWorkspace: true));
            Assert.Throws<PolicyViolationException>(() =>
                guard.ResolvePath(".", allowRoot: false, mustExist: false, allowOutsideWorkspace: true));

            // 盘符根与 UNC 共享根在 allowRoot:true 时可解析，子路径不受根限制
            Assert.Equal(Path.GetFullPath(@"C:\"), guard.ResolvePath(@"C:\", allowRoot: true, allowOutsideWorkspace: true), ignoreCase: true);
            Assert.Equal(Path.GetFullPath(@"C:\Windows"), guard.ResolvePath(@"C:\Windows", allowRoot: false, allowOutsideWorkspace: true), ignoreCase: true);
            Assert.Equal(Path.GetFullPath(@"\\server\share\dir"), guard.ResolvePath(@"\\server\share\dir", allowRoot: false, allowOutsideWorkspace: true), ignoreCase: true);
        }
        finally
        {
            DeleteTree(root);
        }
    }

    [Fact]
    public async Task ToolExecutor_FullAccess_CrossDirectoryFileToolsAndHiddenEntries()
    {
        var root = NewTempRoot("files");
        var oldData = EnterDataDir(root);
        try
        {
            var exec = CreateExecutor(root, PermissionMode.FullAccess, out var cfg, out var audit);
            var ws = cfg.WorkspaceRoot;
            var outside = Path.Combine(root, "outside");
            Directory.CreateDirectory(outside);
            var outsideFile = Path.Combine(outside, "nested", "a.txt");

            // 跨目录绝对路径 write_file
            var w1 = await CallAsync(exec, "write_file", new { path = outsideFile, content = "v1" });
            Assert.False(IsError(w1));
            Assert.Equal("v1", File.ReadAllText(outsideFile));
            Assert.Equal(Path.GetFullPath(outsideFile), Structured(w1).GetProperty("path").GetString(), ignoreCase: true);
            Assert.Equal(JsonValueKind.Null, Structured(w1).GetProperty("backup_path").ValueKind);

            // 跨目录绝对路径 read_file
            var r1 = await CallAsync(exec, "read_file", new { path = outsideFile });
            Assert.False(IsError(r1));
            Assert.Contains("v1", Structured(r1).GetProperty("content").GetString());
            Assert.Equal(Path.GetFullPath(outsideFile), Structured(r1).GetProperty("path").GetString(), ignoreCase: true);

            // 跨目录绝对路径 apply_patch
            var p1 = await CallAsync(exec, "apply_patch", new
            {
                path = outsideFile,
                edits = new[] { new { old_text = "v1", new_text = "v2" } }
            });
            Assert.False(IsError(p1));
            Assert.Equal("v2", File.ReadAllText(outsideFile));
            var patchBackup = Structured(p1).GetProperty("backup_path").GetString();
            Assert.False(string.IsNullOrWhiteSpace(patchBackup));
            Assert.True(File.Exists(patchBackup));
            var patchBackupName = Path.GetFileName(patchBackup!);
            Assert.Equal(-1, patchBackupName.IndexOfAny(Path.GetInvalidFileNameChars()));
            Assert.Matches(@"^\d{8}T\d{6}Z_.+_[0-9a-f]{8}\.bak$", patchBackupName);

            // 相对路径 .. 跨出工作区
            var relOutside = Path.Combine(outside, "rel", "b.txt");
            var wRel = await CallAsync(exec, "write_file", new { path = Path.Combine("..", "outside", "rel", "b.txt"), content = "rel-ok" });
            Assert.False(IsError(wRel));
            Assert.Equal("rel-ok", File.ReadAllText(relOutside));

            // 工作区外 list_dir：保留隐藏/系统文件、保留 max_entries 截断
            var hiddenFile = Path.Combine(outside, ".hidden-sys.bin");
            File.WriteAllText(hiddenFile, "h");
            if (OperatingSystem.IsWindows())
                File.SetAttributes(hiddenFile, FileAttributes.Hidden | FileAttributes.System);
            File.WriteAllText(Path.Combine(outside, "plain.txt"), "p");

            var l1 = await CallAsync(exec, "list_dir", new { path = outside, recursive = false, max_entries = 50 });
            Assert.False(IsError(l1));
            Assert.Equal(Path.GetFullPath(outside), Structured(l1).GetProperty("path").GetString(), ignoreCase: true);
            var names = Structured(l1).GetProperty("entries").EnumerateArray().Select(e => e.GetProperty("name").GetString()).ToList();
            Assert.Contains(".hidden-sys.bin", names);
            Assert.Contains("plain.txt", names);
            Assert.Contains("nested", names);

            var lTrunc = await CallAsync(exec, "list_dir", new { path = outside, recursive = false, max_entries = 1 });
            Assert.False(IsError(lTrunc));
            Assert.Equal(1, Structured(lTrunc).GetProperty("count").GetInt32());
            Assert.True(Structured(lTrunc).GetProperty("truncated").GetBoolean());

            // 递归列出跨目录子项
            var lRec = await CallAsync(exec, "list_dir", new { path = outside, recursive = true, max_entries = 100 });
            Assert.False(IsError(lRec));
            var recPaths = Structured(lRec).GetProperty("entries").EnumerateArray().Select(e => e.GetProperty("path").GetString()).ToList();
            Assert.Contains(recPaths, x => x is not null && x.EndsWith("a.txt", StringComparison.OrdinalIgnoreCase) && Path.IsPathRooted(x));

            // 工作区内 list_dir 同样保留隐藏/系统文件
            var wsHidden = Path.Combine(ws, ".ws-hidden.txt");
            File.WriteAllText(wsHidden, "wh");
            if (OperatingSystem.IsWindows())
                File.SetAttributes(wsHidden, FileAttributes.Hidden | FileAttributes.System);
            var lWs = await CallAsync(exec, "list_dir", new { path = ".", recursive = false, max_entries = 50 });
            Assert.False(IsError(lWs));
            Assert.Equal(".", Structured(lWs).GetProperty("path").GetString());
            var wsNames = Structured(lWs).GetProperty("entries").EnumerateArray().Select(e => e.GetProperty("name").GetString()).ToList();
            Assert.Contains(".ws-hidden.txt", wsNames);

            // FullAccess 审计摘要
            var okWrite = audit.GetRecent().First(e => e.ToolName == "write_file" && e.Status == "ok");
            Assert.Contains("mode=FullAccess", okWrite.Summary);
            Assert.Contains("outside_workspace=true", okWrite.Summary);
            Assert.Contains("target=", okWrite.Summary);

            var inside = Path.Combine(ws, "inside.txt");
            File.WriteAllText(inside, "in");
            var rInside = await CallAsync(exec, "read_file", new { path = "inside.txt" });
            Assert.False(IsError(rInside));
            var okRead = audit.GetRecent().First(e => e.ToolName == "read_file" && e.Status == "ok");
            Assert.Contains("mode=FullAccess", okRead.Summary);
            Assert.Contains("outside_workspace=false", okRead.Summary);
            Assert.Contains("target=inside.txt", okRead.Summary);
        }
        finally
        {
            RestoreDataDir(oldData);
            DeleteTree(root);
        }
    }

    [Fact]
    public async Task ToolExecutor_FullAccess_RunCommandAbsoluteCwd_ValidatesDirectory()
    {
        var root = NewTempRoot("run");
        var oldData = EnterDataDir(root);
        try
        {
            var exec = CreateExecutor(root, PermissionMode.FullAccess, out var cfg, out var audit);
            var outside = Path.Combine(root, "outside-cwd");
            Directory.CreateDirectory(outside);

            var res = await CallAsync(exec, "run_command", new
            {
                command = "(Get-Location).Path",
                cwd = outside,
                timeout_seconds = 15
            });
            Assert.False(IsError(res));
            var stdout = Structured(res).GetProperty("stdout").GetString() ?? "";
            Assert.Contains(Path.GetFullPath(outside), stdout, StringComparison.OrdinalIgnoreCase);

            var okEntry = audit.GetRecent().First(e => e.ToolName == "run_command" && e.Status == "ok");
            Assert.Contains("mode=FullAccess", okEntry.Summary);
            Assert.Contains("outside_workspace=true", okEntry.Summary);
            Assert.Contains("target=", okEntry.Summary);

            var missing = await CallAsync(exec, "run_command", new
            {
                command = "echo hi",
                cwd = Path.Combine(outside, "does-not-exist"),
                timeout_seconds = 5
            });
            Assert.True(IsError(missing));

            var fileAsCwd = Path.Combine(outside, "not-a-dir.txt");
            File.WriteAllText(fileAsCwd, "x");
            var badDir = await CallAsync(exec, "run_command", new
            {
                command = "echo hi",
                cwd = fileAsCwd,
                timeout_seconds = 5
            });
            Assert.True(IsError(badDir));
        }
        finally
        {
            RestoreDataDir(oldData);
            DeleteTree(root);
        }
    }

    [Fact]
    public async Task ToolExecutor_FullAccess_HighRiskStillConfirms_OrdinaryDoesNot_NonFullAccessAuditUnchanged()
    {
        var root = NewTempRoot("confirm");
        var oldData = EnterDataDir(root);
        try
        {
            var exec = CreateExecutor(root, PermissionMode.FullAccess, out var cfg, out var audit);
            int confirmations = 0;
            string? lastReason = null;
            exec.ConfirmCallback = (_, _, reason) =>
            {
                confirmations++;
                lastReason = reason;
                return false;
            };

            var highRisk = await CallAsync(exec, "run_command", new
            {
                command = "reg add HKLM\\Software\\McpAgentTest",
                cwd = ".",
                timeout_seconds = 5
            });
            Assert.True(IsError(highRisk));
            Assert.Equal(1, confirmations);
            Assert.Contains("高危命令", lastReason ?? "");
            var blockedEntry = audit.GetRecent().First(e => e.ToolName == "run_command" && e.Status == "blocked");
            Assert.Contains("mode=FullAccess", blockedEntry.Summary);

            // 普通命令在 FullAccess 下不弹确认
            exec.ConfirmCallback = (_, _, reason) =>
            {
                confirmations++;
                lastReason = reason;
                return true;
            };
            var ordinary = await CallAsync(exec, "run_command", new
            {
                command = "echo fullaccess-ok",
                cwd = ".",
                timeout_seconds = 10
            });
            Assert.False(IsError(ordinary));
            Assert.Equal(1, confirmations);
            Assert.Contains("fullaccess-ok", Structured(ordinary).GetProperty("stdout").GetString() ?? "");

            // 非 FullAccess 审计摘要格式保持不变
            var wsExec = CreateExecutor(Path.Combine(root, "wsauto"), PermissionMode.WorkspaceAuto, out _, out var wsAudit);
            var wsWrite = await CallAsync(wsExec, "write_file", new { path = "plain.txt", content = "ok" });
            Assert.False(IsError(wsWrite));
            var wsEntry = wsAudit.GetRecent().First(e => e.ToolName == "write_file" && e.Status == "ok");
            Assert.Equal("client=test", wsEntry.Summary);
            Assert.DoesNotContain("mode=", wsEntry.Summary);
        }
        finally
        {
            RestoreDataDir(oldData);
            DeleteTree(root);
        }
    }

    [Fact]
    public async Task ToolExecutor_FullAccess_BackupNamesSanitizedAndShortWorkspaceKeepsLegacyFormat()
    {
        var root = NewTempRoot("backup");
        var oldData = EnterDataDir(root);
        try
        {
            var exec = CreateExecutor(root, PermissionMode.FullAccess, out var cfg, out var audit);
            var ws = cfg.WorkspaceRoot;

            // 工作区内短路径：保持原格式 {时间戳}_{相对路径下划线}.bak
            var shortRel = "sub/note.txt";
            Assert.False(IsError(await CallAsync(exec, "write_file", new { path = shortRel, content = "v1" })));
            var shortSecond = await CallAsync(exec, "write_file", new { path = shortRel, content = "v2" });
            Assert.False(IsError(shortSecond));
            var shortBackup = Structured(shortSecond).GetProperty("backup_path").GetString();
            Assert.NotNull(shortBackup);
            Assert.True(File.Exists(shortBackup));
            Assert.Equal("v1", File.ReadAllText(shortBackup!));
            Assert.Matches(@"^\d{8}T\d{6}Z_sub_note\.txt\.bak$", Path.GetFileName(shortBackup!));

            // 超长路径：截断并附 8 位 SHA-256
            var longRel = "dir_" + new string('a', 50) + "/" + new string('b', 40) + "/file.txt";
            Assert.True(longRel.Length > 90);
            Assert.False(IsError(await CallAsync(exec, "write_file", new { path = longRel, content = "long-v1" })));
            var longSecond = await CallAsync(exec, "write_file", new { path = longRel, content = "long-v2" });
            Assert.False(IsError(longSecond));
            var longBackup = Structured(longSecond).GetProperty("backup_path").GetString();
            Assert.NotNull(longBackup);
            Assert.True(File.Exists(longBackup));
            Assert.Equal("long-v1", File.ReadAllText(longBackup!));
            var longName = Path.GetFileName(longBackup!);
            Assert.Equal(-1, longName.IndexOfAny(Path.GetInvalidFileNameChars()));
            Assert.Matches(@"^\d{8}T\d{6}Z_.+_[0-9a-f]{8}\.bak$", longName);
            Assert.True(longName.Length < 255);
            var body = longName["yyyyMMddTHHmmssZ_".Length..^"_12345678.bak".Length];
            Assert.True(body.Length <= 80);

            // 工作区外绝对路径含盘符冒号：清洗非法字符并附哈希
            var outsideFile = Path.Combine(root, "outside", "ext.txt");
            Assert.False(IsError(await CallAsync(exec, "write_file", new { path = outsideFile, content = "e1" })));
            var outsideSecond = await CallAsync(exec, "write_file", new { path = outsideFile, content = "e2" });
            Assert.False(IsError(outsideSecond));
            var outsideBackup = Structured(outsideSecond).GetProperty("backup_path").GetString();
            Assert.NotNull(outsideBackup);
            Assert.True(File.Exists(outsideBackup));
            Assert.Equal("e1", File.ReadAllText(outsideBackup!));
            var outsideName = Path.GetFileName(outsideBackup!);
            Assert.Equal(-1, outsideName.IndexOfAny(Path.GetInvalidFileNameChars()));
            Assert.Matches(@"^\d{8}T\d{6}Z_.+_[0-9a-f]{8}\.bak$", outsideName);
            Assert.DoesNotContain(":", outsideName);
        }
        finally
        {
            RestoreDataDir(oldData);
            DeleteTree(root);
        }
    }

    [Fact]
    public async Task ToolExecutor_SwitchBackFromFullAccessToWorkspaceAuto_BlocksImmediately()
    {
        var root = NewTempRoot("switch");
        var oldData = EnterDataDir(root);
        try
        {
            var exec = CreateExecutor(root, PermissionMode.FullAccess, out var cfg, out var audit);
            var outside = Path.Combine(root, "outside");
            Directory.CreateDirectory(outside);
            var outsideFile = Path.Combine(outside, "lock.txt");

            var first = await CallAsync(exec, "write_file", new { path = outsideFile, content = "from-fullaccess" });
            Assert.False(IsError(first));
            Assert.Equal("from-fullaccess", File.ReadAllText(outsideFile));

            cfg.Mode = PermissionMode.WorkspaceAuto;

            var blockedWrite = await CallAsync(exec, "write_file", new { path = outsideFile, content = "should-not-write" });
            Assert.True(IsError(blockedWrite));
            Assert.Equal("from-fullaccess", File.ReadAllText(outsideFile));

            var blockedRead = await CallAsync(exec, "read_file", new { path = outsideFile });
            Assert.True(IsError(blockedRead));

            var blockedPatch = await CallAsync(exec, "apply_patch", new
            {
                path = outsideFile,
                edits = new[] { new { old_text = "from-fullaccess", new_text = "pwned" } }
            });
            Assert.True(IsError(blockedPatch));
            Assert.Equal("from-fullaccess", File.ReadAllText(outsideFile));

            var blockedList = await CallAsync(exec, "list_dir", new { path = outside });
            Assert.True(IsError(blockedList));

            var blockedTraversal = await CallAsync(exec, "write_file", new { path = Path.Combine("..", "outside", "x.txt"), content = "nope" });
            Assert.True(IsError(blockedTraversal));

            var blockedRun = await CallAsync(exec, "run_command", new { command = "echo no", cwd = outside, timeout_seconds = 5 });
            Assert.True(IsError(blockedRun));

            // 工作区内操作仍然正常
            var inside = await CallAsync(exec, "write_file", new { path = "inside.txt", content = "ok" });
            Assert.False(IsError(inside));
            Assert.Equal("ok", File.ReadAllText(Path.Combine(cfg.WorkspaceRoot, "inside.txt")));

            // 切回后非 FullAccess 审计摘要不带 FullAccess 字段
            var latestBlocked = audit.GetRecent().First(e => e.ToolName == "run_command" && e.Status == "blocked");
            Assert.DoesNotContain("mode=FullAccess", latestBlocked.Summary);
        }
        finally
        {
            RestoreDataDir(oldData);
            DeleteTree(root);
        }
    }

    [Fact]
    public void GetToolsList_PathDescriptionsMentionFullAccessAbsoluteUncAndTraversal()
    {
        var root = NewTempRoot("schema");
        try
        {
            var exec = CreateExecutor(root, PermissionMode.WorkspaceAuto, out _, out _);
            using var doc = JsonDocument.Parse(JsonSerializer.Serialize(exec.GetToolsList()));
            var tools = doc.RootElement.GetProperty("tools").EnumerateArray().ToList();

            void CheckDescription(string toolName, string propertyName)
            {
                var tool = tools.Single(t => t.GetProperty("name").GetString() == toolName);
                var desc = tool.GetProperty("inputSchema").GetProperty("properties").GetProperty(propertyName).GetProperty("description").GetString();
                Assert.False(string.IsNullOrWhiteSpace(desc));
                Assert.Contains("FullAccess", desc);
                Assert.Contains("绝对路径", desc);
                Assert.Contains("UNC", desc);
                Assert.Contains("..", desc);
                Assert.Contains("相对工作区", desc);
            }

            CheckDescription("list_dir", "path");
            CheckDescription("read_file", "path");
            CheckDescription("write_file", "path");
            CheckDescription("agent_write_file", "path");
            CheckDescription("apply_patch", "path");
            CheckDescription("filebox_upload", "path");
            CheckDescription("filebox_download", "dest_path");
            CheckDescription("run_command", "cwd");
        }
        finally
        {
            DeleteTree(root);
        }
    }
}
