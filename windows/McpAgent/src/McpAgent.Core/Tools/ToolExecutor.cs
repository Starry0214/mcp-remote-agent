using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using McpAgent.Core.Audit;
using McpAgent.Core.Config;
using McpAgent.Core.Jobs;
using McpAgent.Core.Security;
using McpAgent.Core.Transfer;

namespace McpAgent.Core.Tools;

public sealed class ToolExecutor
{
    public AgentConfig Config { get; }
    public WorkspaceGuard Guard { get; private set; }
    public JobManager Jobs { get; }
    public AuditLogger Audit { get; }
    public FileTransferService Transfers { get; }
    public bool Paused { get; set; }
    public Func<string, string, string, bool>? ConfirmCallback { get; set; }

    public ToolExecutor(AgentConfig config, AuditLogger audit, FileTransferService? transfers = null)
    {
        Config = config;
        Audit = audit;
        Guard = new WorkspaceGuard(config.WorkspaceRoot);
        Jobs = new JobManager(config.MaxOutputBytes);
        Transfers = transfers ?? new FileTransferService(config);
        Directory.CreateDirectory(AgentConfig.DefaultBackupDir);
    }

    public void UpdateWorkspaceRoot(string newRoot)
    {
        Config.WorkspaceRoot = newRoot;
        Guard = new WorkspaceGuard(newRoot);
    }

    private static object MakeAnnotations(bool readOnly, bool destructive, bool idempotent, bool openWorld) => new
    {
        readOnlyHint = readOnly,
        destructiveHint = destructive,
        idempotentHint = idempotent,
        openWorldHint = openWorld
    };

    private static object WriteFileSchema() => new
    {
        type = "object",
        required = new[] { "path", "content" },
        properties = new
        {
            path = new { type = "string", description = "目标文件路径（默认相对工作区；FullAccess 权限档支持绝对路径、UNC 路径与 .. 跨工作区路径。）" },
            content = new { type = "string" },
            create_backups = new { type = "boolean" }
        }
    };

    public object GetToolsList() => new
    {
        tools = new object[]
        {
            new
            {
                name = "run_command",
                title = "执行命令",
                description = "在工作区内执行命令，支持后台任务与超时。Windows 本机默认使用 PowerShell（auto）；shell:\"bash\" 使用内嵌/系统 Git Bash（UTF-8），bash 下 adb 远端路径（如 /data/、/system/、/sdcard/）已默认豁免 MSYS 转换；需要整体关闭时用 env 传 {\"MSYS_NO_PATHCONV\":\"1\"}（此时本地路径用 C:/... 或相对路径）。长任务/下载/编译请用 background:true（默认不限时）；adb shell \"cmd &\" 在 shell 退出时子进程可能被回收，建议改用 nohup 重定向或 background:true；失败时请查看 exit_hint 与 diagnostics。复杂逻辑请先用 write_file（或 agent_write_file）写入脚本再执行。",
                annotations = MakeAnnotations(readOnly: false, destructive: true, idempotent: false, openWorld: true),
                inputSchema = new
                {
                    type = "object",
                    required = new[] { "command" },
                    properties = new
                    {
                        command = new { type = "string", description = "要执行的命令字符串。" },
                        cwd = new { type = "string", description = "命令工作目录（默认 '.'，默认相对工作区；FullAccess 权限档支持绝对路径、UNC 路径与 .. 跨工作区路径。）" },
                        timeout_seconds = new { type = "integer", description = "超时秒数。同步模式默认 30、范围 1-600；后台模式（background=true）缺省或 0 表示不限时，显式传 1-600 仍生效。" },
                        shell = new { type = "string", @enum = new[] { "auto", "powershell", "pwsh", "cmd", "bash" }, @default = "auto", description = "执行 shell：auto 默认 Windows PowerShell；bash 使用内嵌/系统 Git Bash。" },
                        background = new { type = "boolean", description = "是否立即转入后台执行（后台模式默认不限时，仍可用 job_cancel 立即终止）。" },
                        description = new { type = "string", description = "一句话业务描述（建议 ≤ 80 字），例如「运行 C# 单元测试」「构建 Windows 桌面端并打包」「检查远程网关状态」。显示在任务列表的「任务描述」列，优先于自动推断。" },
                        env = new { type = "object", description = "可选环境变量映射（string->string，最多 32 项，最高优先级覆盖），例如 {\"MSYS_NO_PATHCONV\":\"1\"}。" }
                    }
                }
            },
            new
            {
                name = "job_status",
                title = "查询任务状态",
                description = "查询长任务状态。",
                annotations = MakeAnnotations(readOnly: true, destructive: false, idempotent: true, openWorld: false),
                inputSchema = new { type = "object", required = new[] { "job_id" }, properties = new { job_id = new { type = "string" } } }
            },
            new
            {
                name = "job_output",
                title = "读取任务输出",
                description = "按游标增量读取任务输出。",
                annotations = MakeAnnotations(readOnly: true, destructive: false, idempotent: true, openWorld: false),
                inputSchema = new { type = "object", required = new[] { "job_id" }, properties = new { job_id = new { type = "string" }, cursor = new { type = "string" }, max_chunk_bytes = new { type = "integer" } } }
            },
            new
            {
                name = "job_cancel",
                title = "取消任务",
                description = "取消任务并终止整个进程树（幂等）。",
                annotations = MakeAnnotations(readOnly: false, destructive: true, idempotent: true, openWorld: false),
                inputSchema = new { type = "object", required = new[] { "job_id" }, properties = new { job_id = new { type = "string" } } }
            },
            new
            {
                name = "list_dir",
                title = "列出工作区目录",
                description = "列出工作区目录内容。",
                annotations = MakeAnnotations(readOnly: true, destructive: false, idempotent: true, openWorld: false),
                inputSchema = new { type = "object", properties = new { path = new { type = "string", description = "要列出的目录路径（默认 '.'，默认相对工作区；FullAccess 权限档支持绝对路径、UNC 路径与 .. 跨工作区路径。）" }, recursive = new { type = "boolean" }, max_entries = new { type = "integer" } } }
            },
            new
            {
                name = "read_file",
                title = "读取工作区文件",
                description = "读取工作区文本文件，支持行范围。",
                annotations = MakeAnnotations(readOnly: true, destructive: false, idempotent: true, openWorld: false),
                inputSchema = new { type = "object", required = new[] { "path" }, properties = new { path = new { type = "string", description = "要读取的文件路径（默认相对工作区；FullAccess 权限档支持绝对路径、UNC 路径与 .. 跨工作区路径。）" }, start_line = new { type = "integer" }, end_line = new { type = "integer" } } }
            },
            new
            {
                name = "write_file",
                title = "写入文件",
                description = "原子写入文件并在覆盖前备份。",
                annotations = MakeAnnotations(readOnly: false, destructive: true, idempotent: true, openWorld: false),
                inputSchema = WriteFileSchema()
            },
            new
            {
                name = "agent_write_file",
                title = "写入文件（别名）",
                description = "write_file 的别名，行为相同：原子写入、覆盖前自动备份。",
                annotations = MakeAnnotations(readOnly: false, destructive: true, idempotent: true, openWorld: false),
                inputSchema = WriteFileSchema()
            },
            new
            {
                name = "apply_patch",
                title = "按补丁修改文件",
                description = "按 exact edits 原子修改或新建文件，自动备份。",
                annotations = MakeAnnotations(readOnly: false, destructive: true, idempotent: false, openWorld: false),
                inputSchema = new { type = "object", required = new[] { "path", "edits" }, properties = new { path = new { type = "string", description = "要修改的文件路径（默认相对工作区；FullAccess 权限档支持绝对路径、UNC 路径与 .. 跨工作区路径。）" }, edits = new { type = "array" }, create_backups = new { type = "boolean" } } }
            },
            new
            {
                name = "filebox_upload",
                title = "上传文件到 filebox",
                description = "异步将工作区文件直传至 filebox（HTTPS），字节不经过 MCP 或模型上下文。默认 16 MiB 分片、4→8 自适应并发。立即返回 transfer_id 和 job_id，请通过 job_status/job_output 轮询取件码与有效期，或通过 job_cancel 取消。可在桌面端「文件传输」页实时查看进度。",
                annotations = MakeAnnotations(readOnly: false, destructive: false, idempotent: false, openWorld: true),
                inputSchema = new
                {
                    type = "object",
                    required = new[] { "path" },
                    properties = new
                    {
                        path = new { type = "string", description = "要上传的文件路径（默认相对工作区；FullAccess 权限档支持绝对路径、UNC 路径与 .. 跨工作区路径。）" },
                        expire_style = new { type = "string", @enum = new[] { "minute", "hour", "day", "forever", "count" }, @default = "day", description = "有效期单位：minute/hour/day/forever/count。" },
                        expire_value = new { type = "integer", @default = 7, description = "有效期数值（count 时为最大下载次数）。" }
                    }
                }
            },
            new
            {
                name = "filebox_download",
                title = "从 filebox 下载文件",
                description = "异步按取件码从 filebox 直下载文件到工作区（HTTPS），字节不经过 MCP 或模型上下文。支持 Range 206 多线程分片下载并自动回退单流。立即返回 transfer_id 和 job_id，请通过 job_status/job_output 轮询完成路径与 SHA-256，或通过 job_cancel 取消。",
                annotations = MakeAnnotations(readOnly: false, destructive: false, idempotent: false, openWorld: true),
                inputSchema = new
                {
                    type = "object",
                    required = new[] { "code" },
                    properties = new
                    {
                        code = new { type = "string", description = "filebox 取件码。" },
                        dest_path = new { type = "string", description = "保存路径（可选，默认工作区 downloads/<文件名>；默认相对工作区；FullAccess 权限档支持绝对路径、UNC 路径与 .. 跨工作区路径。）" },
                        overwrite = new { type = "boolean", @default = false, description = "目标文件已存在时是否允许覆盖。" }
                    }
                }
            }
        }
    };

    public async Task<object> CallToolAsync(string name, JsonElement args, string clientName, string requestId = "")
    {
        var start = DateTimeOffset.UtcNow;
        if (Paused)
        {
            Audit.Log("WARN", "policy", "已暂停状态拒绝任务", name, requestId, "paused");
            return ErrResult("桌面端当前已暂停接收新任务。");
        }

        bool isReadTool = name is "list_dir" or "read_file" or "job_status" or "job_output";
        bool isWriteOrCmd = name is "write_file" or "agent_write_file" or "apply_patch" or "run_command" or "filebox_upload" or "filebox_download";
        var trace = new CallTrace
        {
            IsPathTool = IsPathTool(name),
            FullAccess = Config.Mode == PermissionMode.FullAccess && IsPathTool(name)
        };
        if (Config.Mode == PermissionMode.ReadOnly && !isReadTool && name != "job_cancel")
        {
            Audit.Log("WARN", "policy", $"只读模式拦截 {name}", name, requestId, "blocked");
            return ErrResult($"权限策略拦截：只读模式不允许调用 {name}");
        }

        string? highRisk = null;
        string confirmDetail = args.ValueKind == JsonValueKind.Object ? args.ToString() : "";
        if (name == "run_command" && args.ValueKind == JsonValueKind.Object && args.TryGetProperty("command", out var cmdEl))
        {
            var commandText = cmdEl.GetString() ?? "";
            confirmDetail = commandText;
            highRisk = SecurityRedactor.DetectHighRiskCommand(commandText);
        }
        if (highRisk is not null || (Config.Mode == PermissionMode.ConfirmEvery && isWriteOrCmd))
        {
            var reason = highRisk is not null ? $"检测到高危命令：{highRisk}" : "当前为“每次确认”权限档位";
            bool approved = ConfirmCallback?.Invoke(name, confirmDetail, reason) ?? false;
            if (!approved)
            {
                var category = highRisk is not null ? "security" : "policy";
                var status = highRisk is not null ? "blocked" : "denied";
                Audit.Log("WARN", category, BuildAuditSummary(clientName, trace, $"用户未批准 {name}：{reason}"), name, requestId, status);
                return ErrResult(highRisk is not null ? $"高危命令被拦截：{highRisk}" : $"用户拒绝了 {name} 调用。");
            }
        }

        try
        {
            object payload = name switch
            {
                "list_dir" => HandleListDir(args, trace),
                "read_file" => HandleReadFile(args, trace),
                "write_file" => HandleWriteFile(args, trace),
                "agent_write_file" => HandleWriteFile(args, trace),
                "apply_patch" => HandleApplyPatch(args, trace),
                "run_command" => await HandleRunCommandAsync(args, clientName, trace),
                "job_status" => HandleJobStatus(args),
                "job_output" => HandleJobOutput(args),
                "job_cancel" => HandleJobCancel(args),
                "filebox_upload" => HandleFileboxUpload(args, clientName, trace),
                "filebox_download" => HandleFileboxDownload(args, clientName, trace),
                _ => throw new PolicyViolationException($"未知工具: {name}", "tool")
            };
            var ms = (long)(DateTimeOffset.UtcNow - start).TotalMilliseconds;
            Audit.Log("INFO", "tool", BuildAuditSummary(clientName, trace), name, requestId, "ok", ms);
            return OkResult(payload);
        }
        catch (PolicyViolationException ex)
        {
            var ms = (long)(DateTimeOffset.UtcNow - start).TotalMilliseconds;
            Audit.Log("WARN", ex.Category, BuildAuditSummary(clientName, trace, ex.Message), name, requestId, "blocked", ms);
            return ErrResult(ex.Message);
        }
        catch (FileboxException ex)
        {
            var ms = (long)(DateTimeOffset.UtcNow - start).TotalMilliseconds;
            Audit.Log("WARN", "transfer", BuildAuditSummary(clientName, trace, ex.Message), name, requestId, "blocked", ms);
            return ErrResult(ex.Message);
        }
        catch (Exception ex)
        {
            var ms = (long)(DateTimeOffset.UtcNow - start).TotalMilliseconds;
            Audit.Log("ERROR", "tool", BuildAuditSummary(clientName, trace, ex.Message), name, requestId, "error", ms);
            return ErrResult($"执行错误: {SecurityRedactor.Redact(ex.Message)}");
        }
    }

    private object HandleFileboxUpload(JsonElement args, string clientName, CallTrace trace)
    {
        var rel = args.GetProperty("path").GetString();
        var full = ResolveToolPath(rel, allowRoot: false, mustExist: true, trace);
        if (!File.Exists(full))
            throw new PolicyViolationException($"不是文件或不存在: {rel}", "path");

        string expireStyle = args.TryGetProperty("expire_style", out var es) && es.ValueKind == JsonValueKind.String
            ? es.GetString() ?? Config.FileboxDefaultExpireStyle
            : Config.FileboxDefaultExpireStyle;
        if (!FileboxClient.IsValidExpireStyle(expireStyle))
            throw new PolicyViolationException($"不支持的 expire_style: {expireStyle}", "param");

        int expireValue = args.TryGetProperty("expire_value", out var ev) && ev.TryGetInt32(out var parsedEv)
            ? parsedEv
            : Config.FileboxDefaultExpireValue;
        if (expireStyle != "forever" && expireValue <= 0)
            throw new PolicyViolationException("expire_value 必须大于 0", "param");

        var fi = new FileInfo(full);
        var relDisplay = Guard.RelativeDisplay(full);
        string? transferIdRef = null;

        var job = Jobs.RegisterExternalJob(
            toolName: "filebox_upload",
            description: $"上传 {fi.Name}",
            command: $"filebox_upload {relDisplay} ({expireStyle}:{expireValue})",
            cwd: ".",
            clientName: clientName,
            cancelCallback: () => transferIdRef is not null && Transfers.Cancel(transferIdRef));

        var rec = Transfers.EnqueueUpload(
            fullLocalPath: full,
            expireStyle: expireStyle,
            expireValue: expireValue,
            initiator: "mcp",
            clientName: clientName,
            jobId: job.JobId,
            onFinished: finished =>
            {
                if (finished.Status == "completed")
                {
                    var line = JsonSerializer.Serialize(new
                    {
                        ok = true,
                        transfer_id = finished.Id,
                        code = finished.Code,
                        url = finished.Link,
                        file_name = finished.FileName,
                        size_bytes = finished.SizeBytes,
                        sha256 = finished.Sha256,
                        expires_at = finished.ExpiresAt
                    });
                    Jobs.CompleteExternalJob(job.JobId, "succeeded", 0, stdoutLine: line);
                }
                else if (finished.Status == "canceled")
                {
                    var line = JsonSerializer.Serialize(new { ok = false, transfer_id = finished.Id, error = finished.Error ?? "用户已取消传输" });
                    Jobs.CompleteExternalJob(job.JobId, "cancelled", -1, stdoutLine: line);
                }
                else
                {
                    var line = JsonSerializer.Serialize(new { ok = false, transfer_id = finished.Id, error = finished.Error ?? "上传失败" });
                    Jobs.CompleteExternalJob(job.JobId, "failed", 1, stdoutLine: line, stderrLine: finished.Error);
                }
            });

        transferIdRef = rec.Id;
        return new
        {
            transfer_id = rec.Id,
            job_id = job.JobId,
            status = "running",
            file_name = fi.Name,
            size_bytes = fi.Length
        };
    }

    private object HandleFileboxDownload(JsonElement args, string clientName, CallTrace trace)
    {
        var rawCode = args.GetProperty("code").GetString();
        var code = FileboxClient.ValidateCode(rawCode);
        string? destRel = args.TryGetProperty("dest_path", out var dp) && dp.ValueKind == JsonValueKind.String
            ? dp.GetString()
            : null;
        bool overwrite = args.TryGetProperty("overwrite", out var ow) && ow.ValueKind == JsonValueKind.True;

        string? validatedFixedDest = null;
        string initialDisplay = string.IsNullOrWhiteSpace(destRel) ? $"downloads/<{code}>" : destRel!;
        if (!string.IsNullOrWhiteSpace(destRel))
        {
            validatedFixedDest = ResolveToolPath(destRel, allowRoot: false, mustExist: false, trace);
            initialDisplay = Guard.RelativeDisplay(validatedFixedDest);
        }
        else if (trace.IsPathTool && Config.Mode == PermissionMode.FullAccess)
        {
            trace.FullAccess = true;
            trace.HasTarget = true;
            trace.TargetPath = Path.Combine(Guard.RootPath, "downloads");
            trace.OutsideWorkspace = false;
        }

        string? transferIdRef = null;
        var job = Jobs.RegisterExternalJob(
            toolName: "filebox_download",
            description: $"下载取件码 {code}",
            command: $"filebox_download {code}",
            cwd: ".",
            clientName: clientName,
            cancelCallback: () => transferIdRef is not null && Transfers.Cancel(transferIdRef));

        var rec = Transfers.EnqueueDownload(
            rawCode: code,
            resolveDestPath: info =>
            {
                if (validatedFixedDest is not null)
                    return validatedFixedDest;
                var safeName = FileboxClient.SanitizeFileName(info.FileName, $"filebox_{code}.bin");
                // 默认下载目录始终位于工作区 downloads 下。
                return ResolveToolPath($"downloads/{safeName}", allowRoot: false, mustExist: false, new CallTrace());
            },
            initialLocalPathDisplay: initialDisplay,
            overwrite: overwrite,
            initiator: "mcp",
            clientName: clientName,
            jobId: job.JobId,
            onFinished: finished =>
            {
                if (finished.Status == "completed")
                {
                    var relPath = File.Exists(finished.LocalPath) ? Guard.RelativeDisplay(finished.LocalPath) : finished.LocalPath;
                    var line = JsonSerializer.Serialize(new
                    {
                        ok = true,
                        transfer_id = finished.Id,
                        path = relPath,
                        file_name = finished.FileName,
                        size_bytes = finished.SizeBytes,
                        sha256 = finished.Sha256
                    });
                    Jobs.CompleteExternalJob(job.JobId, "succeeded", 0, stdoutLine: line);
                }
                else if (finished.Status == "canceled")
                {
                    var line = JsonSerializer.Serialize(new { ok = false, transfer_id = finished.Id, error = finished.Error ?? "用户已取消传输" });
                    Jobs.CompleteExternalJob(job.JobId, "cancelled", -1, stdoutLine: line);
                }
                else
                {
                    var line = JsonSerializer.Serialize(new { ok = false, transfer_id = finished.Id, error = finished.Error ?? "下载失败" });
                    Jobs.CompleteExternalJob(job.JobId, "failed", 1, stdoutLine: line, stderrLine: finished.Error);
                }
            });

        transferIdRef = rec.Id;
        return new
        {
            transfer_id = rec.Id,
            job_id = job.JobId,
            status = "running"
        };
    }

    private object HandleListDir(JsonElement args, CallTrace trace)
    {
        var rel = args.TryGetProperty("path", out var p) ? p.GetString() : ".";
        bool recursive = args.TryGetProperty("recursive", out var r) && r.GetBoolean();
        int maxEntries = args.TryGetProperty("max_entries", out var m) ? Math.Clamp(m.GetInt32(), 1, 1000) : 200;
        var full = ResolveToolPath(rel, allowRoot: true, mustExist: true, trace);
        if (!Directory.Exists(full)) throw new PolicyViolationException($"不是目录: {rel}", "path");

        var opt = new EnumerationOptions
        {
            RecurseSubdirectories = recursive,
            IgnoreInaccessible = true,
            AttributesToSkip = 0
        };
        var entries = new List<object>();
        bool truncated = false;
        foreach (var item in Directory.EnumerateFileSystemEntries(full, "*", opt).OrderBy(x => x))
        {
            if (entries.Count >= maxEntries) { truncated = true; break; }
            var fi = new FileInfo(item);
            bool isDir = Directory.Exists(item);
            entries.Add(new
            {
                name = fi.Name,
                path = Guard.RelativeDisplay(item),
                type = fi.Attributes.HasFlag(FileAttributes.ReparsePoint) ? "symlink" : (isDir ? "dir" : "file"),
                size_bytes = isDir ? 0 : fi.Length,
                modified_at = fi.LastWriteTimeUtc.ToString("O")
            });
        }
        return new { path = Guard.RelativeDisplay(full), entries, count = entries.Count, truncated };
    }

    private object HandleReadFile(JsonElement args, CallTrace trace)
    {
        var rel = args.GetProperty("path").GetString();
        var full = ResolveToolPath(rel, allowRoot: false, mustExist: true, trace);
        var info = new FileInfo(full);
        if (info.Length > Config.MaxReadBytes)
            throw new PolicyViolationException($"文件超过大小限制 ({info.Length} > {Config.MaxReadBytes})", "size");
        var bytes = File.ReadAllBytes(full);
        if (bytes.Take(8192).Any(b => b == 0))
            throw new PolicyViolationException($"拒绝读取二进制文件: {rel}", "binary");
        var lines = Encoding.UTF8.GetString(bytes).Split('\n');
        int start = args.TryGetProperty("start_line", out var sl) ? Math.Max(1, sl.GetInt32()) : 1;
        int end = args.TryGetProperty("end_line", out var el) ? Math.Min(lines.Length, el.GetInt32()) : lines.Length;
        var content = start <= end ? string.Join('\n', lines.Skip(start - 1).Take(end - start + 1)) : "";
        return new { path = Guard.RelativeDisplay(full), size_bytes = info.Length, total_lines = lines.Length, start_line = start, end_line = end, content };
    }

    private object HandleWriteFile(JsonElement args, CallTrace trace)
    {
        var rel = args.GetProperty("path").GetString();
        var content = args.GetProperty("content").GetString() ?? "";
        bool createBackup = !args.TryGetProperty("create_backups", out var cb) || cb.GetBoolean();
        var full = ResolveToolPath(rel, allowRoot: false, mustExist: false, trace);
        bool existed = File.Exists(full);
        string? backupPath = existed && createBackup ? BackupFile(full, Guard.RelativeDisplay(full)) : null;
        int bytes = AtomicWrite(full, content);
        return new { path = Guard.RelativeDisplay(full), created = !existed, bytes_written = bytes, backup_path = backupPath };
    }

    private object HandleApplyPatch(JsonElement args, CallTrace trace)
    {
        var rel = args.GetProperty("path").GetString();
        var edits = args.GetProperty("edits");
        bool createBackup = !args.TryGetProperty("create_backups", out var cb) || cb.GetBoolean();
        var full = ResolveToolPath(rel, allowRoot: false, mustExist: false, trace);
        bool existed = File.Exists(full);
        string text = existed ? File.ReadAllText(full, Encoding.UTF8) : "";
        int applied = 0;

        foreach (var edit in edits.EnumerateArray())
        {
            var oldText = edit.GetProperty("old_text").GetString() ?? "";
            var newText = edit.GetProperty("new_text").GetString() ?? "";
            if (oldText == "")
            {
                if (existed && applied == 0)
                    throw new PolicyViolationException("已存在的文件不能使用空的 old_text", "patch");
                text += newText;
            }
            else
            {
                int idx = text.IndexOf(oldText, StringComparison.Ordinal);
                if (idx < 0) throw new PolicyViolationException($"补丁 #{applied} 失败：未找到匹配文本", "patch");
                if (text.IndexOf(oldText, idx + 1, StringComparison.Ordinal) >= 0)
                    throw new PolicyViolationException($"补丁 #{applied} 失败：匹配不唯一", "patch");
                text = text[..idx] + newText + text[(idx + oldText.Length)..];
            }
            applied++;
        }
        string? backupPath = existed && createBackup ? BackupFile(full, Guard.RelativeDisplay(full)) : null;
        int bytes = AtomicWrite(full, text);
        return new { path = Guard.RelativeDisplay(full), created = !existed, edits_applied = applied, bytes_written = bytes, backup_path = backupPath };
    }

    public static Dictionary<string, string>? ValidateAndParseEnv(JsonElement envEl)
    {
        if (envEl.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            return null;
        if (envEl.ValueKind != JsonValueKind.Object)
            throw new PolicyViolationException("env 参数必须是 JSON 对象（string -> string 映射）。", "env");
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var prop in envEl.EnumerateObject())
        {
            if (result.Count >= 32)
                throw new PolicyViolationException("env 参数最多允许 32 项。", "env");
            var key = prop.Name;
            if (string.IsNullOrEmpty(key) || key.Contains('=') || key.Contains('\0'))
                throw new PolicyViolationException($"env 变量名非法：{key}（不能为空，且不能包含 '=' 或空字节）。", "env");
            if (prop.Value.ValueKind != JsonValueKind.String)
                throw new PolicyViolationException($"env 变量「{key}」的值必须是字符串。", "env");
            var val = prop.Value.GetString() ?? "";
            if (val.Contains('\0'))
                throw new PolicyViolationException($"env 变量「{key}」的值不能包含空字节。", "env");
            result[key] = val;
        }
        return result;
    }

    private async Task<object> HandleRunCommandAsync(JsonElement args, string clientName, CallTrace trace)
    {
        var command = args.GetProperty("command").GetString() ?? "";
        if (string.IsNullOrWhiteSpace(command)) throw new PolicyViolationException("command 不能为空");
        var cwdRel = args.TryGetProperty("cwd", out var c) ? c.GetString() : ".";
        var cwdFull = ResolveToolPath(cwdRel, allowRoot: true, mustExist: true, trace);
        if (!Directory.Exists(cwdFull))
            throw new PolicyViolationException($"工作目录不存在或不是目录: {cwdRel}", "path");
        bool bg = args.TryGetProperty("background", out var b) && b.GetBoolean();
        int? requestedTimeout = args.TryGetProperty("timeout_seconds", out var t) && t.ValueKind == JsonValueKind.Number ? t.GetInt32() : null;
        int timeout = JobManager.ResolveTimeoutSeconds(bg, requestedTimeout, Config.DefaultTimeoutSeconds, Config.MaxTimeoutSeconds);
        var shell = args.TryGetProperty("shell", out var s) ? s.GetString() ?? Config.DefaultShell : Config.DefaultShell;
        IReadOnlyDictionary<string, string>? callerEnv = args.TryGetProperty("env", out var envEl) ? ValidateAndParseEnv(envEl) : null;

        var explicitDesc = TaskDescriptionBuilder.NormalizeExplicitDescription(args.TryGetProperty("description", out var descEl) && descEl.ValueKind == JsonValueKind.String ? descEl.GetString() : null);
        var job = Jobs.StartCommand(
            command,
            cwdFull,
            Guard.RelativeDisplay(cwdFull),
            shell,
            timeout,
            clientName,
            string.IsNullOrEmpty(explicitDesc) ? null : explicitDesc,
            callerEnv,
            Config.FallbackOutputEncoding,
            Config.AutoJavaUtf8,
            Config.AutoAdbDiagnostics);
        if (bg) return new { job_id = job.JobId, description = job.Description, status = "running", pid = job.Pid, cwd = job.Cwd, shell = job.Shell, timeout_seconds = job.TimeoutSeconds, remaining_seconds = job.RemainingSeconds };

        var waitSec = timeout <= 0 ? 25 : Math.Min(timeout + 2, 25);
        var finished = await Task.WhenAny(job.Done.Task, Task.Delay(TimeSpan.FromSeconds(waitSec)));
        if (finished != job.Done.Task)
            return new { job_id = job.JobId, description = job.Description, status = "running", pid = job.Pid, note = "超出同步等待上限，已转入后台任务。" };

        var (stdout, stderr, _, _) = job.ReadSlice(0, 0, Math.Min(131072, job.MaxBufferBytes));
        return new
        {
            job_id = job.JobId,
            description = job.Description,
            status = job.Status,
            exit_code = job.ExitCode,
            exit_hint = job.ExitHint,
            diagnostics = job.Diagnostics,
            notes = job.Notes,
            stdout,
            stderr,
            timed_out = job.TimedOut,
            truncated = job.Truncated,
            duration_ms = job.DurationMs
        };
    }

    private object HandleJobStatus(JsonElement args)
    {
        var jobId = args.GetProperty("job_id").GetString() ?? "";
        var job = Jobs.GetJob(jobId) ?? throw new PolicyViolationException($"未找到任务: {jobId}", "job");
        return job.ToStatusDto();
    }

    private object HandleJobOutput(JsonElement args)
    {
        var jobId = args.GetProperty("job_id").GetString() ?? "";
        var job = Jobs.GetJob(jobId) ?? throw new PolicyViolationException($"未找到任务: {jobId}", "job");
        var cursor = args.TryGetProperty("cursor", out var c) ? c.GetString() ?? "0:0" : "0:0";
        var parts = cursor.Split(':');
        int sc = parts.Length == 2 && int.TryParse(parts[0], out var a) ? a : 0;
        int ec = parts.Length == 2 && int.TryParse(parts[1], out var b) ? b : 0;
        int maxChunk = args.TryGetProperty("max_chunk_bytes", out var m) ? Math.Clamp(m.GetInt32(), 256, 262144) : 65536;
        var (stdout, stderr, nextCursor, hasMore) = job.ReadSlice(sc, ec, maxChunk);
        return new { job_id = jobId, description = job.Description, status = job.Status, stdout, stderr, next_cursor = nextCursor, has_more = hasMore, truncated = job.Truncated, exit_code = job.ExitCode, exit_hint = job.ExitHint, diagnostics = job.Diagnostics, timeout_seconds = job.TimeoutSeconds, remaining_seconds = job.RemainingSeconds };
    }

    private object HandleJobCancel(JsonElement args)
    {
        var jobId = args.GetProperty("job_id").GetString() ?? "";
        return Jobs.CancelJob(jobId);
    }

    private sealed class CallTrace
    {
        public bool IsPathTool { get; init; }
        public bool FullAccess { get; set; }
        public bool HasTarget { get; set; }
        public string? TargetPath { get; set; }
        public bool OutsideWorkspace { get; set; }
    }

    private static bool IsPathTool(string name) => name is
        "list_dir" or "read_file" or "write_file" or "agent_write_file" or "apply_patch"
        or "filebox_upload" or "filebox_download" or "run_command";

    /// <summary>所有工具路径的统一解析入口：仅 FullAccess 放开工作区外路径。</summary>
    private string ResolveToolPath(string? rawPath, bool allowRoot, bool mustExist, CallTrace trace)
    {
        var fullAccess = Config.Mode == PermissionMode.FullAccess;
        var full = Guard.ResolvePath(rawPath, allowRoot, mustExist, allowOutsideWorkspace: fullAccess);
        if (trace.IsPathTool)
        {
            trace.FullAccess = fullAccess;
            trace.HasTarget = true;
            trace.TargetPath = full;
            trace.OutsideWorkspace = !Guard.IsInsideWorkspace(full);
        }
        return full;
    }

    private string BuildAuditSummary(string clientName, CallTrace trace, string? prefix = null)
    {
        if (!trace.FullAccess || !trace.IsPathTool)
            return prefix ?? $"client={clientName}";
        var target = trace.HasTarget && trace.TargetPath is not null
            ? Guard.RelativeDisplay(trace.TargetPath)
            : "(unresolved)";
        var head = prefix ?? $"client={clientName}";
        return $"{head} mode=FullAccess target={target} outside_workspace={(trace.OutsideWorkspace ? "true" : "false")}";
    }

    private const int MaxBackupBodyLength = 80;

    private static string BackupFile(string fullPath, string relDisplay)
    {
        var original = relDisplay ?? "";
        var legacySafe = original.Replace('/', '_').Replace('\\', '_');
        var invalid = Path.GetInvalidFileNameChars();
        var cleaned = new string(legacySafe.Select(ch => invalid.Contains(ch) || char.IsControl(ch) ? '_' : ch).ToArray());
        // 工作区内短路径保持原有 {时间戳}_{相对路径}.bak 命名；含非法字符、超长或空名时清洗、限长并附 8 位 SHA-256 防碰撞。
        var needsHash = !string.Equals(cleaned, legacySafe, StringComparison.Ordinal)
            || cleaned.Length > MaxBackupBodyLength
            || string.IsNullOrEmpty(cleaned);
        var body = cleaned;
        if (needsHash)
        {
            if (body.Length > MaxBackupBodyLength) body = body[..MaxBackupBodyLength];
            body = body.TrimEnd('.', ' ');
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(original))).ToLowerInvariant()[..8];
            body = $"{body}_{hash}";
        }
        var dst = Path.Combine(AgentConfig.DefaultBackupDir, $"{DateTimeOffset.UtcNow:yyyyMMddTHHmmssZ}_{body}.bak");
        File.Copy(fullPath, dst, true);
        return dst;
    }

    private static int AtomicWrite(string fullPath, string content)
    {
        var dir = Path.GetDirectoryName(fullPath)!;
        Directory.CreateDirectory(dir);
        var tmp = Path.Combine(dir, $".mcp_tmp_{Guid.NewGuid():N}");
        if (fullPath.EndsWith(".sh", StringComparison.OrdinalIgnoreCase))
        {
            content = content.Replace("\r\n", "\n").Replace("\r", "\n");
        }
        var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        var bytes = utf8NoBom.GetBytes(content);
        try
        {
            File.WriteAllBytes(tmp, bytes);
            File.Move(tmp, fullPath, overwrite: true);
            return bytes.Length;
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            throw;
        }
    }

    private static object OkResult(object payload) => new
    {
        content = new[] { new { type = "text", text = JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }) } },
        structuredContent = payload,
        isError = false
    };

    private static object ErrResult(string message) => new
    {
        content = new[] { new { type = "text", text = SecurityRedactor.Redact(message) } },
        isError = true
    };
}
