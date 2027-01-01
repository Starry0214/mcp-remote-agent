# MCP 工具规格说明（MCP_TOOLS.md）

所有路径均以工作区根目录为基准规范化（`FullAccess` 模式除外），禁止路径穿越（`..`）、绝对路径、UNC/设备路径、跨盘符及逃逸工作区的符号链接/重解析点。

## 1. 工具总览

| 工具名 | 说明 | 只读模式 |
|---|---|---|
| `run_command` | 在工作区内执行命令（参数数组启动），支持前台/后台、超时、`result_file`、`lock_key` | 拦截 |
| `job_wait` | 长轮询等待任务完成或返回增量输出（默认 20s，上限 40s），退出自动回读 `result_file` | 允许 |
| `list_jobs` | 列出当前会话或全部任务（按启动倒序，limit 上限 100） | 允许 |
| `job_status` | 查询任务状态、退出码、起止时间、耗时、输出字节数与截断标记 | 允许 |
| `job_output` | 基于游标 `"stdout_offset:stderr_offset"` 增量读取 stdout/stderr | 允许 |
| `job_cancel` | 取消运行中任务并终止整个进程树（幂等） | 允许 |
| `list_skills` | 列出工作区 `.mcp-skills/` 下已安装的 Skill 摘要 | 允许 |
| `read_skill` | 读取 Skill 的 `SKILL.md` 或包内相对文件（锁定 `.mcp-skills/<name>/`，拒敏感文件/符号链接） | 允许 |
| `import_skill` | 从目录或 `.zip` 导入 Skill 至 `.mcp-skills/`（含 Zip-Slip/符号链接/大小/密钥扫描阻断） | 拦截 |
| `list_dir` | 列出工作区目录内容 | 允许 |
| `read_file` | 读取 UTF-8 文本文件（支持行范围，拒绝大文件/二进制） | 允许 |
| `write_file` | 覆盖前备份 + 原子写入，返回字节数、备份路径与差异摘要 | 拦截 |
| `apply_patch` | 有序精确替换 `edits` 修改或新建文件，失败全量回滚 | 拦截 |

> Windows C# 客户端额外提供 `agent_write_file`（`write_file` 别名）及 `filebox_upload` / `filebox_download`。

## 2. 关键 JSON Schema

### `run_command`
```json
{
  "type": "object",
  "required": ["command"],
  "properties": {
    "command": { "type": "string" },
    "cwd": { "type": "string", "default": "." },
    "timeout_seconds": { "type": "integer", "minimum": 0, "maximum": 600, "default": 30 },
    "shell": { "type": "string", "enum": ["auto", "powershell", "pwsh", "cmd", "bash"], "default": "auto" },
    "background": { "type": "boolean", "default": false },
    "description": { "type": "string", "description": "可选：一句话业务描述（建议 <= 80 字）" },
    "env": { "type": "object", "description": "可选：环境变量映射（string->string，最多 32 项；无法覆盖 MCP_SESSION_ID）" },
    "result_file": { "type": "string", "description": "可选：命令退出后自动回读的结果文件（严格限定在工作区内，上限 64 KiB UTF-8；运行中返回 pending，未变化返回 stale_warning）" },
    "lock_key": { "type": "string", "description": "可选：并发资源锁键（^[A-Za-z0-9:._-]{1,128}$），冲突时返回结构化 LOCK_BUSY 与 retry_after_seconds" },
    "lock_timeout_seconds": { "type": "integer", "minimum": 0, "maximum": 30, "default": 0 }
  }
}
```

> 网关到客户端自动透传 `client.session_id`，并在子进程中注入经过正则校验（`^[A-Za-z0-9._-]{1,128}$`）的 `MCP_SESSION_ID` 环境变量。`lock_wait + sync_command_wait <= 45s`，超时返回 `partial_side_effect_hint`。

### `job_wait` / `list_jobs`
```json
{
  "job_wait": {
    "required": ["job_id"],
    "properties": {
      "job_id": { "type": "string" },
      "wait_seconds": { "type": "integer", "minimum": 1, "maximum": 40, "default": 20 },
      "cursor": { "type": "string", "default": "0:0" },
      "max_chunk_bytes": { "type": "integer", "minimum": 256, "maximum": 262144, "default": 65536 }
    }
  },
  "list_jobs": {
    "properties": {
      "session_only": { "type": "boolean", "default": true },
      "status": { "type": "string", "enum": ["running", "all"], "default": "all" },
      "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20 }
    }
  }
}
```

### `list_skills` / `read_skill` / `import_skill`
```json
{
  "list_skills": { "properties": {} },
  "read_skill": {
    "required": ["name"],
    "properties": {
      "name": { "type": "string" },
      "file": { "type": "string", "default": "SKILL.md" }
    }
  },
  "import_skill": {
    "required": ["source_path"],
    "properties": {
      "source_path": { "type": "string" },
      "name": { "type": "string" },
      "overwrite": { "type": "boolean", "default": false },
      "allow_secret_warnings": { "type": "boolean", "default": false }
    }
  }
}
```

### `job_status` / `job_output` / `job_cancel`

任务启动、状态查询与输出返回中包含简短中文 `description` 字段（如“输出文本：MCP_CMD_OK”“等待 25 秒并输出文本”），由命令摘要规则生成。
```json
{
  "job_status": { "required": ["job_id"], "properties": { "job_id": { "type": "string" } } },
  "job_output": {
    "required": ["job_id"],
    "properties": {
      "job_id": { "type": "string" },
      "cursor": { "type": "string", "default": "0:0" },
      "max_chunk_bytes": { "type": "integer", "minimum": 256, "maximum": 262144, "default": 65536 }
    }
  },
  "job_cancel": { "required": ["job_id"], "properties": { "job_id": { "type": "string" } } }
}
```

### `list_dir` / `read_file` / `write_file`
```json
{
  "list_dir": {
    "properties": {
      "path": { "type": "string", "default": "." },
      "recursive": { "type": "boolean", "default": false },
      "max_entries": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 200 }
    }
  },
  "read_file": {
    "required": ["path"],
    "properties": {
      "path": { "type": "string" },
      "start_line": { "type": "integer", "minimum": 1 },
      "end_line": { "type": "integer", "minimum": 1 }
    }
  },
  "write_file": {
    "required": ["path", "content"],
    "properties": {
      "path": { "type": "string" },
      "content": { "type": "string" },
      "create_backups": { "type": "boolean", "default": true }
    }
  }
}
```

## 3. `apply_patch` 调用示例（3 个）

### 示例 A：新建文件（成功）
```json
{
  "name": "apply_patch",
  "arguments": {
    "path": "notes/hello.txt",
    "edits": [
      { "old_text": "", "new_text": "Hello MCP\nLine 2\n" }
    ]
  }
}
```
预期：`created: true`, `edits_applied: 1`, `backup_path: null`, `isError: false`。

### 示例 B：修改已有文件（成功）
```json
{
  "name": "apply_patch",
  "arguments": {
    "path": "notes/hello.txt",
    "edits": [
      { "old_text": "Line 2", "new_text": "Line 2 (updated)" }
    ],
    "create_backups": true
  }
}
```
预期：`created: false`, `backup_path` 指向应用数据目录 `backups/` 下备份文件，`diff_summary` 显示 `+1 -1 lines`。

### 示例 C：无法匹配（失败且不破坏原文件）
```json
{
  "name": "apply_patch",
  "arguments": {
    "path": "notes/hello.txt",
    "edits": [
      { "old_text": "NOT_EXISTING_TEXT", "new_text": "replacement" }
    ]
  }
}
```
预期：`isError: true`，错误信息包含 `old_text not found`，原文件保持不变且不产生无意义备份。
