# MCP 工具规格说明（MCP_TOOLS.md）

第一版固定提供以下 **8 个工具**。所有路径均以工作区根目录为基准规范化，禁止路径穿越（`..`）、绝对路径、UNC/设备路径、跨盘符及逃逸工作区的符号链接/重解析点。

## 1. 工具总览

| 工具名 | 说明 | 只读模式 |
|---|---|---|
| `run_command` | 在工作区内执行命令（参数数组启动），支持前台/后台与超时 | 拦截 |
| `job_status` | 查询任务状态、退出码、起止时间、耗时、输出字节数与截断标记 | 允许 |
| `job_output` | 基于游标 `"stdout_offset:stderr_offset"` 增量读取 stdout/stderr | 允许 |
| `job_cancel` | 取消运行中任务并终止整个进程树（幂等） | 允许 |
| `list_dir` | 列出工作区目录内容 | 允许 |
| `read_file` | 读取 UTF-8 文本文件（支持行范围，拒绝大文件/二进制） | 允许 |
| `write_file` | 覆盖前备份 + 原子写入，返回字节数、备份路径与差异摘要 | 拦截 |
| `apply_patch` | 有序精确替换 `edits` 修改或新建文件，失败全量回滚 | 拦截 |

## 2. 关键 JSON Schema

### `run_command`
```json
{
  "type": "object",
  "required": ["command"],
  "properties": {
    "command": { "type": "string" },
    "cwd": { "type": "string", "default": "." },
    "timeout_seconds": { "type": "integer", "minimum": 1, "maximum": 600, "default": 30 },
    "shell": { "type": "string", "enum": ["auto", "powershell", "pwsh", "cmd", "sh"], "default": "auto" },
    "background": { "type": "boolean", "default": false }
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
