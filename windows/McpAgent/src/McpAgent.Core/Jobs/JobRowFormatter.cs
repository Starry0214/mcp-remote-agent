using System.Text;

namespace McpAgent.Core.Jobs;

/// <summary>纯函数任务表单元格/整行格式化器，返回完整原值（绝不截断/省略），用于右键复制、Ctrl+C 与工具栏复制。</summary>
public static class JobRowFormatter
{
    public static readonly string[] ColumnHeaders =
    {
        "任务 ID", "类型", "任务描述", "来源", "开始时间", "耗时",
        "命令/路径", "PID", "状态", "退出码", "截断"
    };

    public static readonly string[] ColumnKeys =
    {
        "job_id", "category", "description", "client", "started", "duration",
        "command", "pid", "status", "exit_code", "truncated"
    };

    public static string FormatCell(ManagedJob job, string columnKey)
    {
        if (job is null) return "";
        return (columnKey ?? "").Trim().ToLowerInvariant() switch
        {
            "job_id" => job.JobId ?? "",
            "category" => TaskCategoryBuilder.Classify(job).Label,
            "description" => job.Description ?? "",
            "client" => job.ClientName ?? "",
            "started" => job.StartedAtText ?? "",
            "duration" => job.DurationText ?? "",
            "command" => job.Command ?? "",
            "pid" => job.Pid?.ToString() ?? "",
            "status" => job.Status ?? "",
            "exit_code" => job.ExitCode?.ToString() ?? "",
            "truncated" => job.Truncated ? "True" : "False",
            _ => ""
        };
    }

    public static string FormatHeaderTsv()
    {
        var sb = new StringBuilder();
        for (int i = 0; i < ColumnHeaders.Length; i++)
        {
            if (i > 0) sb.Append('\t');
            sb.Append(EscapeTsvField(ColumnHeaders[i]));
        }
        return sb.ToString();
    }

    public static string FormatRowTsv(ManagedJob job, bool includeHeader)
    {
        var sb = new StringBuilder();
        if (includeHeader)
        {
            sb.Append(FormatHeaderTsv());
            sb.Append("\r\n");
        }
        for (int i = 0; i < ColumnKeys.Length; i++)
        {
            if (i > 0) sb.Append('\t');
            sb.Append(EscapeTsvField(FormatCell(job, ColumnKeys[i])));
        }
        sb.Append("\r\n");
        return sb.ToString();
    }

    public static string EscapeTsvField(string? value)
    {
        var v = value ?? "";
        if (v.IndexOfAny(new[] { '\t', '\r', '\n', '"' }) < 0)
            return v;
        return "\"" + v.Replace("\"", "\"\"") + "\"";
    }
}
