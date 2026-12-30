using System.Text;
using McpAgent.Core.Jobs;
using Xunit;

namespace McpAgent.Core.Tests;

public sealed class JobCopyFormatterTests
{
    private static List<List<string>> ParseRfc4180Tsv(string tsv)
    {
        var rows = new List<List<string>>();
        var row = new List<string>();
        var field = new StringBuilder();
        bool inQuotes = false;
        int i = 0;

        while (i < tsv.Length)
        {
            char c = tsv[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < tsv.Length && tsv[i + 1] == '"')
                    {
                        field.Append('"');
                        i += 2;
                        continue;
                    }
                    inQuotes = false;
                    i++;
                    continue;
                }
                field.Append(c);
                i++;
            }
            else
            {
                if (c == '"' && field.Length == 0)
                {
                    inQuotes = true;
                    i++;
                }
                else if (c == '\t')
                {
                    row.Add(field.ToString());
                    field.Clear();
                    i++;
                }
                else if (c == '\r' && i + 1 < tsv.Length && tsv[i + 1] == '\n')
                {
                    row.Add(field.ToString());
                    field.Clear();
                    rows.Add(row);
                    row = new List<string>();
                    i += 2;
                }
                else if (c == '\n')
                {
                    row.Add(field.ToString());
                    field.Clear();
                    rows.Add(row);
                    row = new List<string>();
                    i++;
                }
                else
                {
                    field.Append(c);
                    i++;
                }
            }
        }
        if (field.Length > 0 || row.Count > 0)
        {
            row.Add(field.ToString());
            rows.Add(row);
        }
        return rows;
    }

    [Fact]
    public void FormatCell_CommandOver8KB_NeverTruncatesOrAddsEllipsis()
    {
        var sb = new StringBuilder();
        sb.Append("adb shell \"echo '中文测试\t制表符\n第二行\"双引号\" ad_check'\"\n");
        while (sb.Length < 9000)
            sb.Append("echo line_payload_中文_\"quoted\"\tcol2\n");
        var longCmd = sb.ToString();

        var job = new ManagedJob
        {
            JobId = "job_long123456",
            ToolName = "run_command",
            Shell = "bash",
            Description = "执行超长\t含\"引号\"\n多行描述",
            ClientName = "Gemini OAuth Smoke",
            Command = longCmd,
            Status = "succeeded",
            Pid = 12345,
            ExitCode = 0
        };

        var formattedCmd = JobRowFormatter.FormatCell(job, "command");
        Assert.Equal(longCmd.Length, formattedCmd.Length);
        Assert.Equal(longCmd, formattedCmd);
        Assert.DoesNotContain("…", formattedCmd);
        Assert.Equal("Gemini OAuth Smoke", JobRowFormatter.FormatCell(job, "client"));
        Assert.Equal("ADB", JobRowFormatter.FormatCell(job, "category"));
    }

    [Fact]
    public void FormatRowTsv_RoundTripsThroughRfc4180Parser_With11ColumnsAndCrLf()
    {
        var job = new ManagedJob
        {
            JobId = "job_tsv1234567",
            ToolName = "run_command",
            Shell = "bash",
            Description = "包含\t制表符\n换行与\"双引号\"的描述",
            ClientName = "Gemini OAuth Smoke",
            Command = "python3 -c \"print('a\tb')\"\necho done",
            Status = "running",
            Pid = null,
            ExitCode = null
        };

        var tsv = JobRowFormatter.FormatRowTsv(job, includeHeader: true);
        Assert.EndsWith("\r\n", tsv);

        var parsed = ParseRfc4180Tsv(tsv);
        Assert.Equal(2, parsed.Count);
        Assert.Equal(11, parsed[0].Count);
        Assert.Equal(11, parsed[1].Count);
        Assert.Equal(JobRowFormatter.ColumnHeaders, parsed[0].ToArray());

        for (int i = 0; i < JobRowFormatter.ColumnKeys.Length; i++)
        {
            Assert.Equal(JobRowFormatter.FormatCell(job, JobRowFormatter.ColumnKeys[i]), parsed[1][i]);
        }

        Assert.Equal("", parsed[1][7]);  // Pid null
        Assert.Equal("", parsed[1][9]);  // ExitCode null
        Assert.Equal("False", parsed[1][10]); // Truncated false
    }
}
