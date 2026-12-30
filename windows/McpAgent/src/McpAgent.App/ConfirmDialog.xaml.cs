using System.Text;
using System.Windows;
using McpAgent.Core.Security;

namespace McpAgent.App;

public partial class ConfirmDialog : Window
{
    private const int MaxDisplayBytes = 200 * 1024;
    private readonly string _fullDetail;

    public ConfirmDialog(string toolName, string detail, string reason, HighRiskMatch? match = null)
    {
        InitializeComponent();
        _fullDetail = detail ?? "";

        double maxAllowed = Math.Max(380, SystemParameters.WorkArea.Height - 100);
        Height = Math.Min(640, maxAllowed);

        TxtReason.Text = string.IsNullOrWhiteSpace(reason) ? "需要确认操作" : reason;
        TxtToolName.Text = string.IsNullOrWhiteSpace(toolName) ? "unknown" : toolName;

        if (match is not null && !string.IsNullOrWhiteSpace(match.Keyword))
        {
            var snippet = (match.LineText ?? "").Trim();
            if (snippet.Length > 120) snippet = snippet[..119] + "…";
            TxtMatchInfo.Text = string.IsNullOrEmpty(snippet)
                ? $"命中关键词：{match.Keyword}（第 {match.LineNumber} 行）"
                : $"命中关键词：{match.Keyword}（第 {match.LineNumber} 行）：{snippet}";
            TxtMatchInfo.ToolTip = match.LineText;
            TxtMatchInfo.Visibility = Visibility.Visible;
        }

        var (display, truncated) = TruncateUtf8(_fullDetail, MaxDisplayBytes);
        TxtDetail.Text = display;
        if (truncated)
            TxtTruncatedHint.Visibility = Visibility.Visible;

        Loaded += (_, _) => BtnReject.Focus();
    }

    private static (string Text, bool Truncated) TruncateUtf8(string input, int maxBytes)
    {
        if (string.IsNullOrEmpty(input)) return ("", false);
        var bytes = Encoding.UTF8.GetBytes(input);
        if (bytes.Length <= maxBytes) return (input, false);
        int len = maxBytes;
        // Avoid splitting a multi-byte UTF-8 sequence
        while (len > 0 && (bytes[len] & 0xC0) == 0x80) len--;
        return (Encoding.UTF8.GetString(bytes, 0, len), true);
    }

    private void BtnCopy_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            System.Windows.Clipboard.SetText(_fullDetail);
            BtnCopy.Content = "已复制";
        }
        catch { }
    }

    private void BtnApprove_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = true;
    }

    private void BtnReject_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }
}
