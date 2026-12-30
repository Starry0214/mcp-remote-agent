using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using Microsoft.Win32;
using McpAgent.Core.Config;
using McpAgent.Core.Jobs;
using McpAgent.Core.Metrics;
using McpAgent.Core.Security;
using McpAgent.Core.Transfer;
using Color = System.Windows.Media.Color;
using Point = System.Windows.Point;
using MessageBox = System.Windows.MessageBox;
using Clipboard = System.Windows.Clipboard;
using OpenFileDialog = Microsoft.Win32.OpenFileDialog;
using SaveFileDialog = Microsoft.Win32.SaveFileDialog;
using Path = System.IO.Path;

namespace McpAgent.App;

public partial class MainWindow : Window
{
    private readonly App _app;
    private readonly DispatcherTimer _metricsTimer;
    private readonly DispatcherTimer _outputTimer;
    private readonly DispatcherTimer _transferTimer;
    private readonly DispatcherTimer _copyFeedbackTimer;
    private ManagedJob? _selectedJob;
    private string? _pinnedJobId;
    private bool _suppressSelectionChanged;
    private ManagedJob? _contextMenuJob;
    private int _contextMenuColumnIndex = -1;
    private IReadOnlyList<ManagedJob> _jobsView = Array.Empty<ManagedJob>();
    private FileTransferRecord? _selectedTransfer;
    private string? _selectedTransferId;
    private bool _allowClose;
    private bool _loadingTheme;
    private const int WmMouseHWheel = 0x020E;
    private HwndSource? _hwndSource;

    private static readonly (string Title, string Subtitle)[] PageHeaders =
    {
        ("概览", "查看远程网关连接状态、TLS 证书与当前设备摘要"),
        ("网络与流量", "监控应用层 MCP/WSS 速率、累计流量与系统网卡参考"),
        ("任务", "查看并管理运行中与历史命令任务，实时检视输出"),
        ("文件传输", "通过 filebox 上传/下载文件，查看进度、速率、取件码与有效期"),
        ("会话与凭证", "通过一次性配对码绑定设备，仅以掩码展示 DPAPI 凭证"),
        ("审计与日志", "检索与导出已自动脱敏的本地操作与安全审计记录"),
        ("系统与设置", "配置工作区边界、权限档位、默认 Shell 与本机资源占用")
    };

    public MainWindow(App app)
    {
        _app = app;
        InitializeComponent();
        MainTabControl.SelectedIndex = 0;
        TxtPageTitle.Text = PageHeaders[0].Title;
        TxtPageSubtitle.Text = PageHeaders[0].Subtitle;
        LoadSettingsIntoUi();

        _metricsTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _metricsTimer.Tick += (_, _) => RefreshMetricsUi();
        _metricsTimer.Start();

        _outputTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        _outputTimer.Tick += (_, _) => RefreshJobOutputUi();
        _outputTimer.Start();

        _transferTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) };
        _transferTimer.Tick += (_, _) => RefreshTransfersUi();
        _transferTimer.Start();

        _copyFeedbackTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1500) };
        _copyFeedbackTimer.Tick += (_, _) =>
        {
            _copyFeedbackTimer.Stop();
            TxtJobCopyFeedback.Text = "";
        };

        RefreshMetricsUi();
        RefreshTransfersUi();
        RefreshAuditUi();
    }

    public void AllowCloseForExit() => _allowClose = true;

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowClose)
        {
            e.Cancel = true;
            Hide();
        }
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        if (PresentationSource.FromVisual(this) is HwndSource source)
        {
            _hwndSource = source;
            _hwndSource.AddHook(WndProc);
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        _hwndSource?.RemoveHook(WndProc);
        _hwndSource = null;
        base.OnClosed(e);
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        // 触控板/横向滚轮：鼠标位于任务表上方时换算为水平滚动
        if (msg == WmMouseHWheel && JobsGrid.ActualWidth > 0)
        {
            int screenX = (short)((long)lParam & 0xFFFF);
            int screenY = (short)(((long)lParam >> 16) & 0xFFFF);
            var local = JobsGrid.PointFromScreen(new Point(screenX, screenY));
            if (local.X >= 0 && local.Y >= 0 && local.X <= JobsGrid.ActualWidth && local.Y <= JobsGrid.ActualHeight)
            {
                var sv = FindVisualChild<ScrollViewer>(JobsGrid);
                if (sv is not null)
                {
                    int delta = (short)((long)wParam >> 16);
                    sv.ScrollToHorizontalOffset(sv.HorizontalOffset + delta / 120.0 * 120);
                    handled = true;
                }
            }
        }
        return IntPtr.Zero;
    }

    private void NavItem_Checked(object sender, RoutedEventArgs e)
    {
        if (MainTabControl is null || TxtPageTitle is null || TxtPageSubtitle is null) return;
        if (sender is System.Windows.Controls.RadioButton rb && rb.Tag is string tag && int.TryParse(tag, out int idx))
        {
            int prevIdx = MainTabControl.SelectedIndex;
            MainTabControl.SelectedIndex = idx;
            if (idx >= 0 && idx < PageHeaders.Length)
            {
                TxtPageTitle.Text = PageHeaders[idx].Title;
                TxtPageSubtitle.Text = PageHeaders[idx].Subtitle;
            }
            if (prevIdx == 2 && idx != 2 && _pinnedJobId is not null)
                ReleaseJobPin();
            if (idx == 3) RefreshTransfersUi();
        }
    }

    private void LoadSettingsIntoUi()
    {
        SetWorkspace.Text = _app.Config.WorkspaceRoot;
        SetPermMode.SelectedIndex = PermModeIndex(_app.Config.Mode);
        UpdatePermModeWarning();
        SetShell.SelectedIndex = _app.Config.DefaultShell switch
        {
            "powershell" => 1,
            "pwsh" => 2,
            "bash" => 3,
            "cmd" => 4,
            _ => 0
        };
        SetFileboxUrl.Text = _app.Config.FileboxBaseUrl;
        SetFileboxUseProxy.IsChecked = _app.Config.FileboxUseProxy;
        _loadingTheme = true;
        SetDarkMode.IsChecked = _app.Config.DarkMode;
        _loadingTheme = false;
        SetAutoStart.IsChecked = _app.Config.AutoStart;
    }

    private void RefreshMetricsUi()
    {
        var snap = _app.Metrics.Sample();
        int active = _app.Executor.Jobs.ActiveCount;
        int queued = _app.Executor.Jobs.QueuedCount;

        TxtConnState.Text = snap.ConnectionState;
        var (bgKey, fgKey, bgHex, fgHex) = snap.ConnectionState switch
        {
            "已连接" => ("BrushSuccessSoft", "BrushSuccess", "#EAF2EC", "#3F7D5A"),
            "连接中" or "重连中" => ("BrushWarningSoft", "BrushWarning", "#FAF0DF", "#B7791F"),
            "已暂停" => ("BrushNeutralSoft", "BrushNeutral", "#ECEAE3", "#6B665C"),
            _ => ("BrushErrorSoft", "BrushError", "#F7E9E6", "#B4473F")
        };
        var bgBrush = TryFindResource(bgKey) as System.Windows.Media.Brush ?? new SolidColorBrush((Color)System.Windows.Media.ColorConverter.ConvertFromString(bgHex));
        var fgBrush = TryFindResource(fgKey) as System.Windows.Media.Brush ?? new SolidColorBrush((Color)System.Windows.Media.ColorConverter.ConvertFromString(fgHex));
        StatusBadge.Background = bgBrush;
        StatusDot.Fill = fgBrush;
        TxtConnState.Foreground = fgBrush;

        TxtTopJobs.Text = $"运行: {active}  排队: {queued}";
        TxtTopRate.Text = $"↑ {MetricsCollector.FormatRate(snap.AppTxBps)}  ↓ {MetricsCollector.FormatRate(snap.AppRxBps)}";
        var hb = snap.LastHeartbeat?.ToLocalTime().ToString("HH:mm:ss") ?? "-";
        TxtTopRtt.Text = $"RTT: {(snap.LastRttMs.HasValue ? $"{snap.LastRttMs:0} ms" : "-")}  心跳: {hb}";
        BtnPause.Content = _app.Executor.Paused ? "恢复接收任务" : "暂停接收任务";

        OvEndpoint.Text = $"公开端点: {_app.Config.PublicEndpoint}{_app.Config.PathPrefix}/bridge/ws";
        OvGatewayVer.Text = $"网关版本: {snap.GatewayVersion}";
        OvTlsStatus.Text = $"TLS 状态: {snap.TlsStatus}";
        OvTlsIssuer.Text = $"证书颁发者: {snap.TlsIssuer}";
        OvTlsExpiry.Text = $"证书到期: {snap.TlsExpiresAt}";
        OvHeartbeat.Text = $"心跳间隔: {_app.Config.HeartbeatIntervalSeconds}s  最近心跳: {hb}";
        OvReconnect.Text = $"重连次数: {snap.ReconnectCount}  下次倒计时: {snap.NextReconnectInSeconds:0.0}s";
        OvLastError.Text = string.IsNullOrEmpty(snap.LastError) ? "" : $"最近错误: {snap.LastError}";

        var cred = _app.CredStore.Load();
        OvDeviceName.Text = $"设备名称: {_app.Config.DeviceName}";
        OvDeviceId.Text = $"device_id: {(cred?.DeviceId ?? "未配对")}";
        OvTokenMask.Text = $"设备令牌: {(string.IsNullOrEmpty(cred?.TokenPrefix) ? "无" : cred.TokenPrefix)}";
        OvWorkspace.Text = $"工作区: {_app.Config.WorkspaceRoot}";
        if (_app.Config.Mode == PermissionMode.FullAccess)
        {
            OvPermMode.Text = "权限档位: FullAccess（全权限 · 不限路径；高危命令仍确认）";
            OvPermMode.Foreground = TryFindResource("BrushWarning") as System.Windows.Media.Brush
                ?? new SolidColorBrush(Color.FromRgb(0xB7, 0x79, 0x1F));
        }
        else
        {
            OvPermMode.Text = $"权限档位: {_app.Config.Mode}";
            // 清除本地 Foreground，恢复 ClaudeFieldValue 样式的默认文字颜色。
            OvPermMode.ClearValue(TextBlock.ForegroundProperty);
        }
        CredInfo.Text = cred is null
            ? "当前未配对。"
            : $"device_id: {cred.DeviceId}\n设备名称: {cred.DeviceName}\n令牌掩码: {cred.TokenPrefix}";

        NetAppRate.Text = $"实时速率: ↑ {MetricsCollector.FormatRate(snap.AppTxBps)} / ↓ {MetricsCollector.FormatRate(snap.AppRxBps)}";
        NetAppTotal.Text = $"累计收发: ↑ {MetricsCollector.FormatBytes(snap.AppTotalTxBytes)} / ↓ {MetricsCollector.FormatBytes(snap.AppTotalRxBytes)}";
        NetAppPeak.Text = $"历史峰值: ↑ {MetricsCollector.FormatRate(snap.PeakAppTxBps)} / ↓ {MetricsCollector.FormatRate(snap.PeakAppRxBps)}";
        NetAppCounts.Text = $"请求总数: {snap.RequestsTotal}  成功: {snap.RequestsSucceeded}  失败: {snap.RequestsFailed}";
        NetNicRate.Text = $"网卡总速率: ↑ {MetricsCollector.FormatRate(snap.NicTxBps)} / ↓ {MetricsCollector.FormatRate(snap.NicRxBps)}";

        DrawChart(Chart60s, snap.AppTxHistory60s, snap.AppRxHistory60s);
        DrawChart(Chart5m, snap.AppTxHistory5m, snap.AppRxHistory5m);

        var proc = Process.GetCurrentProcess();
        var memMb = proc.WorkingSet64 / (1024.0 * 1024.0);
        var logKb = _app.Audit.TotalLogBytes() / 1024.0;
        SysResources.Text = $"程序内存: {memMb:0.0} MB  |  日志占用: {logKb:0.0} KB  |  PID: {proc.Id}";

        RefreshJobsGrid();
        _app.UpdateTrayTooltip(snap.ConnectionState, active, snap.AppRxBps, snap.AppTxBps);
    }

    private void RefreshTransfersUi()
    {
        var items = _app.Transfers.ListAll();
        TxtTransfersEmpty.Visibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        // Summary counters
        var today = DateTimeOffset.Now.Date;
        int activeCount = 0, failedCount = 0, validCodes = 0;
        long todayUp = 0, todayDown = 0;
        var nowUtc = DateTimeOffset.UtcNow;

        foreach (var r in items)
        {
            if (r.IsActive) activeCount++;
            if (r.Status == "failed") failedCount++;
            if (r.Status == "completed" && r.Direction == "upload" && !string.IsNullOrWhiteSpace(r.Code))
            {
                bool expired = !string.IsNullOrWhiteSpace(r.ExpiresAt) &&
                               DateTimeOffset.TryParse(r.ExpiresAt, out var exp) &&
                               exp < nowUtc;
                if (!expired) validCodes++;
            }
            if (r.Status == "completed" && DateTimeOffset.TryParse(r.CompletedAt, out var ct) && ct.ToLocalTime().Date == today)
            {
                if (r.Direction == "upload") todayUp += r.SizeBytes;
                else todayDown += r.SizeBytes;
            }
        }

        TxtTrSummaryActive.Text = activeCount.ToString();
        TxtTrSummaryToday.Text = $"{FileTransferRecord.FormatBytes(todayUp)} / {FileTransferRecord.FormatBytes(todayDown)}";
        TxtTrSummaryCodes.Text = validCodes.ToString();
        TxtTrSummaryFailed.Text = failedCount.ToString();

        var keepId = _selectedTransferId;
        TransfersGrid.ItemsSource = items;
        if (keepId is not null)
        {
            var match = items.FirstOrDefault(x => x.Id == keepId);
            if (match is not null)
            {
                TransfersGrid.SelectedItem = match;
                _selectedTransfer = match;
            }
            else
            {
                _selectedTransfer = null;
                _selectedTransferId = null;
            }
        }
        else if (items.Count > 0 && TransfersGrid.SelectedItem is null)
        {
            TransfersGrid.SelectedIndex = 0;
            _selectedTransfer = items[0];
            _selectedTransferId = items[0].Id;
        }

        UpdateTransferDetailCard(_selectedTransfer);
    }

    private void UpdateTransferDetailCard(FileTransferRecord? rec)
    {
        if (rec is null)
        {
            TxtTrDetailTitle.Text = "传输详情";
            TxtTrDetailPath.Text = "未选择传输记录";
            TxtTrDetailShare.Text = "";
            TxtTrDetailMeta.Text = "";
            TxtTrDetailError.Visibility = Visibility.Collapsed;
            return;
        }

        TxtTrDetailTitle.Text = $"{rec.DirectionDisplay} · {rec.FileName}（{rec.StatusDisplay}）";
        TxtTrDetailPath.Text = $"路径：{rec.LocalPath}";
        var codeText = string.IsNullOrWhiteSpace(rec.Code) ? "--" : rec.Code;
        var linkText = string.IsNullOrWhiteSpace(rec.Link) ? "--" : rec.Link;
        TxtTrDetailShare.Text = $"取件码：{codeText}    链接：{linkText}    有效期：{rec.ExpiresAtDisplay}";
        var shaShort = string.IsNullOrWhiteSpace(rec.Sha256) ? "--" : rec.Sha256;
        var uploadId = string.IsNullOrWhiteSpace(rec.UploadId) ? "--" : rec.UploadId;
        var retry = string.IsNullOrWhiteSpace(rec.RetryInfo) ? "无重试" : rec.RetryInfo;
        TxtTrDetailMeta.Text = $"ID: {rec.Id}  |  upload_id: {uploadId}  |  分片: {rec.ChunksDisplay}  |  并发: {rec.ConcurrencyDisplay}  |  来源: {rec.InitiatorDisplay}\nSHA-256: {shaShort}\n重试信息: {retry}";

        if (!string.IsNullOrWhiteSpace(rec.Error))
        {
            TxtTrDetailError.Text = $"错误：{rec.Error}";
            TxtTrDetailError.Visibility = Visibility.Visible;
        }
        else
        {
            TxtTrDetailError.Visibility = Visibility.Collapsed;
        }
    }

    private (string Style, int Value) GetSelectedExpirePreset() => CmbExpirePreset.SelectedIndex switch
    {
        0 => ("hour", 1),
        1 => ("day", 1),
        2 => ("day", 7),
        3 => ("day", 30),
        4 => ("forever", 0),
        _ => ("day", 7)
    };

    private void BtnUploadFile_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "选择要上传到 filebox 的文件",
            Multiselect = true
        };
        if (dlg.ShowDialog() != true) return;

        var (style, value) = GetSelectedExpirePreset();
        FileTransferRecord? last = null;
        foreach (var file in dlg.FileNames)
        {
            try
            {
                last = _app.Transfers.EnqueueUpload(file, style, value, initiator: "ui");
            }
            catch (Exception ex)
            {
                MessageBox.Show($"加入上传队列失败：{file}\n{ex.Message}", "文件传输", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }
        if (last is not null)
        {
            _selectedTransferId = last.Id;
            TxtTrDetailFeedback.Text = $"已加入 {dlg.FileNames.Length} 个上传任务。";
        }
        RefreshTransfersUi();
    }

    private void BtnDownloadCode_Click(object sender, RoutedEventArgs e)
    {
        var defaultDir = Path.Combine(_app.Config.WorkspaceRoot, "downloads");
        var dlg = new Window
        {
            Title = "按取件码下载",
            Width = 460,
            Height = 250,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Owner = this,
            ResizeMode = ResizeMode.NoResize,
            Background = (System.Windows.Media.Brush)FindResource("BrushBgCanvas")
        };

        var root = new StackPanel { Margin = new Thickness(20) };
        root.Children.Add(new TextBlock { Text = "取件码", FontSize = 12.5, Foreground = (System.Windows.Media.Brush)FindResource("BrushTextSecondary"), Margin = new Thickness(0, 0, 0, 4) });
        var txtCode = new System.Windows.Controls.TextBox { FontFamily = (System.Windows.Media.FontFamily)FindResource("FontMono"), Margin = new Thickness(0, 0, 0, 12) };
        root.Children.Add(txtCode);

        root.Children.Add(new TextBlock { Text = "保存目录", FontSize = 12.5, Foreground = (System.Windows.Media.Brush)FindResource("BrushTextSecondary"), Margin = new Thickness(0, 0, 0, 4) });
        var dirRow = new Grid { Margin = new Thickness(0, 0, 0, 12) };
        dirRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        dirRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var txtDir = new System.Windows.Controls.TextBox { Text = defaultDir };
        Grid.SetColumn(txtDir, 0);
        dirRow.Children.Add(txtDir);
        var btnBrowse = new System.Windows.Controls.Button { Content = "浏览...", Style = (Style)FindResource("ClaudeSecondaryButton"), Margin = new Thickness(8, 0, 0, 0), Padding = new Thickness(10, 4, 10, 4) };
        btnBrowse.Click += (_, _) =>
        {
            using var folderDlg = new System.Windows.Forms.FolderBrowserDialog { SelectedPath = txtDir.Text };
            if (folderDlg.ShowDialog() == System.Windows.Forms.DialogResult.OK)
                txtDir.Text = folderDlg.SelectedPath;
        };
        Grid.SetColumn(btnBrowse, 1);
        dirRow.Children.Add(btnBrowse);
        root.Children.Add(dirRow);

        var chkOverwrite = new System.Windows.Controls.CheckBox { Content = "目标文件已存在时覆盖", Margin = new Thickness(0, 0, 0, 14) };
        root.Children.Add(chkOverwrite);

        var btnRow = new StackPanel { Orientation = System.Windows.Controls.Orientation.Horizontal, HorizontalAlignment = System.Windows.HorizontalAlignment.Right };
        var btnOk = new System.Windows.Controls.Button { Content = "开始下载", Style = (Style)FindResource("ClaudePrimaryButton"), Margin = new Thickness(0, 0, 8, 0), IsDefault = true };
        var btnCancel = new System.Windows.Controls.Button { Content = "取消", Style = (Style)FindResource("ClaudeSecondaryButton"), IsCancel = true };
        btnOk.Click += (_, _) => { dlg.DialogResult = true; dlg.Close(); };
        btnRow.Children.Add(btnOk);
        btnRow.Children.Add(btnCancel);
        root.Children.Add(btnRow);
        dlg.Content = root;

        if (dlg.ShowDialog() != true) return;
        try
        {
            var code = FileboxClient.ValidateCode(txtCode.Text);
            var targetDir = string.IsNullOrWhiteSpace(txtDir.Text) ? defaultDir : txtDir.Text.Trim();
            var overwrite = chkOverwrite.IsChecked == true;
            var rec = _app.Transfers.EnqueueDownload(
                code,
                info => Path.Combine(targetDir, FileboxClient.SanitizeFileName(info.FileName, $"filebox_{code}.bin")),
                targetDir,
                overwrite,
                initiator: "ui");
            _selectedTransferId = rec.Id;
            TxtTrDetailFeedback.Text = $"已开始下载取件码 {code}。";
            RefreshTransfersUi();
        }
        catch (Exception ex)
        {
            MessageBox.Show($"下载启动失败：{ex.Message}", "文件传输", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnRefreshTransfers_Click(object sender, RoutedEventArgs e) => RefreshTransfersUi();

    private void TransfersGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (TransfersGrid.SelectedItem is FileTransferRecord rec)
        {
            _selectedTransfer = rec;
            _selectedTransferId = rec.Id;
            UpdateTransferDetailCard(rec);
        }
    }

    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
    private static extern bool OpenClipboard(IntPtr hWndNewOwner);
    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
    private static extern bool EmptyClipboard();
    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetClipboardData(uint uFormat, IntPtr hMem);
    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseClipboard();
    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalAlloc(uint uFlags, UIntPtr dwBytes);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalLock(IntPtr hMem);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GlobalUnlock(IntPtr hMem);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalFree(IntPtr hMem);

    /// <summary>Win32 原生写入 CF_UNICODETEXT（WinForms 同款路径）。本机 WPF Clipboard.SetDataObject(text,true) 走 OLE 会稳定报 CLIPBRD_E_CANT_OPEN，故以此为主路径。</summary>
    private static bool TrySetClipboardUnicodeText(string text)
    {
        if (!OpenClipboard(IntPtr.Zero)) return false;
        try
        {
            if (!EmptyClipboard()) return false;
            int byteCount = (text.Length + 1) * 2;
            IntPtr hGlobal = GlobalAlloc(0x0002 /* GMEM_MOVEABLE */, (UIntPtr)(uint)byteCount);
            if (hGlobal == IntPtr.Zero) return false;
            IntPtr ptr = GlobalLock(hGlobal);
            if (ptr == IntPtr.Zero) { GlobalFree(hGlobal); return false; }
            try
            {
                System.Runtime.InteropServices.Marshal.Copy(text.ToCharArray(), 0, ptr, text.Length);
                System.Runtime.InteropServices.Marshal.WriteInt16(ptr, text.Length * 2, 0);
            }
            finally
            {
                GlobalUnlock(hGlobal);
            }
            if (SetClipboardData(13 /* CF_UNICODETEXT */, hGlobal) == IntPtr.Zero)
            {
                GlobalFree(hGlobal);
                return false;
            }
            return true; // 所有权已交给系统剪贴板，不能 GlobalFree
        }
        finally
        {
            CloseClipboard();
        }
    }

    private static bool TrySetClipboardText(string text)
    {
        for (int attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                if (TrySetClipboardUnicodeText(text)) return true;
            }
            catch { }
            Thread.Sleep(60);
        }
        // 兜底：万一某些环境只允许 OLE 方式
        for (int attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                Clipboard.SetDataObject(text, true);
                return true;
            }
            catch
            {
                Thread.Sleep(60);
            }
        }
        return false;
    }

    private void ShowJobCopyFeedback(string message, bool isError = false)
    {
        TxtJobCopyFeedback.Text = message;
        if (TryFindResource(isError ? "BrushError" : "BrushSuccess") is System.Windows.Media.Brush brush)
            TxtJobCopyFeedback.Foreground = brush;
        _copyFeedbackTimer.Stop();
        _copyFeedbackTimer.Start();
    }

    private void SafeCopy(string? text, string label)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            TxtTrDetailFeedback.Text = $"当前记录没有可复制的{label}。";
            return;
        }
        if (TrySetClipboardText(text))
            TxtTrDetailFeedback.Text = $"已复制{label}。";
        else
            TxtTrDetailFeedback.Text = $"剪贴板正被占用，无法复制{label}。";
    }

    private void BtnTrCopyCode_Click(object sender, RoutedEventArgs e) => SafeCopy(_selectedTransfer?.Code, "取件码");
    private void BtnTrCopyLink_Click(object sender, RoutedEventArgs e) => SafeCopy(_selectedTransfer?.Link, "链接");

    private void BtnTrOpenBrowser_Click(object sender, RoutedEventArgs e)
    {
        var link = _selectedTransfer?.Link;
        if (string.IsNullOrWhiteSpace(link) ||
            (!link.StartsWith("https://", StringComparison.OrdinalIgnoreCase) &&
             !link.StartsWith("http://", StringComparison.OrdinalIgnoreCase)))
        {
            TxtTrDetailFeedback.Text = "当前记录没有有效的 http/https 链接。";
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo { FileName = link, UseShellExecute = true });
        }
        catch (Exception ex)
        {
            TxtTrDetailFeedback.Text = $"打开浏览器失败：{ex.Message}";
        }
    }

    private void BtnTrCancel_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedTransfer is null) return;
        if (_app.Transfers.Cancel(_selectedTransfer.Id))
            TxtTrDetailFeedback.Text = "已发送取消请求。";
        RefreshTransfersUi();
    }

    private void BtnTrRetry_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedTransfer is null) return;
        try
        {
            var next = _app.Transfers.Retry(_selectedTransfer.Id);
            if (next is not null)
            {
                _selectedTransferId = next.Id;
                TxtTrDetailFeedback.Text = "已重新加入传输队列。";
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show($"重试失败：{ex.Message}", "文件传输", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        RefreshTransfersUi();
    }

    private void BtnTrRemove_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedTransfer is null) return;
        _app.Transfers.Remove(_selectedTransfer.Id);
        _selectedTransfer = null;
        _selectedTransferId = null;
        RefreshTransfersUi();
    }

    private void BtnTrClearCompleted_Click(object sender, RoutedEventArgs e)
    {
        var removed = _app.Transfers.ClearCompleted();
        TxtTrDetailFeedback.Text = $"已清理 {removed} 条已结束记录。";
        RefreshTransfersUi();
    }

    private void SelectJobProgrammatically(ManagedJob? target)
    {
        _suppressSelectionChanged = true;
        try
        {
            if (target is null)
                JobsGrid.UnselectAll();
            else
                JobsGrid.SelectedItem = target;
            _selectedJob = target;
        }
        finally
        {
            _suppressSelectionChanged = false;
        }
    }

    private void UpdateJobFollowModeUi()
    {
        if (TxtJobFollowMode is null) return;
        if (_pinnedJobId is not null)
        {
            TxtJobFollowMode.Text = $"已锁定 {_pinnedJobId}（点击空白或 Esc 恢复自动）";
        }
        else if (_selectedJob is not null)
        {
            TxtJobFollowMode.Text = $"自动跟随最新运行任务（{_selectedJob.JobId}）";
        }
        else
        {
            TxtJobFollowMode.Text = "自动跟随最新运行任务";
        }
    }

    private void ReleaseJobPin()
    {
        _pinnedJobId = null;
        var (target, _) = JobSelectionPolicy.ResolveTarget(_jobsView, null);
        SelectJobProgrammatically(target);
        RefreshJobOutputUi();
        UpdateJobFollowModeUi();
    }

    private void RefreshJobsGrid()
    {
        var jobs = _app.Executor.Jobs.ListAll();
        bool changed = jobs.Count != _jobsView.Count;
        if (!changed)
        {
            for (int i = 0; i < jobs.Count; i++)
            {
                if (jobs[i].JobId != _jobsView[i].JobId) { changed = true; break; }
            }
        }

        if (changed)
        {
            var sv = FindVisualChild<ScrollViewer>(JobsGrid);
            double keepH = sv?.HorizontalOffset ?? 0;
            double keepV = sv?.VerticalOffset ?? 0;
            _jobsView = jobs;
            _suppressSelectionChanged = true;
            try
            {
                JobsGrid.ItemsSource = jobs;
            }
            finally
            {
                _suppressSelectionChanged = false;
            }
            var (target, isPinned) = JobSelectionPolicy.ResolveTarget(jobs, _pinnedJobId);
            if (!isPinned)
                _pinnedJobId = null;
            SelectJobProgrammatically(target);
            if (sv is not null)
            {
                Dispatcher.BeginInvoke(new Action(() =>
                {
                    sv.ScrollToHorizontalOffset(keepH);
                    sv.ScrollToVerticalOffset(keepV);
                }), DispatcherPriority.Loaded);
            }
            RefreshJobOutputUi();
            UpdateJobFollowModeUi();
            return;
        }

        // 仅通知显示属性重新求值（耗时每秒增长），不做整表 Items.Refresh()，避免横向/纵向滚动被重置。
        for (int i = 0; i < jobs.Count; i++) jobs[i].NotifyDisplayChanged();
        if (_pinnedJobId is null)
        {
            var (autoTarget, _) = JobSelectionPolicy.ResolveTarget(jobs, null);
            if (!ReferenceEquals(autoTarget, _selectedJob) || (autoTarget is not null && !ReferenceEquals(JobsGrid.SelectedItem, autoTarget)))
            {
                SelectJobProgrammatically(autoTarget);
                RefreshJobOutputUi();
                UpdateJobFollowModeUi();
            }
        }
    }

    private void RefreshJobOutputUi()
    {
        if (_selectedJob is null)
        {
            TxtJobOutputHint.Visibility = Visibility.Visible;
            if (TxtJobStdout.Text.Length > 0) TxtJobStdout.Text = "";
            if (TxtJobStderr.Text.Length > 0) TxtJobStderr.Text = "";
            UpdateJobFollowModeUi();
            return;
        }
        TxtJobOutputHint.Visibility = Visibility.Collapsed;
        var (stdout, stderr, _, _) = _selectedJob.ReadSlice(0, 0, 128 * 1024);
        if (TxtJobStdout.Text != stdout) TxtJobStdout.Text = stdout;
        if (TxtJobStderr.Text != stderr) TxtJobStderr.Text = stderr;
        UpdateJobFollowModeUi();
    }

    private void DrawChart(Canvas canvas, double[] tx, double[] rx)
    {
        canvas.Children.Clear();
        double w = canvas.ActualWidth > 10 ? canvas.ActualWidth : 700;
        double h = canvas.ActualHeight > 10 ? canvas.ActualHeight : 138;
        double maxVal = Math.Max(1024.0, tx.Concat(rx).DefaultIfEmpty(0).Max());

        var gridColor = TryFindResource("ColorBorderWeak") is Color gridThemeColor ? gridThemeColor : Color.FromRgb(234, 229, 218);
        var gridBrush = new SolidColorBrush(gridColor);
        for (int g = 1; g <= 3; g++)
        {
            double gy = Math.Round((h - 14) * g / 4.0) + 6;
            canvas.Children.Add(new Line { X1 = 0, X2 = w, Y1 = gy, Y2 = gy, Stroke = gridBrush, StrokeThickness = 1 });
        }

        void AddLine(double[] data, Color color)
        {
            if (data.Length < 2) return;
            var poly = new Polyline
            {
                Stroke = new SolidColorBrush(color),
                StrokeThickness = 1.8,
                StrokeLineJoin = PenLineJoin.Round
            };
            for (int i = 0; i < data.Length; i++)
            {
                double x = i * (w / Math.Max(1, data.Length - 1));
                double y = h - 6 - (data[i] / maxVal) * (h - 16);
                poly.Points.Add(new Point(x, y));
            }
            canvas.Children.Add(poly);
        }

        AddLine(tx, TryFindResource("ColorAccent") is Color accentColor ? accentColor : Color.FromRgb(217, 119, 87));
        AddLine(rx, TryFindResource("ColorSuccess") is Color successColor ? successColor : Color.FromRgb(63, 125, 90));
    }

    private void RefreshAuditUi()
    {
        var q = (TxtAuditSearch.Text ?? "").Trim();
        var rows = _app.Audit.GetRecent();
        if (!string.IsNullOrEmpty(q))
            rows = rows.Where(r => r.Summary.Contains(q, StringComparison.OrdinalIgnoreCase) || r.ToolName.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();
        AuditGrid.ItemsSource = rows;
    }

    private void BtnPause_Click(object sender, RoutedEventArgs e) => _app.TogglePause();
    private void BtnReconnect_Click(object sender, RoutedEventArgs e) => _app.ToggleReconnect();

    private void JobsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressSelectionChanged) return;
        _selectedJob = JobsGrid.SelectedItem as ManagedJob;
        _pinnedJobId = _selectedJob?.JobId;
        RefreshJobOutputUi();
        UpdateJobFollowModeUi();
    }

    private static T? FindVisualAncestor<T>(DependencyObject? current) where T : DependencyObject
    {
        while (current is not null)
        {
            if (current is T match) return match;
            current = current is Visual or System.Windows.Media.Media3D.Visual3D
                ? VisualTreeHelper.GetParent(current)
                : LogicalTreeHelper.GetParent(current);
        }
        return null;
    }

    private void Window_PreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Escape && MainTabControl.SelectedIndex == 2 && _pinnedJobId is not null)
        {
            ReleaseJobPin();
            e.Handled = true;
        }
    }

    private void JobsPageGrid_PreviewMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (_pinnedJobId is null) return;
        var src = e.OriginalSource as DependencyObject;
        if (src is null) return;
        if (FindVisualAncestor<DataGridRow>(src) is not null) return;
        if (FindVisualAncestor<DataGridCell>(src) is not null) return;
        if (FindVisualAncestor<DataGridColumnHeader>(src) is not null) return;
        if (FindVisualAncestor<System.Windows.Controls.Primitives.ButtonBase>(src) is not null) return;
        if (FindVisualAncestor<System.Windows.Controls.Primitives.ScrollBar>(src) is not null) return;
        if (FindVisualAncestor<Thumb>(src) is not null) return;
        if (FindVisualAncestor<System.Windows.Controls.ComboBox>(src) is not null) return;
        if (FindVisualAncestor<MenuItem>(src) is not null) return;
        if (FindVisualAncestor<ContextMenu>(src) is not null) return;
        ReleaseJobPin();
    }

    private void JobsGrid_PreviewMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (_pinnedJobId is null) return;
        var src = e.OriginalSource as DependencyObject;
        if (src is null) return;
        if (FindVisualAncestor<DataGridRow>(src) is not null) return;
        if (FindVisualAncestor<DataGridColumnHeader>(src) is not null) return;
        if (FindVisualAncestor<System.Windows.Controls.Primitives.ScrollBar>(src) is not null) return;
        if (FindVisualAncestor<Thumb>(src) is not null) return;
        ReleaseJobPin();
    }

    private void JobsGrid_PreviewMouseRightButtonDown(object sender, MouseButtonEventArgs e)
    {
        var src = e.OriginalSource as DependencyObject;
        var cell = FindVisualAncestor<DataGridCell>(src);
        var row = FindVisualAncestor<DataGridRow>(src);
        if (row?.Item is ManagedJob job)
        {
            _contextMenuJob = job;
            _contextMenuColumnIndex = cell?.Column is not null ? JobsGrid.Columns.IndexOf(cell.Column) : -1;
            _pinnedJobId = job.JobId;
            SelectJobProgrammatically(job);
            RefreshJobOutputUi();
            UpdateJobFollowModeUi();
        }
        else
        {
            _contextMenuJob = null;
            _contextMenuColumnIndex = -1;
        }
    }

    private void JobsGrid_ContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        if (_contextMenuJob is null)
            e.Handled = true;
    }

    private void JobsGrid_PreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.C && (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
        {
            e.Handled = true;
            CopyJobRowTsv(_selectedJob);
        }
    }

    private void CopyJobRowTsv(ManagedJob? job)
    {
        if (job is null)
        {
            ShowJobCopyFeedback("当前没有可复制的任务行。", isError: true);
            return;
        }
        var tsv = JobRowFormatter.FormatRowTsv(job, includeHeader: true);
        if (TrySetClipboardText(tsv))
            ShowJobCopyFeedback($"已复制整行 {JobRowFormatter.ColumnHeaders.Length} 列（含完整命令），{tsv.Length} 字符");
        else
            ShowJobCopyFeedback("剪贴板被占用，请重试", isError: true);
    }

    private void CopyJobCell(ManagedJob? job, int colIdx)
    {
        if (job is null || colIdx < 0 || colIdx >= JobRowFormatter.ColumnKeys.Length)
        {
            ShowJobCopyFeedback("未定位到单元格。", isError: true);
            return;
        }
        var key = JobRowFormatter.ColumnKeys[colIdx];
        var header = JobRowFormatter.ColumnHeaders[colIdx];
        var val = JobRowFormatter.FormatCell(job, key);
        if (TrySetClipboardText(val))
            ShowJobCopyFeedback($"已复制单元格（{header}），{val.Length} 字符");
        else
            ShowJobCopyFeedback("剪贴板被占用，请重试", isError: true);
    }

    private void BtnCopyJobRow_Click(object sender, RoutedEventArgs e) => CopyJobRowTsv(_selectedJob);
    private void MenuCopyCell_Click(object sender, RoutedEventArgs e) => CopyJobCell(_contextMenuJob ?? _selectedJob, _contextMenuColumnIndex);
    private void MenuCopyRow_Click(object sender, RoutedEventArgs e) => CopyJobRowTsv(_contextMenuJob ?? _selectedJob);

    private void MenuCopyJobId_Click(object sender, RoutedEventArgs e)
    {
        var job = _contextMenuJob ?? _selectedJob;
        if (job is null) return;
        var val = JobRowFormatter.FormatCell(job, "job_id");
        if (TrySetClipboardText(val))
            ShowJobCopyFeedback($"已复制任务 ID（{val}）");
        else
            ShowJobCopyFeedback("剪贴板被占用，请重试", isError: true);
    }

    private void MenuCopyCommand_Click(object sender, RoutedEventArgs e)
    {
        var job = _contextMenuJob ?? _selectedJob;
        if (job is null) return;
        var val = JobRowFormatter.FormatCell(job, "command");
        if (TrySetClipboardText(val))
            ShowJobCopyFeedback($"已复制完整命令，{val.Length} 字符");
        else
            ShowJobCopyFeedback("剪贴板被占用，请重试", isError: true);
    }

    private void JobsGrid_PreviewMouseWheel(object sender, MouseWheelEventArgs e)
    {
        if ((Keyboard.Modifiers & ModifierKeys.Shift) == 0) return;
        var sv = FindVisualChild<ScrollViewer>(JobsGrid);
        if (sv is null) return;
        sv.ScrollToHorizontalOffset(sv.HorizontalOffset - e.Delta / 120.0 * 120);
        e.Handled = true;
    }

    private static T? FindVisualChild<T>(DependencyObject root) where T : DependencyObject
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T match) return match;
            var found = FindVisualChild<T>(child);
            if (found is not null) return found;
        }
        return null;
    }

    private void BtnCancelJob_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedJob is null) return;
        if (MessageBox.Show($"确定取消任务 {_selectedJob.JobId}？", "确认", MessageBoxButton.YesNo) == MessageBoxResult.Yes)
            _app.Executor.Jobs.CancelJob(_selectedJob.JobId);
    }

    private void BtnCancelAll_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show("确定取消全部运行中任务？", "确认", MessageBoxButton.YesNo) == MessageBoxResult.Yes)
            _app.Executor.Jobs.CancelAll();
    }

    private void BtnCopyJobOutput_Click(object sender, RoutedEventArgs e)
    {
        var text = $"=== STDOUT ===\n{TxtJobStdout.Text}\n=== STDERR ===\n{TxtJobStderr.Text}";
        if (TrySetClipboardText(text))
            ShowJobCopyFeedback($"已复制任务输出，{text.Length} 字符");
        else
            ShowJobCopyFeedback("剪贴板被占用，请重试", isError: true);
    }

    private void BtnExportJob_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedJob is null) return;
        var dlg = new SaveFileDialog { FileName = $"{_selectedJob.JobId}.log", Filter = "Log files (*.log)|*.log" };
        if (dlg.ShowDialog() == true)
            File.WriteAllText(dlg.FileName, SecurityRedactor.Redact($"=== STDOUT ===\n{TxtJobStdout.Text}\n=== STDERR ===\n{TxtJobStderr.Text}"));
    }

    private void BtnClearJobView_Click(object sender, RoutedEventArgs e) { TxtJobStdout.Clear(); TxtJobStderr.Clear(); }

    private async void BtnPair_Click(object sender, RoutedEventArgs e)
    {
        var code = TxtPairingCode.Text.Trim();
        if (string.IsNullOrEmpty(code)) { PairFeedback.Text = "请输入配对码。"; return; }
        var (ok, msg) = await _app.Bridge.PairAsync(code);
        PairFeedback.Text = msg;
        if (ok) { TxtPairingCode.Clear(); _app.ToggleReconnect(); }
    }

    private void BtnUnpair_Click(object sender, RoutedEventArgs e)
    {
        _app.CredStore.Clear();
        _app.ToggleReconnect();
        PairFeedback.Text = "已清除本地凭证。";
    }

    private void TxtAuditSearch_TextChanged(object sender, TextChangedEventArgs e) => RefreshAuditUi();
    private void BtnRefreshAudit_Click(object sender, RoutedEventArgs e) => RefreshAuditUi();

    private void BtnExportAudit_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new SaveFileDialog { FileName = "mcp-agent-audit-redacted.txt", Filter = "Text (*.txt)|*.txt" };
        if (dlg.ShowDialog() == true)
        {
            var lines = _app.Audit.GetRecent().Select(r => $"{r.Timestamp:O} [{r.Level}] {r.Category} {r.ToolName} {r.Status} {r.DurationMs}ms {r.Summary}");
            File.WriteAllLines(dlg.FileName, lines);
        }
    }

    private void BtnOpenLogDir_Click(object sender, RoutedEventArgs e)
        => Process.Start(new ProcessStartInfo { FileName = _app.Audit.LogDir, UseShellExecute = true });

    private void UpdatePermModeWarning()
    {
        if (SetPermModeWarning is null) return;
        SetPermModeWarning.Visibility = SetPermMode.SelectedIndex == 3 ? Visibility.Visible : Visibility.Collapsed;
    }

    private static int PermModeIndex(PermissionMode mode) => mode switch
    {
        PermissionMode.ReadOnly => 0,
        PermissionMode.WorkspaceAuto => 1,
        PermissionMode.ConfirmEvery => 2,
        PermissionMode.FullAccess => 3,
        _ => 1
    };

    private void SetPermMode_SelectionChanged(object sender, SelectionChangedEventArgs e) => UpdatePermModeWarning();

    private void BtnSaveSettings_Click(object sender, RoutedEventArgs e)
    {
        var newMode = SetPermMode.SelectedIndex switch
        {
            0 => PermissionMode.ReadOnly,
            1 => PermissionMode.WorkspaceAuto,
            3 => PermissionMode.FullAccess,
            _ => PermissionMode.ConfirmEvery
        };
        // FullAccess 二次确认必须在修改任何状态（包括 UpdateWorkspaceRoot）之前完成；取消则零副作用。
        if (_app.Config.Mode != PermissionMode.FullAccess && newMode == PermissionMode.FullAccess)
        {
            var confirm = MessageBox.Show(
                "即将启用 FullAccess（全权限）模式：Agent 将可以读写本机任意路径（绝对路径、UNC、.. 与指向工作区外的符号链接），不再受工作区边界限制。\n\n高危命令仍会弹窗确认。确定要启用 FullAccess 吗？",
                "确认启用 FullAccess",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (confirm != MessageBoxResult.Yes)
            {
                // 仅回滚权限下拉选择，其他尚未保存的编辑保持不变。
                SetPermMode.SelectedIndex = PermModeIndex(_app.Config.Mode);
                UpdatePermModeWarning();
                SettingsFeedback.Text = "已取消：未启用 FullAccess，设置未变更。";
                if (TryFindResource("BrushWarning") is System.Windows.Media.Brush warnBrush) SettingsFeedback.Foreground = warnBrush;
                return;
            }
        }
        _app.Executor.UpdateWorkspaceRoot(SetWorkspace.Text.Trim());
        _app.Config.Mode = newMode;
        _app.Config.DefaultShell = SetShell.SelectedIndex switch
        {
            1 => "powershell",
            2 => "pwsh",
            3 => "bash",
            4 => "cmd",
            _ => "auto"
        };
        var fbUrl = SetFileboxUrl.Text.Trim();
        if (!string.IsNullOrWhiteSpace(fbUrl))
            _app.Config.FileboxBaseUrl = fbUrl.TrimEnd('/');
        _app.Config.FileboxUseProxy = SetFileboxUseProxy.IsChecked == true;
        _app.Config.DarkMode = SetDarkMode.IsChecked == true;
        ThemeManager.Apply(_app.Config.DarkMode);
        _app.Config.AutoStart = SetAutoStart.IsChecked == true;
        _app.Config.Save();
        if (TryFindResource(_app.Config.Mode == PermissionMode.FullAccess ? "BrushWarning" : "BrushSuccess") is System.Windows.Media.Brush feedbackBrush)
            SettingsFeedback.Foreground = feedbackBrush;
        SettingsFeedback.Text = _app.Config.Mode == PermissionMode.FullAccess ? "设置已保存（FullAccess 已启用）。" : "设置已保存。";
        UpdatePermModeWarning();
        RefreshMetricsUi();
        var level = _app.Config.Mode == PermissionMode.FullAccess ? "WARN" : "INFO";
        _app.Audit.Log(level, "system", $"保存设置: mode={_app.Config.Mode}, workspace={_app.Config.WorkspaceRoot}, filebox={_app.Config.FileboxBaseUrl}");
    }

    private void SetDarkMode_Changed(object sender, RoutedEventArgs e)
    {
        if (_loadingTheme) return;
        bool dark = SetDarkMode.IsChecked == true;
        _app.Config.DarkMode = dark;
        ThemeManager.Apply(dark);
    }
}
