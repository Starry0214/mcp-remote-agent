using System.Drawing;
using System.Windows;
using System.Windows.Forms;
using McpAgent.Core.Audit;
using McpAgent.Core.Config;
using McpAgent.Core.Metrics;
using McpAgent.Core.Protocol;
using McpAgent.Core.Security;
using McpAgent.Core.Tools;
using McpAgent.Core.Transfer;

namespace McpAgent.App;

public partial class App : System.Windows.Application
{
    private NotifyIcon? _trayIcon;
    private MainWindow? _mainWindow;
    private Mutex? _singleInstance;

    public AgentConfig Config { get; private set; } = null!;
    public AuditLogger Audit { get; private set; } = null!;
    public CredentialStore CredStore { get; private set; } = null!;
    public MetricsCollector Metrics { get; private set; } = null!;
    public ToolExecutor Executor { get; private set; } = null!;
    public FileTransferService Transfers => Executor.Transfers;
    public BridgeClient Bridge { get; private set; } = null!;

    protected override void OnStartup(StartupEventArgs e)
    {
        _singleInstance = new Mutex(true, "Local\\Starry0214.McpAgent.SingleInstance", out bool createdNew);
        if (!createdNew)
        {
            System.Windows.MessageBox.Show("McpAgent 已经在运行，请查看系统托盘图标。", "McpAgent", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }

        base.OnStartup(e);
        Config = AgentConfig.LoadOrCreate();
        ThemeManager.Apply(Config.DarkMode);
        Audit = new AuditLogger(AgentConfig.DefaultLogDir, Config.LogMaxBytes, Config.LogBackupCount);
        CredStore = new CredentialStore(AgentConfig.DefaultDataDir);
        Metrics = new MetricsCollector();
        Executor = new ToolExecutor(Config, Audit)
        {
            ConfirmCallback = (toolName, detail, reason) =>
            {
                bool approved = false;
                Dispatcher.Invoke(() =>
                {
                    var match = toolName == "run_command" ? SecurityRedactor.AnalyzeHighRiskCommand(detail) : null;
                    var dlg = new ConfirmDialog(toolName, detail, reason, match);
                    approved = dlg.ShowDialog() == true;
                });
                return approved;
            }
        };
        Executor.Transfers.TransferFinished += rec =>
        {
            var level = rec.Status == "failed" ? "ERROR" : rec.Status == "canceled" ? "WARN" : "INFO";
            var tool = rec.Direction == "upload" ? "filebox_upload" : "filebox_download";
            var summary = rec.Status == "completed"
                ? $"{rec.DirectionDisplay}完成 {rec.FileName} ({rec.SizeDisplay}) code={rec.Code ?? "-"}"
                : $"{rec.DirectionDisplay}{rec.StatusDisplay} {rec.FileName}: {rec.Error}";
            Audit.Log(level, "transfer", summary, tool, rec.Id, rec.Status);
        };
        Bridge = new BridgeClient(Config, CredStore, Executor, Metrics);

        InitializeTray();
        _mainWindow = new MainWindow(this);
        _mainWindow.Show();

        Audit.Log(Config.Mode == PermissionMode.FullAccess ? "WARN" : "INFO", "system", $"McpAgent 桌面端启动 (mode={Config.Mode})", status: "started");
        Bridge.Start();
    }

    private void InitializeTray()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("打开主窗口", null, (_, _) => ShowMainWindow());
        menu.Items.Add("暂停 / 恢复接收任务", null, (_, _) => TogglePause());
        menu.Items.Add("断开 / 重连", null, (_, _) => ToggleReconnect());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("退出程序", null, (_, _) => ExitApp());

        _trayIcon = new NotifyIcon
        {
            Icon = LoadAppIcon(),
            Text = "McpAgent - 初始化中",
            Visible = true,
            ContextMenuStrip = menu
        };
        _trayIcon.DoubleClick += (_, _) => ShowMainWindow();
    }

    private static System.Drawing.Icon LoadAppIcon()
    {
        try
        {
            var resource = System.Windows.Application.GetResourceStream(new Uri("pack://application:,,,/Assets/McpAgent.ico"));
            if (resource?.Stream is not null)
            {
                using var stream = resource.Stream;
                return new System.Drawing.Icon(stream, new System.Drawing.Size(16, 16));
            }
        }
        catch { }
        try
        {
            var exe = Environment.ProcessPath;
            if (!string.IsNullOrEmpty(exe))
            {
                var icon = System.Drawing.Icon.ExtractAssociatedIcon(exe);
                if (icon is not null) return icon;
            }
        }
        catch { }
        return SystemIcons.Application;
    }

    public void UpdateTrayTooltip(string state, int activeJobs, double rxBps, double txBps)
    {
        if (_trayIcon is null) return;
        var text = $"McpAgent [{state}] 任务:{activeJobs} ↓{MetricsCollector.FormatRate(rxBps)} ↑{MetricsCollector.FormatRate(txBps)}";
        _trayIcon.Text = text.Length > 63 ? text[..63] : text;
    }

    public void ShowMainWindow()
    {
        if (_mainWindow is null) return;
        _mainWindow.Show();
        if (_mainWindow.WindowState == WindowState.Minimized)
            _mainWindow.WindowState = WindowState.Normal;
        _mainWindow.Activate();
    }

    public void TogglePause()
    {
        Executor.Paused = !Executor.Paused;
        Metrics.ConnectionState = Executor.Paused ? "已暂停" : "已连接";
        Audit.Log("INFO", "system", Executor.Paused ? "用户已暂停接收任务" : "用户已恢复接收任务");
    }

    public void ToggleReconnect()
    {
        Bridge.Stop();
        Bridge.Start();
        Audit.Log("INFO", "system", "用户手动触发重连");
    }

    public void ExitApp()
    {
        Bridge.Stop();
        Executor.Transfers.CancelAll();
        Executor.Jobs.CancelAll();
        _mainWindow?.AllowCloseForExit();
        if (_trayIcon is not null)
        {
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
        }
        _singleInstance?.Dispose();
        Shutdown();
    }
}
