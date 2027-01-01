using System.Text.Json;

namespace McpAgent.Core.Config;

public enum PermissionMode
{
    ReadOnly,
    WorkspaceAuto,
    ConfirmEvery,
    FullAccess = 3
}

public sealed class AgentConfig
{
    public string PublicEndpoint { get; set; } = "https://your-gateway.example.com";
    public string PathPrefix { get; set; } = "/agent-mcp";
    public string WorkspaceRoot { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "McpWorkspace");
    public string DeviceName { get; set; } = Environment.MachineName;
    public PermissionMode Mode { get; set; } = PermissionMode.WorkspaceAuto;
    public string DefaultShell { get; set; } = "auto";
    public int DefaultTimeoutSeconds { get; set; } = 30;
    public int MaxTimeoutSeconds { get; set; } = 600;
    public int MaxOutputBytes { get; set; } = 1024 * 1024;
    public int MaxReadBytes { get; set; } = 1024 * 1024;
    public int HeartbeatIntervalSeconds { get; set; } = 20;
    public bool BridgeUseProxy { get; set; } = true;
    public bool AutoStart { get; set; } = false;
    public string LogLevel { get; set; } = "INFO";
    public int LogMaxBytes { get; set; } = 10 * 1024 * 1024;
    public int LogBackupCount { get; set; } = 5;

    public string FileboxBaseUrl { get; set; } = "https://your-filebox.example.com";
    public bool FileboxUseProxy { get; set; } = false;
    public string FileboxDefaultExpireStyle { get; set; } = "day";
    public int FileboxDefaultExpireValue { get; set; } = 7;
    public string FallbackOutputEncoding { get; set; } = "auto";
    public bool AutoJavaUtf8 { get; set; } = true;
    public bool DarkMode { get; set; } = false;
    public bool AutoAdbDiagnostics { get; set; } = true;

    public string BridgeWsUrl
    {
        get
        {
            var baseUrl = PublicEndpoint.TrimEnd('/');
            if (baseUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                baseUrl = "wss://" + baseUrl["https://".Length..];
            else if (baseUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                baseUrl = "ws://" + baseUrl["http://".Length..];
            return $"{baseUrl}/{PathPrefix.Trim('/')}/bridge/ws";
        }
    }

    public string PairUrl => $"{PublicEndpoint.TrimEnd('/')}/{PathPrefix.Trim('/')}/pair";

    public static string DefaultDataDir
    {
        get
        {
            var custom = Environment.GetEnvironmentVariable("MCP_AGENT_DATA_DIR");
            return string.IsNullOrWhiteSpace(custom)
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "McpAgent")
                : Path.GetFullPath(custom);
        }
    }

    public static string DefaultConfigPath => Path.Combine(DefaultDataDir, "config.json");
    public static string DefaultBackupDir => Path.Combine(DefaultDataDir, "backups");
    public static string DefaultLogDir => Path.Combine(DefaultDataDir, "logs");
    public static string DefaultTransfersPath => Path.Combine(DefaultDataDir, "transfers.json");

    public static AgentConfig LoadOrCreate(string? path = null)
    {
        var target = path ?? DefaultConfigPath;
        if (File.Exists(target))
        {
            var json = File.ReadAllText(target);
            var cfg = JsonSerializer.Deserialize<AgentConfig>(json);
            if (cfg is not null)
            {
                if (string.IsNullOrWhiteSpace(cfg.FileboxBaseUrl))
                    cfg.FileboxBaseUrl = "https://your-filebox.example.com";
                if (string.IsNullOrWhiteSpace(cfg.FileboxDefaultExpireStyle))
                    cfg.FileboxDefaultExpireStyle = "day";
                if (cfg.FileboxDefaultExpireValue <= 0)
                    cfg.FileboxDefaultExpireValue = 7;
                if (string.IsNullOrWhiteSpace(cfg.FallbackOutputEncoding))
                    cfg.FallbackOutputEncoding = "auto";
                if (!Enum.IsDefined(cfg.Mode))
                    cfg.Mode = PermissionMode.WorkspaceAuto;
                Directory.CreateDirectory(cfg.WorkspaceRoot);
                return cfg;
            }
        }
        var created = new AgentConfig();
        Directory.CreateDirectory(created.WorkspaceRoot);
        created.Save(target);
        return created;
    }

    public void Save(string? path = null)
    {
        var target = path ?? DefaultConfigPath;
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        var json = JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(target, json);
    }
}
