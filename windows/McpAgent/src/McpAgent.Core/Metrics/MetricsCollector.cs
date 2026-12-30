using System.Net.NetworkInformation;

namespace McpAgent.Core.Metrics;

public sealed class MetricsSnapshot
{
    public string ConnectionState { get; init; } = "已断开";
    public double AppTxBps { get; init; }
    public double AppRxBps { get; init; }
    public double PeakAppTxBps { get; init; }
    public double PeakAppRxBps { get; init; }
    public long AppTotalTxBytes { get; init; }
    public long AppTotalRxBytes { get; init; }
    public double NicTxBps { get; init; }
    public double NicRxBps { get; init; }
    public long RequestsTotal { get; init; }
    public long RequestsSucceeded { get; init; }
    public long RequestsFailed { get; init; }
    public double? LastRttMs { get; init; }
    public DateTimeOffset? LastHeartbeat { get; init; }
    public int ReconnectCount { get; init; }
    public double NextReconnectInSeconds { get; init; }
    public string LastError { get; init; } = "";
    public string TlsIssuer { get; init; } = "-";
    public string TlsExpiresAt { get; init; } = "-";
    public string TlsStatus { get; init; } = "-";
    public string GatewayVersion { get; init; } = "-";
    public double[] AppTxHistory60s { get; init; } = Array.Empty<double>();
    public double[] AppRxHistory60s { get; init; } = Array.Empty<double>();
    public double[] AppTxHistory5m { get; init; } = Array.Empty<double>();
    public double[] AppRxHistory5m { get; init; } = Array.Empty<double>();
}

public sealed class MetricsCollector
{
    private long _txBytes;
    private long _rxBytes;
    private long _lastTxBytes;
    private long _lastRxBytes;
    private long _lastNicTx;
    private long _lastNicRx;
    private DateTimeOffset _lastSample = DateTimeOffset.UtcNow;

    private readonly Queue<double> _tx60 = new();
    private readonly Queue<double> _rx60 = new();
    private readonly Queue<double> _tx300 = new();
    private readonly Queue<double> _rx300 = new();
    private double _peakTx;
    private double _peakRx;

    public long RequestsTotal;
    public long RequestsSucceeded;
    public long RequestsFailed;
    public int ReconnectCount;
    public double? LastRttMs;
    public DateTimeOffset? LastHeartbeat;
    public double NextReconnectInSeconds;
    public string ConnectionState = "已断开";
    public string LastError = "";
    public string TlsIssuer = "-";
    public string TlsExpiresAt = "-";
    public string TlsStatus = "-";
    public string GatewayVersion = "-";

    public void AddAppTx(long bytes) => Interlocked.Add(ref _txBytes, bytes);
    public void AddAppRx(long bytes) => Interlocked.Add(ref _rxBytes, bytes);

    public MetricsSnapshot Sample()
    {
        var now = DateTimeOffset.UtcNow;
        var dt = Math.Max(0.2, (now - _lastSample).TotalSeconds);
        _lastSample = now;

        long curTx = Interlocked.Read(ref _txBytes);
        long curRx = Interlocked.Read(ref _rxBytes);
        double appTxBps = (curTx - _lastTxBytes) / dt;
        double appRxBps = (curRx - _lastRxBytes) / dt;
        _lastTxBytes = curTx;
        _lastRxBytes = curRx;

        if (appTxBps > _peakTx) _peakTx = appTxBps;
        if (appRxBps > _peakRx) _peakRx = appRxBps;

        double nicTxBps = 0, nicRxBps = 0;
        try
        {
            long totalSent = 0, totalRecv = 0;
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                    continue;
                var stats = nic.GetIPv4Statistics();
                totalSent += stats.BytesSent;
                totalRecv += stats.BytesReceived;
            }
            if (_lastNicTx > 0)
            {
                nicTxBps = Math.Max(0, (totalSent - _lastNicTx) / dt);
                nicRxBps = Math.Max(0, (totalRecv - _lastNicRx) / dt);
            }
            _lastNicTx = totalSent;
            _lastNicRx = totalRecv;
        }
        catch { /* NIC stats optional */ }

        Push(_tx60, appTxBps, 60);
        Push(_rx60, appRxBps, 60);
        Push(_tx300, appTxBps, 300);
        Push(_rx300, appRxBps, 300);

        return new MetricsSnapshot
        {
            ConnectionState = ConnectionState,
            AppTxBps = appTxBps,
            AppRxBps = appRxBps,
            PeakAppTxBps = _peakTx,
            PeakAppRxBps = _peakRx,
            AppTotalTxBytes = curTx,
            AppTotalRxBytes = curRx,
            NicTxBps = nicTxBps,
            NicRxBps = nicRxBps,
            RequestsTotal = Interlocked.Read(ref RequestsTotal),
            RequestsSucceeded = Interlocked.Read(ref RequestsSucceeded),
            RequestsFailed = Interlocked.Read(ref RequestsFailed),
            LastRttMs = LastRttMs,
            LastHeartbeat = LastHeartbeat,
            ReconnectCount = ReconnectCount,
            NextReconnectInSeconds = NextReconnectInSeconds,
            LastError = LastError,
            TlsIssuer = TlsIssuer,
            TlsExpiresAt = TlsExpiresAt,
            TlsStatus = TlsStatus,
            GatewayVersion = GatewayVersion,
            AppTxHistory60s = _tx60.ToArray(),
            AppRxHistory60s = _rx60.ToArray(),
            AppTxHistory5m = _tx300.ToArray(),
            AppRxHistory5m = _rx300.ToArray()
        };
    }

    private static void Push(Queue<double> q, double val, int cap)
    {
        q.Enqueue(val);
        while (q.Count > cap) q.Dequeue();
    }

    public static string FormatRate(double bps)
    {
        if (double.IsNaN(bps) || double.IsInfinity(bps) || bps <= 0) return "0 B/s";
        string[] units = { "B/s", "KB/s", "MB/s", "GB/s", "TB/s" };
        double value = bps;
        int unit = 0;
        while (value >= 1024 && unit < units.Length - 1)
        {
            value /= 1024.0;
            unit++;
        }
        return unit == 0 ? $"{value:0.0} {units[unit]}"
            : unit == 1 ? $"{value:0.0} {units[unit]}"
            : $"{value:0.00} {units[unit]}";
    }

    public static string FormatBytes(long bytes)
    {
        double value = bytes;
        string sign = value < 0 ? "-" : "";
        value = Math.Abs(value);
        if (value == 0) return "0 B";
        string[] units = { "B", "KB", "MB", "GB", "TB" };
        int unit = 0;
        while (value >= 1024 && unit < units.Length - 1)
        {
            value /= 1024.0;
            unit++;
        }
        string text = unit == 0 ? $"{value:0} {units[unit]}"
            : unit == 1 ? $"{value:0.0} {units[unit]}"
            : $"{value:0.00} {units[unit]}";
        return sign + text;
    }
}
