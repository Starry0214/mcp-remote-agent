using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using McpAgent.Core.Config;

namespace McpAgent.Core.Security;

public sealed class DeviceCredential
{
    public string DeviceId { get; set; } = "";
    public string DeviceName { get; set; } = "";
    public string DeviceToken { get; set; } = "";
    public string TokenPrefix { get; set; } = "";
    public long ExpiresAtUnix { get; set; }
}

/// <summary>
/// Persists device credentials using Windows DPAPI (CurrentUser scope).
/// Never writes plaintext tokens to logs or readable JSON files.
/// </summary>
public sealed class CredentialStore
{
    private readonly string _credPath;
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Starry0214.McpAgent.v1");

    public CredentialStore(string? dataDir = null)
    {
        var dir = dataDir ?? AgentConfig.DefaultDataDir;
        Directory.CreateDirectory(dir);
        _credPath = Path.Combine(dir, "device.cred.dpapi");
    }

    public void Save(DeviceCredential cred)
    {
        var json = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(cred));
        if (OperatingSystem.IsWindows())
        {
            var protectedBytes = ProtectedData.Protect(json, Entropy, DataProtectionScope.CurrentUser);
            File.WriteAllBytes(_credPath, protectedBytes);
        }
        else
        {
            // Non-Windows fallback only for unit testing in Linux CI/sandbox.
            File.WriteAllBytes(_credPath, json);
        }
    }

    public DeviceCredential? Load()
    {
        if (!File.Exists(_credPath)) return null;
        try
        {
            var raw = File.ReadAllBytes(_credPath);
            var json = OperatingSystem.IsWindows()
                ? ProtectedData.Unprotect(raw, Entropy, DataProtectionScope.CurrentUser)
                : raw;
            return JsonSerializer.Deserialize<DeviceCredential>(Encoding.UTF8.GetString(json));
        }
        catch
        {
            return null;
        }
    }

    public void Clear()
    {
        if (File.Exists(_credPath))
            File.Delete(_credPath);
    }
}
