using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using McpAgent.Core.Security;

namespace McpAgent.Core.Skills;

public sealed record SkillSummary(
    string name,
    string description,
    IReadOnlyList<string> tags,
    bool has_scripts,
    string? resource_lock,
    string? side_effect,
    string updated_at);

public sealed record SecretWarning(string file, int line_number, string rule_id);

public sealed class SkillSecurityException : Exception
{
    public string Code { get; }
    public IReadOnlyList<SecretWarning>? Warnings { get; }
    public SkillSecurityException(string code, string message, IReadOnlyList<SecretWarning>? warnings = null) : base(message)
    {
        Code = code;
        Warnings = warnings;
    }
}

public sealed class SkillStore
{
    public const long MaxTotalExtractedBytes = 10 * 1024 * 1024; // 10 MiB
    public const long MaxSingleFileBytes = 2 * 1024 * 1024;      // 2 MiB
    public const int MaxFiles = 200;
    public const double MaxCompressionRatio = 100.0;
    public const int MaxReadBytes = 256 * 1024;

    private static readonly Regex SkillNamePattern = new(@"^[a-z0-9][a-z0-9-]{0,62}\z", RegexOptions.Compiled);
    private static readonly HashSet<string> ReservedDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    private static readonly (string RuleId, Regex Pattern)[] SecretRules =
    [
        ("private_key", new Regex(@"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", RegexOptions.Compiled)),
        ("github_token", new Regex(@"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b", RegexOptions.Compiled)),
        ("openai_or_api_key", new Regex(@"\bsk-[A-Za-z0-9_-]{24,}\b", RegexOptions.Compiled)),
        ("aws_access_key", new Regex(@"\bAKIA[0-9A-Z]{16}\b", RegexOptions.Compiled)),
        ("bearer_jwt", new Regex(@"Bearer\s+eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", RegexOptions.Compiled)),
        ("cookie_header", new Regex(@"(?im)^\s*cookie\s*:\s*\S{16,}", RegexOptions.Compiled)),
    ];

    private static readonly Regex[] SensitiveFileNamePatterns =
    [
        new(@"^\.env($|\.)", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"\.(pem|key|pfx|p12|jks|keystore)$", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"^credentials\.json$", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new(@"^\.npmrc$|^\.pypirc$|^\.netrc$", RegexOptions.IgnoreCase | RegexOptions.Compiled),
    ];

    private readonly object _writeLock = new();
    private string _workspaceRoot;

    public SkillStore(string workspaceRoot)
    {
        _workspaceRoot = Path.GetFullPath(workspaceRoot);
        CleanupLeftoverStaging();
    }

    public string WorkspaceRoot => _workspaceRoot;
    public string SkillsRoot => Path.Combine(_workspaceRoot, ".mcp-skills");

    public void UpdateWorkspaceRoot(string newRoot)
    {
        lock (_writeLock)
        {
            _workspaceRoot = Path.GetFullPath(newRoot);
            CleanupLeftoverStaging();
        }
    }

    public static bool IsSensitiveFileName(string filePath)
    {
        var name = Path.GetFileName(filePath);
        if (string.IsNullOrEmpty(name)) return false;
        return SensitiveFileNamePatterns.Any(rx => rx.IsMatch(name));
    }

    public static bool IsValidSkillName(string? name)
    {
        if (string.IsNullOrEmpty(name)) return false;
        if (!SkillNamePattern.IsMatch(name)) return false;
        if (ReservedDeviceNames.Contains(name)) return false;
        return true;
    }

    private void CleanupLeftoverStaging()
    {
        try
        {
            var staging = Path.Combine(SkillsRoot, ".staging");
            if (Directory.Exists(staging)) Directory.Delete(staging, recursive: true);
        }
        catch { /* best-effort cleanup */ }
    }

    public IReadOnlyList<SkillSummary> ListSkills()
    {
        if (!Directory.Exists(SkillsRoot)) return Array.Empty<SkillSummary>();
        var result = new List<SkillSummary>();
        foreach (var dir in Directory.EnumerateDirectories(SkillsRoot))
        {
            var dirName = Path.GetFileName(dir);
            if (string.IsNullOrEmpty(dirName) || dirName.StartsWith('.')) continue;
            if (!IsValidSkillName(dirName)) continue;
            if (HasReparsePoint(dir)) continue;

            var skillMd = Path.Combine(dir, "SKILL.md");
            if (!File.Exists(skillMd) || HasReparsePoint(skillMd)) continue;
            var meta = ParseFrontmatter(File.ReadAllText(skillMd, Encoding.UTF8));
            var hasScripts = ListRelativeFiles(dir, "scripts").Count > 0;
            var updatedAt = File.GetLastWriteTimeUtc(skillMd).ToString("O");
            result.Add(new SkillSummary(
                name: dirName,
                description: meta.TryGetValue("description", out var d) ? d : "",
                tags: meta.TryGetValue("tags", out var t)
                    ? t.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList()
                    : new List<string>(),
                has_scripts: hasScripts,
                resource_lock: meta.TryGetValue("resource_lock", out var rl) && !string.IsNullOrWhiteSpace(rl) ? rl : null,
                side_effect: meta.TryGetValue("side_effect", out var se) && !string.IsNullOrWhiteSpace(se) ? se : null,
                updated_at: updatedAt));
        }
        return result.OrderBy(s => s.name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public object ReadSkill(string name, string? file = null)
    {
        if (!IsValidSkillName(name))
            throw new SkillSecurityException("INVALID_SKILL_NAME", $"非法 skill_name: {name}");

        var skillsRootFull = Path.GetFullPath(SkillsRoot);
        var skillDir = Path.GetFullPath(Path.Combine(skillsRootFull, name));
        EnsureStrictlyUnder(skillsRootFull, skillDir, "SKILL_PATH_ESCAPE");
        if (!Directory.Exists(skillDir))
            throw new SkillSecurityException("SKILL_NOT_FOUND", $"Skill 不存在: {name}");
        EnsureNoReparsePointInChain(skillsRootFull, skillDir);

        var relFile = string.IsNullOrWhiteSpace(file) ? "SKILL.md" : NormalizeRelativePath(file);
        var target = Path.GetFullPath(Path.Combine(skillDir, relFile.Replace('/', Path.DirectorySeparatorChar)));
        EnsureStrictlyUnder(skillDir, target, "SKILL_PATH_ESCAPE");
        EnsureNoReparsePointInChain(skillDir, target);

        if (IsSensitiveFileName(target))
            throw new SkillSecurityException("SENSITIVE_FILE_BLOCKED", $"禁止读取敏感文件: {relFile}");
        if (!File.Exists(target))
            throw new SkillSecurityException("SKILL_FILE_NOT_FOUND", $"Skill 文件不存在: {relFile}");

        var content = ReadLimitedUtf8(target, MaxReadBytes, out var truncated);
        var scripts = ListRelativeFiles(skillDir, "scripts");
        var references = ListRelativeFiles(skillDir, "references");

        return new
        {
            name,
            file = relFile,
            skill_root = $".mcp-skills/{name}",
            content,
            truncated,
            scripts,
            references,
        };
    }

    public object ImportSkill(string sourcePathFull, string? skillNameOverride = null, bool overwrite = false, bool allowSecretWarnings = false)
    {
        if (string.IsNullOrWhiteSpace(sourcePathFull))
            throw new SkillSecurityException("INVALID_SOURCE", "source_path 不能为空");

        var isDir = Directory.Exists(sourcePathFull);
        var isZip = File.Exists(sourcePathFull) && sourcePathFull.EndsWith(".zip", StringComparison.OrdinalIgnoreCase);
        if (!isDir && !isZip)
            throw new SkillSecurityException("SOURCE_NOT_FOUND", $"源路径不存在或不支持（仅支持目录或 .zip）: {sourcePathFull}");

        var inferredName = !string.IsNullOrWhiteSpace(skillNameOverride)
            ? skillNameOverride!.Trim().ToLowerInvariant()
            : (isDir ? Path.GetFileName(sourcePathFull.TrimEnd('\\', '/')) : Path.GetFileNameWithoutExtension(sourcePathFull)).ToLowerInvariant();

        if (!IsValidSkillName(inferredName))
            throw new SkillSecurityException("INVALID_SKILL_NAME", $"skill_name 必须匹配 ^[a-z0-9][a-z0-9-]{{0,62}}$ 且非保留名，当前值: {inferredName}");

        lock (_writeLock)
        {
            Directory.CreateDirectory(SkillsRoot);
            var existingMatch = Directory.EnumerateDirectories(SkillsRoot)
                .Select(Path.GetFileName)
                .FirstOrDefault(d => d != null && !d.StartsWith('.') && string.Equals(d, inferredName, StringComparison.OrdinalIgnoreCase));

            if (existingMatch != null && !overwrite)
                throw new SkillSecurityException("SKILL_ALREADY_EXISTS", $"Skill 已存在（大小写不敏感匹配: {existingMatch}），如需覆盖请显式传 overwrite=true");

            var stageId = Guid.NewGuid().ToString("N");
            var stagingRoot = Path.Combine(SkillsRoot, ".staging");
            var stagingDir = Path.Combine(stagingRoot, stageId);
            var unwrappedDir = Path.Combine(stagingRoot, stageId + "_u");
            var backupRoot = Path.Combine(SkillsRoot, ".backup");
            var backupDir = Path.Combine(backupRoot, stageId);
            Directory.CreateDirectory(stagingDir);

            try
            {
                int filesCount = isZip
                    ? ExtractZipSafely(sourcePathFull, stagingDir)
                    : CopyDirectorySafely(sourcePathFull, stagingDir);

                if (!File.Exists(Path.Combine(stagingDir, "SKILL.md")))
                {
                    // Allow single top-level wrapper folder inside zip/dir containing SKILL.md
                    var topDirs = Directory.GetDirectories(stagingDir);
                    var topFiles = Directory.GetFiles(stagingDir);
                    if (topFiles.Length == 0 && topDirs.Length == 1 && File.Exists(Path.Combine(topDirs[0], "SKILL.md")))
                    {
                        var inner = topDirs[0];
                        Directory.Move(inner, unwrappedDir);
                        Directory.Delete(stagingDir, recursive: true);
                        Directory.Move(unwrappedDir, stagingDir);
                    }
                    else
                    {
                        throw new SkillSecurityException("MISSING_SKILL_MD", "导入的 Skill 包缺少根目录 SKILL.md");
                    }
                }

                var warnings = ScanForSecretsAndSensitiveFiles(stagingDir);
                if (warnings.Count > 0 && !allowSecretWarnings)
                {
                    throw new SkillSecurityException(
                        "SECRET_SCAN_BLOCKED",
                        $"检测到 {warnings.Count} 处高置信度敏感内容或敏感文件，默认阻断导入（请脱敏或显式传 allow_secret_warnings=true）",
                        warnings);
                }

                var targetDir = Path.Combine(SkillsRoot, existingMatch ?? inferredName);
                var movedOld = false;
                try
                {
                    if (Directory.Exists(targetDir))
                    {
                        Directory.CreateDirectory(backupRoot);
                        Directory.Move(targetDir, backupDir);
                        movedOld = true;
                    }
                    Directory.Move(stagingDir, targetDir);
                    if (movedOld && Directory.Exists(backupDir))
                    {
                        try { Directory.Delete(backupDir, recursive: true); } catch { /* leave backup for safety */ }
                    }
                }
                catch
                {
                    if (movedOld && !Directory.Exists(targetDir) && Directory.Exists(backupDir))
                    {
                        Directory.Move(backupDir, targetDir);
                    }
                    throw;
                }

                return new
                {
                    ok = true,
                    name = existingMatch ?? inferredName,
                    installed_path = $".mcp-skills/{existingMatch ?? inferredName}",
                    files_count = filesCount,
                    warnings,
                };
            }
            finally
            {
                try { if (Directory.Exists(stagingDir)) Directory.Delete(stagingDir, recursive: true); } catch { }
                try { if (Directory.Exists(unwrappedDir)) Directory.Delete(unwrappedDir, recursive: true); } catch { }
            }
        }
    }

    private static int ExtractZipSafely(string zipPath, string destDir)
    {
        EnsureNoEncryptedZipEntries(zipPath);
        var destFull = Path.GetFullPath(destDir);
        var seenEntries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long totalBytes = 0;
        int fileCount = 0;

        using var archive = ZipFile.OpenRead(zipPath);
        foreach (var entry in archive.Entries)
        {
            if (entry.ExternalAttributes != 0)
            {
                var unixMode = (entry.ExternalAttributes >> 16) & 0xF000;
                if (unixMode == 0xA000) // S_IFLNK
                    throw new SkillSecurityException("ZIP_SYMLINK_FORBIDDEN", $"禁止 Zip 包含符号链接: {entry.FullName}");
            }

            var isDirEntry = entry.FullName.EndsWith('/') || entry.FullName.EndsWith('\\');
            var norm = NormalizeRelativePath(entry.FullName.TrimEnd('/', '\\'), allowEmpty: isDirEntry);
            if (isDirEntry && string.IsNullOrEmpty(norm)) continue;
            if (string.Equals(norm, ".git", StringComparison.OrdinalIgnoreCase) ||
                norm.StartsWith(".git/", StringComparison.OrdinalIgnoreCase))
                continue;

            if (!seenEntries.Add(norm))
                throw new SkillSecurityException("ZIP_DUPLICATE_ENTRY", $"Zip 含重复或大小写冲突条目: {entry.FullName}");

            var target = Path.GetFullPath(Path.Combine(destFull, norm.Replace('/', Path.DirectorySeparatorChar)));
            EnsureStrictlyUnder(destFull, target, "ZIP_SLIP_DETECTED");

            if (isDirEntry)
            {
                Directory.CreateDirectory(target);
                continue;
            }

            fileCount++;
            if (fileCount > MaxFiles)
                throw new SkillSecurityException("ZIP_TOO_MANY_FILES", $"文件数量超过上限 ({MaxFiles})");

            if (IsSensitiveFileName(target))
                throw new SkillSecurityException("SENSITIVE_FILE_BLOCKED", $"禁止导入敏感文件: {norm}");

            Directory.CreateDirectory(Path.GetDirectoryName(target)!);

            long entryBytes = 0;
            var buffer = new byte[16384];
            using var inStream = entry.Open();
            using var outStream = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            int read;
            while ((read = inStream.Read(buffer, 0, buffer.Length)) > 0)
            {
                entryBytes += read;
                totalBytes += read;
                if (entryBytes > MaxSingleFileBytes)
                    throw new SkillSecurityException("ZIP_FILE_TOO_LARGE", $"单文件超出上限 (2 MiB): {norm}");
                if (totalBytes > MaxTotalExtractedBytes)
                    throw new SkillSecurityException("ZIP_TOO_LARGE", "解压总大小超出上限 (10 MiB)");
                if (entry.CompressedLength > 0 && entryBytes > 65536 && entryBytes / (double)entry.CompressedLength > MaxCompressionRatio)
                    throw new SkillSecurityException("ZIP_BOMB_DETECTED", $"检测到异常高压缩比条目: {norm}");
                outStream.Write(buffer, 0, read);
            }

            if (entry.CompressedLength > 0 && entryBytes / (double)entry.CompressedLength > MaxCompressionRatio)
                throw new SkillSecurityException("ZIP_BOMB_DETECTED", $"检测到异常高压缩比条目: {norm}");
        }
        return fileCount;
    }

    private static void EnsureNoEncryptedZipEntries(string zipPath)
    {
        // Fail-closed scan of EOCD, central directory headers (PK\x01\x02), and local file headers (PK\x03\x04).
        // Rejects encrypted entries, split/multi-disk archives, Zip64/spoofed EOCD, or truncated headers.
        using var fs = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var br = new BinaryReader(fs);
        if (fs.Length < 22)
            throw new SkillSecurityException("ZIP_INVALID_OR_SPLIT", "无效的 Zip 文件（文件过小）");

        long searchStart = Math.Max(0, fs.Length - 65557);
        fs.Position = searchStart;
        var tail = br.ReadBytes((int)(fs.Length - searchStart));
        int eocdOffset = -1;
        for (int i = tail.Length - 22; i >= 0; i--)
        {
            if (tail[i] == 0x50 && tail[i + 1] == 0x4B && tail[i + 2] == 0x05 && tail[i + 3] == 0x06)
            {
                ushort commentLen = BitConverter.ToUInt16(tail, i + 20);
                if (i + 22 + commentLen == tail.Length)
                {
                    eocdOffset = i;
                    break;
                }
            }
        }
        if (eocdOffset < 0)
            throw new SkillSecurityException("ZIP_INVALID_OR_SPLIT", "无效的 Zip 文件（未找到合法 EOCD 记录）");

        ushort diskNumber = BitConverter.ToUInt16(tail, eocdOffset + 4);
        ushort cdDiskNumber = BitConverter.ToUInt16(tail, eocdOffset + 6);
        ushort entriesOnDisk = BitConverter.ToUInt16(tail, eocdOffset + 8);
        ushort totalEntries = BitConverter.ToUInt16(tail, eocdOffset + 10);
        uint cdSize = BitConverter.ToUInt32(tail, eocdOffset + 12);
        uint cdOffset = BitConverter.ToUInt32(tail, eocdOffset + 16);

        if (diskNumber != 0 || cdDiskNumber != 0 || entriesOnDisk != totalEntries)
            throw new SkillSecurityException("ZIP_INVALID_OR_SPLIT", "禁止导入分卷 Zip 压缩包");
        if (totalEntries == 0xFFFF || cdOffset == 0xFFFFFFFF || cdSize == 0xFFFFFFFF)
            throw new SkillSecurityException("ZIP_INVALID_OR_SPLIT", "不支持 Zip64 归档格式");
        if (cdOffset + (long)cdSize > fs.Length)
            throw new SkillSecurityException("ZIP_INVALID_OR_SPLIT", "Zip 中央目录越界或截断");

        fs.Position = cdOffset;
        for (int i = 0; i < totalEntries; i++)
        {
            if (fs.Position + 46 > fs.Length)
                throw new SkillSecurityException("ZIP_INVALID_OR_SPLIT", "Zip 中央目录记录不完整");
            uint sig = br.ReadUInt32();
            if (sig != 0x02014B50)
                throw new SkillSecurityException("ZIP_INVALID_OR_SPLIT", "Zip 中央目录签名无效");
            fs.Position += 4; // version made by (2) + version needed (2)
            ushort gpFlag = br.ReadUInt16();
            if ((gpFlag & 0x1) != 0)
                throw new SkillSecurityException("ZIP_ENCRYPTED_FORBIDDEN", "禁止导入加密 Zip 条目");
            fs.Position += 18; // method..compressed/uncompressed sizes
            ushort nameLen = br.ReadUInt16();
            ushort extraLen = br.ReadUInt16();
            ushort commentLen = br.ReadUInt16();
            ushort entryDisk = br.ReadUInt16();
            if (entryDisk != 0)
                throw new SkillSecurityException("ZIP_INVALID_OR_SPLIT", "禁止导入分卷 Zip 条目");
            fs.Position += 6; // internal/external attrs
            uint localHeaderOffset = br.ReadUInt32();
            long nextCdPos = fs.Position + nameLen + extraLen + commentLen;
            if (nextCdPos > fs.Length)
                throw new SkillSecurityException("ZIP_INVALID_OR_SPLIT", "Zip 条目元数据越界");

            // Also verify Local File Header encryption flag
            if (localHeaderOffset + 30 > fs.Length)
                throw new SkillSecurityException("ZIP_INVALID_OR_SPLIT", "Zip 本地文件头越界");
            fs.Position = localHeaderOffset;
            uint lfhSig = br.ReadUInt32();
            if (lfhSig != 0x04034B50)
                throw new SkillSecurityException("ZIP_INVALID_OR_SPLIT", "Zip 本地文件头签名无效");
            fs.Position += 2; // version needed
            ushort lfhFlag = br.ReadUInt16();
            if ((lfhFlag & 0x1) != 0)
                throw new SkillSecurityException("ZIP_ENCRYPTED_FORBIDDEN", "禁止导入加密 Zip 条目");

            fs.Position = nextCdPos;
        }
    }

    private static int CopyDirectorySafely(string srcDir, string destDir)
    {
        var srcFull = Path.GetFullPath(srcDir);
        var destFull = Path.GetFullPath(destDir);
        if (HasReparsePoint(srcFull))
            throw new SkillSecurityException("SYMLINK_FORBIDDEN", "源目录不能是符号链接或重解析点");

        long totalBytes = 0;
        int fileCount = 0;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void Walk(string currentSrc)
        {
            foreach (var sub in Directory.EnumerateDirectories(currentSrc))
            {
                if (HasReparsePoint(sub))
                    throw new SkillSecurityException("SYMLINK_FORBIDDEN", $"源目录包含禁止的符号链接/重解析点: {Path.GetFileName(sub)}");
                var rel = Path.GetRelativePath(srcFull, sub);
                var norm = NormalizeRelativePath(rel);
                if (norm.StartsWith(".git/") || string.Equals(norm, ".git", StringComparison.OrdinalIgnoreCase)) continue;
                Walk(sub);
            }

            foreach (var file in Directory.EnumerateFiles(currentSrc))
            {
                if (HasReparsePoint(file))
                    throw new SkillSecurityException("SYMLINK_FORBIDDEN", $"源文件为符号链接/重解析点: {Path.GetFileName(file)}");
                var rel = Path.GetRelativePath(srcFull, file);
                var norm = NormalizeRelativePath(rel);
                if (!seen.Add(norm))
                    throw new SkillSecurityException("DUPLICATE_ENTRY", $"存在大小写冲突文件: {norm}");
                fileCount++;
                if (fileCount > MaxFiles)
                    throw new SkillSecurityException("TOO_MANY_FILES", $"文件数量超过上限 ({MaxFiles})");
                if (IsSensitiveFileName(file))
                    throw new SkillSecurityException("SENSITIVE_FILE_BLOCKED", $"禁止导入敏感文件: {norm}");

                var fi = new FileInfo(file);
                if (fi.Length > MaxSingleFileBytes)
                    throw new SkillSecurityException("FILE_TOO_LARGE", $"单文件超出上限 (2 MiB): {norm}");
                totalBytes += fi.Length;
                if (totalBytes > MaxTotalExtractedBytes)
                    throw new SkillSecurityException("SKILL_TOO_LARGE", "导入总大小超出上限 (10 MiB)");

                var target = Path.GetFullPath(Path.Combine(destFull, norm.Replace('/', Path.DirectorySeparatorChar)));
                EnsureStrictlyUnder(destFull, target, "PATH_ESCAPE");
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.Copy(file, target, overwrite: false);
            }
        }

        Walk(srcFull);
        return fileCount;
    }

    private static List<SecretWarning> ScanForSecretsAndSensitiveFiles(string skillDir)
    {
        var warnings = new List<SecretWarning>();
        foreach (var file in Directory.EnumerateFiles(skillDir, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(skillDir, file).Replace('\\', '/');
            if (IsSensitiveFileName(file))
            {
                warnings.Add(new SecretWarning(rel, 0, "sensitive_filename"));
                continue;
            }
            var fi = new FileInfo(file);
            if (fi.Length > MaxSingleFileBytes) continue;
            var content = File.ReadAllText(file, Encoding.UTF8);
            var lines = content.Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                var line = lines[i];
                foreach (var (ruleId, pattern) in SecretRules)
                {
                    if (pattern.IsMatch(line))
                    {
                        warnings.Add(new SecretWarning(rel, i + 1, ruleId));
                    }
                }
            }
        }
        return warnings;
    }

    public static string NormalizeRelativePath(string raw, bool allowEmpty = false)
    {
        if (raw == null) throw new SkillSecurityException("INVALID_PATH", "路径不能为空");
        if (raw.IndexOf('\0') >= 0) throw new SkillSecurityException("INVALID_PATH", "路径包含非法空字节");
        if (raw.Any(c => c < 0x20)) throw new SkillSecurityException("INVALID_PATH", "路径包含控制字符");
        if (raw.Contains(':')) throw new SkillSecurityException("INVALID_PATH", $"路径禁止包含冒号（盘符或 NTFS ADS）: {raw}");
        if (raw.StartsWith('/') || raw.StartsWith('\\')) throw new SkillSecurityException("INVALID_PATH", $"禁止绝对路径或 UNC 路径: {raw}");

        var unified = raw.Replace('\\', '/');
        if (string.IsNullOrEmpty(unified))
        {
            if (allowEmpty) return "";
            throw new SkillSecurityException("INVALID_PATH", "路径不能为空");
        }

        var parts = unified.Split('/');
        var clean = new List<string>(parts.Length);
        foreach (var part in parts)
        {
            if (part.Length == 0 || part == ".") continue;
            if (part == "..") throw new SkillSecurityException("PATH_ESCAPE", $"路径禁止包含 '..': {raw}");
            if (part.EndsWith('.') || part.EndsWith(' '))
                throw new SkillSecurityException("INVALID_PATH", $"路径段禁止以点或空格结尾: {raw}");
            var dotIdx = part.IndexOf('.');
            var stem = dotIdx >= 0 ? part[..dotIdx] : part;
            if (ReservedDeviceNames.Contains(stem))
                throw new SkillSecurityException("INVALID_PATH", $"路径包含 Windows 保留设备名: {raw}");
            clean.Add(part);
        }

        if (clean.Count == 0 && !allowEmpty)
            throw new SkillSecurityException("INVALID_PATH", "路径不能为空");
        return string.Join('/', clean);
    }

    private static void EnsureStrictlyUnder(string baseFull, string targetFull, string errorCode)
    {
        var basePrefix = baseFull.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        if (!targetFull.StartsWith(basePrefix, StringComparison.OrdinalIgnoreCase))
            throw new SkillSecurityException(errorCode, $"路径越界: {targetFull}");
    }

    public static bool HasReparsePoint(string path)
    {
        try
        {
            var attr = File.GetAttributes(path);
            return (attr & FileAttributes.ReparsePoint) != 0;
        }
        catch (FileNotFoundException)
        {
            return false;
        }
        catch (DirectoryNotFoundException)
        {
            return false;
        }
        catch (Exception ex)
        {
            throw new SkillSecurityException("SYMLINK_CHECK_FAILED", $"无法安全校验路径属性: {ex.Message}");
        }
    }

    public static void EnsureNoReparsePointInChain(string stopAtRootFull, string targetFull)
    {
        var root = Path.GetFullPath(stopAtRootFull).TrimEnd(Path.DirectorySeparatorChar);
        var cur = Path.GetFullPath(targetFull);
        while (!string.IsNullOrEmpty(cur))
        {
            if ((File.Exists(cur) || Directory.Exists(cur)) && HasReparsePoint(cur))
                throw new SkillSecurityException("SYMLINK_FORBIDDEN", $"禁止访问符号链接或重解析点: {cur}");
            if (string.Equals(cur.TrimEnd(Path.DirectorySeparatorChar), root, StringComparison.OrdinalIgnoreCase))
                break;
            var parent = Path.GetDirectoryName(cur);
            if (string.IsNullOrEmpty(parent) || parent == cur) break;
            cur = parent;
        }
    }

    private static List<string> ListRelativeFiles(string skillDir, string subFolder)
    {
        var dir = Path.Combine(skillDir, subFolder);
        if (!Directory.Exists(dir) || HasReparsePoint(dir)) return new List<string>();
        var skillName = Path.GetFileName(skillDir);
        var files = new List<string>();
        var stack = new Stack<string>();
        stack.Push(dir);
        while (stack.Count > 0)
        {
            var current = stack.Pop();
            foreach (var sub in Directory.EnumerateDirectories(current))
            {
                if (HasReparsePoint(sub)) continue;
                stack.Push(sub);
            }
            foreach (var f in Directory.EnumerateFiles(current))
            {
                if (HasReparsePoint(f) || IsSensitiveFileName(f)) continue;
                var rel = Path.GetRelativePath(skillDir, f).Replace('\\', '/');
                files.Add($".mcp-skills/{skillName}/{rel}");
            }
        }
        return files.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static Dictionary<string, string> ParseFrontmatter(string text)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var trimmed = text.TrimStart('\uFEFF', '\r', '\n', ' ');
        if (!trimmed.StartsWith("---")) return dict;
        var lines = trimmed.Split('\n');
        for (int i = 1; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (line == "---") break;
            var idx = line.IndexOf(':');
            if (idx <= 0) continue;
            var k = line[..idx].Trim();
            var v = line[(idx + 1)..].Trim().Trim('"', '\'');
            if (!string.IsNullOrEmpty(k)) dict[k] = v;
        }
        return dict;
    }

    public static string ReadLimitedUtf8(string filePath, int maxBytes, out bool truncated)
    {
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var toRead = (int)Math.Min(maxBytes, Math.Max(0, fs.Length));
        var buf = new byte[toRead];
        int totalRead = 0;
        while (totalRead < toRead)
        {
            int n = fs.Read(buf, totalRead, toRead - totalRead);
            if (n <= 0) break;
            totalRead += n;
        }
        truncated = fs.Length > maxBytes;
        return Encoding.UTF8.GetString(buf, 0, totalRead);
    }
}
