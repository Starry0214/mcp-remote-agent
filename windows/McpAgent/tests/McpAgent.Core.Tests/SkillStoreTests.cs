using System.IO.Compression;
using System.Text;
using McpAgent.Core.Skills;
using Xunit;

namespace McpAgent.Core.Tests;

public sealed class SkillStoreTests : IDisposable
{
    private readonly string _root;
    private readonly SkillStore _store;

    public SkillStoreTests()
    {
        _root = Path.Combine(Path.GetTempPath(), $"mcp_skill_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_root);
        _store = new SkillStore(_root);
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Theory]
    [InlineData("my-skill", true)]
    [InlineData("skill1", true)]
    [InlineData("../evil", false)]
    [InlineData("CON", false)]
    [InlineData("UPPER", false)]
    [InlineData("bad_name", false)]
    [InlineData("", false)]
    public void IsValidSkillName_ValidatesStrictly(string name, bool expected)
    {
        Assert.Equal(expected, SkillStore.IsValidSkillName(name));
    }

    [Fact]
    public void ImportListRead_FromDirectoryAndZip_Works()
    {
        var srcDir = Path.Combine(_root, "src-demo");
        Directory.CreateDirectory(Path.Combine(srcDir, "scripts"));
        File.WriteAllText(
            Path.Combine(srcDir, "SKILL.md"),
            "---\ndescription: Demo skill\ntags: demo,test\nresource_lock: device:test\n---\n# Demo\nHello\n",
            Encoding.UTF8);
        File.WriteAllText(Path.Combine(srcDir, "scripts", "run.sh"), "echo ok\n", Encoding.UTF8);

        var res = _store.ImportSkill(srcDir, "demo-dir");
        Assert.NotNull(res);

        var list = _store.ListSkills();
        Assert.Single(list);
        Assert.Equal("demo-dir", list[0].name);
        Assert.True(list[0].has_scripts);
        Assert.Equal("device:test", list[0].resource_lock);

        var read = _store.ReadSkill("demo-dir");
        Assert.Contains("Hello", read.ToString());

        // Zip import with single wrapper dir
        var zipPath = Path.Combine(_root, "pkg.zip");
        using (var z = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            var e = z.CreateEntry("wrapper/SKILL.md");
            using var w = new StreamWriter(e.Open(), Encoding.UTF8);
            w.Write("---\ndescription: Zip skill\n---\n# Zip\n");
        }
        _store.ImportSkill(zipPath, "demo-zip");
        Assert.Equal(2, _store.ListSkills().Count);
    }

    [Fact]
    public void ImportSkill_BlocksZipSlip_And_Secrets_FailClosed()
    {
        var badZip = Path.Combine(_root, "slip.zip");
        using (var z = ZipFile.Open(badZip, ZipArchiveMode.Create))
        {
            var e = z.CreateEntry("../escape.txt");
            using var w = new StreamWriter(e.Open(), Encoding.UTF8);
            w.Write("boom");
        }
        var ex = Assert.Throws<SkillSecurityException>(() => _store.ImportSkill(badZip, "slip-test"));
        Assert.Equal("PATH_ESCAPE", ex.Code);

        var secretDir = Path.Combine(_root, "secret-src");
        Directory.CreateDirectory(secretDir);
        File.WriteAllText(Path.Combine(secretDir, "SKILL.md"), "---\ndescription: Bad\n---\n# Bad\n", Encoding.UTF8);
        var fakeKey = "sk-" + new string('a', 32);
        File.WriteAllText(Path.Combine(secretDir, "config.txt"), $"key={fakeKey}\n", Encoding.UTF8);

        var secEx = Assert.Throws<SkillSecurityException>(() => _store.ImportSkill(secretDir, "sec-test"));
        Assert.Equal("SECRET_SCAN_BLOCKED", secEx.Code);
        Assert.NotNull(secEx.Warnings);
        Assert.NotEmpty(secEx.Warnings);

        // With explicit allowSecretWarnings=true it succeeds
        _store.ImportSkill(secretDir, "sec-test", overwrite: false, allowSecretWarnings: true);
        Assert.Single(_store.ListSkills(), s => s.name == "sec-test");
    }

    [Fact]
    public void ReadSkill_BlocksTraversalAndSensitiveFiles()
    {
        var srcDir = Path.Combine(_root, "ok-src");
        Directory.CreateDirectory(srcDir);
        File.WriteAllText(Path.Combine(srcDir, "SKILL.md"), "---\ndescription: ok\n---\n# Ok\n", Encoding.UTF8);
        _store.ImportSkill(srcDir, "ok-skill");

        Assert.Throws<SkillSecurityException>(() => _store.ReadSkill("ok-skill", "../other/SKILL.md"));
        Assert.Throws<SkillSecurityException>(() => _store.ReadSkill("ok-skill", ".env"));
        Assert.Throws<SkillSecurityException>(() => _store.ReadSkill("ok-skill", "file.txt:stream"));
    }
}
