using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using McpAgent.Core.Audit;
using McpAgent.Core.Config;
using McpAgent.Core.Security;
using McpAgent.Core.Tools;
using McpAgent.Core.Transfer;
using Xunit;

namespace McpAgent.Core.Tests;

internal sealed class MockHttpHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;
    public ConcurrentQueue<(string Method, string Url, string? Body)> Requests { get; } = new();

    public MockHttpHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
    {
        _handler = handler;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        string? body = null;
        if (request.Content is not null && request.Content is not MultipartFormDataContent)
        {
            body = await request.Content.ReadAsStringAsync(cancellationToken);
        }
        Requests.Enqueue((request.Method.Method, request.RequestUri?.ToString() ?? "", body));
        return await _handler(request, cancellationToken);
    }

    public static HttpResponseMessage JsonResponse(HttpStatusCode status, object payload) =>
        new(status)
        {
            Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json")
        };
}

public sealed class FileboxTransferTests : IDisposable
{
    private readonly string _tempDir;

    public FileboxTransferTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"mcp_fb_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, true); } catch { }
    }

    private string CreateFile(string name, int sizeBytes, byte seed = 0x5A)
    {
        var path = Path.Combine(_tempDir, name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var buf = new byte[sizeBytes];
        for (int i = 0; i < buf.Length; i++) buf[i] = (byte)((seed + i * 31) & 0xFF);
        File.WriteAllBytes(path, buf);
        return path;
    }

    private static string Sha256Of(string path)
    {
        using var fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }

    [Fact]
    public async Task Upload_InitPayload_HasFourFields_NoChunkNum_UsesServerChunkSize()
    {
        var file = CreateFile("small.bin", 3000);
        string? initBody = null;
        var uploadedIndices = new ConcurrentBag<int>();

        var handler = new MockHttpHandler((req, _) =>
        {
            var url = req.RequestUri!.AbsolutePath;
            if (url == "/chunk/upload/init/")
            {
                initBody = req.Content!.ReadAsStringAsync().Result;
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new
                {
                    code = 200,
                    detail = new { upload_id = "u_srv", chunk_size = 1000, total_chunks = 3, uploaded_chunks = Array.Empty<int>() }
                }));
            }
            if (url.StartsWith("/chunk/upload/chunk/u_srv/"))
            {
                int idx = int.Parse(url.Split('/').Last());
                uploadedIndices.Add(idx);
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new { code = 200 }));
            }
            if (url == "/chunk/upload/complete/u_srv")
            {
                var compBody = JsonDocument.Parse(req.Content!.ReadAsStringAsync().Result).RootElement;
                Assert.Equal("day", compBody.GetProperty("expire_style").GetString());
                Assert.Equal(3, compBody.GetProperty("expire_value").GetInt32());
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new
                {
                    code = 200,
                    detail = new { code = "AB123", name = "small.bin" }
                }));
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        using var client = new FileboxClient("https://fb.local", handler: handler, chunkSizeBytes: 16 * 1024 * 1024, chunkRetryBaseDelayMs: 0);
        var res = await client.UploadFileAsync(file, "day", 3);

        Assert.NotNull(initBody);
        using var doc = JsonDocument.Parse(initBody!);
        var root = doc.RootElement;
        Assert.True(root.TryGetProperty("file_name", out _));
        Assert.True(root.TryGetProperty("file_size", out _));
        Assert.True(root.TryGetProperty("chunk_size", out var cs));
        Assert.Equal(16 * 1024 * 1024, cs.GetInt32());
        Assert.True(root.TryGetProperty("file_hash", out _));
        Assert.False(root.TryGetProperty("chunk_num", out _));

        Assert.Equal(new[] { 0, 1, 2 }, uploadedIndices.OrderBy(x => x).ToArray());
        Assert.Equal("AB123", res.Code);
        Assert.Equal(Sha256Of(file), res.Sha256);
    }

    [Fact]
    public async Task Upload_InstantExisted_SkipsChunksAndComplete()
    {
        var file = CreateFile("instant.bin", 100);
        bool chunkCalled = false, completeCalled = false;

        var handler = new MockHttpHandler((req, _) =>
        {
            var url = req.RequestUri!.AbsolutePath;
            if (url == "/chunk/upload/init/")
            {
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new
                {
                    code = 200,
                    detail = new { existed = true, code = "FAST1" }
                }));
            }
            if (url.Contains("/chunk/upload/chunk/")) chunkCalled = true;
            if (url.Contains("/chunk/upload/complete/")) completeCalled = true;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        using var client = new FileboxClient("https://fb.local", handler: handler, chunkRetryBaseDelayMs: 0);
        var res = await client.UploadFileAsync(file, "day", 1);

        Assert.True(res.InstantUpload);
        Assert.Equal("FAST1", res.Code);
        Assert.False(chunkCalled);
        Assert.False(completeCalled);
    }

    [Fact]
    public async Task Upload_Resume_SkipsAlreadyUploadedChunks()
    {
        var file = CreateFile("resume.bin", 4000);
        var sent = new ConcurrentBag<int>();

        var handler = new MockHttpHandler((req, _) =>
        {
            var url = req.RequestUri!.AbsolutePath;
            if (url == "/chunk/upload/init/")
            {
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new
                {
                    code = 200,
                    detail = new { upload_id = "u_res", chunk_size = 1000, total_chunks = 4, uploaded_chunks = new[] { 0, 2 } }
                }));
            }
            if (url.StartsWith("/chunk/upload/chunk/u_res/"))
            {
                sent.Add(int.Parse(url.Split('/').Last()));
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new { code = 200 }));
            }
            if (url == "/chunk/upload/complete/u_res")
            {
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new
                {
                    code = 200,
                    detail = new { code = "RES99", name = "resume.bin" }
                }));
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        using var client = new FileboxClient("https://fb.local", handler: handler, chunkSizeBytes: 1000, chunkRetryBaseDelayMs: 0);
        var res = await client.UploadFileAsync(file);

        Assert.Equal(new[] { 1, 3 }, sent.OrderBy(x => x).ToArray());
        Assert.Equal("RES99", res.Code);
    }

    [Fact]
    public async Task Upload_Retry503AndSlowdown_EventuallySucceeds()
    {
        var file = CreateFile("retry.bin", 5000);
        var attempts = new ConcurrentDictionary<int, int>();
        int minLimitAfterRetry = 99;

        var handler = new MockHttpHandler((req, _) =>
        {
            var url = req.RequestUri!.AbsolutePath;
            if (url == "/chunk/upload/init/")
            {
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new
                {
                    code = 200,
                    detail = new { upload_id = "u_ret", chunk_size = 1000, total_chunks = 5, uploaded_chunks = Array.Empty<int>() }
                }));
            }
            if (url.StartsWith("/chunk/upload/chunk/u_ret/"))
            {
                int idx = int.Parse(url.Split('/').Last());
                int n = attempts.AddOrUpdate(idx, 1, (_, v) => v + 1);
                if (idx == 0 && n == 1)
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new { code = 200 }));
            }
            if (url == "/chunk/upload/complete/u_ret")
            {
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new
                {
                    code = 200,
                    detail = new { code = "OK503", name = "retry.bin" }
                }));
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        using var client = new FileboxClient("https://fb.local", handler: handler, chunkSizeBytes: 1000, chunkRetryBaseDelayMs: 1);
        var res = await client.UploadFileAsync(file, onProgress: p =>
        {
            if (p.RetryInfo is not null && p.ConcurrencyLimit > 0)
                minLimitAfterRetry = Math.Min(minLimitAfterRetry, p.ConcurrencyLimit);
        });

        Assert.Equal("OK503", res.Code);
        Assert.Equal(2, attempts[0]);
        Assert.True(minLimitAfterRetry <= 2, $"Expected slowdown <= 2, got {minLimitAfterRetry}");
    }

    [Fact]
    public async Task Upload_NonRetryable400_FailsFastWithoutComplete()
    {
        var file = CreateFile("bad.bin", 3000);
        bool completeCalled = false;
        int chunk0Calls = 0;

        var handler = new MockHttpHandler((req, _) =>
        {
            var url = req.RequestUri!.AbsolutePath;
            if (url == "/chunk/upload/init/")
            {
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new
                {
                    code = 200,
                    detail = new { upload_id = "u_bad", chunk_size = 1000, total_chunks = 3, uploaded_chunks = Array.Empty<int>() }
                }));
            }
            if (url == "/chunk/upload/chunk/u_bad/0")
            {
                Interlocked.Increment(ref chunk0Calls);
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.BadRequest, new { code = 400, detail = "bad chunk" }));
            }
            if (url.StartsWith("/chunk/upload/chunk/u_bad/"))
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new { code = 200 }));
            if (url.Contains("/complete/")) completeCalled = true;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        using var client = new FileboxClient("https://fb.local", handler: handler, chunkSizeBytes: 1000, chunkRetryBaseDelayMs: 0);
        await Assert.ThrowsAsync<FileboxException>(() => client.UploadFileAsync(file));
        Assert.Equal(1, chunk0Calls);
        Assert.False(completeCalled);
    }

    [Fact]
    public async Task Download_SingleStream_And_InvalidCode_And_OverwriteFalse()
    {
        var data = Encoding.UTF8.GetBytes("hello filebox download content!");
        var handler = new MockHttpHandler((req, _) =>
        {
            var url = req.RequestUri!.AbsolutePath;
            if (url == "/share/select/")
            {
                var code = JsonDocument.Parse(req.Content!.ReadAsStringAsync().Result).RootElement.GetProperty("code").GetString();
                if (code == "NOPE")
                    return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new { code = 404, message = "ok", detail = "文件不存在" }));
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new
                {
                    code = 200,
                    detail = new { text = "/share/download?key=k&code=DL1", name = "../../evil.txt", size = data.Length }
                }));
            }
            if (url == "/share/download")
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(data)
                });
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        using var client = new FileboxClient("https://fb.local", handler: handler);
        await Assert.ThrowsAsync<FileboxException>(() => client.DownloadFileAsync("NOPE", i => Path.Combine(_tempDir, i.FileName)));

        var dl = await client.DownloadFileAsync("DL1", i => Path.Combine(_tempDir, i.FileName), overwrite: false);
        Assert.Equal("evil.txt", dl.FileName);
        Assert.Equal(data, File.ReadAllBytes(dl.DestPath));

        await Assert.ThrowsAsync<FileboxException>(() => client.DownloadFileAsync("DL1", i => Path.Combine(_tempDir, i.FileName), overwrite: false));
    }

    [Fact]
    public async Task Download_Range206_MultiChunk_AssemblesCorrectly()
    {
        var data = new byte[10_000];
        new Random(42).NextBytes(data);

        var handler = new MockHttpHandler((req, _) =>
        {
            var url = req.RequestUri!.AbsolutePath;
            if (url == "/share/select/")
            {
                return Task.FromResult(MockHttpHandler.JsonResponse(HttpStatusCode.OK, new
                {
                    code = 200,
                    detail = new { text = "/share/download?key=r&code=RNG1", name = "range.bin", size = data.Length }
                }));
            }
            if (url == "/share/download")
            {
                if (req.Headers.Range?.Ranges.FirstOrDefault() is RangeItemHeaderValue range)
                {
                    int start = (int)(range.From ?? 0);
                    int end = (int)(range.To ?? (data.Length - 1));
                    int len = end - start + 1;
                    var slice = new byte[len];
                    Buffer.BlockCopy(data, start, slice, 0, len);
                    var resp = new HttpResponseMessage(HttpStatusCode.PartialContent)
                    {
                        Content = new ByteArrayContent(slice)
                    };
                    resp.Content.Headers.ContentRange = new ContentRangeHeaderValue(start, end, data.Length);
                    return Task.FromResult(resp);
                }
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(data) });
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        });

        using var client = new FileboxClient("https://fb.local", handler: handler, chunkSizeBytes: 3000, downloadConcurrency: 4, rangeThresholdBytes: 1000);
        var dl = await client.DownloadFileAsync("RNG1", i => Path.Combine(_tempDir, i.FileName));
        Assert.True(dl.UsedRange);
        Assert.Equal(data, File.ReadAllBytes(dl.DestPath));
    }

    [Fact]
    public void TransferService_PersistsAndMarksActiveAsInterruptedOnRestart()
    {
        var storePath = Path.Combine(_tempDir, "transfers.json");
        var cfg = new AgentConfig { WorkspaceRoot = _tempDir };
        var seed = new[]
        {
            new FileTransferRecord { Id = "tr_001", Direction = "upload", FileName = "a.bin", Status = "transferring", SizeBytes = 100 },
            new FileTransferRecord { Id = "tr_002", Direction = "upload", FileName = "b.bin", Status = "completed", SizeBytes = 200, Code = "C1" }
        };
        File.WriteAllText(storePath, JsonSerializer.Serialize(seed, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));

        var svc = new FileTransferService(cfg, storePath);
        var list = svc.ListAll();
        Assert.Equal(2, list.Count);
        Assert.Equal("failed", list.First(r => r.Id == "tr_001").Status);
        Assert.Equal("completed", list.First(r => r.Id == "tr_002").Status);
    }

    [Fact]
    public void ToolExecutor_Exposes10Tools_AndBlocksPathTraversal()
    {
        var cfg = new AgentConfig { WorkspaceRoot = _tempDir, Mode = PermissionMode.WorkspaceAuto };
        var audit = new AuditLogger(Path.Combine(_tempDir, "logs"));
        var exec = new ToolExecutor(cfg, audit);

        var json = JsonSerializer.Serialize(exec.GetToolsList());
        using var doc = JsonDocument.Parse(json);
        var tools = doc.RootElement.GetProperty("tools").EnumerateArray().Select(t => t.GetProperty("name").GetString()).ToList();

        Assert.Equal(16, tools.Count);
        Assert.Contains("filebox_upload", tools);
        Assert.Contains("filebox_download", tools);
        Assert.Contains("job_wait", tools);
        Assert.Contains("list_jobs", tools);
        Assert.Contains("list_skills", tools);
        Assert.Contains("read_skill", tools);
        Assert.Contains("import_skill", tools);

        var badArgs = JsonDocument.Parse("{\"path\":\"../outside.txt\"}").RootElement;
        var resJson = JsonSerializer.Serialize(exec.CallToolAsync("filebox_upload", badArgs, "test").Result);
        Assert.Contains("\"isError\":true", resJson);
    }
}
