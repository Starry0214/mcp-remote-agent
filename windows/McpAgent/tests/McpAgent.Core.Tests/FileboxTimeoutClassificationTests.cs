using System.Net;
using System.Text;
using McpAgent.Core.Config;
using McpAgent.Core.Transfer;
using Xunit;

namespace McpAgent.Core.Tests;

public class FileboxTimeoutClassificationTests
{
    private sealed class StubHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => fn(request, cancellationToken);
    }

    [Fact]
    public async Task SelectShare_InternalTimeout_RetriesOnceThenThrowsRetryableTimeoutFileboxException()
    {
        int calls = 0;
        var handler = new StubHandler((_, _) =>
        {
            calls++;
            throw new TaskCanceledException("simulated timeout");
        });

        using var client = new FileboxClient(
            "https://filebox.test",
            handler: handler,
            controlTimeout: TimeSpan.FromSeconds(5));

        var ex = await Assert.ThrowsAsync<FileboxException>(() => client.SelectShareAsync("68932"));
        Assert.Equal(2, calls);
        Assert.True(ex.IsRetryable);
        Assert.Equal(HttpStatusCode.RequestTimeout, ex.HttpStatus);
        Assert.Contains("超时", ex.Message);
    }

    [Fact]
    public async Task SelectShare_TimeoutThenSuccess_RecoversOnSecondAttempt()
    {
        int calls = 0;
        var handler = new StubHandler((_, _) =>
        {
            calls++;
            if (calls == 1)
                throw new TaskCanceledException("transient hang");
            var json = "{\"code\":200,\"detail\":{\"text\":\"https://filebox.test/f/ok.bin\",\"name\":\"ok.bin\",\"size\":12}}";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            });
        });

        using var client = new FileboxClient(
            "https://filebox.test",
            handler: handler,
            controlTimeout: TimeSpan.FromSeconds(5));

        var info = await client.SelectShareAsync("68932");
        Assert.Equal(2, calls);
        Assert.Equal("ok.bin", info.FileName);
    }

    [Fact]
    public async Task SelectShare_ExternalCancellation_ThrowsOperationCanceledException()
    {
        using var cts = new CancellationTokenSource();
        var handler = new StubHandler((_, ct) =>
        {
            cts.Cancel();
            return Task.FromCanceled<HttpResponseMessage>(ct);
        });

        using var client = new FileboxClient(
            "https://filebox.test",
            handler: handler,
            controlTimeout: TimeSpan.FromSeconds(5));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.SelectShareAsync("68932", cts.Token));
    }

    [Fact]
    public async Task FileTransferService_DownloadControlTimeout_IsMarkedFailedNotCanceled()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), "mcp_fb_timeout_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tmpDir);
        try
        {
            var storePath = Path.Combine(tmpDir, "transfers.json");
            var svc = new FileTransferService(new AgentConfig(), storePath, () =>
                new FileboxClient(
                    "https://filebox.test",
                    handler: new StubHandler((_, _) => throw new TaskCanceledException("simulated control timeout")),
                    controlTimeout: TimeSpan.FromSeconds(5)));

            var done = new TaskCompletionSource<FileTransferRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
            var rec = svc.EnqueueDownload("68932", info => Path.Combine(tmpDir, info.FileName), "downloads/test.bin", overwrite: true, onFinished: r => done.TrySetResult(r));
            var finished = await done.Task.WaitAsync(TimeSpan.FromSeconds(10));

            Assert.Equal(rec.Id, finished.Id);
            Assert.Equal("failed", finished.Status);
            Assert.Contains("超时", finished.Error ?? "");
            Assert.DoesNotContain("用户已取消", finished.Error ?? "");
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task FileTransferService_DownloadUserCancel_IsMarkedCanceled()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), "mcp_fb_cancel_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tmpDir);
        try
        {
            var storePath = Path.Combine(tmpDir, "transfers.json");
            var started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var svc = new FileTransferService(new AgentConfig(), storePath, () =>
                new FileboxClient(
                    "https://filebox.test",
                    handler: new StubHandler(async (_, ct) =>
                    {
                        started.TrySetResult(true);
                        await Task.Delay(TimeSpan.FromSeconds(30), ct);
                        throw new InvalidOperationException("unreachable");
                    }),
                    controlTimeout: TimeSpan.FromSeconds(60)));

            var done = new TaskCompletionSource<FileTransferRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
            var rec = svc.EnqueueDownload("68932", info => Path.Combine(tmpDir, info.FileName), "downloads/test.bin", overwrite: true, onFinished: r => done.TrySetResult(r));
            await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(svc.Cancel(rec.Id));

            var finished = await done.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal("canceled", finished.Status);
            Assert.Equal("用户已取消传输", finished.Error);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { }
        }
    }
}