using System.Text;
using McpAgent.Core.Jobs;
using Xunit;

namespace McpAgent.Core.Tests;

public class JobOutputDecoderTests
{
    [Fact]
    public void Decode_Utf8AndGbkLines_AndCrossChunkMultibyte_AndCrlf_AndEof()
    {
        var gbk = OutputLineDecoder.ResolveFallbackEncoding("936");
        var decoder = new OutputLineDecoder(gbk);

        // 1. UTF-8 Chinese line with CRLF
        var utf8Line = Encoding.UTF8.GetBytes("你好UTF8\r\n");
        var r1 = decoder.Feed(utf8Line);
        Assert.Single(r1);
        Assert.Equal("你好UTF8", r1[0]);

        // 2. GBK Chinese line split across chunks mid-character
        var gbkBytes = gbk.GetBytes("错误: 找不到符号\n");
        var r2a = decoder.Feed(gbkBytes.AsSpan(0, 3));
        Assert.Empty(r2a);
        var r2b = decoder.Feed(gbkBytes.AsSpan(3));
        Assert.Single(r2b);
        Assert.Equal("错误: 找不到符号", r2b[0]);

        // 3. Empty line
        var r3 = decoder.Feed(new byte[] { (byte)'\n' });
        Assert.Single(r3);
        Assert.Equal("", r3[0]);

        // 4. EOF without trailing newline
        var tailBytes = Encoding.UTF8.GetBytes("tail-no-nl");
        Assert.Empty(decoder.Feed(tailBytes));
        Assert.Equal("tail-no-nl", decoder.Flush());
        Assert.Null(decoder.Flush());
    }

    [Fact]
    public void Decode_InvalidBytes_FallsBackWithoutThrowing()
    {
        var strictUtf8Fallback = OutputLineDecoder.ResolveFallbackEncoding("utf-8");
        var bad = new byte[] { 0xFF, 0xFE, 0x41, 0x0A };
        var decoder = new OutputLineDecoder(strictUtf8Fallback);
        var lines = decoder.Feed(bad);
        Assert.Single(lines);
        Assert.Contains("A", lines[0]);
    }
}
