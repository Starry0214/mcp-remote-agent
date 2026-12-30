# McpAgent Claude 风格 UI 与菜单重构交付说明

本包基于 `current-project.zip` 的 `windows/McpAgent/src/McpAgent.App/` 完成界面视觉系统与导航菜单重构，**未修改** `server/`、`McpAgent.Core`、安全策略、MCP 协议或任何认证逻辑，也未新增任何第三方 NuGet 包或外部字体/网络资源。

## 快速应用到当前项目

1. 将本包内的 `windows/McpAgent/src/McpAgent.App/` 覆盖到现有项目的同名目录（保留 `Themes/ClaudeTheme.xaml`）。
2. 在 Windows 11 构建机执行：
   ```powershell
   dotnet build windows/McpAgent/src/McpAgent.App/McpAgent.App.csproj -c Release
   dotnet test windows/McpAgent/McpAgent.sln -c Release
   ```
3. 浏览 `preview/index.html` 可离线查看 6 个页面的 Claude 风格布局与色彩示意（HTML/CSS 示意，非 WPF 实机截图）。

## 文档索引

- `docs/UI_DESIGN.md`：设计 token、字体与间距规范、左侧导航与功能映射表、客观设计依据。
- `docs/UI_CHANGELOG.md`：修改文件清单与影响范围。
- `docs/UI_VERIFICATION.md`：沙盒内静态核对结果与待 Windows 实机验证项。
- `SHA256SUMS`：包内核心文件校验和。
