# McpAgent Claude 风格 UI 设计规范与功能映射（UI_DESIGN.md）

## 1. 视觉 Token（定义于 `Themes/ClaudeTheme.xaml`）

| 类别 | Token | 色值 | 用途 |
|---|---|---|---|
| 画布背景 | `BrushBgCanvas` | `#F7F5EF` | 主内容区暖纸底 |
| 卡片背景 | `BrushBgCard` | `#FFFDF9` | 卡片、输入框、表格底 |
| 次级表面 | `BrushBgSurface` | `#F0EEE6` | 左侧导航栏、表头、指标胶囊 |
| 图表/日志 | `BrushBgChart` | `#FCFBF7` | 折线图画布、等宽日志框 |
| 边框 | `BrushBorder` / `BrushBorderWeak` | `#E5E0D5` / `#EEEAE1` | 卡片细边框与弱分割线 |
| 文字层级 | `BrushTextPrimary` / `Secondary` / `Muted` | `#1F1E1D` / `#4B4842` / `#7A756B` | 主文字、正文、辅助说明 |
| 主强调色 | `BrushAccent` / `Hover` / `Pressed` / `Soft` | `#D97757` / `#C6613F` / `#B55034` / `#FBEEE7` | 主按钮、导航选中态、表格选中行、上行曲线 |
| 状态色 | 成功 / 警告 / 错误 / 中性 | `#3F7D5A` / `#B7791F` / `#B4473F` / `#6B665C` | 配对低饱和浅底，文字+圆点双编码 |

字体栈（仅使用 Windows 系统字体）：
- 标题：`Georgia, Microsoft YaHei UI, SimSun`
- 正文/控件：`Microsoft YaHei UI, Segoe UI`
- 等宽数字/日志：`Cascadia Mono, Consolas`
- 图标：`Segoe Fluent Icons, Segoe MDL2 Assets`

## 2. 导航重构客观依据

1. **信息层级与任务流**：将原顶部单行 `TabControl` 重构为左侧 220px 导航栏（分为“工作台：概览 / 网络与流量 / 任务”与“安全与管理：会话与凭证 / 审计与日志 / 系统与设置”），按用户典型巡检路径（连接 → 流量/任务 → 凭证/审计 → 设置）自上而下组织，减少横向扫视压力。
2. **零功能流失与常驻视觉树**：底层仍使用隐藏表头的 `TabControl`（`ClaudePageHost`）承载全部 6 页，左侧 `RadioButton` 仅切换 `SelectedIndex`，不卸载控件、不破坏任何定时器与数据绑定。
3. **全局上下文始终可达**：原深色顶栏改造为暖底编辑风 Header，左侧动态呈现当前页标题与一句说明，右侧始终保留连接状态胶囊、任务数、速率、RTT/心跳以及“暂停接收任务”“断开 / 重连”按钮。
4. **消除默认 WPF 观感**：统一重写 `Button`、`TextBox`、`ComboBox`、`DataGrid`、`DataGridColumnHeader`、`DataGridRow`、`DataGridCell` 样式，彻底去除系统默认蓝色选中条与硬网格线。

## 3. 完整功能映射表（旧位置 → 新位置）

| 现有功能 / 控件 | 保留 `x:Name` / `AutomationId` | 旧位置 | 新位置 |
|---|---|---|---|
| 连接状态徽章 | `StatusBadge` / `TxtConnState` | 顶部深色状态条 | 右侧主区 Header 右上状态胶囊（圆点 + 中文） |
| 任务数 / 速率 / RTT | `TxtTopJobs` / `TxtTopRate` / `TxtTopRtt` | 顶部深色状态条 | 右侧主区 Header 右上指标胶囊 |
| 暂停 / 重连 | `BtnPause` / `BtnReconnect` | 顶部深色状态条右侧 | 右侧主区 Header 右下快捷按钮（次按钮 + 主赤陶按钮） |
| 概览 / 连接 | `OvEndpoint` ~ `OvUptime` | Tab 1“概览 / 连接” | 左侧“工作台 → 概览”双栏暖白卡片 |
| 网络与流量 | `NetAppRate` / `NetAppTotal` / `NetAppPeak` / `NetAppCounts` / `NetNicRate` / `Chart60s` / `Chart5m` | Tab 2“网络与流量” | 左侧“工作台 → 网络与流量”指标卡 + 赤陶/鼠尾草绿双曲线 |
| 任务管理与输出 | `JobsGrid` / `TxtJobStdout` / `TxtJobStderr` / `TxtJobOutputHint` | Tab 3“任务” | 左侧“工作台 → 任务”工具栏 + 无硬线表格 + 暖白日志双栏 |
| 会话与凭证 | `TxtPairingCode` / `CredInfo` / `PairFeedback` | Tab 4“会话与凭证” | 左侧“安全与管理 → 会话与凭证”配对卡片 + 掩码凭证卡片 |
| 审计与日志 | `TxtAuditSearch` / `AuditGrid` | Tab 5“审计与日志” | 左侧“安全与管理 → 审计与日志”工具栏卡片（含脱敏徽章）+ 表格 |
| 系统与设置 | `SetWorkspace` / `SetPermMode` / `SetShell` / `SetAutoStart` / `SettingsFeedback` / `SysResources` | Tab 6“系统与设置” | 左侧“安全与管理 → 系统与设置”对齐表单卡片 + 资源占用卡片 |
