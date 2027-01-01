# RFC: McpAgent 网络韧性与断线续传稳态设计

- **状态**: 已修订（阶段 2 审阅 B1–B3 闭环），批次 1 施工中
- **基线**: `feat/agent-ergonomics-concurrency` @ `e6a94f1`
- **适用范围**: Windows C# 客户端 (`McpAgent.Core`)、Python 客户端 (`mcp_agent_core`)、服务端网关 (`mcp-gateway`)

## 1. 背景与问题陈述

在弱网、代理抖动、VPN 切换或休眠唤醒场景下，当前长连接链路存在以下核心痛点：

1. **半开连接难以判死**：客户端仅依赖底层 TCP/WebSocket 默认行为与被动的 `ReceiveAsync`/`recv_text()`，当对端静默丢包时连接长期停留在“已连接”假活状态。
2. **心跳异常与重连计数污染**：C# `HeartbeatLoopAsync` 未对发包做独立异常隔离与发送短超时；且 `hbCts.Cancel()` 后 `await hbTask` 若抛出 `OperationCanceledException` 会落入外层 `catch (Exception)` 误增 `ReconnectCount`。
3. **重连关键路径阻塞**：C# 每次重连前同步 `await ProbeTlsMetadataAsync(ct)`，网络抖动时每次重连额外拖慢最多 `10s`。
4. **代理可控性不足**：`AgentConfig` 缺少 `BridgeUseProxy` 配置项，无法在需要绕过系统代理直连网关时覆盖 WebSocket 与 HTTP 配对/探测请求。
5. **服务端断线即刻清理在途请求（P1/P2）**：网关检测到 WS 断开时立即失败并清除 `_inflight`，客户端重连后也缺少幂等去重与结果补发能力。

## 2. 分层目标（P0–P2）

### 2.1 P0：客户端稳态改造（批次 1，本次施工）

1. **半开连接超时判死（C# + Python）**
   - 连接建立时初始化 `last_rx_at` / `last_pong_at`（单调时钟）。
   - 任意成功接收帧刷新 `last_rx_at`；收到 `bridge.pong` 同时刷新 `last_pong_at`。
   - 看门狗检查周期为 `min(heartbeat_interval_sec, 10s)`；当距最近一次有效活跃（`last_rx_at` 与 `last_pong_at`）超过 `heartbeat_timeout_sec`（默认 `60s`，支持单测注入短超时）时，主动触发强制关闭（C# `ws.Abort()` / Python `ws.close()` 或强制断开）并取消当前会话 `sessionCts`，快速进入重连循环。
2. **`HeartbeatLoopAsync` / `_heartbeat_loop` 独立异常隔离（闭环 B2）**
   - 发送 `bridge.ping` 与 `bridge.status` 包裹独立 `try/catch`（或 `try/except`）并施加发送短超时（默认 `10s`）。
   - 发包失败或超时后立即取消当前 `sessionCts`（或关闭 `ws`）促使读循环退出并触发重连。
   - 读循环结束后取消 `hbCts` 并等待 `hbTask` 时，**显式捕获并吞掉自身 `hbCts` 取消所抛出的 `OperationCanceledException` / `asyncio.CancelledError`**，严禁其外泄至外层重连 `catch` 块而误增 `ReconnectCount`。
3. **移除重连关键路径的 `ProbeTlsMetadataAsync`（C#）**
   - 从 `ConnectAsync` 之前移出，改为连接建立成功后异步触发（fire-and-forget，不阻塞 `bridge.hello` 与接收循环）。
   - 增加 `10 分钟` 节流缓存：距上次成功探测不足 `10 分钟` 时跳过探测，避免重连风暴期额外消耗 `10s` 超时等待。
4. **新增 `BridgeUseProxy` 配置项（默认 `true`，C#）**
   - 在 `AgentConfig.cs` 新增 `public bool BridgeUseProxy { get; set; } = true;`，向后兼容既有 `config.json`（缺省反序列化为 `true`）。
   - 当 `BridgeUseProxy == false` 时：
     - WebSocket：`ws.Options.Proxy = null;`
     - `PairAsync` 与 `ProbeTlsMetadataAsync`：`HttpClientHandler.UseProxy = false;`
   - 批次 1 暂不改动 WPF UI 勾选框，保持最小改动范围。

### 2.2 P1：服务端断线宽限期与会话代际治理（批次 2，待审阅）

1. **断开宽限期 (`disconnect_grace_sec`)**：网关在 WS 意外断开时将 `DeviceSession.state` 置为 `"grace"`，启动 `grace` 定时器（默认如 `30s`，可通过 `MCP_GATEWAY_DISCONNECT_GRACE_SEC` 配置）。
2. **`register_device` 状态区分与代际防护（闭环 B1）**：
   - `register_device` 须显式区分 `old.state == "grace"` 与 `old.state == "online"`：
     - 当 `old.state == "grace"`：取消 `old` 的 grace timer、**保留 `_inflight` 等待补发**、**不向旧连接发送 `close(4000)`**（避免干扰或产生误导性关闭日志）。
     - 当 `old.state == "online"`：按既有顶号逻辑替换并向旧连接发送 `close(4000)`。
   - `DeviceSession` 引入单调递增 `session_gen`（绑定 `ws` 实例身份）。grace 清理任务到期时**必须校验 `cur is old_session`（且 `session_gen` 匹配）**，严防异步竞态误杀刚刚完成重连的新会话。
   - **焦点保护**：若当前已有其他在线设备持有 `_active_device_id`，断线重连恢复的设备**不得静默抢占** `_active_device_id`；仅当 `_active_device_id` 为空、不可用或本来就是该设备时才更新。
3. **诚实降级与回退说明（闭环 B3）**：
   - `server/mcp-gateway/mcp_gateway/config.py` 在服务启动时读取配置与环境变量（`load_config()`），**当前不支持无重启热降级**。
   - 回退方式明确为：**修改 `MCP_GATEWAY_DISCONNECT_GRACE_SEC=0` 并重启 `mcp-gateway`**。后续如确有运维需求，可在独立变更中增加配置热加载（如 `SIGHUP` 或管理端点）。

### 2.3 P2：幂等去重、结果补发队列与观测增强（批次 3–4，待审阅）

1. **客户端结果补发队列（不绑定旧 `ws` 实例，闭环 B2）**：
   - 补发队列仅按 `bridge_req_id` 保存序列化结果帧，**严禁持有或绑定旧的 `ClientWebSocket` / `WebSocketConnection` 实例引用**；重连完成后通过新会话的当前 `ws` 统一回放。
2. **大结果超限降级契约（闭环 B2）**：
   - 当某条 `bridge.rpc_result` 序列化体积 `> 1 MiB` 且在断线发送失败时，不将该大载荷滞留进内存补发队列；而是改为在补发队列中放入轻量错误帧（如 JSON-RPC error `code: -32000`, `message: "result exceeded replay limit"`），同时在本地请求状态机中**保留 `Completed` 标记**，防止网关重试或重放时重复执行具副作用的工具调用。
3. **幂等去重窗口**：客户端维护短时 `(bridge_req_id -> status/result_digest)` 去重表（LRU + TTL），避免网络抖动导致的重复执行。
4. **观测与诊断**：在 `MetricsCollector` / `RuntimeMetrics` 中暴露最近收帧时间、看门狗判死次数、TLS 探测节流跳过次数、重连耗时等指标，便于定位代理或链路问题。

## 3. 阶段 2 审阅 Blocker 闭环对照

| 编号 | 审阅指出的问题 | 闭环设计 | 落地批次 |
|------|----------------|----------|----------|
| **B1** | `register_device` 未区分 `grace` 与 `online`，grace timer 竞态可能误杀新会话，重连可能静默抢 `_active_device_id` | 显式分支处理 `old.state == "grace"`（取消 timer、保留 `_inflight`、不发 `close(4000)`）vs `online`；`DeviceSession` 增加单调递增 `session_gen` 并校验 `cur is old_session`；保留其他在线设备 `_active_device_id` | 批次 2（设计已落盘） |
| **B2** | `>1 MiB` 大结果断线无降级契约；C# `hbTask` 取消异常可能误增 `ReconnectCount`；补发队列可能绑定旧 `ws` | 定义 `>1 MiB` 轻量错误帧（`-32000 result exceeded replay limit`）并保留 `Completed` 标记；C# 显式吞掉自身 `hbCts` 取消异常（批次 1 立即施工）；补发队列只存载荷与 `bridge_req_id` 不绑定旧 `ws` | 批次 1（`hbTask` 取消隔离）+ 批次 3（补发队列与降级） |
| **B3** | 文档误称可“无重启热降级”，与 `config.py` 启动读配置不符 | 移除“无重启热降级”表述，明确回退方式为修改 `MCP_GATEWAY_DISCONNECT_GRACE_SEC=0` 并重启 `mcp-gateway`（热加载列为可选后续项） | 文档已闭环 |

## 4. 批次 1–4 TODO 清单

- [x] **批次 0：方案修订与落盘**
  - [x] 编写并提交 `docs/RFC_NETWORK_RESILIENCE.md`，闭环 B1–B3。
- [x] **批次 1：P0 客户端稳态改造（已完成并收口审阅 Major 1–3）**
  - [x] C# `AgentConfig.cs`：新增 `BridgeUseProxy`（默认 `true`），兼容既有 `config.json`。
  - [x] C# `BridgeClient.cs`：
    - [x] `BridgeUseProxy == false` 时覆盖 WS `Proxy = null` 与 `PairAsync` / `ProbeTlsMetadataAsync` 的 `UseProxy = false`。
    - [x] 半开连接看门狗（独立 `last_pong_at` 与 `last_rx_at` 超时判死、单调时钟 `Environment.TickCount64`、`min(heartbeat_interval, 10s)` 检查周期、默认 `60s` 超时触发 `Abort()` + 取消会话，支持单测注入短超时）。
    - [x] `HeartbeatLoopAsync` 独立 `try/catch` + `10s` 发包超时；失败立即取消 `sessionCts` 并保留首次 `abortReason`；显式吞掉自身 `hbCts` 取消抛出的 `OperationCanceledException`（不误增 `ReconnectCount`）。
    - [x] 移除重连关键路径的 `ProbeTlsMetadataAsync`，改为连接成功后异步触发 + `10 分钟` 节流缓存。
  - [x] Python `windows/agent-core-py/mcp_agent_core/bridge_client.py`：
    - [x] 增加 `heartbeat_timeout_sec`（默认 `60s`）、独立 `last_pong_at` / `last_rx_at` 超时判死、看门狗（`min(heartbeat_interval_sec, 10s)`）超时主动强制关闭触发重连。
    - [x] `_heartbeat_loop` 独立异常隔离 + `10s` 发包超时；失败立即关闭/取消当前会话；显式吞掉自身取消异常不误增 `reconnect_count`。
  - [x] 单元测试补齐与验证：`dotnet test` (`McpAgent.Core.Tests` 175/175) + `python` (`windows/tests/test_agent_core.py` 8/8)。
- [x] **批次 2：P1 服务端断线宽限期与代际防护（已完成）**
  - [x] `config.py` 新增 `disconnect_grace_sec`（`MCP_GATEWAY_DISCONNECT_GRACE_SEC`，默认 `8.0`，范围 `0–15`，启动时读取无热加载）。
  - [x] `router.py` / `server.py` 实现 `DeviceSession.session_gen`、`grace` 状态机、`register_device` 分支逻辑、清理任务 `cur is old_session` 校验、`_active_device_id` 防抢焦点、`forward_rpc` 绑定 `(pinned_device_id, fut)` 防漂移与可观测日志。
  - [x] 补充 `server/tests/test_router_grace.py`（6/6）并通过 `test_gateway_e2e.py`（3/3）。
- [x] **批次 3：P2 补发队列、大结果降级与幂等去重（已完成）**
  - [x] C# / Python 客户端实现不绑定 `ws` 的补发队列（TTL `60s`）与有界 LRU 幂等去重表（容量 `256`、TTL `120s`、`InProgress` 合并等待、`Completed` 直返、支持 `idempotency_key`）。
  - [x] 实现 `>1 MiB` 结果超限降级错误帧 `-32000 result exceeded replay limit` 并保留 `Completed` 标记防重执行；Python 侧追踪 `_handle_rpc` 任务集合防孤儿任务。
- [ ] **批次 4：端到端演练、UI 可选开关与文档同步（待批次 3 审阅通过后推进）**
  - [ ] 按需在 WPF 设置页增加 `BridgeUseProxy` 勾选框（如确认需要）。
  - [ ] 完成弱网/半开/重连压测与 `KNOWN_LIMITATIONS.md` / `DEPLOY_SERVER.md` 同步。

## 5. 向后兼容性表格

| 维度 | 变更内容 | 默认行为 | 对既有配置/协议影响 | 兼容结论 |
|------|----------|----------|---------------------|----------|
| `config.json` (C#) | 新增 `BridgeUseProxy` (`bool`) | `true`（沿用系统代理） | 旧文件缺少该字段时反序列化保持 `true` | 完全向后兼容 |
| `AgentBridgeClient` (Python) | 新增可选参数 `heartbeat_timeout_sec: float = 60.0` | `60.0s` | 旧调用方不传参时使用默认 `60s` | 完全向后兼容 |
| WS 控制帧协议 | 不新增强制帧，继续使用 `bridge.hello/ping/pong/status` | 维持 `2025-03-26` | 无需客户端与网关同时升级即可生效 | 完全向后兼容 |
| `mcp-gateway` 配置（批次 2） | 新增 `MCP_GATEWAY_DISCONNECT_GRACE_SEC` | 建议 `30`；设为 `0` 可关闭 | 启动时读取；回退需改配置并重启服务 | 兼容既有部署 |
| 大结果补发降级（批次 3） | `>1 MiB` 断线失败补发 JSON-RPC error `-32000` | 仅断线超限时触发 | 正常在线发送仍按既有 `4 MiB` WS 帧上限 | 兼容既有协议 |

## 6. 回归清单（REG-1–REG-4）

- **REG-1（正常配对与收发）**：配对请求、`bridge.hello`、`bridge.ping`/`bridge.pong` 与常规 `tools/list`、`tools/call` 往返结果与延迟无退化。
- **REG-2（配置兼容）**：读取不含 `BridgeUseProxy` 字段的旧版 `config.json` 时，默认值应为 `true`，且不破坏其他配置项。
- **REG-3（正常停止与退出）**：调用 `Stop()` / `stop()` 主动关闭连接时，客户端应干净退出主循环，不额外触发重连退避或未处理异常。
- **REG-4（TLS 证书校验安全底线）**：`ProbeTlsMetadataAsync` 异步化与 `BridgeUseProxy = false` 时，仍严格校验服务端证书，绝不绕过 `SslPolicyErrors`。

## 7. 量化验收标准（AC-1–AC-6）

- **AC-1（半开判死时效）**：模拟对端停止回帧后，客户端在 `heartbeat_timeout_sec + min(heartbeat_interval_sec, 10s) + 1s` 内主动关闭连接并触发重连（单测使用短超时验证，如 `timeout=0.3s`、`interval=0.1s`）。
- **AC-2（取消异常零误计）**：会话正常退出或由看门狗/心跳触发单次取消时，`hbCts` 自身的取消异常绝不导致 `ReconnectCount` / `reconnect_count` 重复累加（单次断连最多记 `1` 次，主动 `Stop()` 记 `0` 次）。
- **AC-3（TLS 探测非阻塞且节流）**：重连关键路径不再等待 `ProbeTlsMetadataAsync`；连续在 `10 分钟` 内触发多次连接成功时，实际发起的 TLS 探测 HTTP 请求次数不超过 `1` 次。
- **AC-4（代理直连覆盖率）**：`BridgeUseProxy = false` 时，WebSocket、`PairAsync`、`ProbeTlsMetadataAsync` 均显式禁用代理（`ws.Options.Proxy == null` 且 `HttpClientHandler.UseProxy == false`）；默认 `true` 时维持系统默认代理行为。
- **AC-5（批次 2 代际隔离，预留）**：并发断线-重连场景下，`grace` 定时器回调不会误关新 `session_gen` 会话，且重连设备不会抢占其他在线设备的 `_active_device_id`。
- **AC-6（批次 3 补发与降级，预留）**：`>1 MiB` 工具结果在断线期间完成后，重连回放发送轻量错误帧 `-32000 result exceeded replay limit`，且工具本身不被二次执行。
