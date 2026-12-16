# mcptun 分包与工具架构

架构冻结稿 v2.1 · 2026-12-16 · 首期面向 Linux

**目标为 6 个 crate、1 个二进制、1 份内置工具注册表、1 套有效能力模型、1 套通用通信契约。** Engine 计算工作区有效能力、执行工具并渲染文本。Agent 管理出站连接，发布 Engine 生成的目录并转发请求和结果。Relay 负责鉴权、目录路由与审计，沙箱层落实操作系统隔离。只要内部通信协议 v2 保持兼容，新增或演进普通工具只需升级运行该工作区的 Agent。

文档版本为 v2.1，内部 WSS 协议版本为 v2，首期对外声明的最高 MCP 版本为 `2025-11-25`。本文冻结设计和验收标准，实施顺序见第 7 节。

## 1. 范围与取舍

| 范围 | 本期约定 |
|---|---|
| 已确认 | 支持 Agent 独立演进。首期专注 Linux，macOS 和 Windows 后续分阶段接入。 |
| 已确认 | 工具随项目编译。没有第三方插件、外部嵌入 SDK 或旧内部 API 兼容要求。 |
| 保留 | `mcptun` 单二进制和 `join`、`up`、`relay`、`doctor`、`pair`、`status`、`revoke` 七个顶层命令，现有工具边界、编辑事务、核心安全约束和 `$MCPTUN_HOME` 下可选的作业结果持久化。 |
| 以后再做 | MCP `2026-07-28` 完整适配（含 `server/discover`、无状态请求元数据和 `resultType`）、额外 MCP 传输方式、非 Linux 执行后端、连接中热更新工具目录。 |
| 本期不涉及 | 按 OAuth Grant 在同一工作区内二次裁剪工具或能力、跨进程恢复设备身份、持久化 Relay 状态、调整全局 `AGENT_CALL_TIMEOUT`（75 秒）及长任务超时与取消传播。 |

**评判标准**是一次日常改动需要理解多少代码。新增内置工具只涉及该工具的强类型输入输出、渲染函数、一次注册与测试。调整 MCP 响应封装只涉及 MCP 层。替换 Linux 沙箱实现只涉及平台模块和相应的验证。

## 2. crate 边界与权限分层

以下省略五个库的 `mcptun-` 前缀。右栏列出直接的内部生产依赖，集成测试依赖另计。

| crate | 拥有的职责 | 可直接依赖 |
|---|---|---|
| `mcptun` | CLI 参数与配置，进程启动，本地 `up` 组装，隧道管理 | `agent`、`relay`、`engine`、`mcp`、`protocol` |
| `agent` | 出站连接、工作区注册、重连、探测响应、请求并发与帧保护 | `engine`、`protocol` |
| `relay` | 网关、设备与工作区生命周期、授权与失效、目录路由、探测、审计、管理面板 | `mcp`、`protocol` |
| `engine` | 工具注册与执行、有效能力收敛、工作区策略、任务、会话、沙箱 | `protocol` |
| `mcp` | MCP 版本协商、JSON-RPC、HTTP、目录校验与工具结果封装 | `protocol` |
| `protocol` | 两端共用的能力模型、工具契约、WSS 消息、有界编码检查与协议版本 | 无 |

保留 `engine` 与 `agent` 的边界，原因是本地 `up` 和远端 `join` 都使用同一套执行能力。保留 `mcp` 与 `relay` 的边界，原因是本地和远端也共用同一套 MCP 行为。沙箱、作业和每个工具当前只有引擎这一个使用方，先以私有模块组织。

### 从 Batch 1 启用依赖检查

`.github/workflows/ci.yml` 与 `scripts/check.sh` 调用同一份检查逻辑。按 Cargo 解析后的 workspace 包 ID 和依赖类型核对上表允许的直接生产依赖，并检查传递依赖。测试专用的 `dev-dependencies` 单独处理，允许 Relay E2E 引用 Agent。

- `relay` 的生产依赖树中不得有 `engine` 或 `agent`。
- `engine` 不得依赖 `mcp`、`relay`、`agent`，`mcp` 不得依赖 `engine`、`agent`、`relay`。
- `agent` 只使用 `engine` 和 `protocol`。`protocol` 无内部运行时依赖。库不得反向依赖应用入口。
- Batch 1 和 Batch 2 仅临时允许 `protocol → mcptun-macros` 与 `engine → mcptun-macros` 两条既有过程宏依赖。检查仍遍历其依赖，禁止借此引入其他内部包。Batch 3 删除过程宏时同步删除这两条例外。

检查失败时输出违规的依赖路径。`cargo tree -p mcptun-relay -e normal` 用于人工复核。

### 运行路径与权限分层

```text
本地 up      MCP 客户端 → mcp → 本地适配器 → engine
远端 join    MCP 客户端 → relay 鉴权 → mcp → relay 路由 ⇄ agent → engine
注册与重连   engine 计算有效能力并生成目录 → agent 随 Hello 发布 → relay 校验并原子更新
```

`mcp` 在本地与远端两条路径上都接收工作区的工具目录快照和调用函数，统一负责目录检查与结果封装。`relay` 单独构建时，生产依赖树中没有 `engine`、`agent` 或其沙箱代码。单二进制仍包含所有运行模式。

四层职责各自使用以下判断依据。

| 层级 | 职责 | 判断依据 |
|---|---|---|
| Relay 授权 | 客户端能否访问此工作区 | Bearer Token / OAuth Grant |
| Relay 路由 | 工作区是否提供此工具 | Agent 发布的工具目录快照 |
| Engine 执行 | 此次操作是否允许执行 | 本地有效能力、具体参数、工作区策略 |
| Sandbox 隔离 | 进程实际能够访问什么 | 操作系统隔离机制（Bubblewrap / Landlock） |

**一个工作区、一份有效能力配置、一份工具目录。** 同一工作区对所有获授权客户端共享同一份目录，Relay 不按 OAuth Grant 做工具级或能力级二次裁剪。将来同一目录需要不同权限视图时，优先将其挂载为独立工作区。移除 `Capabilities::intersect` 及相关过时注释，保留 `Capabilities` 表达本地请求上限、有效能力、工作区注册、扩权判定及管理与授权展示。

## 3. 现有代码如何迁移

| 当前位置 | 目标位置与改动 |
|---|---|
| `mcptun-cli` | 更名为 `mcptun`，由 `mcptun/src/local.rs` 组装本地 HTTP 服务、MCP 处理器和 Engine。机械改名与业务逻辑改动分提交推进。 |
| `mcptun-mcp-http` | 更名为 `mcptun-mcp`，保留 `jsonrpc`、`http` 和 MCP 会话逻辑，移出本地引擎与工具渲染，补齐目录存在性校验。 |
| `mcptun-protocol/src/mcp.rs` | Batch 1 移入 `mcptun-mcp`。移除 `2026-07-28` 声明，最高声明版本与回退版本均设为 `2025-11-25`，同步更新 README 和 `e2e.rs`。 |
| `mcptun-mcp-http/src/format.rs` | Batch 1 随 MCP 包改名。Batch 2 整体迁入 `mcptun-engine`，本地与远程共用。Batch 3 将渲染下沉到工具模块，删除集中式 `format.rs`。 |
| `mcptun-protocol/src/tools.rs` | 具体参数、Schema、描述、校验、执行错误迁入引擎。协议包保留 `Capabilities`（含 `expands`）、WSS 消息、`ToolDefinition`、`ToolOutcome`、`ToolErrorCode`、`ProbeResult` 与集中式 1 MiB 有界编码检查。 |
| `mcptun-macros` | 移除专用过程宏和跨包生成的分发代码。以显式注册表和少量泛型适配器连接参数、Schema、处理函数与渲染函数。 |
| `mcptun-tools` | 更名为 `mcptun-engine`。按工具组织强类型业务逻辑，集中工作区边界、运行时、有效能力计算、敏感文件扫描与 Linux 平台代码。 |
| `mcptun-relay` | 保留认证与管理职责。工作区记录同时保存 `mount_id`、`agent_workspace_id`、运行时根目录指纹、有效 `Capabilities` 与 `Vec<ToolDefinition>`。WSS 会话引入 `conn_id`，管理探测改用通用只读探测协议。 |
| `mcptun-agent` | 从本地引擎取得有效能力、目录与 `ToolOutcome`，负责目录发布、探活与出站 1 MiB 帧保护。 |

### 引擎内部

```text
mcptun-engine/src/
├── lib.rs                  公开 Engine、CapabilityResolution、配置与诊断入口
├── engine.rs               工作区生命周期、有效能力计算与 Engine::call() 入口
├── registry.rs             显式注册表、能力过滤、boxed async handler 与 allow_in_job 分派
├── error.rs                执行错误及向 ToolErrorCode 的映射
├── workspace/              WorkspaceIdentity、路径边界、写入策略、共享文件操作
├── sandbox/
│   ├── mod.rs              能力矩阵收敛、统一流式敏感文件扫描、受限进程启动与诊断入口
│   └── linux/              bwrap、Landlock、平台探测与进程组管理
├── runtime/                作业调度、会话、取消、超时、输出预算
└── tools/
    ├── mod.rs              注册所有内置工具
    ├── list_dir.rs
    ├── find_files.rs
    ├── read_files.rs
    ├── search.rs
    ├── edit_files/         参数、校验、事务、强类型 Output 与渲染
    ├── run_command.rs
    ├── jobs.rs             工具参数、动作分派与结果展示
    ├── project_context.rs
    ├── git.rs
    ├── worktrees.rs
    └── checks.rs
```

简单工具保留在单文件里，复杂工具按实际变化原因拆开。`tools/jobs.rs` 负责用户能调用的动作，`runtime/jobs` 负责队列、调度、持久化与取消。仅供单个工具使用的逻辑保留在该工具内。跨平台的第一步是收拢 Linux 代码，其他平台在有实际实现时再增加目录。

## 4. 注册表与引擎内部结果模型

**各工具在模块内部保留强类型结构化结果，由注册适配器统一完成渲染。`Engine` 对外返回 `ToolOutcome`，作业编排复用同一调用结果，并独立维护结构化的步骤状态与运行记录。**

每个内置工具自包含强类型 `Args`、`Output`、执行函数与渲染函数。注册适配器负责将成功文本或错误封装为 `ToolOutcome`。

```text
JSON arguments → Typed Args → execute() -> Result<Output, ToolError>
    Ok(output) → render(&Output) -> String → ToolOutcome::Ok { text }
    Err(error) → 映射错误码与说明 → ToolOutcome::Err { status, message }
```

`Args` 实现 `Deserialize` 与 `JsonSchema`。`Output` 使用具体的 Rust 结构体或枚举，消除集中式 `format.rs` 依赖 `val["..."]` 字符串键的耦合。简单工具可直接以 `String` 作为输出，按需为 `Output` 实现 `Serialize`。

引擎维护一份显式注册表，记录 `definition`、工具级 `capability`、`allow_in_job` 与统一的 boxed async handler。泛型注册适配器在边界把同步处理函数（经 `spawn_blocking`）与异步处理函数收敛为同一异步入口。`jobs` 保留 `invoke_tool_step` 走同一注册表分派，共享名称查找、参数解析与能力检查，通过 `allow_in_job = false` 在串行作业与并行调用中同时禁止递归 `jobs`，并移除 `run_command` 与 `checks` 的硬编码分支。

`jobs` 执行 `JobStep::Tool` 后将子工具渲染后的紧凑文本写入共享 `CappedBuffer`。步骤成功与否直接由 `ToolOutcome` 判定，禁止反向解析渲染文本。作业自身的状态字段（`step_results`、退出码、耗时、取消状态、错误码、截断标记）仍以结构化形式维护。

现有 `tests/engine.rs` 属于外部集成测试 crate，无法直接访问 `pub(crate)` 或内部模块。第 3 批按工具逐批迁移时，将 `sha256`、`next_start_line`、`entries`、`diff_truncated` 等字段级断言下沉到引擎内部对应工具与运行时的单元测试中，外部 `Engine::call()` 集成测试保留渲染文本、错误语义与跨工具流程回归。迁移期间若使用仅测试可见的结构化适配器，必须与实际处理函数共享执行路径。第 3 批收尾时删除所有临时测试适配器、`format.rs` 与 `mcptun-macros`，确保生产环境只有一套调用出口。

## 5. Agent 独立升级与协议 v2 契约

### 通信契约与错误语义

WSS 协议由 v1 升至 v2 时，两端同步升级一次。此后只要下述通用契约保持兼容，普通工具增删、参数或描述调整、文本输出优化及展示性元数据扩展都由 Agent 独立交付。引入新的结果模态、交互模式或执行语义时，再显式协商或升级协议版本。

外部 MCP 版本由 `mcptun-mcp` 单独管理。`up` 与远端端点都按 `2025-11-25` 验收 `initialize`、`tools/list` 和 `tools/call`。客户端提出 `2026-07-28` 时，协商响应只能选择已支持的版本。完整适配前，支持列表、默认版本和成功握手示例均不得宣称支持 `2026-07-28`。

| 消息或类型 | 关键字段与前向兼容约束 |
|---|---|
| `ToolDefinition` | `camelCase` 序列化，包含 `name`、`description`、`inputSchema`（Rust 字段 `input_schema`）、`annotations`。用 `#[serde(flatten)] pub extra: BTreeMap<String, Value>` 透传 `title`、`icons` 等展示性元数据。v2 禁止声明未实现能力的 `outputSchema` 或 `execution`。 |
| `WorkspaceRegistration` | `agent_workspace_id`、`name`、展示用 `root_label`、运行时根目录指纹、有效 `Capabilities`、`tools: Vec<ToolDefinition>`。 |
| `InvokeTool` / `ToolResult` | 请求携带 `request_id`、`workspace_id`、`tool`、`arguments`。响应携带相同的两个 ID 及 `outcome: ToolOutcome`。双向 `workspace_id` 均使用 `agent_workspace_id`。 |
| `ToolOutcome` | `Ok { text: String }` \| `Err { status: ToolErrorCode, message: String }`。`ToolErrorCode` 含 `PermissionDenied`、`Conflict`、`InvalidInput`、`IoError`、`InternalError`、`OutputTooLarge` 与 `#[serde(other)] Unknown`。未知错误码保留消息，记为审计 `error` 并返回 MCP `isError: true`。 |
| `ProbeWorkspace` / `ProbeResult` | `RelayMessage::ProbeWorkspace { request_id, workspace_id }` 与 `AgentMessage::ProbeResult { request_id, workspace_id, result: ProbeResult }`。同样使用 `agent_workspace_id`。`ProbeResult` 为 `Ok { sandbox: String }` \| `Err { message: String }`。 |

MCP 与路由层采用统一的错误映射。

| 场景 | 返回结果 | 转发给 Agent |
|---|---|---|
| 未通过身份认证 | HTTP 401 | 否 |
| 无工作区访问权 | HTTP 403 | 否 |
| 工具未在已发布目录中 | JSON-RPC `-32602`（`Unknown tool`，提示重新调用 `tools/list`），Relay 记录拒绝审计 | 否 |
| 已发布工具对应的 Agent 离线 | 立即返回传输错误 | 否 |
| 工具内细粒度权限拒绝（如 `checks run`、`edit_files delete`） | `isError: true` | 是 |

### 已授权调用与等待请求

Relay 对每个 MCP 请求按 `registry.read → oauth.read` 的锁序只获取一次 `AuthorizedWorkspaceContext`（仅 OAuth 路径需要第二把锁），并在进入 `mcptun-mcp` 之前释放所有读锁。上下文绑定授权结果、`mount_id`、`agent_workspace_id`、`device_id`、`conn_id`、有效能力、不可变工具目录快照和该连接的发送通道 `tx`。离线时保留最后的目录快照，无活动通道。

1. `tools/list` 读取已授权的目录。`tools/call` 由共享 `mcptun-mcp` 在同一份目录内精确匹配名称；未命中时返回 JSON-RPC `-32602` 并携带可选的结构化拒绝信息（如被拒工具名），由 Relay 直接记录拒绝审计，无需额外回调或二次解析 JSON-RPC，不登记等待项，也不向 WSS 发送任何调用帧。
2. 等待表按连接代际组织为 `HashMap<ConnId, HashMap<RequestId, PendingCall>>`，仅在连接生效时创建对应代际表。在线调用在调用回调内锁住 `pending_calls`，核对上下文 `conn_id` 对应的代际表仍存在（禁止自动创建）且 `!tx.is_closed()` 后再登记 `request_id`，保存设备、本地工作区 ID、预期响应类型 `Tool` 或 `Probe` 和回复通道。管理探测使用管理员鉴权，复用同一代际表与清理路径。
3. 释放 `pending_calls` 锁后才执行 `tx.send().await` 并等待响应，全程使用上下文绑定的通道，禁止按 `mount_id` 重新查找并改投新连接。`ws_hub` 的所有退出路径（普通断线、重连替换、设备撤销、`Welcome` 发送失败）都必须先关闭或释放 `out_rx`，再清理 `pending_calls` 中整张 `conn_id` 代际表，与登记共享同一把锁，防止已淘汰代际继续接纳等待项。单次发送失败、超时或取消时移除对应的 `(conn_id, request_id)`，重复清理保持幂等。
4. 响应由收到它的 WSS 连接提供 `conn_id`。Relay 同时核对请求 ID、连接代际、`agent_workspace_id` 和预期响应类型，全部匹配才交付。当前连接上可关联但类型或工作区不符的响应以协议错误结束该请求。没有匹配等待项的迟到、重复或旧代际响应不得影响其他请求。

### 有界帧保护与异常帧处理

`mcptun-protocol` 为双方的所有出站消息提供统一的有界编码。按完整消息最终序列化的 UTF-8 字节数检查 1 MiB（`MAX_FRAME_BYTES`）上限，计入 JSON 转义和封装开销，实际发送同一份编码结果。入站同时限制单帧和完整消息大小。首期不增加应用层分片。

| 出站消息超限 | 处理 |
|---|---|
| `Hello` | Agent 在发送前报告配置超限并停止无效重试。 |
| `Welcome` | 提交前拒绝握手，保留旧连接和全部原状态。 |
| `InvokeTool` / `ProbeWorkspace` | Relay 仅拒绝当前请求，确保无残留等待项。 |
| `ToolResult` / `ProbeResult` | Agent 保留关联 ID，分别替换为有界的 `OutputTooLarge` 或探测错误，重新校验大小并保持连接。 |

双向解码容忍未知可选字段和可降级错误码。Relay 收到损坏的 `AgentMessage` 时，若能可靠识别本连接的等待请求，立即以协议错误结束该请求。无法可靠识别时关闭该连接，清理该代际的等待项。Agent 收到无法解析的 `RelayMessage` 时主动断连，进入正常重连流程。协议错误不得静默等待 75 秒超时。

### 工作区身份与作业历史

| 标识 | 用途与生命周期 |
|---|---|
| `agent_workspace_id` | 本地工作区配置 ID。Agent 用它查找 Engine，Relay 以 `(device_id, agent_workspace_id)` 匹配重连前的挂载。 |
| `mount_id` | Relay 全局公开挂载 ID，用于 `/d/{mount_id}/mcp`、OAuth 授权与审计。挂载持续期间跨连接稳定。 |
| `conn_id` | Relay 为每次 WSS 连接分配的递增代际 ID，用于请求关联和断线清理。 |

Engine 在打开根目录时构建 `WorkspaceIdentity`。运行时身份与持久化目录各有用途，分别计算。

| 用途 | 计算与使用 |
|---|---|
| 运行时根目录身份 | 用规范路径和 Linux `(st_dev, st_ino)` 生成指纹，绑定会话、作业和注册信息。保留打开的根目录句柄，在探测与执行前核对当前路径仍指向原目录。`root_label` 仅供展示。 |
| 作业持久化命名空间 | 使用 `$MCPTUN_HOME/jobs/<sanitized_workspace_id>-<canonical_path_hash>/`。对规范路径的原始字节做 SHA-256，不将 `st_dev`、`st_ino` 或 Relay 分配的后缀写入目录名。相同本地 ID 挂载不同路径时历史分离，重挂载引起的设备号变化不会改变历史位置。 |

检测到根目录被替换时，按以下顺序隔离旧历史后再启用新实例：先停止旧工作区接收新任务，再终止旧会话和作业确保不再写入原持久化路径，随后在同一文件系统内将原作业目录原子重命名为 `$MCPTUN_HOME/jobs/<namespace>.archived-<uuid>/`（UUID 后缀避免时间戳冲突），最后由新 Engine 创建空白作业目录。归档失败时禁止新 Engine 自动载入旧目录并返回明确诊断，不自动删除历史数据。路径散列只定位历史文件，仅凭路径散列无法判断停机期间同一路径是否换根，也不得据此恢复设备身份或授权。

### 握手提交与连接替换

1. 校验协议版本、凭据、必填字段、非空工作区列表、同一 `Hello` 内的 `agent_workspace_id` 唯一性和每个工作区内的工具名唯一性。
2. 根据当前注册状态准备候选变更。先保留同设备已有的 `mount_id`，即使原冲突已消失也不收回后缀。跨设备重名时自动追加后缀，在既有挂载和本次候选集中检查唯一性。维护 `mount_id` 与 `(device_id, agent_workspace_id)` 的双向映射。
3. 用候选挂载、最终凭据及全部字段构造真实 `Welcome`，完成序列化和 1 MiB 校验。准备或校验失败时不消耗 `pair_token`，不修改注册和授权记录，不关闭旧连接。
4. 候选变更与提交须基于同一状态。按 `registry → oauth → pending_calls` 锁序原子提交配对、连接替换、工作区目录、授权失效，以及新建 `conn_id` 等待表并移除被替换的旧 `conn_id` 等待表。释放锁后终止被替换的连接，发送已校验的 `Welcome` 字节。
5. 提交后发送失败时先关闭或释放 `out_rx`，再调用 `disconnect_device(device_id, conn_id)`（`ws_hub` 所有退出路径均遵守此顺序）。首次配对也不能留下错误的在线状态。该清理只结束对应连接，不回滚已提交的授权失效，不恢复一次性配对凭据。首次配对未收到设备凭据时提示重新配对。

旧连接退出时，只有 `conn_id` 仍为活动代际才可将设备置为离线。所有清理只作用于对应设备和代际的等待项。旧连接退出、迟到回包和重复清理均不得改变新连接状态。

### 授权确认与失效

`Capabilities::expands` 比较两次注册的有效能力。任一位（含 `read`、`edit`、`delete`、`exec`、`net`）从 `false` 变为 `true` 即判为扩权，即使同时收紧了其他能力。

授权确认页按一次读取生成展示内容和 `OAuthPendingAuth` 快照，记录每个 `mount_id` 对应的有效能力与运行时根目录身份。`authorize_post` 只接受页面展示过的选择。“全部工作区”对应展示时的集合。提交时按 `registry.read → oauth.write` 锁序比对所选工作区快照，并在同一临界区内消费确认记录、签发授权码。能力或身份变化、挂载消失、全选集合变化时不签发授权码，刷新页面与确认凭据，要求用户重新确认。

扩权、换根、卸载或撤销设备时，在同一写锁事务内更新注册状态、轮换或清除静态 Bearer Token、失效相关的未兑换授权码和待确认快照。受影响的 OAuth Grant 移除对应 `mount_id`，其余工作区继续有效。列表为空时撤销整个 Grant。访问和刷新均以更新后的 Grant 为准。待确认页面失效后，即使提交处理已开始也必须重新确认。

| 场景 | `mount_id` | 静态 `mcp_token`（启用认证时） | OAuth 授权状态 |
|---|---|---|---|
| 普通断线 | 保留（快照仅驻留内存） | 保留 | 保留（调用返回离线错误） |
| 重连且能力不变 | 保留 | 保留 | 保留 |
| 重连且仅新增普通工具 | 保留 | 保留 | 保留 |
| 重连且能力缩减 | 保留 | 保留 | 保留 |
| 重连且能力扩大（含混合变更） | 保留 | 强制轮换 | 移除该工作区并失效在途授权 |
| 同名工作区更换根目录身份 | 可复用 | 强制轮换 | 移除该工作区并失效在途授权 |
| 工作区卸载 | 释放 | 失效 | 移除该工作区并失效在途授权 |
| 设备撤销 | 释放 | 失效 | 移除所属工作区并失效在途授权 |
| 卸载后重新挂载 | 重新分配 | 重新签发 | 重新授权 |

本期仅保证同一设备身份下的网络断线重连。Agent 在进程内保留 `device_token`，Relay 在内存中保留注册快照。普通断线时，已授权客户端仍可列出最后一次成功注册的目录。重连后，下一次 `tools/list` 返回新快照，继续声明 `listChanged: false`。重新启动 CLI 并重新配对不属于同身份重连。

### 管理探测与面板轮询

`GET /api/admin/status` 的 `WorkspaceSummary` 仅新增 `tool_count`，不携带工具名称列表或完整 Schema。面板保持 2 秒轮询，CLI 的 `mcptun status` 继续使用同一份 `StatusSnapshot`。

面板按钮改为 `Workspace Probe`。`POST /api/admin/test-mcp/{mount_id}` 保留管理员鉴权与本地访问限制，默认超时 5 秒。Agent 通过 Engine 校验根目录存在、可读且身份一致，返回沙箱模式或错误摘要，不调用具体工具，不返回文件名或敏感路径。Relay 在响应中补充往返耗时，以及发出探测时同一代际的目录与有效能力。切换连接后旧探测失效，禁止将旧探测结果与新目录拼接。

## 6. Linux 首期约束与有效能力模型

**允许工作区降级运行，禁止安全保障降级。** CLI 参数定义请求上限 `requested`。Engine 根据工作区路径与主机沙箱检测统一计算 `effective`，保持 `effective ⊆ requested` 和 `effective.net => effective.exec`。工具目录、描述、注解、执行校验、`Hello` 注册与扩权判定均以 Engine 提供的有效能力为准。

引擎内部维护 `CapabilityResolution { requested, effective, restrictions }`，其中 `Restriction` 覆盖 `SandboxUnavailable`、`WritableExecUnsupported`、`ReadOnlyIsolationUnavailable`、`NetworkIsolationUnavailable` 与 `SensitiveFileMaskingUnavailable`。`restrictions` 仅用于 CLI 启动告警与 `doctor` 诊断，不进入内部协议，也不新增 `--strict` 或 `--require-exec` 等额外 CLI 参数。

### 注册时的能力收敛

未请求 `--allow-exec` 时，`exec` 与 `net` 均为 `false`。请求执行时使用以下矩阵。

| 沙箱环境 | 满足条件 | 有效 `exec` | 有效 `net` |
|---|---|---|---|
| Bubblewrap | 满足命名空间、只读/可写、`.git` 锁定、默认禁网（TCP + UDP）与敏感文件掩蔽要求 | 开启 | 按请求 |
| Bubblewrap | 任一必要隔离条件不满足，包括扫描不完整或无法全部掩蔽 | 关闭 | 关闭 |
| Landlock | 任一条件成立即关闭，包括 `ABI < 3`、未显式 `--allow-net`、请求可写（`edit`）、存在敏感文件或扫描失败/超限 | 关闭 | 关闭 |
| Landlock | `ABI >= 3`、只读、显式 `--allow-net` 且完整扫描无敏感文件 | 开启 | 开启 |
| Unavailable | 任意 | 关闭 | 关闭 |

默认禁网必须同时覆盖 TCP 与 UDP。本期 Landlock 后端要求具备 ABI v3 的文件截断限制，现有 TCP 限制不足以满足默认禁网要求。本期不实现 Landlock UDP 隔离，未来后端具备并验证完整网络隔离能力后再开放默认禁网执行。`doctor` 优先提示安装 Bubblewrap，不引导用户通过开放网络来换取执行能力。

注册时若 `exec` 被关闭，目录隐藏 `run_command` 与 `jobs`。`checks` 保留 `discover` 与 `preview`，拒绝 `run`。`edit_files`、`worktrees` 和只读工具仍按各自的能力门控。混合型工具的描述反映有效动作。`up` 与 `join` 逐工作区打印请求能力、有效能力和降级原因，提示使用 `mcptun doctor`，其余已授权功能继续可用。

### 扫描与运行期复验

`effective` 由 `resolve(requested, startup_environment)` 在注册时确定，并在整个注册周期内保持不可变；单次操作是否允许执行则由 `execution_allowed = effective.exec && runtime_preconditions_satisfied` 在运行期逐次复验。启动时已关闭 `exec` 的工作区禁止在周期内自动恢复，必须重新计算能力并注册。运行期复验失败只拒绝当前操作或终止受影响会话，不修改 `effective`；后续复验重新满足条件时，允许在既有 `effective` 上限内执行新请求。

| 场景 | 处理方式 | 是否修改 `effective` |
|---|---|---|
| 根目录身份改变 | 停止整个工作区服务，隔离旧历史并要求重新初始化注册 | 结束当前注册周期 |
| Bubblewrap 会话出现新增敏感文件 | 终止并移除旧会话，拒绝本次命令，允许重新创建会话 | 否 |
| 扫描超限或读取失败 | 拒绝当前操作，终止受影响会话 | 否 |
| Landlock 发现敏感文件 | 拒绝当前操作，终止受影响会话 | 否 |
| 后续复验重新满足隔离条件 | 允许在既有 `effective` 上限内执行新请求 | 否 |
| 启动时已关闭 `exec` | 禁止运行期自动恢复，须重新计算能力并注册 | 否 |

统一的流式扫描器在初始能力计算和每次运行期复验时使用同一套规则。

1. 移除原有 2000 个目录、64 个文件、6 层深度的静默截断，保留有界资源预算。超限、权限错误或扫描不完整时拒绝执行，禁止用部分结果批准执行。
2. `.env.example`、`.env.sample`、`.env.template`、`.env.dist` 保留模板例外。其余 `.env`、`.envrc`、`.env.*` 文件由 Bubblewrap 全部掩蔽，任一掩蔽失败即拒绝。Landlock 发现首个敏感文件就停止扫描并拒绝执行。
3. `.git`、`target`、`node_modules` 等目录只有在执行环境中同样不可访问时才可跳过。

| 复验时机 | 处理规则 |
|---|---|
| 一次性 `run_command`、`checks run`、`start_session` | 创建沙箱前复验根目录身份、当前能力与敏感文件。按本次扫描结果建立隔离，记录持久会话实际掩蔽的路径集合。 |
| 串行或并行作业 | 每个步骤从队列取出、实际执行前重新校验根目录、权限和敏感文件。复验失败则拒绝该步骤，记录失败原因，不能沿用排队时的检查结果。 |
| `session_command` | 在会话串行锁内、向现有 Shell 写入命令之前重新扫描。扫描失败、超限、身份不符或 Landlock 发现敏感文件时，终止受影响的会话并拒绝命令。 |
| Bubblewrap 持久会话出现未掩蔽的新敏感文件 | 原会话的挂载集合在创建时确定，后续扫描无法给现有进程补加掩蔽。立即终止并移除过期会话，拒绝本次命令，提示重新调用 `start_session`。新会话在新命名空间中重新建立全部掩蔽。 |

复验覆盖命令和步骤的执行边界。扫描不是持续监控，不能保证已经运行的进程在两次检查之间动态获得新增文件的掩蔽。会话终止后不自动重放命令。

同一设备身份重新注册时，若 Engine 重新计算后 `exec` 从关闭变为开启，按第 5 节处理扩权。例如在测试中以同一个 `device_token` 重连并上报更高有效能力，旧静态 Token 必须失效，相关 OAuth 授权须重新确认。此场景不依赖 CLI 自动保存设备身份。

首期继续保留输出预算、截断续读游标、编辑事务与 sha256 前置条件、任务取消与会话超时，并将内核探测、进程组清理、Shell 约定与系统路径收拢到 Linux 平台模块。

## 7. 实施顺序与验收

每批保持工作区可构建、可测试。机械改名与逻辑修改分开提交，路径、命令和版本示例随对应批次同步更新。以下各项为实施验收条件。

### Batch 1 · 建立依赖边界

完成第 3 节的三个包及目录改名。`local.rs` 和本地服务组装迁入 `mcptun`，MCP 类型迁入 `mcptun-mcp`。解除 Relay 到 Engine 的生产依赖，更新外部 MCP 版本声明和 E2E。

- `.github/workflows/ci.yml` 与 `scripts/check.sh` 从本批起运行第 2 节的依赖门禁。验证直接违规、传递违规均报错，Relay 测试依赖 Agent 仍可用。
- `up` 和远端以 `2025-11-25` 完成初始化、列举与调用。请求暂不支持的版本时，协商响应不得回显为已支持。README 示例与测试保持一致。

### Batch 2 · 切换内部协议 v2

先将现有 `format.rs` 整体移入 `mcptun-engine`，暂用原有定义生成器。两端同步切换 v2，移除 `Capabilities::intersect`，实现第 5 节的注册、鉴权、路由、等待清理、工作区身份、探测与面板契约。

- 只在测试 Agent 声明 `diagnostics`，真实 Relay 能列举扩展元数据并返回其文本。未知工具返回 `-32602`，MCP 通过结构化拒绝信息交由 Relay 记录审计（无需二次解析 JSON-RPC），断言零 `InvokeTool` 帧、零新增等待项。已发布工具的动作权限失败仍返回 `isError: true`。
- 覆盖跨设备重名、同设备断线重连保留 URL 和凭据、换根与扩权失效、部分 Grant 保留、授权确认期间变化、未兑换授权码失效。核对同名不同路径作业历史隔离、设备号变化不改变历史目录名，以及确认换根时停止旧写入后原子归档为 `.archived-<uuid>`（归档失败拒绝载入旧目录）。
- 在请求登记、发送、断线与重连之间控制执行顺序。验证 `pending_calls` 按 `conn_id` 代际拒绝已淘汰/替换/撤销连接的登记、`ws_hub` 各退出路径（含 `Welcome` 发送失败）先关 `out_rx` 再清理等待表、无孤儿等待项、旧回包不能完成新请求。覆盖响应类型、工作区和连接代际不符，以及双向损坏帧。
- 覆盖实际编码恰好 1 MiB 和超过 1 MiB 的消息，包括 JSON 转义。超限握手不改变原状态，提交后发送失败无错误在线态，单次结果超限不影响下一次调用。
- `mcptun status` 与面板轮询只增加 `tool_count`。按需探测须验证同代际、5 秒超时、无文件名及无具体工具依赖。

### Batch 3 · 重建工具架构

按第 4 节逐个迁移 11 个工具的 `Args`、`Output`、执行和渲染函数。显式注册表统一直接调用与 `invoke_tool_step` 分派，作业日志使用紧凑文本。

- 迁移原 `tests/engine.rs` 的字段断言并保留外部文本与错误回归。覆盖各权限组合、同步与异步调用、作业串行与并行，以及递归 `jobs` 拒绝。新增异步工具无需修改作业分派。
- 删除临时适配器、集中式 `format.rs`、`mcptun-macros` 和依赖门禁的两条过渡例外。验证 workspace 收敛为六个 crate，`protocol` 无内部依赖。

### Batch 4 · 完善 Linux 执行边界

实现第 6 节的 `CapabilityResolution`、平台隔离、默认禁网、有界扫描、运行期复验与 `doctor` 诊断。完成 README、AGENTS 和 CI 验收说明。

- 纯逻辑测试覆盖启动能力矩阵与运行期复验规则（`effective` 周期内不可变、启动禁用的 `exec` 不自动恢复）。实机测试分别记录 Bubblewrap 与 Landlock 的可用、降级及因宿主条件跳过的场景。
- 验证大目录完整扫描、预算耗尽、读取失败、Bubblewrap 成功及失败掩蔽、Landlock 遇敏感文件拒绝。验证排队后条件变化、持久会话新增敏感文件时旧会话终止且命令未写入，重建会话时重新掩蔽，以及临时扫描异常或 Landlock 敏感文件移除后既有 `effective` 上限内的后续执行可恢复。
- `./scripts/check.sh` 通过。核对 `doctor`、本地 `up`、远端 `join` 的有效能力、工具目录及执行结果，验证同身份重连恢复执行能力触发重新授权。

## 8. 对部署和使用的影响

| 变更 | 对使用者的影响 |
|---|---|
| 首次协调升级至 v2 | 需要安排一次两端共同升级。后续新增或演进普通工具时，Relay 可继续运行原版本。 |
| 稳定重连与扩权重新授权 | 同身份断线重连保留既有工作区 URL 与凭据。能力扩大或根目录更换时，该工作区的旧静态 Token 与 OAuth 授权失效，需要重新授权。 |
| 管理面板改用 `Workspace Probe` | 状态轮询只增加工具数量。管理员可按需查看往返耗时、沙箱与缓存目录，探测结果不包含工作区文件名。 |
| 外部 MCP 版本 | 最高声明版本为 `2025-11-25`。`2026-07-28` 完整适配单独推进。 |
| 默认禁网与敏感文件保护 | Bubblewrap 能完整掩蔽敏感文件且满足其余隔离条件时仍允许执行。Landlock 在默认禁网或发现敏感文件时禁用执行。两种后端扫描不完整时均拒绝执行，其他已授权功能继续可用。 |
