# mcptun 架构决策记录

本文记录当前架构的职责边界与外部契约。早期提案与迁移记录见[设计归档](archive/README.md)。日常改动可查 [贡献指南](../CONTRIBUTING.md)，快速上手见 [README](../README.md)，部署、权限和运行限额见 [技术参考](REFERENCE.md)。

**适用范围**　当前支持 Linux，工具随项目编译。外部 MCP `2026-07-28`、连接中热更新目录、其他平台的执行后端、跨层取消传播均不属于现行契约。后续引入这些行为时应单独评审。

## D01 九个 crate 与一个二进制

`mcptun up` 和 `mcptun join` 共用 Engine，本地和远端的 MCP 请求共用同一个 JSON-RPC 处理器。将执行、协议、接入和路由分开，能让本地与远端保持相同的工具行为，也让 Relay 可以独立构建。

| crate | 负责 | 允许的直接内部生产依赖 |
|---|---|---|
| [mcptun](../crates/mcptun/src/main.rs) | CLI、进程和本地服务组装 | agent、engine、relay、mcp、protocol |
| [mcptun-agent](../crates/mcptun-agent/src/lib.rs) | 本地配置与挂载组装、出站连接、注册、重连、请求分派 | engine、runtime、protocol |
| [mcptun-relay](../crates/mcptun-relay/src/lib.rs) | 身份、授权、挂载路由、审计、管理面板 | mcp、protocol |
| [mcptun-engine](../crates/mcptun-engine/src/lib.rs) | 挂载、工具适配、执行绑定、持久 Shell、能力收敛、诊断 | workspace、sandbox、runtime、protocol |
| [mcptun-workspace](../crates/mcptun-workspace/src/lib.rs) | 项目与路径解析、文件操作、事务、Git、工作副本及交付 | 无 |
| [mcptun-sandbox](../crates/mcptun-sandbox/src/lib.rs) | Bubblewrap 探测、HOME 授权挂载、Git 保护、命令构造 | 无 |
| [mcptun-runtime](../crates/mcptun-runtime/src/lib.rs) | 任务表、快照、配额、取消与截止、会话占用、进程、输出、报告、事件、回执与产物 | protocol |
| [mcptun-mcp](../crates/mcptun-mcp/src/lib.rs) | 外部 MCP 协商、JSON-RPC、目录匹配、结果封装 | protocol |
| [mcptun-protocol](../crates/mcptun-protocol/src/lib.rs) | 共享数据类型、内部消息与编码上限 | 无 |

Engine 将授权转成读写和网络策略，提供受信任的环境变量及只读挂载。文件工具与执行入口共用工作副本句柄。启动时检查根身份、Git 保护和声明的挂载路径。进程生命周期由 Runtime 管理。

Engine 按挂载持有授权、执行资源、任务资源、扩展、工作区和生命周期。任务表经 `JobHost` 获取配额、回执和失效通知。历史作用域租约及目录选择归 Engine，快照导入和淘汰归 Runtime。工作副本通过 `WorktreeHost` 获取已授权根、宿主目录和受控 Git 路径。旧授权、历史与未交付副本继续使用原有身份和目录。

[路径策略](../crates/mcptun-workspace/src/policy.rs)按操作判断文件可见性。命令按授权访问工作副本内的环境文件。托管副本允许保存和交付 `.envrc`，继续限制 `.env` 等文件的跨副本传递。宿主可为挂载指定完整 HTTPS 域名清单，代理逐跳验证。JVM 从进程独占的监听地址获取代理参数。详见[网络授权](REFERENCE.md#registry-https)。

[依赖门禁](../scripts/check-deps.sh) 检查启用全部特性后的直接和传递依赖，构建依赖也计入生产边界。Relay 的端到端测试可通过开发依赖使用 Agent 和 Engine。任何库都不得反向依赖 CLI。

Relay 从启动配置读取固定公网地址，配对、MCP 和 OAuth 共用该地址。systemd 单独管理隧道进程及凭据。开发环境由项目声明。执行模式由宿主为挂载固定，默认 sandbox。HOME 根只读，已有普通目录按 edit 决定写权限。受限目录按只读或读写级别审批。自动挂载授权绑定项目身份、目录路径、设备号和 inode，托管副本复用父项目的决定。只有明确选择自动挂载后才会为后续命令提供该目录。撤销影响后续启动。包管理器直接维护获准目录，多个项目可共享其中的依赖和工具，写入也会影响宿主后续构建。旧私有 HOME 留给宿主管理员手动取回数据。

## D02 工作区授权与目录匹配

Relay 在 MCP 路由统一校验工作区 Bearer 令牌或 OAuth 授权。管理端口只接受回环地址。旧匿名数据库启动时会被拒绝，管理员应使用独立的 `MCPTUN_HOME` 重新配对。已有认证数据库沿用原有记录，包括撤销状态。

本地服务启动和 Relay 注册挂载时都通过 [MCP 目录转换](../crates/mcptun-mcp/src/schema.rs)生成客户端 Schema。Engine 在注册时按操作裁剪权限和准入规则。客户端目录将共享字段提到对象根部，保留封闭的 oneOf 分支、必填字段和各动作独有的约束。同一工作区的获授权客户端共享一份目录。工具说明、注解和可用动作都取决于有效能力，单靠过滤工具名无法表达逐客户端降权。需要不同权限视图时，优先分别挂载并分别授权。

Relay 验证工作区访问权，向共享 MCP 处理器提供已授权目录和调用回调。目录未命中时，MCP 返回 `-32602` 和结构化拒绝信息，Relay 记审计，不登记等待项、不发调用帧。工具命中后由 Engine 复验动作权限。普通断线期间，已授权客户端仍可列出缓存目录，执行请求返回传输错误。

验证见 [MCP 分派](../crates/mcptun-mcp/src/jsonrpc.rs) 和 [自定义目录与零转发测试](../crates/mcptun-relay/tests/e2e/catalog.rs)。

## D03 内部协议与外部 MCP 分别演进

内部通信协议 v10 和外部 MCP 日期版本各自独立。Relay 和 Agent 成对升级，握手只接受当前版本。双方从首帧起支持 JSON 文本和带 0x01 前缀的 DEFLATE 二进制消息，按压缩前的 JSON 大小执行帧预算。普通工具的参数、说明、展示性元数据和结果由 Agent 交付。目录在 `Hello` 注册时发布，客户端通过下一次 `tools/list` 读取变更。

- `ToolDefinition.extra` 透传 `title`、`icons` 等可选展示字段。拒绝声明未实现的 `outputSchema` 和 `execution`。内部准入表单独传输，不进入 `tools/list`。
- `ToolOutcome` 区分拒绝和报告。报告含 `accepted` 或 `done`、本次调用是否失败、内容块和结构化事实。未知拒绝码降级为 `Unknown`。本地与远程共用 MCP 转换，`2025-03-26` 不输出 `structuredContent`，资源链接降级为文本。恢复键只在工具参数里传一次。
- 按完整消息编码后的 UTF-8 字节计入 JSON 转义和封装开销。握手超限拒绝注册，单次结果超限按 D13 转为产物或保留结论并说明缺失内容。收到损坏帧时，Relay 能可靠关联就结束该请求，否则关闭连接并清理该代际。Agent 收到无法解析的 Relay 消息时断开重连。

外部 MCP 只声明已完成本地与远端验证的版本。当前最高版本为 `2025-11-25`。核对 [版本协商](../crates/mcptun-mcp/src/mcp.rs)、[内部消息](../crates/mcptun-protocol/src/wire.rs) 和 [异常帧测试](../crates/mcptun-relay/tests/e2e/protocol.rs)。

## D04 挂载、连接与授权生命周期

回环地址只限定监听范围。`up` 每次启动签发独立 Bearer 令牌，Relay 默认按挂载认证，管理 API 只接受 `Authorization: Bearer <ADMIN_TOKEN>`。管理页不嵌入凭据。MCP 与管理面在请求带有 `Origin` 时校验来源。

跨设备重名时，Relay 为公开 `mount_id` 自动加后缀。URL、面板配置、OAuth 和审计使用 `mount_id`，发给 Agent 的调用和探测使用 `agent_workspace_id`。同设备重连以 `(device_id, agent_workspace_id)` 匹配，原冲突消失后仍保留已分配的后缀。

| 同一设备身份下发生的变化 | 公开挂载 | 已启用的静态凭据与 OAuth 授权 |
|---|---|---|
| 断线、仅更新普通工具、能力不变或缩减 | 保留 | 保留 |
| 任一有效能力从关闭变为开启、扩展扩权或身份替换、根目录身份改变 | 可沿用原 ID | 轮换静态凭据，移除相关授权 |
| 卸载工作区或撤销设备 | 释放 | 清除静态凭据，移除相关授权 |
| 卸载后再次挂载 | 重新分配 | 重新签发并授权 |

移除授权时保留 Grant 中的其他挂载，集合为空则撤销整个 Grant。相关未兑换授权码失效。确认页提交时，在同一临界区复核已展示的工作区身份、能力和选择范围，发生变化就要求重新确认。

**连接代际隔离**保证旧请求不会被转投到新权限上下文。先校验完整 `Hello` 和实际编码的 `Welcome`，再原子提交注册与授权变化。`Welcome` 只返回新签发或轮换的凭据。授权快照绑定目录、准入规则、`scope_id`、`conn_id` 和发送通道。只向仍存在且通道未关闭的代际表登记，释放锁后发送。响应须匹配连接代际、请求 ID、本地工作区 ID、作用域和响应类型。断线、超时、发送失败和取消都要清理等待项。

注册提交后到返回连接上下文之间没有异步等待点。内存审计队列只在短同步临界区中更新。Relay 按连接代际限制等待项总数，工具和探测在编码前共用同一张表，满载时立即拒绝。Agent 在启动任务前取得执行名额，工具和管理探测分别限流。

Agent 自动重连复用已打开的 Engine 和注册信息。进程重启按 D18、D19 恢复身份，显式重新配对属于新的设备身份。`Superseded` 使旧连接停止重试，并停止其中已被替换或卸载的作用域。`Rejected` 停止重试、等待已受理任务完成。`Revoked` 和本机退出关闭准入、取消任务、等待写入并回收 Shell。离线设备用原有效凭据重连时可收到明确撤销。

验证见 [注册与并发测试](../crates/mcptun-relay/src/state/registry/tests.rs)、[重名与重连](../crates/mcptun-relay/tests/e2e/reconnect.rs) 和 [执行能力恢复](../crates/mcptun-relay/tests/e2e/recovery.rs)。

## D05 Linux 隔离条件决定执行上限

启动时从 `requested` 计算 `effective` 和降级原因。`effective` 始终是请求能力的子集，`net` 依赖 `exec`。隔离条件不足时关闭 `exec` 和 `net`，保留其余已授权动作，启动时提示用 `mcptun doctor` 诊断。

- sandbox 下 Bubblewrap 为每次执行隔离网络命名空间，可写执行还需保护 `.git`。工作副本整体受信任，包含 `.env` 和 `.envrc`。
- sandbox 依赖 Bubblewrap。探测失败时关闭 `exec` 和 `net`，保留已授权的文件操作。
- sandbox 的 `net` 授权仅允许通过[代理](../crates/mcptun-sandbox/src/network.rs)访问固定包仓库的 HTTPS 端口。Agent 通过 `join --review-access` 显式委托本机管理页面审批额外域名。同一任务或 Shell 的同域并发连接合并，任务或 Shell 结束释放临时决定。项目授权按挂载归属、项目身份和精确域名存放于 Agent，托管副本复用父项目授权。Relay 按在线连接更新快照，管理员仅可响应 Agent 生成的审批 ID，设备离线后清除快照。未委托审批时，代理直接拒绝默认列表外的目标。显式域名列表始终严格执行。沙箱内创建回环监听器，将监听描述符交给宿主。宿主核对 CONNECT 目标和 TLS SNI 后连接上游，任务或会话结束时回收代理。
- 启动时关闭的能力在本次 Engine 生命周期内保持关闭。运行期在取得执行名额或会话锁后复验工作副本、Git 和开发环境身份。
- 持久会话的挂载在启动时固定。沙箱的 Git 元数据或授权目录身份发生变化时，终止受影响的会话。撤销授权影响后续启动，已运行的命令和会话需要单独停止。
- HOME 使用只读临时根和固定文件描述符挂载已有普通目录。默认排除身份目录、其他挂载和服务状态。对混有凭据的开发目录及受保护路径的祖先只投影允许的已有子项，避免宿主原子替换文件后旧会话读到新凭据。检查范围限于这些层级。
- full-access 直接使用 Agent 系统账户执行，具有宿主文件、网络、其他项目及 Git 元数据访问权限。只允许从本机 CLI 或 profile 选择，禁止运行时提权和探测失败自动切换。模式及授权规则进入注册身份，变化时更新客户端授权和任务作用域。工作副本身份仍用于定位已保存的副本。
- 两种模式共用执行调度、取消、输出、工作副本选择和 Nix 环境解析。直接文件工具仍遵循工作区边界。

验证见 [能力矩阵](../crates/mcptun-engine/src/isolation/tests.rs)、[挂载测试](../crates/mcptun-engine/tests/engine/bubblewrap.rs) 和 [会话与作业复验](../crates/mcptun-engine/src/engine/tests/)。

## D06 工具由引擎注册和渲染

每个工具拥有参数、输出、执行与渲染。强类型输出让字段变化在编译时可见。注册适配器生成 Schema、校验参数并执行能力检查。工具处理器生成报告，作业历史和前台响应共享同一次执行结果。Schema 内联子类型，保留生成器给出的可空类型、默认值和格式。工具通过注册表直接调用。

`Mount::call` 将[执行报告](../crates/mcptun-runtime/src/report.rs)转换成 `ToolOutcome`。日志截断不改变退出码和终止原因。

`run_command` 的 `allowed_exit_codes` 默认值为 `[0]`。持久 Shell 命令要求退出码为零。直接执行失败返回 `isError: true`，成功查询可以返回失败作业。

调用方选择[验证命令](REFERENCE.md#verification-commands)。项目自带的脚本、参数和 CI 配置可能超出固定清单的范围。命令执行只依据退出码策略和进程终止原因判定结果。调用方根据原始输出或项目生成的报告核实测试覆盖情况。

验证见[目录与 Schema](../crates/mcptun-engine/src/tools/mod.rs)、[作业观察](../crates/mcptun-engine/tests/engine/jobs.rs)、[文件副作用和 Cargo 实测](../crates/mcptun-engine/tests/engine/bubblewrap.rs)及[进度折叠](../crates/mcptun-engine/src/execution/command_output.rs)。

## D07 管理探测独立于工具调用

面板每两秒轮询一次状态。工作区摘要中的目录信息只含 `tool_count`，避免反复传送整套 Schema。按需调用 `POST /api/admin/test-mcp/{mount_id}` 时，Agent 检查根目录可读性和身份，Relay 返回同代际的工具目录、有效能力、探测摘要与往返耗时。

探测不执行具体工具，也不列出工作区文件。成功只证明探测时工作区可达，具体动作仍需通过执行时校验。验证见 [管理端测试](../crates/mcptun-relay/tests/e2e/admin.rs)。

## D08 作业等待、截止与历史隔离

每个作业对应一次执行。`run_command` 和 `shell exec` 经由作业调度器分配 `job_id` 并受 `wait_ms` 前台等待约束，放弃等待不终止后台作业。`jobs cancel` 对运行中作业标记 `cancelling`，只提交一次终态。每个持久 Shell 会话同一时刻只允许一个活跃作业占用，`shell close` 在忙时立即返回 `Busy` 而不等待执行锁。执行中取消或超时会销毁底层进程组并永久作废旧会话 ID。每个作业的 `timeout_ms` 包含排队时间。`shell list` 展示活跃作业与上次报告的目录。`jobs cancel` 可复用观察等待逻辑，等待配额不足时立即返回当前状态。

启用持久化后，入队和结束时原子写入作业快照，包含执行结果和有界输出尾部。同一历史目录重新打开时将未完成的记录标为 `unknown`，不重放请求。新设备作用域不加载旧设备快照。无法解析为当前快照的文件原样保留，跳过加载。

客户端调度并发与依赖。每次执行使用独立请求键、截止时间、取消信号和输出游标。观察多个作业时按 targets 的输入顺序返回。断开连接只结束等待，已提交的任务继续运行。

工作区根目录句柄同时用于身份校验和文件访问。读取和编辑通过 `openat2` 从根句柄打开目标或父目录，创建使用 `RENAME_NOREPLACE`。多文件编辑逐项提交，失败时尝试逆序回滚。Git 子进程自行解析仓库路径，多进程并发修改不享有事务隔离。

运行期以规范路径和根目录句柄对应的设备号、inode 判断换根。作业目录使用本地工作区 ID 和规范路径散列，避免重挂载导致历史位置改变。确认换根后旧实例永久停止接收任务，终止会话，等待旧作业退出，再原子归档历史。新根目录通过正常打开流程重新注册。归档失败时隔离旧记录，后续打开须先完成归档。临时读取错误只影响当前操作。路径散列无法识别停机期间同路径目录被重建的情况。

验证见 [调度测试](../crates/mcptun-engine/src/jobs/tests.rs)、[持久化实现与测试](../crates/mcptun-runtime/src/jobs/persistence.rs) 和 [工作区生命周期](../crates/mcptun-engine/src/engine/tests/workspace.rs)。

## D09 测试按可观察行为组织

私有不变量和字段断言随实现维护。Engine 与 Relay 各保留一个集成测试入口，按行为拆模块，继续支持 `--test engine` 和 `--test e2e`。每个场景独立准备数据，只有依赖前一步状态的断言才放在同一流程。测试辅助代码留在实际使用它的套件内。

Linux 验收覆盖 Bubblewrap 网络隔离及探测失败时的权限降级。具体命令见 [贡献指南](../CONTRIBUTING.md)。

## D10 分类准入

Engine 与 Agent 分别执行分级配额：`Control`（8）、`Query`（8）、`Wait`（每挂载 4 / 每设备 8）与 `Execute`（16）独立记账，超额立即返回 `Busy`。每个 Job 独立取得运行名额。`jobs.observe` 默认立即查询，使用 Query，正数 `wait_ms` 使用 Wait。两种方式共享[观察逻辑](../crates/mcptun-runtime/src/jobs/observation.rs)。

[Relay 等待表](../crates/mcptun-relay/src/state/registry/queue.rs)兼作发送队列。64 个位置分为控制 8、查询 8、普通 48。等待另受挂载 4、设备 8 限制，探测占普通容量。Agent 注册内部动作分类，Relay 和 Agent 共用动作、无动作入口与等待时长分类逻辑，未命中的请求归入执行，重复判别键在构造 JSON 对象前拒绝。Agent 只解析一次强类型参数，按实际类别准入并审计错配。

## D11 放弃等待与取消执行

Agent 收到等待请求的 `Detach` 后，先确认对应观察任务已释放等待名额，再处理同连接的下一次请求。后台作业独立运行。

[`Detach`](../crates/mcptun-agent/src/session/observers.rs) 只释放同代际、同挂载、同作用域和同请求的等待者。未出队的请求直接移除；已交给唯一发送者的请求排入优先通知队列，原调用先发。断线销毁该代际的观察任务，漏送通知时以出队时的剩余传输预算兜底。任何类别的已受理执行都不因此停止。显式 `jobs.cancel` 请求停止执行，撤权终止相应授权范围内的任务。

协议切换时成对升级。验收覆盖主动放弃、传输超时、丢失通知、连接代际替换、重复消息和迟到回包。

## D12 回执独立保留

将[幂等回执](../crates/mcptun-runtime/src/receipts.rs)绑定到同一历史表会让恢复能力随执行量和速度改变。活跃执行、Job 历史、回执及产物独立记账。回执按作用域和调用方提供的键登记，活跃期不淘汰，终态只按自身时间和容量回收。

已受理写入由执行者持有准入名额和回执，调用方断开不能释放键。重试在根身份与权限校验后按稳定请求参数匹配，避免目录或项目清单变更掩盖原执行。终态回执的摘要和错误共用 8 KiB，状态、错误码与对象 ID 独立保留。直接写入另存至多 64 KiB 的结构化结果，供同键重放和 `jobs.recover` 取回逐项状态，超限标明 `details_truncated`。`jobs.recover` 不创建执行，返回 `latest_cursor` 时不代替调用方确认已读事件。

测试覆盖同键并发、异参冲突、写入时断开、排队中止、历史淘汰后恢复和进程重启后的 `unknown`。另见[产物过期后恢复写入回执](../crates/mcptun-engine/src/engine/tests.rs)。

## D13 有界交付与历史回收

[帧预算](../crates/mcptun-protocol/src/wire.rs)按实际路由标识、JSON 转义和 Base64 编码后的总长计算。命令和持久终端保留有界首尾预览，超过内联预算时流式写入挂载独占的[匿名临时文件](../crates/mcptun-runtime/src/output.rs)。折叠日志、大型报告和媒体统一返回 `outputs`。Job 事件用相对时间和引用定位结果。`read_files` 支持按行、按字节和图片预览，`search` 支持文本输出。仅本挂载显式 `mcptun://output/` 引用可免 `read`，工作区路径仍逐项鉴权。文本输出发布时按每 512 个换行记录偏移，按行读取复用摘要并跳到起始行附近。搜索使用独立流式读游标，按关键词分配页内名额。续查重放有序遍历，文件变动后重新查询。交付失败保留原执行阶段、成败和关键事实，禁止将已受理操作改报为拒绝。

执行者完成最后一次快照写入后才允许淘汰。每挂载保留 200 条历史，磁盘单条最多 128 KiB。`join` 新建历史时用文件锁跳过活跃作用域，保留最近创建的 4 个已停用受管作用域。清理仅处理有标记的作用域内的快照与临时文件，未知文件和未托管目录留给本机用户。见[历史回收测试](../crates/mcptun-engine/src/jobs/scopes.rs)。

## D14 本地配置与独立扩展授权

[挂载组装](../crates/mcptun-agent/src/profile.rs)从显式选择的本机配置读取定义，内置能力、MCP 服务工具集、Agent 预设工作区模式分别授权。配置与凭据文件位于挂载目录外。凭据引用在组装时解析一次，注册和后续使用绑定同一快照。

服务与预设身份采用设备实例独立密钥和 HMAC-SHA256。输入包含规范化目标、生命周期、适配器、启动定义、显式环境及实际凭据。展示名、工具白名单和工作区模式单独处理。`*` 表示同一服务当前与未来的全部工具。Relay 只接收[授权集合和指纹](../crates/mcptun-protocol/src/extensions.rs)，管理页及 OAuth 确认页展示各授权域。

变更授权必须更换作用域。缩权保留访问凭据，扩权或身份变化按 D04 重新授权。普通重连复用快照和密钥，跨进程恢复按 D19 执行。密钥轮换在下次注册生效，紧急停用须显式撤权。验证见[本机配置](../crates/mcptun-agent/src/profile/tests.rs)、[授权重连](../crates/mcptun-relay/tests/e2e/reconnect.rs)和[同目录双挂载](../crates/mcptun-relay/tests/e2e/runtime.rs)。

## D15 共享目录中的本地 Agent

支持 `current` 的预设可在共享目录委派。宿主也可将预设限制在 Worktree 中。由 [Engine](../crates/mcptun-engine/src/harness.rs) 持有挂载内的会话和轮次占用，由 [Agent](../crates/mcptun-agent/src/harness.rs) 启动受控进程并解释 ACP。外部程序使用宿主权限，可修改共享文件。内置 `exec` 与外部预设分别授权。

每次 `start` 或 `message` 创建一个顶层 Job，复用等待、回执、日志和取消。`agent_id` 在同一会话内稳定，每轮有独立的 `job_id`。会话从排队开始占用名额，进程回收后释放。`steer` 必须匹配当前轮次且适配器明确支持。ACP 首版拒绝交互授权，不提供实时纠偏或跨进程恢复。

`current` 可直接使用已有依赖和未提交修改。授予 `read` 时，在启动前用 500 ms 预算获取 Git 状态摘要，摘要不能证明改动归属。取消请求发出后，只有收到确认才能报告已取消。无法确认已发出提示的执行结果时，保留最后输出并记录 `unknown`，关闭会话，禁止自动重放。关闭不删除已写入的文件。验证见[工具测试](../crates/mcptun-engine/src/tools/subagent/tests.rs)、[进程测试](../crates/mcptun-agent/src/harness/tests.rs)和[端到端场景](../crates/mcptun-relay/tests/e2e/runtime.rs)。

## D16 本地 MCP 按需发现

授权服务共用一个 [mcp 入口](../crates/mcptun-engine/src/tools/mcp.rs)。[Agent 适配器](../crates/mcptun-agent/src/mcp.rs) 负责 stdio、Streamable HTTP 与内容转换。Engine 按挂载管理连接、独立会话和具体工具授权。按需刷新服务目录，调用前复核工具仍在目录和授权集合中。服务变动无需重新发布 Relay 顶层目录。

共享实例按服务串行复用。独立会话失联后只能重新打开。每次上游调用独立建立 Job，前后台分流前保存大结果。上游已收到请求但无法确认结果时报告 `unknown`。验证见[双传输端到端测试](../crates/mcptun-relay/tests/e2e/upstream.rs)。

## D17 托管副本与显式交付

默认为共享目录，托管副本须授权 `worktree` 并具备 `edit`。Job 登记时分配副本 ID，执行时创建独立检出。固定提交提供原始文件，`base=current` 额外记录工作树覆盖内容和删除状态。根身份、Git 关联、归属与基线保存在副本外，父索引保持原样。Worktree 共享仓库元数据，外部程序仍使用宿主权限。

内置命令与持久 Shell 在原绝对路径挂载选中的工作副本。已有的根目录 Git 元数据保持只读。会话报告返回逻辑路径，程序输出保留进程所见的路径。托管副本使用宿主侧 Git 操作完成审阅和交付。

一次 [diff](../crates/mcptun-workspace/src/worktree/delivery.rs) 冻结逐文件的完整 SHA-256 和可执行位。`apply` 只接受该次审阅中的明确路径。共享[文件事务](../crates/mcptun-workspace/src/publication.rs)复核来源和目标，按文件原子发布，冲突时尽力回滚。并发进程仍可修改文件。`change_id` 只证明版本绑定，无法证明调用者已读完 Diff。

会话和交付操作持有共享文件锁，清理需要独占锁。重启保留可核实的副本并要求重新审阅。旧配对的副本留在本机，新的设备身份无法读取。验证见[公开契约](../crates/mcptun-engine/tests/engine/worktrees.rs)和[ACP 取消场景](../crates/mcptun-agent/src/harness/tests.rs)。

## D18 Relay 授权事务

单个 Relay 独占[本地 SQLite 主库](../crates/mcptun-relay/src/state/store.rs)。配对消费、设备与挂载更新、受影响的 OAuth Grant 变化在同一事务中提交。写盘成功后才发布连接、更新等待表或通知旧连接退出。写盘失败保留原授权。任务分派沿用内存索引。配对、设备、挂载、OAuth 令牌和客户端秘密只保存校验值，绝对到期时间跨重启有效。管理令牌仍单独处理。

设备从离线状态恢复。待确认请求、OAuth 授权码、连接代际、等待表和审计队列仅存在于进程内。数据库版本、完整性、记录校验或认证模式不匹配时停止启动。首次从内存版本升级需重新配对。验证见[存储故障注入](../crates/mcptun-relay/src/state/store/tests.rs)和[授权重启场景](../crates/mcptun-relay/tests/e2e/persistence.rs)。

## D19 本地设备身份

`join` 以规范化的 Relay WebSocket 地址选择[本地身份文件](../crates/mcptun-agent/src/device.rs)。同一目录和地址只允许一个活动 `join`。核验 `Welcome` 后，原子保存设备身份、凭据、独立 HMAC 密钥和挂载绑定。显式配对失败保留旧身份，明确撤销后删除该身份文件。普通凭据轮换保留独立密钥。

绑定覆盖设备、Relay、本地挂载、作用域、根指纹、有效能力与扩展授权。重启重新打开工作区，核验绑定后才复用作用域的 Job 历史和托管副本。全部挂载取得历史租约后再回收停用作用域。活动会话、旧审阅、回执和临时产物不跨进程恢复，未结束任务标为 `unknown`。验证见[设备测试](../crates/mcptun-agent/src/device/tests.rs)和[重启交付](../crates/mcptun-relay/tests/e2e/persistence.rs)。

## D20 批量文件变更

[`change_files`](REFERENCE.md#file-changes) 用四组数组表达一次工作区变更。各项基于同一批预检结果，只有先编辑再移动能共享源路径。原文匹配避免替换结果成为后续替换的输入。短版本用于乐观并发，发布与回滚仍复核完整文件摘要，移动目标禁止覆盖。

预检聚合独立错误，失败零写入。提交失败时按输入记录逆序回滚的实际结果，文本点名需检查的文件。编辑后移动先在新路径发布最终内容，再复核并删除源文件。其他进程可能看到两个路径，跨文件操作没有事务隔离。验证见[公开契约](../crates/mcptun-engine/tests/engine/edits.rs)和[回滚测试](../crates/mcptun-engine/src/tools/change_files/tests.rs)。

## D21 项目集合与执行环境

Engine 以挂载统一分派单项目和集合请求。项目接入沿用现有目录、Git 和 Nix 信息，项目成员授权保存在工作树外。副本按需打开，任务和回执归属挂载。兄弟项目依赖延后。集合成员身份进入授权指纹。任何成员变化都在下次注册时轮换凭据，包括收缩。执行授权覆盖当前工作副本的环境定义及后续修改。发现阶段仅读元数据。命令和持久 Shell 启动时，在选定权限内优先加载根目录的 `.envrc`，其次进入默认 Nix devShell。已有 Shell 保留启动时的环境。Sandbox 通过宿主指定的非受信任 Nix 客户端入口复用宿主 Store。构建和下载遵循宿主 daemon 策略，独立于命令的 `net` 授权。Store 只读挂载，数据库留在宿主。详见[运行说明](REFERENCE.md#project-environments)。

## 决策变更

改变上述取舍时，记录要解决的问题、受影响的契约、迁移代价和验证方式。需要替代已有决策时，保留原编号并指向后继记录。常量调整、命令更新和普通工具增删可以直接更新对应使用文档与测试。
