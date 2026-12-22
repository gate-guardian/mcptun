# mcptun 贡献指南

本指南说明日常开发、评审和验收的标准。设计依据见 [架构决策记录](docs/DECISIONS.md)，历史迁移方案见 [设计归档](docs/archive/README.md)，部署、权限、限额和排障入口见 [技术参考](docs/REFERENCE.md)。

## 1. 开发环境

首期开发和执行验收面向 Linux。进入仓库根目录，使用 [Nix 开发环境](flake.nix) 或已配置的 direnv。格式、检查和测试命令均在仓库根目录执行。

```bash
nix develop
cargo build --workspace --locked
cargo run --quiet --locked -p mcptun -- doctor --dir . --json
```

进入开发环境时，shell hook 会对已有的 `target/` 执行[体积清理](scripts/trim-target.sh)，默认上限为 1024 MiB。运行多个构建或执行隔离验收时，可在进入环境前使用 `MAX_TARGET_MB=4096 nix develop`，或在环境内为本次构建指定独立的 `CARGO_TARGET_DIR`。不要在编译期间清理同一个目标目录。

## 2. 确定改动位置

| 要改变的行为 | 首先查看 | 验证重点 |
|---|---|---|
| CLI 参数、本地服务 | [命令模块](crates/mcptun/src/commands/)、[local.rs](crates/mcptun/src/local.rs) | `up` 和 `join` 的请求能力、告警与实际行为 |
| 工具、Schema、展示文本 | [tools/](crates/mcptun-engine/src/tools/)、[registry.rs](crates/mcptun-engine/src/registry.rs) | 目录、动作权限、结构化结果、公开文本 |
| 工作区身份、路径与写入 | [mcptun-workspace](crates/mcptun-workspace/src/)、[文件变更](crates/mcptun-engine/src/tools/change_files/)、[发布与回滚](crates/mcptun-workspace/src/publication.rs) | 越界拒绝、并发冲突、失败后文件状态 |
| 作业生命周期、Shell、快照 | [任务表](crates/mcptun-runtime/src/jobs.rs)、[队列与观察](crates/mcptun-runtime/src/jobs/)、[执行绑定](crates/mcptun-engine/src/execution/)、[历史作用域](crates/mcptun-engine/src/jobs/scopes.rs) | 排队、等待、复验、归档与磁盘回收 |
| 共享执行原语和结果 | [mcptun-runtime](crates/mcptun-runtime/src/) | 取消、截止、会话占用、受控进程、事件、回执、产物及帧预算 |
| 本地 Profile 与扩展授权 | [profile.rs](crates/mcptun-agent/src/profile.rs)、[extensions.rs](crates/mcptun-protocol/src/extensions.rs) | 本机凭据不出站，权限收缩、扩展替换与重新授权 |
| 本地 Agent 委派 | [工具](crates/mcptun-engine/src/tools/subagent.rs)、[会话](crates/mcptun-engine/src/harness.rs)、[ACP](crates/mcptun-agent/src/harness/acp.rs) | 轮次归属、挂载与设备配额、实时输出、取消确认、失联与进程回收 |
| 上游 MCP | [入口](crates/mcptun-engine/src/tools/mcp.rs)、[实例](crates/mcptun-engine/src/upstream.rs)、[传输](crates/mcptun-agent/src/mcp.rs) | 懒启动、会话隔离、授权过滤、目录变化、取消和媒体取回 |
| 委派交付 | [托管副本](crates/mcptun-workspace/src/worktree/)、[发布与回滚](crates/mcptun-workspace/src/publication.rs) | 父索引不变、基线恢复、源和目标复验、批次回滚、清理归属 |
| 能力收敛及隔离 | [mcptun-sandbox](crates/mcptun-sandbox/src/)、[isolation.rs](crates/mcptun-engine/src/isolation.rs)、[doctor.rs](crates/mcptun-engine/src/doctor.rs) | 启动矩阵、运行期复验、Bubblewrap 探测失败降级 |
| MCP 协商、错误与响应 | [mcptun-mcp](crates/mcptun-mcp/src/) | 本地与远端使用同一套请求和响应语义 |
| 注册、重连、权限变化 | [Agent 会话](crates/mcptun-agent/src/session.rs)、[Relay 状态](crates/mcptun-relay/src/state/)、[WS 入口](crates/mcptun-relay/src/ws_hub.rs) | 连接代际、授权失效、取消与等待表清理 |
| 授权持久化、进程重启 | [Relay 存储](crates/mcptun-relay/src/state/store.rs)、[本机身份](crates/mcptun-agent/src/device.rs) | 注册失败回滚、轮换和撤销跨重启生效、历史和副本归属 |
| 内部通信契约 | [wire.rs](crates/mcptun-protocol/src/wire.rs) | 单版本握手、编码边界、失配与损坏帧 |

Rust 使用 edition 2024、[rustfmt 配置](rustfmt.toml) 和 [workspace lint](Cargo.toml)。默认使用私有模块，跨模块共享先考虑 `pub(crate)`。公共入口由库根导出，不为了测试扩大生产 API。新增依赖先核对 [D01 的依赖方向](docs/DECISIONS.md#d01-九个-crate-与一个二进制)，不通过可选特性或构建依赖绕过门禁。

## 3. 新增或修改工具

同步工具可参考 [find_files](crates/mcptun-engine/src/tools/find_files.rs)，异步工具可参考 [run_command](crates/mcptun-engine/src/tools/run_command.rs)。

1. 在 `mcptun-engine/src/tools/` 定义参数类型，派生 `Deserialize` 和 `JsonSchema`。普通工具参数拒绝未知字段，多动作使用 `action` 或 `kind` 区分。可选参数、默认值和边界由执行代码落实，不能只写进 Schema。
2. 注册处理器返回 `Result<Report, ToolError>`。从强类型结果生成一次[报告](crates/mcptun-runtime/src/report.rs)，前台响应与作业历史共用执行结论。普通文本输出视为成功。错误说明指出可行的下一步，例如重新读取版本、调整预算或重建会话。不要解析展示文本来控制执行。
3. `register` 声明唯一名称、目录门控、说明和注解。同步阻塞操作用 `register_sync`，异步操作用 `register_async`，需要执行上下文时用 `register_async_ctx`。混合工具按有效能力生成说明与注解，并在执行处复验动作权限。
4. 在 [tools/mod.rs](crates/mcptun-engine/src/tools/mod.rs) 声明模块并向 `register_builtin_tools` 注册一次。命令在取得执行槽后复验，持久会话在持锁后复验。复验失败时由持有资源的代码清理受影响的对象。
5. 评审时说明如何确认执行、观察进度、断线恢复、核对测试证据及安全交付。补充成功、非法参数、缺少权限与边界值测试。提交作业的工具还要验证多任务观察、取消和恢复。普通工具不应要求在 Relay、Agent、MCP 层或调度器新增按工具名称分支。

### 权限口径

线上 `Capabilities` 只有 `read`、`edit`、`delete`、`exec`、`net`。`Mutate` 是注册表内部条件 `edit || delete`。目录可见不代表该工具所有动作都可用。

| 目录条件 | 工具 | 动作限制 |
|---|---|---|
| `Read` | `workspace`、`find_files` | 只读，遵守工作区边界与输出预算 |
| `Mutate` | `change_files` | `writes`、`edits`、`moves` 要求 `edit`，`deletes` 要求 `delete`，Diff 正文要求 `read` |
| `Mutate` | `worktrees` | `list` 可见，`checkout` 和 `remove` 要求 `edit`，`diff` 要求 `read`，`apply` 按文件要求 `edit` 或 `delete` |
| 扩展授权 | `mcp`、`subagent` | 仅发布已配置的服务和可用预设。上游调用与 Subagent 轮次各自创建作业。托管副本要求 `edit` |
| `Exec` | `run_command`、`shell` | 执行前复验，`net` 不能单独生效 |
| `Mount` | `jobs`、`read_files`、`search` | 读取与搜索逐项检查来源，仅本挂载显式输出 URI 可免 `read`。`exec` 或扩展授权开放观察与取消，`recover` 还允许 `edit` 或 `delete` |

[文件变更](docs/REFERENCE.md#file-changes)整批预检。覆写、删除及限定行号的替换必须带 `version`。移动目标必须不存在。替换在同一份原文上定位，发布前复核完整摘要，失败逆序回滚。`dry_run` 不得修改工作区。

[文件读取](docs/REFERENCE.md#file-reads)按文件归组 `ranges`，每个文件共享一份预算。读取、[续读](docs/REFERENCE.md#file-reads)和变更使用相同的 [16 位十六进制版本](docs/REFERENCE.md#file-reads)。先校验 `version`，再判断 `known_version`。返回完整行，截断或因预算被跳过的项附带可直接回传的 `next`，单行超出预算时说明所需字节数或硬上限。执行输出采用有界缓冲并标记截断。

### 跨模块评审标准

- **授权与并发**：按 `registry → oauth → pending_calls → audit` 的相对顺序取锁，只获取必要的锁。不跨网络 I/O 持锁。请求绑定已授权上下文，不按公开 ID 二次选路。验证旧连接退出、旧回包及取消不会改变新连接状态。
- **协议演进**：区分展示字段和新增执行语义。验证完整序列化结果恰好达到与超过 1 MiB 两种情况，计入 JSON 转义。错误响应须能结束原请求。版本声明、实际处理和端到端验收必须一致。
- **执行边界**：full-access 仅由宿主显式选择，验证两种模式的授权隔离。sandbox 下不得跳过工作区路径检查、`.git` 写保护、宿主目录授权与身份复验或默认禁网。测试应同时断言返回状态和文件、会话、作业等实际状态。启动降级、单次复验失败、根目录更换分别验证。
- **时限与清理**：区分前台等待、作业截止和传输超时。并发测试优先用信号量或通知控制顺序，外层设置有限等待。涉及归档时验证旧写入已结束，失败时新实例不会加载旧历史。

## 4. 测试放置与运行

| 验证对象 | 放置位置 | 示例 |
|---|---|---|
| 私有字段、状态转换、渲染 | 所属模块 `#[cfg(test)] mod tests`，较大套件移至 `<模块>/tests.rs` | [作业调度](crates/mcptun-engine/src/jobs/tests.rs)、[连接代际](crates/mcptun-relay/src/state/registry/tests.rs) |
| 公开工具契约、跨工具流程 | [tests/engine/main.rs](crates/mcptun-engine/tests/engine/main.rs) 下的行为模块 | [文件操作](crates/mcptun-engine/tests/engine/files.rs)、[作业](crates/mcptun-engine/tests/engine/jobs.rs) |
| HTTP、WSS、授权、重连 | [tests/e2e/main.rs](crates/mcptun-relay/tests/e2e/main.rs) 下的行为模块 | [OAuth](crates/mcptun-relay/tests/e2e/oauth.rs)、[重连](crates/mcptun-relay/tests/e2e/reconnect.rs) |

在现有测试入口下加模块。每个场景独立创建所需目录、文件和监听端口，结束时回收后台任务。名称描述行为，避免审阅批次或临时编号。正常调用使用真实 Agent；需要控制回包或同设备重连时再用 [MockAgent](crates/mcptun-relay/tests/e2e/support/agent.rs)。共用准备步骤放进套件的 `support`，关键断言保留在场景内。

```bash
cargo test --locked -p mcptun-sandbox
cargo test --locked -p mcptun-engine --lib isolation::
cargo test --locked -p mcptun-engine --lib jobs::
cargo test --locked -p mcptun-runtime --lib jobs::
cargo test --locked -p mcptun-workspace
cargo test --locked -p mcptun-engine --test engine files::
cargo test --locked -p mcptun-engine --test engine edits::
cargo test --locked -p mcptun-engine --lib -- tools::change_files:: tools::publication::
cargo test --locked -p mcptun-relay --lib state::registry::tests::
cargo test --locked -p mcptun-relay --test e2e oauth::
cargo test --locked -p mcptun-engine --lib tools::subagent::
cargo test --locked -p mcptun-agent --lib harness::
cargo test --locked -p mcptun-relay --test e2e runtime::subagent
cargo test --locked -p mcptun-relay --test e2e upstream::
cargo test --locked -p mcptun-relay --lib state::store::
cargo test --locked -p mcptun-agent --lib device::
cargo test --locked -p mcptun-relay --test e2e persistence::
cargo test --locked -p mcptun-engine --test engine collection
cargo test --locked -p mcptun-engine --test engine worktrees::
```

ACP 端到端场景用 `sh` 和 `jq` 运行[受控进程](crates/mcptun-relay/tests/e2e/support/acp.sh)。无需外部模型凭据。验收真实 Harness 时，使用独立临时目录和本机预设，核实第二轮沿用上下文、工具活动能增量读取、取消后底层请求结束、关闭会话保留修改。记录 Harness 版本和模型端点类型。

检查实际执行的测试名和数量。筛选结果为零时，先用 `-- --list` 核对路径。复现时可以按完整用例名加 `-- --exact`。不要把固定的测试总数当作长期门禁。

## 5. 提交与验收

**自动检查**：`./scripts/check.sh` 检查格式、依赖边界与门禁回归、Clippy 全目标零警告，并运行当前环境的工作区测试。CI 还会验证 Bubblewrap 网络隔离及探测失败时的权限降级。提交前运行以下检查；最后两条针对已经暂存的内容。

```bash
./scripts/check.sh
git diff --cached --check
git diff --cached --stat
```

涉及执行、能力、会话或作业时，还要按 [CI](.github/workflows/ci.yml) 验证 Bubblewrap。先在默认禁网环境运行全量测试，再通过临时 `PATH` 模拟探测失败，确认所有场景关闭执行与网络权限并保留文件权限。

```bash
(
  set -euo pipefail
  doctor() { cargo run --quiet --locked -p mcptun -- doctor --dir . --json; }
  doctor | jq -e '.sandbox.available and .sandbox.network_isolation'
  cargo test --workspace --locked

  tmp=$(mktemp -d)
  trap 'rm -f "$tmp/bwrap"; rmdir "$tmp"' EXIT
  ln -s "$(type -P false)" "$tmp/bwrap"
  export PATH="$tmp:$PATH"
  doctor | jq -e '.sandbox.available == false and
      (.workspace_check.capability_resolutions | length > 0 and all(.[].resolution;
        .effective.exec == false and .effective.net == false and
        .effective.read == .requested.read and .effective.edit == .requested.edit and
        .effective.delete == .requested.delete))'
)
```

将确实依赖 Bubblewrap 的实机用例放入 `bubblewrap::` 模块。宿主条件不满足时，明确记录未执行的场景。必要时用 `-- --show-output` 查看成功用例的提前返回提示，分享日志前移除凭据、路径和工作区内容。

**人工评审**：对照第 2 节的改动位置和第 3 节的跨模块标准，检查权限、错误与资源清理是否有覆盖，测试是否放在合适的层级，文档示例是否仍可运行。评审说明应包含行为变化、验证命令、实际后端和剩余限制。机械移动与行为变更尽量分开提交。

**文档同步**：快速上手流程变更时更新 [README](README.md)，部署、权限和运行行为变更时更新[技术参考](docs/REFERENCE.md)，工程约定变更时更新本指南，架构边界变更时更新[决策记录](docs/DECISIONS.md)及对应门禁。冻结稿保留为验收基线。
