# mcptun 工具设计

**工作稿，2026-12-18**　[T01 文件变更](#t01-文件变更)、[T02 文件读取](#t02-文件读取)、[T03 搜索与发现](#t03-搜索与发现)、[T04 项目上下文与 Git](#t04-项目上下文与-git)及 [T06.1 验证命令与测试证据](#t061-验证命令与测试证据)已[验收](#验收记录)。下一项讨论 [T05 作业观察与文本产物](#t05-作业观察与文本产物)。已发布的行为见[技术参考](../REFERENCE.md)，架构约束见[决策记录](../DECISIONS.md)。

## 设计目标

**Batch First** 是已确认的方向。Agent 已经知道要读哪些文件、查哪些符号或改哪些位置时，应该能一次表达这组意图。需要根据上一步结果作判断时，由调用方决定下一步。用完成真实任务所需的往返、纠错和输出量衡量改进。

保持工具面精简。专用能力优先通过已授权的本地 MCP 和 Agent Harness 扩展。接口可以重设计，无需保留新旧两套入口。`share` 暂缓。

沿用[执行正确性标准](ARCHITECTURE-NEXT.md#设计标准)和现有权限边界。工具目录依挂载的有效授权发布，执行时仍独立校验。多个客户端可以共享挂载，不能把某次读取当作其他调用方已读文件的证明。工作区路径策略、沙箱和外部程序的信任边界保持不变。

## 定稿与实施

每项按「待讨论 → 讨论中 → 已定稿 → 实施中 → 已验收」推进。可单独交付的子项独立标记。定稿时写明选择、理由、调用示例、返回值、权限、限额和失败后的下一步。实施时同步代码、测试与使用文档，验收后在对应条目记录证据。未决项保留问题，不预设答案。

| 编号 | 状态 | 现有入口 | 需要解决的问题 |
|---|---|---|---|
| [T01](#t01-文件变更) | 已验收 | `change_files` | 如何一次表达多文件变更，避免误覆盖并定位整批错误？ |
| [T02](#t02-文件读取) | 已验收 | `read_files` | 多文件、多切片如何共享预算？版本、行范围和续读位置如何交给下一次调用？ |
| [T03](#t03-搜索与发现) | 已验收 | `search`、`find_files`、`list_dirs` | 多个查询如何共享遍历、去重、归属匹配结果，并区分无命中与未搜完？ |
| [T04](#t04-项目上下文与-git) | 已验收 | `list_dirs`、`read_files` | 初次进入项目如何复用目录浏览和批量读取？哪些 Git 操作需要独立授权？ |
| [T05](#t05-作业观察与文本产物) | 已实现 | `jobs`、`jobs.read_artifact` | 如何统一快照和增量观察的任务结论，公平交付多路输出，直接阅读文本产物？ |
| [T06](#t06-命令执行) | 1 项已验收 | `run_command`、`jobs` | 如何选择验证命令、表达批量执行、区分等待结束、执行结束和测试证据？ |
| T07 | 待讨论 | `mcp`、`subagent`、`worktrees` | 如何减少发现和委派的往返，同时保留预设授权、会话归属和显式审阅交付？ |
| T08 | 待讨论 | `tools/list` 与跨工具流程 | 各权限下发布的动作、参数和注解是否准确？端到端的调用成本是否降低？ |

编号表示讨论顺序。各项实施时就检查目录与权限，T08 汇总验证整条工作流。

## 跨工具候选约定

下表用于逐项评审。已经定稿的工具以对应条目为准，其他工具仍可独立裁决。

| 主题 | 候选约定 | 检验方式 |
|---|---|---|
| 批量入口 | 高频同类操作使用同构数组，单项传一个元素。暂不新增通用 `batch` | 调用方凭目录即可构造请求，批量读不要求 `exec`，无需创建 Job |
| 结果归属 | 每项有稳定的输入位置或标识。查询保留成功项，文件变更整批预检 | 改变完成顺序仍能定位失败项。明确单项失败、部分成功和顶层 `isError` 的关系 |
| 共享预算 | 优先保留各项结论，正文按目标公平分配，短目标让出余量 | 大文件放在首尾时小文件都能读到。超长单行返回所需预算，游标只越过已交付内容 |
| 纠错 | 错误给出位置、必要证据和可执行的下一步。只在诊断时提示近似匹配 | 能分清改参数、重读、原样重试、查回执、检查实际状态与停止重试 |
| 输出 | 结构化结果承载版本、状态、证据和续读位置。正文只传一份 | 仅看文本也能判断结果。超限时保留关键事实，按需取回[已留存的内容](../REFERENCE.md#artifact-retrieval) |
| 默认值 | 显式传入默认值不改变结果含义和结构 | 对同一失败 Job 比较 `wait(job_id)` 与显式 `wake_on="done"`，两者都能在相同位置读到失败结论 |

## T01 文件变更

一次 `change_files` 请求可以同时新增模块、修改调用点、移动文件和删除旧测试。整批共享预检、预览、提交和幂等回执。任一前置条件在预检时不成立，整批零写入。

### 现行契约

[参数定义](../../crates/mcptun-engine/src/tools/change_files/mod.rs)按权限发布。[预检](../../crates/mcptun-workspace/src/changes/preflight.rs)解析路径并锁定快照，[替换](../../crates/mcptun-workspace/src/changes/replace.rs)在原文上定位。[发布与回滚](../../crates/mcptun-workspace/src/publication.rs)与 Worktree 回写共用。顶层 `request_key` 支持[幂等恢复](../DECISIONS.md#d12-回执独立保留)，操作上限见[技术参考](../REFERENCE.md#runtime-limits)。

### T01.1 入口与参数

**已定稿，采用方案 D**　文件变更的唯一入口定名为 `change_files`。名称与 `find_files`、`read_files` 一致，涵盖新建、覆写、局部编辑、移动和删除。`worktrees.apply` 仍专用于交付已审阅的副本变更。

按操作类型分组，每组有固定的参数结构。调用方只填写需要的组，一次请求可以混合多种操作，共同预检并提交。已移除旧的 `changes[].kind` 格式和 `edit_files` 工具名，不保留别名。文件变更统一使用结构化参数，不另设 `write`、`edit` 工具或文本补丁语法。

完整授权下的工具描述如下，受限挂载只列出已授权的操作。

> Create, overwrite, edit, move, or delete files in one batch (1-50 operations). All changes are validated before writing. Use dry_run to preview the diff.

#### 请求与权限

| 分组 | 单项参数 | 所需权限 |
|---|---|---|
| `writes` | `path`、`content`，新建时省略 `version`，覆写已有文件时必填 | `edit` |
| `edits` | `path`、`replacements[]`。每条替换含 `old_string`、`new_string`，可选 `expected_count`（默认 1）和 `line_range`。任一替换限定行范围时，文件级 `version` 必填 | `edit` |
| `moves` | `from`、`to`，源文件的 `version` 可选。目标必须不存在 | `edit` |
| `deletes` | `path`、`version`，删除文件 | `delete` |

每组使用同构数组，单项也传数组。请求至少包含一项变更，未使用的组可省略。空的 `old_string` 不能表示新建文件。版本约束见 [T01.2](#t012-版本与并发)。整批沿用现行合计最多 50 项的上限，受内部帧预算约束。`dry_run` 和顶层 `request_key` 各传一次，不提供跳过整批预检的开关。

按挂载的有效权限裁剪 Schema。只授予 `delete` 时仅保留 `deletes` 和公共参数。没有 `edit` 和 `delete` 时隐藏整个工具。执行时逐组复验授权，手写未授权操作也会导致整批拒绝。

#### 固定顺序与路径

**逻辑顺序固定为 `writes → edits → moves → deletes`**。JSON 对象的字段排列不影响结果。路径按批次开始时的工作区解析。先在原路径修改内容，再把修改结果移至目标路径。

每个路径在同一批中只能使用一次，唯一例外是一个已有普通文件同时作为 `edits[i].path` 和 `moves[j].from`。两项引用同一份源文件快照，`moves[j].to` 指定最终路径。`edits` 不接受 `move_to`。移动目标不能再被同批其他操作使用。

| 同一目标的组合 | 处理方式 |
|---|---|
| `edit → move` | 允许。将修改后的内容交付到新路径，预览同时展示内容差异与路径变化 |
| `write → edit`、`write → move` | 拒绝。直接向最终路径写入完整内容 |
| `edit → delete`、`move → delete` | 拒绝。只提交需要的删除操作 |
| `move → move`、交换路径、多个来源指向同一目标 | 拒绝。消除路径依赖或拆成独立请求 |
| 同路径删除和新建 | 拒绝。使用带版本前置条件的整文件覆写 |
| 同一路径有多个 `edits` 条目 | 拒绝。把多处替换合并到同一个 `replacements` 数组 |

#### 预览、提交与结果

Engine 将四组输入规范化为统一的强类型 `FileChange` 集合，保留原始参数位置，例如 `edits[2].replacements[1]` 和 `moves[0].to`。路径冲突指出双方位置。批内各项基于预检快照计算最终结果，`edit → move` 无需先在源路径发布中间版本。

`dry_run` 和正式提交共用同一套变更计算逻辑。预览不写盘，也不为后续提交保留版本。正式提交前复核来源和目标。逐文件原子发布，失败时逆序尝试回滚，报告实际结果。跨文件没有事务隔离保证。

授权 `read` 后，服务端根据真实原文与计算出的结果生成 Unified Diff，返回逐文件增删统计。无 `read` 时不返回原文和 Diff 产物。`result` 为 `preview` 或 `committed`，`changed` 统计实际发生变化的文件。`files` 保留输入位置、路径、版本和截断标记等事实，编辑后移动共用一行，保留 `input` 和 `move_input`。长 Diff 通过挂载内的 Artifact 取回。

#### 混合批次示例

假设 `names.txt` 的完整内容是 `A B\n`，末尾为单个 LF，`expected.txt` 和 `labels.txt` 均不存在。调用方要新建预期结果文件，替换两个名字，再将 `names.txt` 移至 `labels.txt`。示例特意把 `moves` 写在 `edits` 前面。

```json
{
  "writes": [
    {"path": "expected.txt", "content": "B C\n"}
  ],
  "moves": [
    {"from": "names.txt", "to": "labels.txt"}
  ],
  "edits": [
    {
      "path": "names.txt",
      "version": "c36bc118e5e9457c",
      "replacements": [
        {"old_string": "A", "new_string": "B"},
        {"old_string": "B", "new_string": "C"}
      ]
    }
  ],
  "dry_run": true
}
```

预览显示新建 `expected.txt` 以及 `names.txt` 的修改和移动，两个最终文件的内容均为 `B C\n`。磁盘仍只有原始的 `names.txt`。正式提交成功后，磁盘上只剩 `expected.txt` 和 `labels.txt`。若预检时 `labels.txt` 已存在，整批因目标冲突被拒绝。`names.txt` 和 `labels.txt` 保持原样，`expected.txt` 也不会创建。

### T01.2 版本与并发

#### 文件版本

**已定稿，采用方案 B**　`version` 取完整文件原始字节的 SHA-256 前 8 字节，编码为固定 16 个十六进制字符（64 位），输出统一用小写。按行读取时也使用完整文件的版本，计算前保留原始换行符。相同内容在重启后仍得到相同版本，无需维护服务端引用表。

读取结果、变更请求和冲突诊断使用相同的格式。调用方可将读取结果中的 `version` 直接用于 `change_files`。例如 `A B\n` 的版本为 `c36bc118e5e9457c`，改为 `B C\n` 后为 `4552d2c964d1d0f8`。版本长度错误或含非十六进制字符时报告参数错误。格式正确但与当前内容不符时报告冲突。

短版本只用于调用方的乐观并发检查。读取到预检之间存在截断碰撞风险。提交前，Engine 重新计算完整 SHA-256，与预检快照中的完整摘要比较。短版本不参与授权、Worktree 审阅绑定或 Artifact 完整性校验。

#### 局部替换

**局部替换已定稿，采用方案 C**　`edits` 默认要求每处 `old_string` 在预检读取的原文中精确且唯一地匹配。未限定行范围时，`version` 可选。搜索结果已经提供足够上下文时，可以直接提交局部替换。使用[行范围](#行范围)、整文件覆写或删除时，必须提供文件版本。

```json
{
  "edits": [
    {
      "path": "src/config.rs",
      "replacements": [
        {"old_string": "timeout: 30,", "new_string": "timeout: 60,"}
      ]
    }
  ]
}
```

**预检时**，未指定版本的替换以当前内容为准，保留匹配范围外的改动。唯一匹配只说明目标文本仍可定位。若修改依赖文件其他部分的语义，调用方应附带版本。指定版本后，版本和文本匹配条件必须同时成立。版本不符时返回冲突并提示重读，禁止自动放宽条件重试。

**提交前**，无论调用方是否提供版本，Engine 都要复核预检时取得的完整文件快照。若检测到文件又发生变化，停止提交并报告冲突。已经发布的项按 T01.1 尝试回滚。不会在新内容上自动重新匹配并继续写入。

| 两个客户端共享挂载的验收场景 | 预期结果 |
|---|---|
| 甲从搜索中取得唯一原文，乙在预检前修改另一字段，甲省略版本 | 替换成功，乙的改动保留 |
| 同一场景，甲带上乙修改前的版本 | 版本冲突，整批零写入 |
| 乙在预检前移除目标文本或新增第二处相同文本 | 默认替换分别报告未命中或匹配歧义，整批零写入 |
| 甲未指定版本，乙在预检与提交复核之间修改另一字段 | 提交复核发现冲突，不覆盖乙的改动 |

#### 移动与重命名

**已定稿，采用 1B + 2A**　单独移动普通文件时，`moves[i].version` 可选。省略时以预检取得的源文件内容为准，普通重命名无需先读文件。提供时要求源版本匹配。两种情况下提交前都复核源文件的完整 SHA-256。目录移动沿用现行规则，不接受文件内容版本。

```json
{
  "moves": [
    {"from": "src/old.rs", "to": "src/new.rs"}
  ]
}
```

`edit → move` 共用修改前的源文件快照。需要约束版本时，只在 `edits[i].version` 传入一次，关联的 `moves[j]` 只填 `from` 和 `to`。如在关联的移动项上填写 `version`，报告参数位置并提示改在编辑项上指定。

移动目标必须不存在，`moves` 不提供 `to_version` 或覆盖开关。预检发现目标已存在时报告冲突，提示选择其他路径。提交时使用禁止覆盖的原子发布操作，保护预检后由其他进程创建的目标。

| 验收场景 | 预期结果 |
|---|---|
| 单独移动，源文件在预检前已改变 | 省略版本时移动最新内容。提供旧版本时整批预检失败 |
| 源文件在预检与提交复核之间改变 | 即使省略版本也报告冲突，保留源文件的并发改动 |
| 目标在预检后、发布前被其他进程创建 | 单独移动和 `edit → move` 均不得覆盖目标。报告冲突及已发布项的回滚结果 |
| `edit → move` 仅在编辑项指定版本 | 按原始源版本校验，成功后目标包含修改结果，无需提供中间版本 |

### T01.3 同文件多处替换

**原文匹配原则已定稿**　所有替换在同一份原文上定位，拒绝重叠区间，非重叠替换的输入顺序不影响结果。相似片段只帮助定位，不能作为写入依据。

#### 精确命中次数

**已定稿，采用方案 B**　`expected_count` 是每条替换独立的正整数，省略等同于 `1`。预检时在该条替换指定的原文范围内统计 `old_string` 的精确命中次数，默认范围为全文。只有实际次数等于预期值，才替换范围内的全部命中位置。`expected_count` 不限制搜索次数，也不表示选取第几处。新接口不提供 `replace_all` 或 `"all"`。

一次将 `src/cache.rs` 中恰好三处 `OldCache` 改为 `NewCache`，可提交以下请求。

```json
{
  "edits": [
    {
      "path": "src/cache.rs",
      "replacements": [
        {"old_string": "OldCache", "new_string": "NewCache", "expected_count": 3}
      ]
    }
  ]
}
```

若预检前新增了第四处 `OldCache`，整批零写入。诊断指向 `edits[0].replacements[0]`，报告预期 3 次、实际 4 次，提示核对命中位置或补充上下文。命中次数相同也可能对应不同位置。需要约束文件其他内容时，仍应提供 `version`。

| 验收场景 | 预期结果 |
|---|---|
| 省略 `expected_count` 或显式传 `1` | 两种请求都要求唯一命中，预览与提交结果一致 |
| 预期 3 次，实际分别为 0、2、3、4 次 | 仅命中 3 次时替换全部三处，其他情况报告数量差异并拒绝整批 |
| 传入 `0`、负数、小数或字符串 | 参数错误，指出对应替换项的 `expected_count` |
| 交换 T01.1 示例中的两条替换 | 预览和文件内容不变。先前替换产生的文本不计入其他条目的命中次数 |
| 多条替换各自命中次数正确 | 区间相邻时允许，任何区间重叠时整批拒绝。单个 `old_string` 自身也不能重叠，例如在 `banana` 中定位 `ana` |

#### 行范围

**已定稿，采用方案 C**　每条替换可用 `line_range: [start, end]` 限定匹配范围。两个行号均为从 1 开始的正整数，包含首尾两行，允许 `start == end`。仅完全落在范围内的精确匹配计入 `expected_count`。范围外的同名文本保持原样。

同一文件只要有一条替换使用 `line_range`，就必须在 `edits[i].version` 提供一次完整文件的短版本。预检先核对版本，再按原文行号定位各条替换。其他替换未指定范围时仍搜索全文。所有命中区间一起检查重叠，前一处替换增删的行不会改变后一处的定位。

例如 `config.toml` 的原始内容为 `[api]\ntimeout = 30\n[db]\ntimeout = 30\n`。以下请求只修改第 4 行的数据库超时，保留第 2 行的 API 超时。

```json
{
  "edits": [
    {
      "path": "config.toml",
      "version": "7926ab6391c3e415",
      "replacements": [
        {"old_string": "timeout = 30", "new_string": "timeout = 60", "line_range": [4, 4]}
      ]
    }
  ]
}
```

| 验收场景 | 预期结果 |
|---|---|
| 同一文件混合全文与范围替换，缺少版本 | 指出缺少 `edits[i].version`，提示读取文件版本，整批零写入 |
| 其他客户端插入行，旧范围内恰好仍有相同文本 | 版本冲突，提示重读并更新行范围，禁止自动改为全文匹配 |
| 命中跨出边界，或只在范围外命中 | 该命中不计数，范围内数量不足时整批拒绝 |
| 首尾行号相同，或多行目标恰好覆盖指定范围 | 按范围内的实际命中次数校验，允许完整匹配 |
| 行号为零、起止倒置或数组长度不为 2 | 参数错误，定位到 `edits[i].replacements[j].line_range` |

#### 换行符

**已定稿，采用方案 B**　对统一使用 LF 或 CRLF 的文件，匹配时将原文与 `old_string` 中的 CRLF 视为 LF，其他字符仍须精确匹配。`expected_count`、`line_range` 和重叠检查都基于同一份原文。写入时将 `new_string` 中的换行转换为原文件风格，匹配区间外的字节原样保留。整文件覆写也沿用原文件的换行风格。

混用 LF 和 CRLF 的文件按原始文本精确匹配，替换或覆写时按请求提供的换行写入。新建文件默认使用 LF。工具不会自动补上或移除文件末尾的换行。预览与提交使用相同的转换规则，[文件版本](#文件版本)和提交前复核始终按磁盘原始字节计算。

| 验收场景 | 预期结果 |
|---|---|
| 原文 `A\r\nB\r\nC`，将 `A\nB` 替换为 `X\nY` | 结果为 `X\r\nY\r\nC`，末尾仍无换行 |
| 原文 `A\nB\n`，将 `A\r\nB` 替换为 `X\r\nY` | 结果为 `X\nY\n`，保留末尾换行 |
| 原文 `A\r\nB\nC`，查找 `A\nB` | 混合换行下未命中，整批零写入。改用 `A\r\nB` 可精确匹配 |
| 读取后仅将文件从 LF 转成 CRLF，提交时携带旧版本 | 即使文本仍可匹配，也报告版本冲突 |

#### 无变化操作

**已定稿，采用方案 B**　已有文件的 `writes` 或 `edits` 通过预检后，Engine 按换行符规则生成最终内容，逐文件与原始快照比较字节。内容完全相同的项报告 `unchanged`，跳过写入，保留文件修改时间，不计入变更数。预览和提交使用相同的判定规则。

权限、路径、版本、命中次数、区间重叠和提交前复核仍按原规则执行。即使 `old_string` 和 `new_string` 相同，也要校验原文匹配。缺少原文时仍报告未命中，不能据此推断修改已经完成。

| 验收场景 | 预期结果 |
|---|---|
| 一项覆写内容相同，另一项替换确实改变内容 | 前者报告 `unchanged`，修改时间不变。后者正常提交，整批报告 `1 changed` |
| 非空批次中所有目标内容均未变，包括还原换行风格后相同的替换 | 成功返回 `0 changed`，逐项报告 `unchanged`，不写入文件 |
| 拟覆写的内容与磁盘一致，但传入的版本过期 | 版本冲突，整批零写入 |
| `old_string` 未命中，即使文件中已有 `new_string` | 预检失败，整批零写入 |
| `edit → move` 中编辑未改变内容 | 跳过内容写入，仍执行移动并报告路径变更 |
| 新建空文件 | 文件从不存在变为存在，计入变更数 |

#### 插入文本

**已定稿，采用方案 A**　插入沿用精确替换。`old_string` 选取非空原文，`new_string` 保留这段原文，并在前面或后面加入新内容。沿用命中次数、行范围、版本和重叠检查，不增加 `insert_before`、`insert_after` 或 `position` 参数。

例如在 `config.toml` 的 `[server]` 标题后插入一行配置。

```json
{
  "edits": [
    {
      "path": "config.toml",
      "replacements": [
        {"old_string": "[server]", "new_string": "[server]\ntimeout = 30"}
      ]
    }
  ]
}
```

原文为 `[server]\nport = 8080\n` 时，结果应为 `[server]\ntimeout = 30\nport = 8080\n`。若两条替换都使用同一个标题，按区间重叠拒绝整批，调用方应合并为一条替换。插入后标题仍可匹配，响应丢失时应先用原 `request_key` 查回执，无法确认结果时先核对文件，避免重复插入。

### T01.4 预检与失败报告

#### 预检错误收集

**已定稿，采用方案 C**　预检在预算内一次收集所有能独立判断的错误，包括同一文件中不同替换项的错误。预检失败或未完成时整批零写入。`dry_run` 与正式提交使用相同的预检规则。

- 授权、路径边界或整批资源限额检查失败时，可以立即拒绝请求。诊断不得泄露未授权内容。
- 前置条件失败时，只报告根因。文件缺失或版本过期时，跳过依赖该文件快照的匹配检查，继续检查其他独立项。
- 每条诊断保留原始输入位置、失败原因和修正建议。命中次数不符时列出预期与实际次数，区间重叠时指出双方位置。
- 诊断受条数和字节数双重限制。区分已发现但未展示的错误与尚未检查的输入，超限时标明涉及的输入位置或范围。未检查项不能计为通过。

预检失败时 `result=preflight_failed`。`errors` 中每条包含 `input`、`error_code` 和 `message`，`omitted` 和 `omitted_range` 标出未展示的诊断，`unchecked` 列出预算耗尽而未完成检查的位置。下例展示一次预检能发现的三项独立错误。

```text
preflight failed · 3 errors · 0 files written
edits[0].replacements[1]  not found · re-read the original text
edits[0].replacements[3]  expected 1 match, found 3 · include more context
deletes[1].version        version conflict · re-read before deleting
```

#### 提交失败与回滚

**已定稿，采用方案 C**　文本优先说明提交失败的位置和原因、回滚结果、需检查的路径。结构化结果保留全部项的原始位置、路径与状态。预检拒绝、提交失败且完整回滚、回滚不完整均返回工具失败，分别标识。预检拒绝明确零写入。提交失败时不能用最终变更数为零推断从未写入。

例如依次发布五个文件，第四项提交失败，回滚第二项时发现并发改动。文本提示第四项失败、两项已回滚、需检查 `b.rs`。结构化结果保留下表全部记录。

| 文件 | 状态 | 含义 |
|---|---|---|
| `a.rs` | `reverted` | 已发布，已回滚 |
| `b.rs` | `rollback_conflict` | 回滚遇到并发改动，保留现场，需核对 |
| `c.rs` | `reverted` | 已发布，已回滚 |
| `d.rs` | `failed` | 提交失败，确认未发布 |
| `e.rs` | `untouched` | 尚未执行 |

完整回滚时 `result=rolled_back`，回滚不完整时 `result=rollback_incomplete`。`failed_index` 指向 `files` 中的失败项。无法确认落盘状态时使用 `unknown`，也要在文本中点名。存在 `rollback_conflict` 或 `unknown` 时先检查相关文件，再决定如何修复。响应丢失时先查回执，避免重复执行。

#### 验收场景

| 验收情形 | 要从返回值与实际文件同时核实的事实 |
|---|---|
| 同批存在过期版本、歧义匹配和重叠替换 | 一次定位三个独立错误，预检失败零写入 |
| 同一文件中有一处未命中和一处命中次数不符，另一个文件的删除版本过期 | 同一次预检报告三个位置，预览与正式请求结论一致 |
| 缺失文件包含多条替换，另一个文件有独立错误 | 缺失文件只报一次，另一文件仍返回具体错误 |
| 分别耗尽诊断条数、诊断字节或预检资源预算 | 区分未展示的错误与未检查的输入，整批零写入 |
| 同一源文件先编辑后移动，交换 JSON 字段顺序 | 两次预览一致。正式提交保留修改后的内容，原路径消失 |
| 移动目标在预检时冲突，或同一路径参与允许组合以外的多项操作 | 指出冲突位置，整批零写入，源文件保持原样 |
| 仅 `edit`、仅 `delete`、两者兼有、两者皆无 | `change_files` 的可见性、描述和参数组与授权一致。越权组不能通过手写请求执行 |
| 使用旧名称 `edit_files` | 目录中无此名称，直接调用无法通过旧名修改文件 |
| 一项越权或越界 | 拒绝请求，未修改文件，诊断不泄露未授权内容 |
| 预检后目标改变，前一项已写入 | 保留并发改动，区分已回滚、未回滚、未触及和无法确认的项 |
| 第四项失败，第二项回滚冲突 | 文本点名失败项和需检查项，结构化结果完整返回上述五项，核对实际文件与状态一致 |
| 发布后全部回滚或回滚时出现无法判定的 I/O 错误 | 前者明确已回滚，后者标记 `unknown` 并提示检查，不宣称预检零写入 |
| 提交后响应丢失 | 回执有效时同键同参不重复写入，异参冲突，回执未知时引导核实文件状态 |
| Worktree 回写 | 保持来源和目标版本复核、父索引不变等既有约束 |

## T02 文件读取

`read_files` 要求 `read`，可直接批量调用。原先按输入顺序消耗正文预算时，一个大文件排在首位就可能让后续小文件全部返回 `skipped`。调用方还要重新请求已经明确需要的内容。

### T02.1 共享预算

**已验收，采用方案 C。** 在需要交付正文的读取项之间公平分配顶层 `max_bytes`。短文件、读完指定范围的文件和达到单文件上限的文件让出余量。剩余预算继续分给仍需正文的读取项，直到没有更多完整行可交付。`files[i].max_bytes` 保留为单项硬上限，不预留额度，也不增加权重参数。结果按输入顺序返回。

[分配实现](../../crates/mcptun-engine/src/tools/read_files.rs)对每个读取项只读一次。比较各项交付下一整行后的累计字节数，优先交付累计值最小的项，相同时按输入顺序。放不下某项的下一行时，其他项仍可使用余量。若该项首行本可单独放下、共享后却未分到正文，返回 `skipped` 并保留原始起始行。若首行单独也超过本次请求或单项上限，沿用超长行诊断。

沿用[读取限额](../REFERENCE.md#runtime-limits)，顶层默认 64 KiB，上限 200 KiB。以实际交付的带行号正文计算 UTF-8 字节数，包含行号、分隔符和换行。空文件、未变化、版本冲突和读取失败项不占正文预算。预算耗尽时仍要检查工作区边界。续读位置指向第一条尚未交付的请求行，不拆行、不跳行。

```json
{
  "files": [
    {"path": "large.rs"},
    {"path": "a.rs"},
    {"path": "b.rs"},
    {"path": "c.rs"},
    {"path": "d.rs"}
  ],
  "max_bytes": 65536
}
```

若 `large.rs` 的带行号正文为 200 KiB，其余四个文件各 2 KiB，四个小文件都应完整返回。大文件可使用剩余的 56 KiB，实际交付量取决于完整行边界。把大文件移至末尾也应得到相同的正文分配。

| 验收场景 | 预期结果 |
|---|---|
| 上述五文件请求，大文件分别位于首位和末位 | 四个小文件均完整返回，大文件从第一条未交付的行续读 |
| 两个大文件和一个 4 KiB 文件，共 64 KiB，行边界恰好对齐 | 小文件完整返回，两个大文件各获得 30 KiB |
| 同一批次中一个大文件设置 `max_bytes: 8192` | 该文件最多获得 8 KiB，另一个大文件可使用 52 KiB |
| [现有公开用例](../../crates/mcptun-engine/tests/engine/files.rs)中总预算为 20 字节，第一项从 `alpha1` 开始，第二项从第 2 行 `beta2` 开始 | 返回 `1: alpha1\n` 和 `2: beta2\n`，共 19 字节。第一项从第 2 行续读，第二项已读完 |
| 混合空文件、未变化、冲突、缺失和正常文件 | 保留各项结论，正文预算可供正常文件使用 |
| 首行暂时超过初始份额，其他文件让出的余量足够 | 重新分配后交付完整行，不能按初始份额提前判定超限 |

### T02.2 同文件多段读取

**已验收，采用方案 B。** 每个文件占一个 `files[]` 条目。`ranges` 是 1 至 32 个 `[first, last]` 的数组，行号从 1 开始，包含两端。单段也写作 `[[20,40]]`，单行写作 `[[20,20]]`，可改用 `tail_lines` 读取末尾若干行。两者都省略时读取全文。旧输入 `start_line`、`end_line` 已删除，传入任一字段都会得到 `InvalidInput`。

```json
{
  "files": [
    {"path": "engine.rs", "ranges": [[20,40], [180,210], [500,530]]},
    {"path": "config.rs"}
  ]
}
```

`read` 权限和[读取限额](../REFERENCE.md#runtime-limits)不变。同一文件的所有行段共用一次打开和扫描、一份文件级版本、一个 `files[i].max_bytes` 上限和一份[共享预算](#t021-共享预算)。示例中的两个文件各参与一次分配。每个文件计算一次 SHA-256，未选中的行也参与版本校验。

行段按文件顺序返回，重叠或相邻的范围合并，重复行只计入一次预算。越过文件末尾的部分自然结束。空文件或所有范围都在文件末尾之后时，返回 `ok`、`ranges: []` 和空正文。每个文件只显示一个标题，正文使用原始行号。`ok` 项的 `ranges` 只列实际交付的行段，`total_lines` 为整个文件的行数。

若上例恰好交付至第 40 行，[续读对象](#t023-续读)从第 180 行开始。若交付至第 192 行，`next.ranges` 为 `[[193,210],[500,530]]`。文件已变化时重读。单行放不下时按诊断提高预算或拆短该行。

| 验收场景 | 预期结果 |
|---|---|
| `[[6,9],[2,3],[1,2],[4,4]]`，文件共 7 行 | 返回 `[[1,4],[6,7]]`，第 5 行不出现在正文里，版本覆盖全部 7 行 |
| 三段和一个整文件共享 20 字节，每行 5 字节 | 两个文件各交付 2 行，未交付的请求行按原行号续读 |
| 预算恰好在两段之间或在某段中用完 | 分别指向下一段首行或当前段首个未交付行，单文件上限与批次重新分配均遵守此规则 |
| 重复使用已解析的同一路径，含内部符号链接 | 拒绝请求，指出两个输入位置，引导合并为一个 `ranges` |
| 空数组、超过 32 段、非二元组、非正行号、倒序端点 | 拒绝请求并指明参数位置。读取全文时省略 `ranges` |

### T02.3 续读

**已验收，采用方案 C。** 将每个 `files[i].next` 原样放入下次请求的 `files` 数组，多个文件可以一起续读。文本客户端从文件标题下的 `next: ` 行取得相同的 JSON 对象。已移除 `next_start_line`。

例如文件 `parts` 内容为 `a\nb\nomitted\nd\ne\nomitted\ng\n`。下面的请求能交付第 1、2、4 行。

```json
{
  "files": [{"path": "parts", "ranges": [[1,2], [4,5], [7,7]]}],
  "max_bytes": 15
}
```

第一项的 `next` 可以直接用作下列请求的唯一文件条目。第 6 行未被请求，两次正文均不包含它。

```json
{
  "files": [{
    "path": "parts",
    "ranges": [[5,5], [7,7]],
    "version": "0913eaf26eff8d10"
  }]
}
```

`next` 只含原请求路径、尚未交付的有效行段和本次读取的[文件版本](#t024-文件版本)。截断项和 `skipped` 项都返回它。完整交付、空文件、`unchanged`、`conflict` 和 `error` 均省略它。`known_version` 只用于初次跳过未变化的文件，`max_bytes` 只限制当次交付，续读时可以重新指定预算。每次读取仍需 `read` 并重新校验路径和文件版本。即使改动仅发生在未请求的行，版本变化也会触发冲突，此时应重新读取该文件。

在单项上限和批次预算都确定后，按实际交付的整行数划分 `ranges` 和 `next.ranges`。两者合起来恰好覆盖文件内被请求的行，整文件读取的末行取实际行数。

### T02.4 文件版本

**已验收，采用方案 B。** `read_files`、`next` 和 `change_files` 共用 [T01.2 的文件版本](#t012-版本与并发)。对整个文件的原始字节计算 SHA-256，取前 8 字节输出为 16 个小写十六进制字符。输入允许大小写混用。即使只请求某一行，也在同一次扫描中读至文件末尾。`ok`、`unchanged`、`skipped` 项均携带 `version`，冲突项给出 `current_version`。文本与结构化结果只展示短版本。

```json
{
  "files": [
    {"path": "names.txt", "known_version": "c36bc118e5e9457c"},
    {"path": "parts", "version": "0913eaf26eff8d10", "ranges": [[5,5], [7,7]]}
  ]
}
```

| 参数 | 匹配时 | 不匹配时 |
|---|---|---|
| `known_version` | 返回 `unchanged`，省略正文 | 读取当前文件，返回新版本 |
| `version` | 读取指定版本的内容 | 返回冲突，省略正文，调用方应重新读取文件 |

两者同时提供时先检查 `version`，通过后再判断 `known_version`，缓存命中不能掩盖续读冲突。单文件冲突升级为工具级 `Conflict`，批量请求保留其他文件的结果。格式错误返回 `InvalidInput` 并指出 `files[i]` 下的字段。已移除 `include_sha256`、`known_sha256`、`expected_sha256`，不接受旧参数或完整摘要作为版本。

短版本用于乐观并发检查，存在 64 位截断碰撞风险。文件发布前的快照复核、Worktree 交付和 Artifact 完整性校验继续使用完整 SHA-256。

## T03 搜索与发现

### T03.1 批量搜索

**已验收，采用方案 A。** [`search`](../../crates/mcptun-engine/src/tools/search.rs) 接受 `patterns` 数组，所有模式共享 `path`、`globs`、`exclude_globs`、`mode`、`case_sensitive`、结果模式和预算。查找同一目录下的多个符号只需一次调用、一次遍历。不同范围分开调用。单项也使用数组，移除 `pattern`。

```json
{
  "patterns": ["FileVersion", "ReadFileItem", "ToolError"],
  "path": "crates",
  "globs": ["*.rs"]
}
```

需要 `read` 权限。每次接受 1 至 32 个非空字符串。[匹配方式](#t034-匹配方式)默认为字面量。空项返回 `InvalidInput` 并指出 `patterns[i]`。组合表达式超过编译限制时，调用方应简化模式或拆批。目录遍历遵守 `.gitignore`，`globs`、`exclude_globs` 只缩小文件范围。

| `action` | 同一行命中多个模式时 | `max_results` 计量 |
|---|---|---|
| `text`（默认） | 正文只出现一次，重叠上下文合并 | 命中行数 |
| `files` | 每个命中文件只列一次 | 文件数 |
| `count` | 每个文件按命中行去重计数 | 文件数 |

`max_results` 整批默认 50，最多 200。输出预算、单行预览与文件大小上限见[技术参考](../REFERENCE.md#runtime-limits)。结果标记 `truncated` 时可缩小范围重查。

### T03.2 命中归属

**已验收，采用方案 B。** 多模式搜索用从 0 开始的数组索引标记归属。索引升序排列，重复输入各占一个索引，重叠命中共享一份正文。单模式沿用紧凑输出，省略索引和逐模式摘要。上下文行只提供位置与正文。

```json
{"patterns":["FileVersion","Version","ToolError","Missing"],"path":"symbols"}
```

```text
# search (2 matches, 1 files searched)
# shown lines by pattern: [1,1,1,0]
symbols:1 [0,1]: FileVersion
symbols:2 [2]: ToolError
```

| `action` | 同一示例的结果 | `pattern_unit` 与计数范围 |
|---|---|---|
| `text` | `symbols:1 [0,1]: FileVersion` | `lines`，已返回的命中行 |
| `files` | `symbols [0,1,2]` | `files`，已返回的文件 |
| `count` | `symbols: 2 [0=1,1=1,2=1]` | `lines`，已返回文件中的命中行 |

每个模式在同一计量单位内只计一次，汇总时按输入顺序保留零值。`count` 在文件名后给出去重行数，方括号内的 `索引=行数` 只列命中的模式。多个模式可匹配同一行，因此逐模式计数之和可以大于去重行数。

每个文件只打开一次。多模式在命中行的完整字节上收集全部索引，再截取正文预览。`files` 收齐全部模式后即可提前结束当前文件。索引与摘要计入 64 KiB 文本预算，完整结果行写入后才更新汇总。结构化结果提供 `truncated`，多模式另含 `pattern_counts` 和 `pattern_unit`，正文仅在文本中出现。计数为 0 表示此次返回的结果没有该模式的命中。遇到截断时，可缩小范围继续搜索。

### T03.3 搜索覆盖范围

**已验收，采用方案 B，读取失败时附少量路径样本。** `search` 在 `text`、`files`、`count` 中共用覆盖范围统计。未跳过任何候选项时，文本和结构化结果均省略 `skipped`。下例中，零命中仅适用于参加匹配的 128 个文件。

```text
# search (0 matches, 128 files searched)
# skipped: 3 binary, 2 oversized, 1 unreadable
# unreadable samples: ["src/private.rs"]
```

```json
{
  "truncated": false,
  "skipped": {
    "binary": 3,
    "oversized": 2,
    "unreadable": 1,
    "unreadable_samples": ["src/private.rs"]
  }
}
```

| 类别 | 统计口径 | 下一步 |
|---|---|---|
| `binary` | 含 NUL 的文件。带 BOM 的 UTF-16 按双字节码元判断 | 需要时使用对应格式的读取工具 |
| `oversized` | 大于 4 MiB 的文件，先判大小再判二进制 | 已知路径且在读取上限内时用 `read_files` |
| `unreadable` | 遍历、打开、获取元数据或读取失败。无法遍历的目录按一次失败计，子项数量未知 | 根据样本检查路径和权限后重试 |

`.gitignore`、`globs`、`exclude_globs` 和目录遍历主动排除的条目不计入跳过数。`unreadable_samples` 最多包含 3 条完整、可表示为 UTF-8 的工作区相对路径，每条编码为 JSON 字符串后最多 256 字节。无法列出样本时省略该字段，失败仍计数。摘要与样本共用 64 KiB 文本预算。

`truncated` 单独表示结果条数或文本预算导致的提前停止。此时跳过数只覆盖停止前遇到的候选项。每次调用复用一个文件缓冲区，最多读取 4 MiB 加 1 字节以发现读取期间的增长。文件通过分类后才参与匹配，`files` 收齐索引后可停止正则匹配。

### T03.4 匹配方式

**已验收，采用方案 B。** `mode` 控制整批 `patterns` 的匹配方式。省略时等同于 `"mode":"literal"`，适合直接搜索代码片段、符号和错误消息。`foo.bar()` 中的点和括号都按原文匹配。两种方式都逐行搜索，默认区分大小写。`case_sensitive: false` 对整批生效。

```json
{"patterns":["foo.bar()","Result<T>","["]}
```

指定 `"mode":"regex"` 后，每项按 Rust 正则语法独立解析，捕获组名称和内联标志只在该项内生效。下例查找函数和结构体声明，反斜杠按 JSON 规则转义。

```json
{"patterns":["fn\\s+\\w+","struct\\s+\\w+"],"mode":"regex","globs":["*.rs"]}
```

引擎在遍历前校验整批参数。任一正则无效时，整批返回 `InvalidInput`，取消自动回退。错误包含从 0 开始的 `patterns[i]`、表达式内从 1 开始的行列和原因。例如第二项 `abc[` 的错误位于 `patterns[1]` 第 1 行第 4 列。修正表达式后重试，或将原文查询单独放进字面量批次。`mode` 只接受 `literal` 与 `regex`。`action` 继续控制输出形式，`globs`、`exclude_globs` 仍按文件筛选规则解析。

### T03.5 文件发现与目录浏览

**已验收，采用方案 A。** 保留两个独立入口，各自支持批量调用。浏览时需要知道每个目录实际有哪些直接子项，递归查找时需要在同一范围内合并多条筛选条件。两者都只要求 `read`。移除 `list_dir` 工具名、目录浏览的单数 `path` 和文件查找的单数 `glob`，不保留别名。

#### 浏览多个目录

[`list_dirs`](../../crates/mcptun-engine/src/tools/list_dirs.rs) 按输入顺序列出 1 至 20 个目录。省略 `paths` 等同于 `["."]`。每组只列直接子项，按名称排序，包含被忽略的文件和符号链接类型。指向工作区外的链接只标记为 `symlink_external`。

```json
{"paths":["src","tests","docs"]}
```

`max_entries` 整批默认 200，最多 500。先给每个目录保留标题，再按输入顺序每轮分配一条完整记录，直到条目或 64 KiB 文本预算用完。结构化 `dirs` 与输入一一对应。成功项含 `path`、`status: "ok"`、`shown`、`total`、`truncated`，即使没有分到正文，也能区分目录为空和结果被截断。

目录不存在或指向普通文件时，单项调用返回工具错误，多项调用在对应位置返回 `path`、`status: "error"` 和 `error`，保留其他目录的结果。路径越界或多个路径解析到同一目录时拒绝整批。移除越界项或合并别名后重试。

#### 在一个范围查找多种文件

[`find_files`](../../crates/mcptun-engine/src/tools/find_files.rs) 在一个 `path` 下遍历一次，默认从工作区根目录开始。省略 `globs` 时查找所有符合遍历规则的文件。提供时传 1 至 32 个非空模式，单项也用数组。无效模式拒绝整批，错误指出 `globs[i]`。`search.glob` 仍用于限定内容搜索的文件范围。

```json
{"globs":["*.rs","Cargo.toml"],"path":"crates"}
```

递归遍历遵守 `.gitignore`，跳过 `.git`，不跟随遍历中遇到的符号链接。正向模式取并集，`!` 开头的模式对整批排除，顺序不影响结果。只有排除项时从所有候选项中剔除匹配项。目录排除项会跳过整棵子树。指定 `max_depth` 且省略 `globs` 时默认包含目录，其他情况可用 `include_dirs: true` 显式开启。

```json
{"path":"src","globs":["*.rs","!generated/","lib.*"]}
```

若只返回 `src/lib.rs`，该路径显示一次，行末的 `[0,2]` 对应原数组索引。文本与结构化 `glob_counts` 均给出 `[1,null,1]`。排除项用 `null` 占位，未命中的正向项为 `0`。单模式、无模式或全为排除项时省略索引与逐项计数。

`max_results` 整批默认 200，最多 1,000。计数只覆盖 64 KiB 文本预算内实际交付的条目。`truncated` 表示结果条数或文本预算不足，可[原样回传 `next` 续查](#t036-发现结果续查)。遍历或元数据读取失败另计入 `skipped.unreadable`，样本沿用[搜索覆盖范围](#t033-搜索覆盖范围)的规则。

### T03.6 发现结果续查

**已验收，采用方案 B。** `list_dirs` 和 `find_files` 使用[无状态游标](../REFERENCE.md#discovery-pages)。发生截断时，结构化结果顶层的 `next` 和文本末行 `next: ` 后的 JSON 对象完全相同。直接把这个对象作为同一工具的下一次参数。末页省略 `next`。内容搜索 `search` 的截断处理仍按 [T03.1](#t031-批量搜索)执行。

**多目录浏览。** 假设 `src` 和 `tests` 各有 `a`、`b` 两个文件，每页只取一条。首次请求如下。

```json
{"paths":["src","tests"],"max_entries":1}
```

第一轮交付 `src/a`，`next` 将 `tests` 放到最前面，继续轮转。

```json
{"paths":["tests","src"],"max_entries":1,"after":{"src":"a"}}
```

`after` 按输入路径分别记录最后交付的直接子项。没分到条目的目录保留原位置，未开始的目录省略对应键。已完成或失败的目录退出后续批次。`shown` 是本页交付数，`total` 是本次查看时整个目录的条目数，`truncated` 表示该目录还有剩余条目。

**递归查找。** `find_files` 保留起点、筛选条件、深度、是否包含目录以及条数限制。若最后交付的路径为 `crates/a/src/lib.rs`，下一页参数可以是以下对象。

```json
{"path":"crates","globs":["*.rs","Cargo.toml"],"max_results":20,"after":"a/src/lib.rs"}
```

遍历按路径分量排序，目录排在其子项之前。例如 `a/`、`a/lib.rs`、`a.txt` 依次交付。`after` 相对于 `path`，位置本身不再返回。`glob_counts` 只统计本页交付的结果。`skipped` 记录本次遍历遇到的读取失败，续查不会自动补回这些条目。

**保证与限制。** `after` 只用于比较排序位置，无需打开游标指向的文件。普通名称可读，特殊名称可编码，调用方应保留原值。64 KiB 文本预算包含完整条目、摘要与 `next`。容不下一条记录和续查参数时返回 `InvalidInput`，提示缩小范围或拆批。每次调用独立校验权限和工作区边界，服务端不保留快照。目录和权限不变且遍历成功时，各页合起来恰好交付每个匹配项一次。即使上一页末项被删除，仍能从该位置之后继续。翻页期间新增在游标之前的条目可能漏掉，重命名跨过游标的文件可能以新名称再次出现。需要重新核对时从第一页开始。

## T04 项目上下文与 Git

**已验收。** 删除 `project_context` 和 `git` 两个内置工具，不保留兼容别名。项目概览与目录浏览重复，通用 Git 查询可交给已有命令或本地扩展。

初次进入项目时，用 `list_dirs({})` 浏览根目录，按需回传 `next` 续查。已知目标路径时可以直接批量读取。以下 [read_files](#t02-文件读取) 请求只取项目指令和 README，整个流程只需 `read`。

```json
{"files":[{"path":"AGENTS.md"},{"path":"readme.md"}]}
```

查询 Git 状态、差异或历史需要有 `exec` 的 `run_command` 或单独授权的本地扩展。仅授予 `read` 时没有内置 Git 查询入口。

保留两处专用语义。共享工作区的 [Subagent 启动摘要](../DECISIONS.md#d15-共享目录中的本地-agent)在有 `read` 时给出 HEAD 与变动计数。[Worktree 交付](../DECISIONS.md#d17-托管副本与显式交付)按委派时冻结的基线审阅和应用选定文件。两者都不接受任意 Git 查询。

## T05 作业观察与文本产物

**已实现。** `jobs.list` 默认优先展示活跃任务，按快照分页。单个任务的观察游标按实际交付事件推进，多任务共享输出预算。`jobs.read_artifact` 直接返回 UTF-8 文本，支持按字节续读和 `tail_lines`。参数与迁移说明见[技术参考](../REFERENCE.md#artifact-retrieval)。

## T06 命令执行

### T06.1 验证命令与测试证据

**已验收。** 删除 `checks` 及其命令发现、预览和按 ID 执行的接口。当前有 9 个内置工具。调用方根据项目指令、脚本和 CI 配置选择命令。例如，本仓库的 `./scripts/check.sh` 同时运行格式、依赖门禁、Clippy 和测试，仅凭根目录的 `Cargo.toml` 无法推断这套流程。

执行命令要求 `exec`。下面的 `run_command` 请求直接启动工作区测试，立即返回 `job_id`。后续通过 `jobs.get` 或 `jobs.wait` 观察，显式停止执行用 `jobs.cancel`。

```json
{"action":"run","program":"cargo","args":["test","--workspace","--locked"],"timeout_ms":600000,"wait_ms":0}
```

`run_command.run` 的执行预算，默认 5 分钟，范围 100 毫秒到 10 分钟。执行预算计入排队时间。`wait_ms` 只限制前台等待，默认 30 秒。持久 Shell 的单次命令保留独立时限。

执行状态由退出码策略与终止原因决定。调用方根据[命令输出](../REFERENCE.md#verification-commands)或项目自身的报告核实测试数量和失败情况。进度折叠按输出行的形式识别，折叠后可通过 `jobs.read_artifact` 读取完整日志。

**待讨论。** 常用命令与批量执行如何表达？如何呈现长时间运行的命令和会话状态？

## 验收记录

### T01，2026-12-18

`./scripts/check.sh` 通过格式、依赖门禁及其回归、全工作区 Clippy `-D warnings` 和 Bubblewrap 测试，`net_isolated=true`，273 项通过。按[贡献指南](../../CONTRIBUTING.md#5-提交与验收)临时屏蔽 `bwrap`，确认 Landlock ABI 7 后运行 `cargo test --workspace --locked -- --skip bubblewrap:: --show-output`，261 项通过，仅过滤 12 个后端专属用例。两轮均无失败或忽略。

- [公开工具测试](../../crates/mcptun-engine/tests/engine/edits.rs)验证混合批次、版本、换行、行范围、重叠、无变化、同键重放、权限及完整 Diff 取回。无 `read` 的挂载不会收到 Diff 正文或产物。
- [提交故障测试](../../crates/mcptun-engine/src/tools/change_files/tests.rs)验证五文件回滚冲突、目标抢建、预检后源变化、无法确认的清理状态和预检错误传播。[共享发布测试](../../crates/mcptun-workspace/src/publication/tests.rs)核对 Worktree 目标变化及移动回滚时的并发写入。
- [Relay 与真实 Agent](../../crates/mcptun-relay/tests/e2e/runtime.rs)验证成功和失败的逐项结果都可按键恢复，另一挂载查询同键得到 `unknown`。[文本调用场景](../../crates/mcptun-relay/tests/e2e/tools.rs)验证旧版 MCP 客户端可以使用文本中的短版本。

以 T01.1 混合任务为样本，挂载授权 `read + edit + delete`，包含一次 `read_files`，计正式提交，排除预览。旧工具要先反序替换并新建，再单独移动。新工具一次提交三项。两次实测都得到 `expected.txt` 和 `labels.txt`，内容均为 `B C\n`，原路径消失。

| 指标 | 旧入口 | `change_files` |
|---|---:|---:|
| 工具调用次数 | 3 | 2 |
| 单个文件变更工具定义 | 4,055 B | 2,690 B |
| 同一挂载完整目录 | 16,031 B | 14,543 B |
| 读取和正式变更的响应总量 | 975 B | 1,237 B |

字节数按 `serde_json::to_vec` 序列化 Engine 工具定义和 `ToolOutcome`，包含结构化事实，不含传输封装。额外响应包含逐文件状态、短版本、增删统计和输入位置。预检失败样例一次报告五个独立位置，定位这五处无需追加请求。未测量模型 token 或真实模型的工具选择。跨进程不提供批次隔离，回执和 Artifact 各有独立上限与有效期。

### T02.1，2026-12-18

`./scripts/check.sh` 全部通过，工作区 275 项测试通过。Landlock ABI 7 下运行 `cargo test --workspace --locked -- --skip bubblewrap:: --show-output`，263 项通过，仅过滤 12 个 Bubblewrap 专属用例。两轮均无失败或忽略。

[读取测试](../../crates/mcptun-engine/src/tools/read_files/tests.rs)实测大文件在首尾时都获得 56 KiB，四个小文件各获得 2 KiB。单项封顶后分配为 8、52、4 KiB。首行超过初始份额时可使用其他项让出的预算，未交付的 UTF-8 行保留原始起点。[公开契约](../../crates/mcptun-engine/tests/engine/files.rs)中，20 字节的请求从只能读到首个文件变为两个文件各交付一行，共 19 字节，获取第二项无需追加调用。候选正文按现有上限最多暂存 20 × 200 KiB，最终交付仍受共享预算限制。

### T02.2，2026-12-18

`./scripts/check.sh` 通过，Bubblewrap 网络隔离开启，280 项通过。Landlock ABI 7 下 268 项通过，仅过滤 12 个 `bubblewrap::` 用例。两轮均无失败或忽略。

[读取测试](../../crates/mcptun-engine/src/tools/read_files/tests.rs)在 20 字节预算下读取 `[[2,3],[6,7],[9,9]]` 和另一个整文件，各交付 10 字节，第一项从第 6 行续读。[目录测试](../../crates/mcptun-engine/src/tools/mod.rs)与[公开契约](../../crates/mcptun-engine/tests/engine/files.rs)核对新参数、旧字段拒绝、畸形范围和重复路径。[Relay 与真实 Agent](../../crates/mcptun-relay/tests/e2e/tools.rs)从只读挂载分两页读取三段，核对文本和结构化结果。修改未选中的第 3 行后，携带原摘要的续读被拒绝。

### T02.3，2026-12-18

`./scripts/check.sh` 通过，Bubblewrap 网络隔离开启，282 项通过。Landlock ABI 7 下 270 项通过，仅过滤 12 个 `bubblewrap::` 用例。两轮均无失败或忽略。

[多页读取测试](../../crates/mcptun-engine/src/tools/read_files/tests.rs)以 53 字节预算连续回传 `next`，32 段共 96 行均按原行号交付一次。[七文件批次](../../crates/mcptun-engine/tests/engine/files.rs)只返回两份续读对象，对应一项部分交付和一项跳过，第二次调用一并读完。[Relay 与真实 Agent](../../crates/mcptun-relay/tests/e2e/tools.rs)核对了文本与结构化 `next` 内容一致，原样回传成功，未选中行发生变化后再次回传得到冲突。

### T02.4，2026-12-18

`./scripts/check.sh` 通过，Bubblewrap 网络隔离开启，284 项通过。Landlock ABI 7 下 272 项通过，仅过滤 12 个 `bubblewrap::` 用例。两轮均无失败或忽略。

[目录与版本定义](../../crates/mcptun-engine/src/tools/mod.rs)核对读取和变更使用同一种格式。[公开契约](../../crates/mcptun-engine/tests/engine/files.rs)覆盖旧参数拒绝、错误位置、大小写、版本冲突优先于缓存命中和多文件续读。[Relay 与真实 Agent](../../crates/mcptun-relay/tests/e2e/tools.rs)验证读取版本可以直接用于编辑，编辑返回的版本再用于 `known_version` 可跳过未变化的正文。

按 T02.3 的 `parts` 示例测量，`next` 从 124 字节缩减为 68 字节，单项续读请求从 136 字节缩减为 80 字节。均按紧凑 JSON 的 UTF-8 字节数计算，不含 MCP 封装。

### T03.1，2026-12-18

`./scripts/check.sh` 通过，Bubblewrap 网络隔离开启，288 项通过。Landlock ABI 7 下 276 项通过，仅过滤 12 个 `bubblewrap::` 用例。两轮均无失败或忽略。

[搜索测试](../../crates/mcptun-engine/src/tools/search/tests.rs)验证同批重复模式、重叠命中、上下文合并、三种结果模式的共享上限及逐项正则解析。`*.rs` 与 `.gitignore` 同时匹配时，忽略的文件不再进入搜索。[工具目录](../../crates/mcptun-engine/src/tools/mod.rs)与[公开契约](../../crates/mcptun-engine/tests/engine/files.rs)覆盖单项和 32 项输入、旧字段拒绝、错误位置与单文件筛选。[Relay 与真实 Agent](../../crates/mcptun-relay/tests/e2e/tools.rs)验证两个模式命中同一文件时路径只返回一次。

按 [T03.1 示例](#t031-批量搜索)测量，原来分别调用三次的参数共 164 字节，批量调用一次为 85 字节。按紧凑 JSON 的 UTF-8 字节数计算，不含 MCP 封装。

### T03.2，2026-12-18

`./scripts/check.sh` 通过，Bubblewrap 网络隔离开启，292 项通过。Landlock ABI 7 下 280 项通过，仅过滤 12 个 `bubblewrap::` 用例。两轮均无失败或忽略。

[搜索测试](../../crates/mcptun-engine/src/tools/search/tests.rs)覆盖重复模式、重叠匹配、空行、预览以外的命中与单模式输出。32 个相同模式匹配 200 行时，索引、摘要和正文合计不超过 64 KiB，逐模式计数与实际交付行数一致。[公开契约](../../crates/mcptun-engine/tests/engine/files.rs)验证三种模式在 `max_results=1` 时只统计已返回的内容。[Relay 与真实 Agent](../../crates/mcptun-relay/tests/e2e/tools.rs)在只读挂载上验证文本和结构化摘要一致，同一文件后续行的命中也计入 `files` 的索引。

### T03.3，2026-12-18

`./scripts/check.sh` 通过，Bubblewrap 网络隔离开启，297 项通过。Landlock 下 285 项通过，仅过滤 12 个 `bubblewrap::` 用例。两轮均无失败或忽略。

[文件分类测试](../../crates/mcptun-engine/src/tools/search/tests.rs)覆盖文件末尾的 NUL、UTF-16 字节序标记、4 MiB 边界、忽略规则、样本数量和路径转义。[公开契约](../../crates/mcptun-engine/tests/engine/files.rs)验证无法读取的文件和目录不影响其他结果。[Relay 与真实 Agent](../../crates/mcptun-relay/tests/e2e/tools.rs)在同一目录验证零命中与截断两种情况，均只统计停止前实际遇到的跳过项。

### T03.4，2026-12-18

`./scripts/check.sh` 通过，Bubblewrap 网络隔离开启，300 项通过。Landlock ABI 7 下 288 项通过，仅过滤 12 个 `bubblewrap::` 用例。两轮均无失败或忽略。

[工具目录](../../crates/mcptun-engine/src/tools/mod.rs)核对两种 `mode` 和默认值。[公开契约](../../crates/mcptun-engine/tests/engine/files.rs)验证省略 `mode` 与显式 `literal` 结果相同，覆盖正则元字符、大小写、无效模式和错误行列。[Relay 与真实 Agent](../../crates/mcptun-relay/tests/e2e/tools.rs)验证同一批输入切换匹配方式后计数正确，正则错误带位置且不交付部分命中。

### T03.5，2026-12-18

`./scripts/check.sh` 通过，Bubblewrap 网络隔离开启，309 项通过。Landlock ABI 7 下 297 项通过，仅过滤 12 个 `bubblewrap::` 用例。两轮均无失败或忽略。

[目录浏览](../../crates/mcptun-engine/src/tools/list_dirs.rs)与[文件查找](../../crates/mcptun-engine/src/tools/find_files.rs)验证多目录轮转、完整行预算、忽略规则、排除子树和重复模式归属。[工具目录](../../crates/mcptun-engine/src/tools/mod.rs)与[公开契约](../../crates/mcptun-engine/tests/engine/files.rs)覆盖 20 个目录、32 个模式、旧入口拒绝、越界、别名、部分失败和不可读目录。[并行 Job](../../crates/mcptun-engine/tests/engine/jobs.rs)保留分组与索引。[Relay 与真实 Agent](../../crates/mcptun-relay/tests/e2e/tools.rs)在只读挂载上验证同一被忽略文件可由 `list_dirs` 浏览，显式匹配其名称的 `find_files` 仍会排除它。

### T03.6，2026-12-18

`./scripts/check.sh` 通过，Bubblewrap 网络隔离开启，315 项通过。Landlock ABI 7 下 303 项通过，仅过滤 12 个 `bubblewrap::` 用例。两轮均无失败或忽略。

[目录浏览](../../crates/mcptun-engine/src/tools/list_dirs.rs)和[文件查找](../../crates/mcptun-engine/src/tools/find_files.rs)在 64 KiB 内分别逐页取回 500 条目录记录和 300 条同时命中 32 个模式的路径，核对每条记录恰好交付一次。[公开契约](../../crates/mcptun-engine/tests/engine/files.rs)覆盖跨页轮转、目录游标后的子项、删除末项后在新 Engine 上续查、特殊文件名和续查参数过大时的诊断。[并行 Job](../../crates/mcptun-engine/tests/engine/jobs.rs)验证两个工具都跳过已交付的条目。[Relay 与真实 Agent](../../crates/mcptun-relay/tests/e2e/tools.rs)分别回传结构化和文本中的 `next`，核对筛选条件、当页计数和末页结果。

### T04，2026-12-18

`./scripts/check.sh` 通过，Bubblewrap 网络隔离开启，315 项通过。Landlock ABI 7 下 303 项通过，仅过滤 12 个 `bubblewrap::` 用例。两轮均无失败或忽略。

[工具目录](../../crates/mcptun-engine/src/tools/mod.rs)核对只读和完整权限下的工具集合，确认直接调用无法使用旧名称。[Relay 目录](../../crates/mcptun-relay/tests/e2e/mcp.rs)拒绝旧名称并返回 `-32602`。[只读挂载](../../crates/mcptun-relay/tests/e2e/tools.rs)先浏览根目录，再一次读取选中的两份文档。[Subagent](../../crates/mcptun-engine/src/tools/subagent/tests.rs)覆盖共享工作区摘要的重命名、冲突、截断与超时。[Worktree](../../crates/mcptun-engine/tests/engine/worktrees.rs)验证手动创建、列举和相对交付基线的审阅。

### T06.1，2026-12-18

`./scripts/check.sh` 通过，Bubblewrap 网络隔离开启，315 项通过。Landlock ABI 7 下 303 项通过，仅过滤 12 个 `bubblewrap::` 用例。两轮均无失败或忽略。

[真实 Cargo 项目](../../crates/mcptun-engine/tests/engine/bubblewrap.rs)验证直接调用与后台命令的零测试、跨目标计数、失败、历史恢复和同键重试。[命令契约](../../crates/mcptun-engine/tests/engine/commands.rs)验证普通输出不会生成测试证据，默认时限与显式 300000 毫秒使用同一回执。[本地服务](../../crates/mcptun/src/local.rs)和 [Relay](../../crates/mcptun-relay/tests/e2e/mcp.rs)均拒绝旧名称。
