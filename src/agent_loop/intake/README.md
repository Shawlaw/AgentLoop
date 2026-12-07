# `agent_loop.intake` — 可信 Issue 消费与授权（A02）

本包实现 AgentLoop 的 Issue intake 内核：把 Issue 正文/GraphQL 返回视为**不可信数据**，只有在
受保护配置、受保护授权账本与权威双读历史指纹全部一致时才产出可执行任务。全部实现为
Python 标准库 + 冻结 schema 校验（`jsonschema`），**无网络、无凭据、无真实 GitHub 调用**，
GraphQL、账本、时钟全部通过注入的 fake 实现做确定性测试。

## 模块与公共 API

| 模块 | 公共 API | 作用 |
|---|---|---|
| `errors` | `IntakeReason`、`IntakeError(reason, detail_sanitized)`、`LedgerConflict`、`sanitize_detail` | 稳定 reason code 与脱敏 detail；禁止 silent fallback |
| `strictjson` | `loads_strict(text_or_bytes)`、`canonical_json_bytes(obj)`、`sha256_hex` | 严格 JSON：UTF-8、重复键、NaN/Inf、深度 ≤32、节点数、孤立 surrogate |
| `envelope` | `parse_issue_body(body: bytes) -> ParsedEnvelope` | 64 KiB、单一 `<!-- issue-task:v1 -->` / `<!-- /issue-task -->`、单一 ```json fence |
| `schemas` | `load_contract_schemas()`、`validate_task/state/verdict`、`verify_contract_integrity` | 从 `contracts/issue-task/v1/` 只读加载并校验 SHA256SUMS，Draft 2020-12 + FormatChecker |
| `taskid` | `compute_upstream_task_id`、`verify_upstream_task_id`、`compute_maintainer_task_id`、`validate_ref`、`is_task_id` | 协议幂等键重算 + 本地人工任务键 |
| `identity` | `TrustedConfig`、`ActorIdentity`、`validate_issue_author`、`validate_upstream`、`validate_task_repository`、`validate_scanner_provenance`、`authorize_scanner_issue` | 信任锚点、allowlist、scanner 溯源 |
| `fingerprint` | `HistoryReader`、`IssueHistoryRead`、`PageBoundary`、`EditRecord`、`read_consensus(reader, expected, max_attempts=2)`、`HistoryFingerprint` | 权威双读、分页/编辑历史一致性、edit ID 指纹 |
| `authorization` | `AuthorizationRecord`、`AuthorizationLedger`、`MemoryLedger`、`evaluate(...)`、`authorize(ledger, ...)`、`require_scope`、`validate_scope` | 授权绑定、CAS append/revoke、scope 判定 |
| `freshness` | `MonotonicClock`、`FreshnessTracker`、`AuthorizationWindow`、`Capability`、`Watchdog`、`remaining_from_receiver_start`、`is_valid/remaining/issue_capability/accept/should_accept_late_result` | 30 s 复验、60 s 硬过期、能力 TTL |
| `normalize` | `ManualIssueMeta`、`normalize_manual_issue(...)` | 人工 Issue → 冻结 schema 任务（`source=maintainer`） |

包级 `__init__` 导出上述全部名字；调用方应只依赖该导出面。

## 关键不变量（fail-closed）

1. **正文版本 = (原始字节 SHA-256, 有序 edit ID 元组)。** 只比较正文摘要不够：改回原样
   （edit + revert）后摘要相同但 `edit_ids` 变化，旧授权必须失效（`DIGEST_MISMATCH`）。
   指纹只能由 `read_consensus` 产出：两次完整分页读取逐字段一致，页边界带 node 身份/
   正文摘要/编辑时间/连接计数，游标遍历至末页，edit ID 唯一且数量等于 `totalCount`。
2. **授权只来自受保护账本。** `AuthorizationRecord` 绑定 repo ID、issue number、task ID、
   正文 digest、`edit_ids`、actor ID、policy revision、authorization revision 与 scope。
   `evaluate` 还要求批准 actor 仍属当前受信集合（maintainer 或 scanner machine actor——配置/policy
   变更后旧批准即失效），并对 `source=upstream-sync` 任务按自身字段重算 task ID（防伪造任务体）。
   缺记录 `AUTHORIZATION_MISSING`；撤销 `AUTHORIZATION_REVOKED`；policy/revision 过期
   `AUTHORIZATION_STALE`；scope 越界/`..`/绝对路径/大小写歧义 `SCOPE_DENIED`。
3. **信任只看不可变 actor ID。** login、标签、workflow 展示名、自称链接一律无权授权；
   `github-actions[bot]` 名称本身不授权。scanner 任务必须经
   `validate_scanner_provenance` 与受保护扫描账本逐字段一致（source repo/workflow
   id/path/ref、run id/attempt、head SHA、event、actor、app、task ID、目标仓库、正文 digest）。
4. **新鲜度只由成功的同指纹复验建立。** 时间锚定在轮次开始；`valid_until = started_at + 60 s`，
   30 s 起必须发起下一轮。失败/超时/限流不延期；发现指纹变化立即作废；重启后无窗口。
   `Watchdog` 到期即停，不依赖通知送达。跨进程传递时接收端以**自己发起请求的时刻**保守计算
   剩余有效期，慢响应不能推迟截止。
5. **CAS 语义。** 追加/撤销必须基于当前 revision，冲突抛 `LedgerConflict`；撤销推进
   revision 并作废未使用许可，重新批准必须基于新 revision。
6. **契约只读。** `contracts/issue-task/v1/` 不复制、不修改；加载时按 `SHA256SUMS` 校验，
   缺失即 `SCHEMA_UNAVAILABLE`、篡改即 `SCHEMA_INVALID`；schema 使用未注册 `format` 时
   也 fail-closed（避免静默跳过 `compare_url`/`date-time` 校验）。

## 与相邻节点的接口约定

- **A03（持久账本/租约）**：只需实现 `AuthorizationLedger` 协议（`latest` / `append` /
  `revoke`，CAS、revision 严格递增），即可替换 `MemoryLedger`；A02 不假定任何存储细节。
  状态快照（`state.schema.json`）与授权账本保持分离。lease 必须绑定
  `AuthorizationWindow.authorization_revision` 与 `valid_until`。
- **A04（broker 能力）**：使用 `FreshnessTracker.issue_capability(role, revision, window, now,
  requested_ttl)` 签发，TTL 由 `min(requested, remaining)` 决定；转达请求前用
  `accept(...)` 复核；撤销/超期后拒绝续签，并用 `should_accept_late_result` 丢弃迟到结果。
  `remaining_from_receiver_start` + `Watchdog` 是接收端的保守实现。
- **A01/A07**：本包不接触 provider 凭据与额度；只消费注入时钟与账本。

### 对 brief 签名的必要扩展（均为 additive，不改变已定义语义）

brief 给出的签名无法单独完成它要求的判定，因此做了关键字/可选扩展，未删改任何已定义参数与行为：

- `evaluate(record, task, fingerprint, now, *, trusted, paths=(), latest_revision=None)`：
  “policy_revision 匹配”“repo ID 匹配”“revision 为最新”只能由受保护配置和账本头提供，故新增
  `trusted`（必需）与 `latest_revision`（可选）。`authorize(ledger, task, fingerprint, now, ...)`
  封装“取账本头 + 判定”，缺记录即 `AUTHORIZATION_MISSING`。
- `FreshnessTracker.complete_round(token, fingerprint, ok, *, authorization_revision=None)`：
  能力签发必须绑定授权 revision，而 brief 的 `RoundToken` 只含 `round_id/started_at`，故在
  完成轮次时传入 revision；`None` 表示“未绑定”，该窗口永不签发能力（fail-closed）。
- `normalize_manual_issue(..., *, record=None)`：brief 签名不含授权记录；传入后可同时校验
  task_id / 正文 digest / actor / policy revision / scope 与账本记录一致（正式使用前必须传）。
- `read_consensus(reader, expected, max_attempts=2)`：`max_attempts` 计入“完整双读次数”
  （每次 = 两次全分页读取），因此默认最多 4 次读取；这是唯一能同时满足“两次一致”与
  “漂移有界重查”的读法。


## 已知 BLOCKED（真实环境能力缺失，未实测）

- 真实 GitHub GraphQL 编辑历史**可见性与连续性**：真实 API 是否始终返回创建 edit、
  `includesCreatedEdit`/`lastEditedAt` 与 `userContentEdits` 的精确对齐关系、分页边界字段、
  权限/限流行为均未在授权 sandbox 实测。本包按“编辑存在时首条 edit 的 `editedAt == createdAt`
  且末条对齐 `lastEditedAt`、`totalCount == len(edits)`”的保守契约实现：真实 API 若不满足即
  `EDIT_HISTORY_INCONSISTENT`（拒绝而非降级）。需 A12 用授权仓实测。
- Issue 编辑提交到 API 可见的延迟（平台残余风险）未实测；本包只保证“读到的快照一致”，
  不保证“刚发生的编辑立刻可见”。
- 持久/云端 CAS 与租约（A03）未实现；云端 concurrency group、SQLite/OS lock 语义待 A03。
- 真实 broker/publisher 签发链路与跨进程时钟传递（A04）未实现，仅有纯函数与协议。

## 测试

```
python run_tests.py tests/a02      # 359 tests, 全部离线确定性
```

fixtures 位于 `tests/a02/fixtures/`（合成 Issue 正文、历史快照、扫描账本、可信配置），
并复用 `contracts/issue-task/v1/fixtures/*.json` 冻结样例。
