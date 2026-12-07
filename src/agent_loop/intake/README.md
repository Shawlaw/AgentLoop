# `agent_loop.intake` — 可信 Issue 消费与授权（A02，R2）

本包实现 AgentLoop 的 Issue intake 内核：把 Issue 正文/GraphQL 返回视为**不可信数据**，只有在
受保护配置、受保护授权账本与权威双读历史指纹全部一致时才产出可执行任务。全部实现为
Python 标准库 + 冻结 schema 校验（`jsonschema`），**无网络、无凭据、无真实 GitHub 调用**，
GraphQL、账本、时钟、reader 全部通过注入的 fake 实现做确定性测试。

## 模块与公共 API

| 模块 | 公共 API | 作用 |
|---|---|---|
| `errors` | `IntakeReason`、`IntakeError(reason, detail_sanitized)`、`LedgerConflict`、`sanitize_detail` | 稳定 reason code 与脱敏 detail；禁止 silent fallback |
| `strictjson` | `loads_strict`、`canonical_json_bytes`、`sha256_hex`、`MAX_INTEGER_DIGITS` | 严格 JSON：UTF-8、重复键、NaN/Inf、显式整数位数上限、深度 ≤32、节点数、孤立 surrogate |
| `envelope` | `parse_issue_body(body) -> ParsedEnvelope` | 64 KiB、单一**规范拼写** marker 对（大小写/空白/版本变体一律拒绝）、唯一 ```` ```json ```` fence |
| `schemas` | `load_contract_schemas`、`validate_task/state/verdict`、`verify_contract_integrity` | 只读加载 + SHA256SUMS 校验；Draft 2020-12 + 自实现 RFC 3986/RFC 3339 format 检查 |
| `taskid` | `compute_upstream_task_id`、`verify_upstream_task_id`、`compute_maintainer_task_id`、`validate_ref` | 协议幂等键重算 + 本地人工任务键 |
| `identity` | `TrustedConfig`、`ActorIdentity`、`validate_issue_author`、`validate_upstream`、`validate_task_repository`、`validate_scanner_provenance`、`authorize_scanner_issue` | 信任锚点、allowlist、Issue 绑定的 scanner 溯源 |
| `fingerprint` | `HistoryReader`、`IssueHistoryRead`、`PageBoundary`、`EditRecord`、`read_consensus(reader, expected, max_attempts=2)`、`HistoryFingerprint` | 权威双读、分片/游标/编辑历史一致性、edit ID 指纹 |
| `authorization` | `AuthorizationRecord`、`AuthorizationLedger`、`MemoryLedger`、**`VerifiedTask`**、**`verify_task_from_body`**、`evaluate`、`authorize`、`require_scope`、`validate_requested_path`、`validate_scope` | 授权绑定、CAS append/revoke、verified-task 门、scope 判定 |
| `freshness` | `MonotonicClock`、`FreshnessTracker`、`AuthorizationWindow`、**`RoundVerification`**、**`run_round`**、`Capability`、`Watchdog`、`remaining_from_receiver_start`、`is_valid/remaining/issue_capability/accept/should_accept_late_result` | 30 s 复验、60 s 硬过期、可证明的复验轮次、能力 TTL |
| `normalize` | `ManualIssueMeta`、`normalize_manual_issue(...)` | 人工 Issue → 冻结 schema 任务（`source=maintainer`） |

包级 `__init__` 导出上述全部名字；调用方应只依赖该导出面。

## 关键不变量（fail-closed）

1. **正文版本 = (原始字节 SHA-256, 有序 edit ID 元组)。** 只比较正文摘要不够：改回原样
   （edit + revert）后摘要相同但 `edit_ids` 变化，旧授权必须失效（`DIGEST_MISMATCH`）。
   两次读取必须各自**先冻结成不可变快照并立即取比较键**，再发起第二次读取；复用 list 缓冲的
   reader 在第二次读取时改动第一次观察会被 `HISTORY_DRIFT` 拒绝。分页要求显式布尔
   `has_next_page`/`deleted`（缺失即拒绝）、游标逐页相接、不重复、不 stalled、页级 node 身份/
   正文摘要/时间/计数全部校验，edit ID 唯一且数量 == `totalCount` == 各页 `editCount` 之和；
   `lastEditedAt` 对齐末条 edit，`includesCreatedEdit` 与创建 edit 对齐；删除/隐藏 edit、
   缺页/截断、读取中正文变化、权限/传输错误一律拒绝；已知授权历史必须是新读取的有序前缀。
2. **执行的任务只能来自被批准正文。** `authorize`/`evaluate` 不再接受任意 mapping：唯一输入是
   `VerifiedTask`，由 `verify_task_from_body(raw_body, fingerprint, trusted)` 产出——原始字节
   SHA-256 必须等于指纹，必须是单一 v1 信封、通过冻结 task schema、按 source 重算
   `task_id`（upstream 重算 / maintainer 按 repo id + issue number）、目标仓库等于可信配置、
   upstream 必须命中受保护 allowlist。`VerifiedTask` 带私有 sentinel，只能用工厂构造，内部
   JSON 结构递归冻结，事后无法被替换或改写。
3. **授权只来自受保护账本，且必须证明仍是账本头。** `evaluate(..., ledger_head_revision=...)`
   的 head revision 是**必填**关键字（缺失即 TypeError），畸形值即 `AUTHORIZATION_STALE`；
   与记录 revision 不一致即拒绝。保留旧 record、账本 revoke 后旧记录必然被拒
   （`AUTHORIZATION_STALE` / `AUTHORIZATION_REVOKED`）。`authorize` 只从 `ledger.latest()` 取头。
   缺记录 `AUTHORIZATION_MISSING`；policy revision 过期 `AUTHORIZATION_STALE`；scope 越界/
   `..`/绝对路径/大小写歧义 `SCOPE_DENIED`。
4. **scanner 仅 actor ID 绝不授权。** 当批准 actor 是 scanner machine actor 时，`evaluate`
   必须收到由受保护扫描账本产出、且与**本 Issue**绑定的 `ScannerProvenance`；账本必须同时
   携带 workflow path/ref、actor id、app id、source repo/workflow、run id/attempt、head SHA、
   event、target issue、target repo、task id、正文 digest，并逐项与 run 证据、可信配置、
   `VerifiedTask`、指纹及批准记录一致。缺 provenance、另一 Issue/任务/仓库/配置的 provenance
   一律 `SCANNER_PROVENANCE_MISMATCH`；scanner 批准不适用于人工任务。
5. **新鲜度只由可证明的轮次建立。** `complete_round` 只接受 `run_round` 铸造的
   `RoundVerification`（私有 sentinel，普通调用方无法用 `ok=True` 或旧指纹拼出一个）：
   轮次 id/起始时间必须与 token 绑定、`reader_reads >= 2`（确实完成双读）、完成时间落在
   `[started, started+60]`（迟到轮次拒绝）、决策必须是该指纹/该 revision 的成功允许，
   否则窗口立即作废。时间锚定在轮次开始；30 s 起必须发起下一轮；失败/超时/限流不延期；
   发现指纹或授权变化立即作废；重启后无窗口。`issue_capability`/`accept`/
   `should_accept_late_result` 只接受 tracker **当前**窗口，重启、漂移、revision 替换后的
   旧窗口立即失效。30 s 复验上限与 60 s 有效期上限在配置和 `AuthorizationWindow` 构造处强制，
   外部超限窗口拒绝。`Watchdog` 到期即停，不依赖通知送达；跨进程传递以接收端**发起请求时刻**
   保守计算剩余有效期，慢响应不能推迟截止。
6. **CAS 语义。** 追加/撤销必须基于当前 revision，冲突抛 `LedgerConflict`；撤销推进
   revision 并作废未使用许可，重新批准必须基于新 revision。
7. **契约只读。** `contracts/issue-task/v1/` 不复制、不修改；加载时按 `SHA256SUMS` 校验，
   缺失即 `SCHEMA_UNAVAILABLE`、篡改即 `SCHEMA_INVALID`；schema 使用未注册 `format` 时
   也 fail-closed。`jsonschema` 未内置 `uri`/`date-time` 检查器，本包用标准库实现 RFC 3986
   组件级（scheme/authority/port/path/query/fragment/百分号转义/IP-literal）与 RFC 3339 校验。
8. **诊断不内插不可信值。** marker 版本、schema 版本、路径、URL 等只以固定 code 出现在
   `IntakeError.detail` / `AuthorizationDecision.detail` 中（canary 测试覆盖 `str`/`repr`/
   `as_dict`/decision）；`sanitize_detail` 仅作纵深防御。

## 与相邻节点的接口约定

- **A03（持久账本/租约）**：实现 `AuthorizationLedger` 协议（`latest` / `append` / `revoke`，
  CAS、revision 严格递增）即可替换 `MemoryLedger`；`authorize` 永远从 `latest()` 取 head
  revision。lease 必须绑定 `AuthorizationWindow.authorization_revision` 与 `valid_until`。
- **A04（broker 能力）**：用 `FreshnessTracker.issue_capability(...)` / `accept(...)` 签发与
  复核（它们会校验窗口就是 tracker 当前窗口），TTL 由 `min(requested, remaining)` 决定；
  撤销/超期后拒绝续签，用 `should_accept_late_result` 丢弃迟到结果；接收端用
  `remaining_from_receiver_start` + `Watchdog`。
- **A01/A07**：本包不接触 provider 凭据与额度；只消费注入时钟与账本。

### 对 brief 签名的必要扩展（additive/替换，均已在 R2 说明）

- `evaluate(record, verified: VerifiedTask, fingerprint, now, *, trusted, ledger_head_revision, scanner_provenance=None, paths=())`：
  brief 的四参形式会独立接受任意 task 且可跳过账本头；R2 改为只接受 `VerifiedTask` 并要求
  受保护来源的 head revision。
- `authorize(ledger, verified, fingerprint, now, *, trusted, scanner_provenance=None, paths=())`：
  从受保护账本读取 head 并判定。
- `FreshnessTracker.complete_round(token, evidence=None, *, failure=None, invalidate=None)`：
  取代 `(token, fingerprint, ok)`；证据由 `run_round` 铸造并绑定轮次/双读/时效/授权决策。
- `normalize_manual_issue(..., *, record=None)`：传入后校验 task_id/正文 digest/actor/policy/scope
  与账本记录一致（正式使用前必须传）。
- `read_consensus(reader, expected, max_attempts=2)`：`max_attempts` 计“完整双读轮次”，默认最多
  4 次读取（这是同时满足“两次一致”与“漂移有界重查”的读法）。

## 已知 BLOCKED（真实环境能力缺失，未实测）

- 真实 GitHub GraphQL 编辑历史**可见性与连续性**：真实 API 是否始终返回创建 edit、
  `includesCreatedEdit`/`lastEditedAt` 与 `userContentEdits` 的精确对齐关系、分页边界字段、
  权限/限流行为均未在授权 sandbox 实测。本包按保守契约实现（编辑存在时首条 edit 的
  `editedAt == createdAt`、末条对齐 `lastEditedAt`、`totalCount == len(edits)`）：真实 API 若不满足即
  `EDIT_HISTORY_INCONSISTENT`（拒绝而非降级）。需 A12 用授权仓实测。
- Issue 编辑提交到 API 可见的延迟（平台残余风险）未实测。
- 持久/云端 CAS 与租约（A03）未实现；真实 broker/publisher 能力签发与跨进程时钟（A04）未实现。
- 真实 GitHub/模型凭据、真实 API 调用一律未使用。

## 测试

```
python run_tests.py tests/a02      # 445 tests, 全部离线确定性
```

fixtures 位于 `tests/a02/fixtures/`（合成 Issue 正文、历史快照、扫描 run/账本、可信配置、
人工 Issue），并复用 `contracts/issue-task/v1/fixtures/*.json` 冻结样例。
