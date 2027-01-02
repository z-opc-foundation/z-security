# z-security-vuln 架构总览

> 脆弱性管理工作台：**漏洞目录 + 资产目录 + findings → 处置状态机 / SLA → 评估报告（逾期 / 例外到期 / 待复测 / 高优先 / 未定级 / 达成率）**。
> 安全线的「处置闭环」。

## 一、定位

```
安全线（能力仓族，命名统一 z-security-*）
├─ z-security-baseline     终端基线 / 加固合规（预防面）
├─ z-security-telemetry    终端采集与遥测（事实来源）
├─ z-security-detect       端点检测引擎（规则 + ATT&CK 映射）
├─ z-security-response     响应处置（隔离 / 终止 / 封禁 / 剧本）
├─ z-security-forensics    终端取证（证据链 / 时间线）
├─ z-security-threatintel  威胁情报与狩猎（IOC 库 / ATT&CK 元模型 / 狩猎）
├─ z-security-llm          LLM 应用安全守卫与评测（AI 攻击面）
├─ z-security-threatmodel  威胁建模与风险评估（设计期）
├─ z-security-redteam      紫队与检测覆盖度（红队侧）
├─ z-security-supplychain  软件供应链安全与准入（供应链面：制品能不能放行）
└─ z-security-vuln         ← 本仓：脆弱性管理工作台（处置闭环：漏洞发现之后怎么管到关闭）
```

前面各块管的是「设计期」与「运行中的设备 / 构建产物」；
本仓管的是**漏洞被发现之后的那段路**：分诊 → 定 SLA → 整改 → 修复 → 复测 → 关闭，
以及途中的例外（接受风险 / 误报）、逾期、例外到期与「已修复未复测」。

## 二、数据流

```
漏洞目录 vulnerability-catalog.yaml ──┐
资产目录 asset-catalog.yaml ──────────┼─→ VulnYamlLoader ─→ VulnCatalog（assets × vulnerabilities）
finding 样例 findings.yaml ───────────┘                          │
                                                                 ▼
                                  VulnerabilityEngine
                                  ├─ register(catalog, finding)  校验资产/漏洞存在、例外合法
                                  ├─ triage(finding, at)         OPEN → TRIAGED，按 SLA 算 dueAt（UNKNOWN ⇒ null）
                                  ├─ transition(finding, to, at, note)  状态机白名单（FIXED→CLOSED 拒绝）
                                  └─ evaluate(catalog, findings, now)
                                        ├─ FindingView[]（派生级别 / effectiveStatus / overdue / highPriority / unrated / RiskScore）
                                        ├─ overdue / acceptanceExpired / pendingVerify / highPriority / unrated
                                        ├─ SlaAchievement（achieved / denominator / rate / basis）
                                        └─ byOwner{}
                                              │
                                              ▼
                                       VulnReport ─→ Markdown（逾期最优先）
                                                   ─→ JSON
                                                   ─→ Remediation CSV（一行一 finding）
```

模块与前端壳（web / suit）：

| 模块 / 壳 | 角色 | 入口与端口 |
|---|---|---|
| `z-security-vuln-core` | 领域模型 + 引擎（状态机 / SLA / 风险分 / 评估 / 报告器） | 被 starter / web 依赖 |
| `z-security-vuln-starter` | 自动装配引擎 bean + 内置 SLA/目录（宿主嵌入用） | `VulnAutoConfiguration` |
| `z-security-vuln-web` | 管控面：`/api/vuln/**`（health / sample / evaluate / transition） | `ZSecurityVulnWebApplication`，端口 `8111`，actuator 仅 `health,info` |
| `../_frontend/z-security-vuln-suit` | 控制台（脆弱性管理台）：首页 / 脆弱性工作台 / 服务状态 / 登录 / 组件文档 | vite dev 端口 `3061`，proxy `/api`、`/actuator` → `http://localhost:8111` |

数据流（管控面）：浏览器 → `/api/vuln/sample`、`/api/vuln/evaluate`（或 `/api/vuln/transition`）
→ `VulnApiController` → `VulnerabilityEngine` → 视图 / 汇总 / Markdown 报告（**进程内内存态，无持久化**）。

## 三、状态机

```
                         ┌────────────────────────────────────────────┐
                         │                                            │
                         ▼                                            │
  ┌──────┐  triage  ┌─────────┐  start  ┌─────────────────┐  fix  ┌───────┐ verify ┌──────────┐ close ┌────────┐
  │ OPEN │─────────▶│ TRIAGED │────────▶│ IN_REMEDIATION  │──────▶│ FIXED │───────▶│ VERIFIED │──────▶│ CLOSED │
  └──────┘          └─────────┘         └─────────────────┘       └───────┘        └──────────┘       └────────┘
     ▲  ▲               │  │                     │                    │
     │  │               │  └──────────┐          └──────────┐         │  ✗ FIXED → CLOSED 必须拒绝
     │  │               │             ▼                     ▼         │    （FIXED 只是「已修复待复测」）
     │  │               │      ┌───────────────┐     ┌───────────────┐
     │  │               └─────▶│ ACCEPTED_RISK │     │  （只能经由 TRIAGED / IN_REMEDIATION 进入）
     │  │                      └───────────────┘     └───────────────┘
     │  │                             │
     │  │  撤回例外（回 OPEN，清 acceptedUntil / acceptedReason）
     │  └─────────────────────────────┘
     │
     │  ┌────────────────┐
     └──│ FALSE_POSITIVE │  （复核翻案：回 OPEN，清 falsePositiveReason）
        └────────────────┘
```

白名单（其他一律 `IllegalStateException` 并给出原因）：

| 当前状态 | 允许的下一步 |
|---|---|
| `OPEN` | `TRIAGED`（`triage` 会按 SLA 算 `dueAt`；UNKNOWN ⇒ `dueAt=null`） |
| `TRIAGED` | `IN_REMEDIATION` · `ACCEPTED_RISK` · `FALSE_POSITIVE` |
| `IN_REMEDIATION` | `FIXED`（写 `remediatedAt`）· `ACCEPTED_RISK` |
| `FIXED` | `VERIFIED`（写 `verifiedAt`）；**`CLOSED` 必须拒绝** |
| `VERIFIED` | `CLOSED`（保留 `verifiedAt`） |
| `ACCEPTED_RISK` | `OPEN`（撤回例外） |
| `FALSE_POSITIVE` | `OPEN`（复核翻案） |
| `CLOSED` | 无（终态） |

进入 `ACCEPTED_RISK` 必须带**晚于当前时刻**的 `acceptedUntil`；进入 `FALSE_POSITIVE` 必须带 `falsePositiveReason`；
注册（`register`）时同样校验这两条。

## 四、判定口径

| 项 | 口径 |
|---|---|
| 严重级别 | **只由 CVSS 派生**：9+ CRITICAL / 7+ HIGH / 4+ MEDIUM / 0.1+ LOW；无 CVSS（或 0）⇒ `UNKNOWN`，不猜 |
| SLA 天数 | `Severity × AssetCriticality → 自然日`：CRITICAL 7/15/30、HIGH 15/30/45、MEDIUM 30/45/60、LOW 60/90/120（资产 HIGH/MEDIUM/LOW） |
| SLA 缩短 | `KEV` 或 `exploitAvailable` 任一命中 ⇒ `ceil(days/2)`（最少 1 天，只减一次）；**不改 CVSS、不改级别** |
| 未定级 | `UNKNOWN` ⇒ 不自动给 SLA（`dueAt=null`），单列「未定级」，**不进 SLA 达成率分母** |
| 有效状态 `effectiveStatus` | `ACCEPTED_RISK` 且 `acceptedUntil < now` ⇒ 视为回到 `OPEN`（**过期例外自动失效，不静默续期**） |
| 逾期 | `now > dueAt` 且 `effectiveStatus` ∉ `{VERIFIED, CLOSED, ACCEPTED_RISK, FALSE_POSITIVE}`（自然日口径） |
| 例外到期 | `status = ACCEPTED_RISK` 且 `acceptedUntil < now`；报告单列「例外到期」 |
| 待复测 | `status = FIXED`（不算关闭）；报告单列「待复测」，不计入 SLA 达成 |
| 高优先 | `KEV` ∨ `exploitAvailable` ∨ 资产 `internetExposed` ∨ 资产 `criticality=HIGH`；按 `RiskScore` 降序 |
| 风险分 `RiskScore` | **仅排序、不重派生级别**：CVSS + KEV 3.0 + exploit 2.0 + 互联网暴露 1.5 + 关键度 HIGH 1.5 / MEDIUM 0.75 / LOW 0；分数与因子一起输出 |
| SLA 达成率 | 分子 = 有效状态 `VERIFIED`/`CLOSED` 且 `verifiedAt ≤ dueAt` 的条数；**分母 = 已定级且已排 `dueAt` 的 findings 条数（不含 UNKNOWN）**；口径随报告输出 |
| 按 owner 汇总 | 按资产 `owner` 聚合 total / overdue / pendingVerify / highPriority / unrated |
| 报告章节优先级 | §一 逾期（最优先）→ §二 例外到期 → §三 待复测 → §四 高优先 → §五 未定级 → §六 总览与达成率 |

## 五、边界（明确不做）与分工

| 不做 | 归属 |
|---|---|
| 漏洞扫描器（主机 / 容器 / 代码 / Web 扫描） | 扫描工具；本仓只吃扫描或人工发现的 findings |
| 补丁自动安装 / 自动修复 | 不做（本仓只管处置流程与证据，不动目标机） |
| 资产发现 / CMDB 同步 | 宿主登记注入（本仓只读资产目录） |
| 漏洞库订阅与定时同步（NVD / CISA KEV 拉取） | 宿主职责；本仓只吃注入的目录（内置 6 条是样例） |
| 持久化 / 工单系统 | 不做（web 只保留进程内内存态；落库与派单由宿主/工单系统负责） |
| 漏洞库 / 情报库本体 | `z-security-threatintel` |
| 密钥 / 证书 | `z-mist`（KMS） |

**与 `z-security-supplychain` 的分工**：

| 维度 | z-security-supplychain | z-security-vuln（本仓） |
|---|---|---|
| 管什么 | **构建产物**的依赖漏洞、许可证、制品签名与准入闸 | **资产 × 漏洞 × 处置闭环**（SLA / 状态机 / 例外 / 逾期 / 复测） |
| 回答的问题 | 「这个制品能不能放行」 | 「这个漏洞处置到哪一步了、有没有超期」 |
| 输入 | CycloneDX SBOM + 制品 + 验签材料 | 漏洞目录 + 资产目录 + findings（可来自扫描、人工、或供应链匹配结果） |
| 时间点 | 上线前的那道闸 | 上线后 / 发现后的持续处置 |
| 输出 | 准入结论（拒绝 / 待复核 / 放行）+ 阻断理由 | 处置报告（逾期 / 例外到期 / 待复测 / 高优先 / 未定级 / 达成率） |

两者可串联（SCA 匹配出的依赖漏洞落成 finding 交给本仓），但不互相替代：本仓不做 SBOM、不做制品准入、不做依赖匹配。

## 六、素材出处

来自 l2 笔记 `z-biz-creator-l2-note-loc`（`yuque/开发分类/`）：

- `006_大安全领域/001_安全基础与入门/003_风险评估与管理.md` —— 风险评估与管理方法论（NIST SP 800-30 / FAIR / ISO 27005）
- `006_大安全领域/080_安全运营/001_安全运营与SOC.md` —— 安全运营与 SOC：漏洞管理流程与处置闭环
- `006_大安全领域/100_安全合规与治理/002_等保2.0与ISO27001深度解析.md` —— 补丁管理与漏洞修复控制项（等保 / ISO 27001）

外部权威源：

- **CVSS v3** 规范 —— 分数分档（9+ 严重 / 7+ 高 / 4+ 中 / 0.1+ 低）
- **CISA KEV** —— 已知在利用漏洞目录（`kev` 标记；本仓只消费标记，不负责拉取）
- **NIST SP 800-40** —— 企业补丁管理（SLA / 例外 / 到期复核）
- **NIST SP 800-30** —— 风险评估

> l2 给的是**方法论**，不是可直接跑的实现；本仓把其中可执行的部分
> （findings 状态机 → SLA/逾期 → 例外到期 → 风险排序 → 报告）落成代码，
> 把需要人工组织流程的部分（定级会审、维护窗口、例外审批）留在流程与字段层（`acceptedReason` / `note`）。
