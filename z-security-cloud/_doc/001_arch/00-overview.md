# z-security-cloud 架构总览

> 云安全态势与权限治理工作台：**云资源快照 → CSPM 配置检查 + CIEM 权限治理 + 公网暴露路径 → 审计报告**。
> 安全线「云原生面」；**只读快照推演**：不连任何云 API、不主动探测、不回写。

素材来源：l2 笔记 `z-biz-creator-l2-note-loc` → `006_大安全领域/050_云原生安全/004_CSPM与CIEM现代云安全治理.md` ·
`001_容器安全深度解析.md` · `002_Kubernetes安全实战.md`。

## 一、定位

```
安全线（能力仓族，命名统一 z-security-*）
├─ z-security-baseline     终端基线 / 加固合规（预防面）
├─ z-security-telemetry    终端采集与遥测（事实来源）
├─ z-security-detect       端点检测引擎
├─ z-security-response     响应处置
├─ z-security-forensics    终端取证
├─ z-security-threatintel  威胁情报与狩猎
├─ z-security-llm          LLM 应用安全守卫与评测
├─ z-security-threatmodel  威胁建模与风险评估（设计期）
├─ z-security-redteam      紫队与检测覆盖度
├─ z-security-supplychain  软件供应链安全与准入
├─ z-security-audit        审计与合规（治理面）
├─ z-security-vuln         脆弱性管理工作台（处置闭环）
├─ z-security-network      网络安全策略审计（防火墙规则表）
└─ z-security-cloud        ← 本仓：云安全态势与权限治理工作台（CSPM + CIEM，云原生面）
```

与相邻仓分工：

- **z-security-network**：通用防火墙规则表审计 / 首条命中匹配 / 分段违规（任意规则表）；
  本仓只做**云安全组 0.0.0.0/0 按端口敏感度分级 + 资源挂载关系推演暴露路径**，并与 IAM 高危角色串成提权路径。
- **z-security-vuln**：漏洞发现之后的处置闭环（SLA / 状态机）；本仓不做漏洞/CVE，只做**云配置态势与权限**。
- **z-security-supplychain**：制品准入；本仓不看构建产物，看**云资源声明**。

## 二、数据流

```
cloud/samples/snapshot.yaml ──┐
cloud/samples/usage.yaml ─────┴─→ CloudSampleLoader ─→ CloudSpecParser（严格校验：坏数据抛 IllegalArgumentException）
                                                                │
                                                                ▼
                                                           CloudSnapshot
                                          （resources[CloudResource] + usage{principalId → actions} + usagePresent）
                                                                │
                    ┌───────────────────────────────────────────┼───────────────────────────────────────────┐
                    ▼                                           ▼                                           ▼
              CspmChecker                                 CiemAnalyzer                              ExposureAnalyzer
              13 条配置检查                                策略 × 调用记录                           安全组 × 挂载 × 高危角色
              ├─ C-01 owner 标签                          ├─ CIEM-01 root MFA                        ├─ internet → sg → 资源
              ├─ C-02/03/04 存储桶 公网/加密/日志          ├─ CIEM-02 IAM 用户 MFA                    └─ 延伸 privilege-escalation
              ├─ C-05/06/07 安全组 管理端口/全端口/开放     ├─ CIEM-03 access key > 90 天                    （inferred=true）
              └─ C-08~13 Pod 6 条                         ├─ CIEM-04 ANY_ADMIN_PERMISSION（*:*）
                                                          ├─ CIEM-05 OVERLY_PERMISSIVE_POLICY
                                                          ├─ CIEM-06 ROLE_TRUST_WILDCARD
                                                          ├─ CIEM-07 UNUSED_PERMISSION（无记录 ⇒ UNKNOWN/unassessable）
                                                          └─ CIEM-08 UNKNOWN_CONFIG（无法解析的动作/缺字段）
                    └───────────────────────────────────────────┼───────────────────────────────────────────┘
                                                                ▼
                                                          CloudAuditor
                                          ├─ entries（PASS / FAIL / UNKNOWN 三态）
                                          ├─ findings（FAIL → CheckFinding，inferred=true）
                                          ├─ passed / unknownItems（UNKNOWN 单列，不入分母）
                                          ├─ exposurePaths（inferred=true）
                                          └─ ciem 视图（principals / unassessable / suggestedPolicies）
                                                                │
                                                                ▼
                                                          CloudAuditReport
                                          ├─ summaryView()（resources/checks/totalFindings/critical..info/passed/unknown/passRate/exposurePaths）
                                          ├─ MarkdownReportWriter
                                          ├─ JsonReportWriter
                                          └─ FindingsCsvWriter
```

模块与前端壳（web / suit）：

| 模块 / 壳 | 角色 | 入口与端口 |
|---|---|---|
| `z-security-cloud-core` | 领域模型 + 引擎 + 样例 + 三报告器 | 被 starter / web 依赖 |
| `z-security-cloud-starter` | 自动装配 8 个 bean（CspmChecker / CiemAnalyzer / ExposureAnalyzer / CloudAuditor / CloudSampleLoader / 三报告器） | `CloudSecurityAutoConfiguration`，`META-INF/spring/...AutoConfiguration.imports` |
| `z-security-cloud-web` | 管控面：`/api/cloud/**`（health / sample / audit / ciem/analyze） | `ZSecurityCloudWebApplication`，端口 `8114`（`Z_SECURITY_CLOUD_SERVER_PORT`），actuator 仅 `health,info` |
| `../_frontend/z-security-cloud-suit` | 控制台（云安全态势台）：首页 / 云安全态势工作台 / 服务状态 / 登录 / 组件文档 | vite dev 端口 `3064`，proxy `/api`、`/actuator` → `http://localhost:8114`，主题色 `#1d4ed8` |

数据流（管控面）：浏览器 → `/api/cloud/sample`、`POST /api/cloud/audit`（或 `POST /api/cloud/ciem/analyze`）
→ `CloudApiController` → `CloudAuditor` → 视图 / 汇总 / Markdown 报告（**纯内存计算，无持久化、无外呼**）。

## 三、核心口径（必须落进代码与测试）

| # | 口径 | 代码落点 | 测试 |
|---|---|---|---|
| 1 | **只读快照推演**：不连云 API / 不探测 / 不回写；结论恒 `inferred=true` | `CheckFinding` / `AuditEntry` / `ExposurePath` 构造器强制 `inferred=true` | `SampleAuditTest` |
| 2 | **缺字段 ≠ 合规**：缺字段/不可解析 ⇒ `UNKNOWN`，不判 PASS、不入通过率分母、单列 `unknownItems` | `CspmChecker` / `CiemAnalyzer` 判空 → `CheckStatus.UNKNOWN`；`CloudAuditReport.passRate()` 分母 = PASS + FAIL | `CspmCheckerTest.bucketMissingFieldsAreUnknownNotPass` · `podMissingSecurityContextIsUnknown` · `CiemAnalyzerTest.noUsageRecordIsUnassessableNotUnused` · `SampleAuditTest` |
| 3 | **严重级别静态声明**（不派生自 CVSS） | `Severity` + 各 check 常量 | `CspmCheckerTest` · `CiemAnalyzerTest` |
| 4 | **授予 ≠ 使用**：未提供调用记录不得假设已使用（记 `unassessable`，建议人工核对） | `CiemAnalyzer` `usedList == null` 分支 → UNKNOWN + `unassessable` | `CiemAnalyzerTest.noUsageRecordIsUnassessableNotUnused` |
| 5 | **通配符权限**：`*:*` / `Action:"*"` CRITICAL；前缀通配 / `Resource:"*"` HIGH；无法解析 ⇒ UNKNOWN | `CiemAnalyzer.classify`（ADMIN / WILDCARD / EXACT / UNPARSEABLE） | `CiemAnalyzerTest` |
| 6 | **公网暴露**：0.0.0.0/0 入站按端口敏感度分级（管理/数据端口 CRITICAL；80/443 INFO；其他 LOW）；桶 publicAcl / 无 public access block ⇒ FAIL；未声明 ⇒ UNKNOWN | `CspmChecker.ADMIN_PORTS` / `WEB_PORTS` / `checkSecurityGroup` / `checkBucket` | `CspmCheckerTest.securityGroup*` · `ExposureAnalyzerTest` |
| 7 | **权限关系图与攻击路径**：公网 → 资源 → 高危角色，`inferred=true`，不执行 | `ExposureAnalyzer`（`attachedTo` / `securityGroups` / `roleId`） | `ExposureAnalyzerTest` |
| 8 | **合法输入校验**：非法 YAML/JSON、重复 id、缺 type、非法 CIDR/端口 ⇒ `IllegalArgumentException`；不静默跳过坏数据 | `CloudSpecParser`（`validateCidr` / `strictPort` / 重复检测 / 结构校验） | `CloudSpecParserTest` · `ZSecurityCloudWebE2ETest` 错误路径 |

### 三态与通过率

- `CheckStatus`：`PASS`（明确满足）/ `FAIL`（明确违反，产出 finding）/ `UNKNOWN`（缺字段/不可解析）。
- `passRate = passed / (passed + findings)`；`passRateDenominator = passed + findings`；`unknown` 单列，**不进入分母**。
- 字段显式声明为「未设置」（如 Pod `resourceLimits: null`）判 FAIL；字段**缺失**（未声明）判 UNKNOWN。

### CIEM 判定细目

| checkId | kind | 级别 | 判定 |
|---|---|---|---|
| CIEM-01 | ROOT_ACCOUNT_NO_MFA | CRITICAL | ROOT `mfaEnabled=false`；null ⇒ UNKNOWN |
| CIEM-02 | PRINCIPAL_NO_MFA | HIGH | USER `mfaEnabled=false`；null ⇒ UNKNOWN |
| CIEM-03 | ACCESS_KEY_STALE | HIGH | ROOT/USER `accessKeyAgeDays > 90`；null ⇒ UNKNOWN；`=90` 不算超 |
| CIEM-04 | ANY_ADMIN_PERMISSION | CRITICAL | 动作 `*` 或 `*:*` |
| CIEM-05 | OVERLY_PERMISSIVE_POLICY | HIGH | 前缀通配动作（`s3:*`、`ec2:Describe*`、`*:GetObject`）或 `Resource:"*"` |
| CIEM-06 | ROLE_TRUST_WILDCARD | CRITICAL | ROLE `trustPrincipal="*"` 或 `assumeFromAny=true`；缺 `trustPrincipal` ⇒ UNKNOWN |
| CIEM-07 | UNUSED_PERMISSION | HIGH | 有调用记录：完全未用 / 通配过宽（实际只调用一部分）⇒ FAIL；授予全部被调用 ⇒ PASS；无记录 ⇒ UNKNOWN + `unassessable` |
| CIEM-08 | UNKNOWN_CONFIG | INFO | 缺 `principalType` / 缺 `policies` / 策略动作无法解析 ⇒ UNKNOWN |

最小权限建议 `suggestedPolicies[]`：
- `assessable=true`：`suggestedActions` = 实际调用且被授予的**具体动作**（通配授予被调用时展开为具体动作，不保留通配本身）；
  `dropActions` = 完全未用的授予 + 过宽的通配授予；`usedOutsideGrants` = 调用记录中超出授予的动作（提示复核）；
- `assessable=false`：不自动剪裁，`note` 提示人工核对。

### 编码（checkId）一览

| CSPM checkId | kind | 级别 | 适用资源 |
|---|---|---|---|
| C-01 | MISSING_OWNER_TAG | LOW | 全部资源 |
| C-02 | PUBLIC_STORAGE_BUCKET | CRITICAL | STORAGE |
| C-03 | STORAGE_NO_ENCRYPTION | HIGH | STORAGE |
| C-04 | STORAGE_NO_LOGGING | MEDIUM | STORAGE |
| C-05 | SECURITY_GROUP_ADMIN_PORT_EXPOSED | CRITICAL | NETWORK(kind=SECURITY_GROUP) |
| C-06 | SECURITY_GROUP_ALL_PORTS_OPEN | CRITICAL | NETWORK(kind=SECURITY_GROUP) |
| C-07 | SECURITY_GROUP_OPEN_TO_WORLD | LOW（仅 80/443 ⇒ INFO） | NETWORK(kind=SECURITY_GROUP) |
| C-08 | POD_PRIVILEGED | CRITICAL | POD |
| C-09 | POD_HOST_NAMESPACE | HIGH | POD（hostNetwork / hostPid / hostPath） |
| C-10 | POD_PRIVILEGE_ESCALATION | HIGH | POD |
| C-11 | POD_LATEST_TAG | MEDIUM | POD（`:latest` 或无 tag） |
| C-12 | POD_NO_RESOURCE_LIMITS | MEDIUM | POD |
| C-13 | POD_RUN_AS_ROOT | HIGH | POD |

## 四、内置样例（全部虚构）

`core/src/main/resources/cloud/samples/snapshot.yaml`（16 个 AWS 风格资源，账号 `111122223333`）+ `usage.yaml`（4 个 principal / 7 个动作）：

| 资源 id | 类型 | 说明 |
|---|---|---|
| `acct-root` | IAM ROOT | 无 MFA（FAIL）+ 密钥 120 天（FAIL） |
| `iam-admin-bot` | IAM USER | `*:*` 管理员策略（FAIL）；**无调用记录 ⇒ unassessable** |
| `iam-overpriv-app` | IAM USER | `s3:*` / `dynamodb:*` 过宽（FAIL）+ 通配过宽（FAIL）；实际仅调用 `s3:GetObject` / `dynamodb:GetItem` |
| `iam-app-readonly` | IAM USER | 精确授予与调用一致 ⇒ 全 PASS（合规对照） |
| `iam-batch-job` | IAM USER | 5 条精确授权只调用 1 条 ⇒ UNUSED FAIL |
| `role-ops` | IAM ROLE | 信任域 `*` ⇒ TRUST_WILDCARD FAIL；调用与授予一致 |
| `s3-public-demo` | STORAGE | publicAcl=true、无加密、无日志（3 FAIL） |
| `s3-app-logs` | STORAGE | 私有、已加密、有日志 ⇒ 全 PASS（合规对照） |
| `s3-unknown-bucket` | STORAGE | 仅声明 publicAcl ⇒ C-02/C-03/C-04 UNKNOWN |
| `sg-bastion-open` | NETWORK SG | 0.0.0.0/0:22 + 全端口 ⇒ 3 FAIL（CRITICAL×2 + LOW） |
| `sg-web-https` | NETWORK SG | 0.0.0.0/0:443 ⇒ INFO 提示（FAIL/INFO） |
| `ec2-bastion` | COMPUTE | 挂载 `sg-bastion-open` + `role-ops` ⇒ 暴露路径 + 提权路径 |
| `ec2-web` | COMPUTE | 挂载 `sg-web-https` ⇒ INFO 暴露路径 |
| `pod-legacy-debug` | POD | privileged/hostNetwork/hostPid/allowPrivilegeEscalation/:latest/numRoot=false/limits=null ⇒ 6 FAIL（C-08~C-13，C-12 为显式 null） |
| `pod-api` | POD | 非特权、非 root、固定 tag、有 limits ⇒ 全 PASS（合规对照） |
| `pod-incomplete` | POD | 安全上下文字段缺失 ⇒ C-08/C-09/C-10/C-12/C-13 UNKNOWN |

样例固定期望（测试断言并锁定）：**checks 75 / FAIL 21（7·8·3·2·1）/ PASS 45 / UNKNOWN 9 / 分母 66 / passRate 45/66≈0.6818 / exposurePaths 3 / unassessable 1**。

## 五、测试数（69 例）

| 模块 | 例数 | 测试类 |
|---|---|---|
| core | 50 | `CloudSpecParserTest`(11) · `CspmCheckerTest`(13) · `CiemAnalyzerTest`(11) · `ExposureAnalyzerTest`(5) · `SampleAuditTest`(5) · `ReportWriterTest`(5) |
| starter | 9 | `CloudSecurityAutoConfigurationTest`(5) · `AutoConfigurationImportsIntegrityTest`(2) · `CloudSecurityAutoConfigurationEmbeddedTest`(2) |
| web | 10 | `ZSecurityCloudWebE2ETest`(10) |
| **合计** | **69** | `mvn clean test` 全绿 |

## 六、Web 端口与端点

端口默认 `8114`（`Z_SECURITY_CLOUD_SERVER_PORT` 覆盖）；actuator 只暴露 `health,info`。

| 端点 | 方法 | 说明 |
|---|---|---|
| `/api/cloud/health` | GET | `{"status":"UP","module":"z-security-cloud"}` |
| `/api/cloud/sample` | GET | 内置快照 + 调用记录 + counts |
| `/api/cloud/audit` | POST | 空体 ⇒ 内置样例；或 `{snapshot:{resources:[...]}, usage:{...}}`；返回 `{ok, summary, findings, checks, passed, unknownItems, exposurePaths, ciem, markdown}`；非法输入 400 + `{ok:false,status:400,error,module}` |
| `/api/cloud/ciem/analyze` | POST | 空体 ⇒ 内置样例；或 `{principals:[...]}` / `{resources:[...], usage:{...}}`；返回 `{ok, ciem, entries}` |

## 七、suit 前端

`../_frontend/z-security-cloud-suit`（`@yuku123/z-security-cloud-suit`，private）：

- 端口 `3064`；proxy `/api`、`/actuator` → `http://localhost:8114`；主题色 `#1d4ed8`；
- `appTitle`「云安全态势台」，`appShort` `z-security-cloud`，路由前缀 `/z-security-cloud`；
- 页面：首页（`src/HomePage.jsx`）/ 云安全态势工作台（`src/pages/CloudWorkbench.jsx`）/ 服务状态（`StatusPage.jsx` + `Status.jsx`）/ 登录（`LoginPage.jsx`，mock，`VITE_MOCK_USER`/`VITE_MOCK_PASSWORD`）/ 组件文档（`src/pages/ComponentDoc.jsx`，菜单末项）；
- 工作台内容：审计总览统计卡 → FAIL 发现表 → 暴露路径表（inferred）→ UNKNOWN 清单 → CIEM 权限治理（主体表 / 不可评估提示 / 最小权限剪裁建议）→ 折叠区（PASS 清单 / Markdown 报告）→ 内置样例（资源快照 / 调用记录）；
- 构建：`npm install --no-audit --no-fund && npm run build` ⇒ `dist/index.html`（dist/node_modules 不入库）；`resolve.dedupe` 与 `../build-tools/safe-vite-plugin.mjs` 保持。

## 八、已知限制

见 `README.md#-已知限制`。摘要：只读内存计算无持久化；不连真实云 API；只识别快照声明的字段（未声明 ⇒ UNKNOWN）；
策略解析不求解 Condition / NotAction / Deny 优先级；动作比较按小写规范化；暴露路径依赖快照里的挂载关系，
不推导跨 VPC 路由；非安全组 NETWORK 资源仅做 owner 标签检查；suit 登录为 mock。
