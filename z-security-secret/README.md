# z-security-secret

> **凭据泄露检测台** —— 安全线的「凭据卫生面」：**规则库 → 内存扫描引擎 → 掩码/指纹证据 → 准入闸**。
> 边界一句话：**只吃注入内容、只在内存里比对**；不回显凭据原文、不落盘原文、不联网验证有效性。

安全线能力仓族的新增一块：

| 能力 | 归属仓 | 本仓是否涉及 |
|---|---|---|
| 终端基线 / 加固合规 | z-security-baseline | ❌ |
| 终端采集 / 遥测 | z-security-telemetry | ❌ |
| 端点检测 | z-security-detect | ❌ |
| 响应处置 | z-security-response | ❌ |
| 终端取证 | z-security-forensics | ❌ |
| 威胁情报与狩猎 | z-security-threatintel | ❌ |
| LLM 应用安全守卫与评测 | z-security-llm | ❌ |
| 威胁建模与风险评估 | z-security-threatmodel | ❌ |
| 紫队与检测覆盖度评估 | z-security-redteam | ❌ |
| 软件供应链安全与准入 | z-security-supplychain | ❌ |
| **凭据泄露检测（注入内容静态扫描）** | **z-security-secret** | ✅ 本仓 |

## 📋 基本信息

| 项 | 值 |
|---|---|
| 层 | **L3 能力仓**（`groupId=io.github.yuku123`） |
| 坐标 | `io.github.yuku123:z-security-secret`，版本 `1.0.0` |
| parent | `io.github.yuku123:z-boot-parent:1.2.6`（Java 17 / Spring Boot 3 火车口径） |
| 包名 | `com.zifang.z.security.secret.core.*` · `.starter.config` · `.web` |
| 端口 | **8113**（`Z_SECURITY_SECRET_SERVER_PORT` 可覆盖） |
| 模块 | `z-security-secret-core` · `z-security-secret-starter` · `z-security-secret-web` |
| 前端 | `../_frontend/z-security-secret-suit/`（包名 `@yuku123/z-security-secret-suit`，private，dev 端口 3063） |

## 🎯 能力清单

| 能力 | 状态 | 代码位置 |
|---|---|---|
| 凭据领域模型（类别 / 级别 / 确定性 / 规则 / 白名单 / 目标 / 发现 / 报告） | ✅ | `core/domain/*` |
| 规则库（内置 13 条：AWS / GitHub / Slack / Google / Stripe / JWT / PEM / JDBC / Basic Auth / npm / 通用高熵） | ✅ | `resources/secret/rules/secret-rules.yaml` · `engine/RuleCatalog` · `RuleCatalogLoader` |
| 白名单策略（路径 glob / 指纹 / 全局占位符） | ✅ | `engine/AllowlistPolicyLoader` · `domain/AllowlistPolicy` |
| 扫描引擎（按行、最左最长跨度去重、结构 + 熵、同文件同指纹去重、上下文掩码） | ✅ | `engine/SecretScanEngine` |
| 掩码与指纹口径（mask / SHA-256 前 12 位 / Shannon 熵） | ✅ | `engine/SecretMasker` |
| 准入闸（FAIL / REVIEW / PASS；熵可疑永不单独判 FAIL） | ✅ | `engine/SecretScanEngine#scan` |
| Markdown 报告（§一 阻断项 / §二 待复核 / §三 已忽略 / §四 规则与口径） | ✅ | `report/MarkdownReportWriter` |
| JSON 报告 | ✅ | `report/JsonReportWriter` |
| 命中清单 CSV（10 列） | ✅ | `report/FindingsCsvWriter` |
| 内置样例（7 个目标，全部公开文档级假值） | ✅ | `resources/secret/samples/scan-targets.yaml` · `engine/SampleTargetsLoader` |
| 自动装配（引擎 / 规则目录 / 白名单 / 三个报告器） | ✅ | `starter/config/SecretAutoConfiguration` |
| 管控面 REST（health / rules / sample / scan / mask） | ✅ | `web/api/SecretApiController` |
| suit 前端（首页 / 凭据泄露工作台 / 登录 / 组件文档） | ✅ | `../_frontend/z-security-secret-suit/` |

## 🔐 安全卫生（硬约束）

| 约束 | 落地 |
|---|---|
| **永不回显凭据原文** | 报告 / 接口 / 日志只出现 `maskedValue`、`contextMasked`、`fingerprint`；`/sample` 不下发 content；错误体不回显请求体内容 |
| **只存指纹** | `fingerprint = SHA-256(原文) 的前 12 位 hex`，仅用于同值判重与白名单比对，不可逆 |
| **不落盘原文** | 引擎只在内存里比对，不写任何文件、不持久化 |
| **不联网验证** | 不问 provider 该 key 是否仍有效（那会把凭据发出去）；所有 finding `verified=false`，文案固定「结构命中，未联网验证有效性」 |
| **样例全是假值** | AWS 官方文档示例 AccessKeyId（含 EXAMPLE 字样，会被 example 占位白名单忽略）、随机形状的假 GitHub PAT / 假 Stripe live key、PEM 头 + 假 base64、高熵假串；不含任何真实 key |

> 提交前自查：用 grep 搜三类样例凭据前缀（AWS AccessKeyId 前缀 / GitHub PAT 前缀 / Stripe live key 前缀），
> 只应出现在**样例 / 测试 / 规则**三类文件中，且全部是假值。

## 🔑 核心口径（≥ 6 条）

### 1. 掩码而非原文

证据一律掩码：保留前 4 与后 4，中间用 `*` 重复 `max(4, len-8)`；**长度不足 8 全 `*`**。
`contextMasked` 把整行里所有命中区段替换为掩码（同一行多命中都替换）。原文只在内存里用于算掩码与指纹。

### 2. 指纹判重

`fingerprint = SHA-256 的前 12 位 hex`。**同一文件同一 fingerprint 只报一条**，重复出现次数记入该 finding 的 `duplicates`；
跨文件同值各报一条（文件 + 指纹才构成唯一键）。

### 3. CONFIRMED 与 SUSPECTED 不混报

`CONFIRMED_PATTERN` = 规则结构命中（regex）；`SUSPECTED_ENTROPY` = 仅靠熵判可疑。
两者在确定性字段、报告分区、准入判定里分开报，不混为一谈。

### 4. 熵只到 MEDIUM

熵规则（token 长度 ≥ minLength 缺省 32 且 Shannon 熵 ≥ 4.5 可配）产出的 finding **severity 最高 MEDIUM**，
即使规则里声明成 CRITICAL/HIGH 也会被引擎封顶到 MEDIUM；**熵可疑不能单独判 FAIL**（宁降不升，防假阳性滥用）。

### 5. 白名单命中仍列出

判定顺序固定：**路径白名单 > 值占位符 / 规则 allowlistPatterns > fingerprint 白名单**。
命中任一 ⇒ `ignored=true` + `ignoreReason`，**仍出现在报告的「已忽略」清单里（不静默丢）**。

### 6. 未联网验证 ≠ 无效

所有 finding 的 `verified` 恒为 `false`，说明文案固定「结构命中，未联网验证有效性」。
结构命中只说明「形状像凭据」，不代表它现在还有效；本仓不做（也不该做）联网验活。

### 7. 准入闸：宁降不升

| 结论 | 条件 |
|---|---|
| `FAIL`（不通过） | 任一**未被忽略**的 `CONFIRMED_PATTERN` 且 severity 为 `CRITICAL`/`HIGH` |
| `REVIEW`（待人工复核） | 无阻断项，但仍有未被忽略的可疑项（`SUSPECTED_ENTROPY` 或 `MEDIUM` 以下结构命中） |
| `PASS`（通过） | 没有任何未被忽略的命中（全被白名单忽略或零命中） |

### 8. 严重级别由规则声明

`Severity` 是静态扫描类别（规则作者对「这类凭据泄露后果」的固定分档），不派生自 CVSS——与 supplychain 不同。

## 🚀 用法

```java
SecretScanEngine engine = new SecretScanEngine();
RuleCatalog catalog = RuleCatalog.builtin();
AllowlistPolicy allowlist = AllowlistPolicyLoader.builtin();

List<ScanTarget> targets = List.of(new ScanTarget(".env",
        "GITHUB_TOKEN=<injected-by-caller>", SourceType.ENV));

ScanReport report = engine.scan(targets, catalog.list(), allowlist);

System.out.println(report.gateVerdict());                       // FAIL / REVIEW / PASS
System.out.println(report.blockingFindings().size());           // 阻断项
System.out.println(new MarkdownReportWriter().write(report));   // §一~§四，只有掩码与指纹
System.out.println(new JsonReportWriter().write(report));
System.out.println(new FindingsCsvWriter().write(report));      // path,line,rule,kind,severity,certainty,masked,fingerprint,duplicates,ignored
```

## 🖥 管控面（web）

模块 `z-security-secret-web`（依赖 core + starter，starter 的 `SecretAutoConfiguration` 自动装配引擎 / 规则目录 / 白名单 / 三个报告器）。

- **启动类**：`com.zifang.z.security.secret.web.ZSecuritySecretWebApplication`
- **端口**：`8113`（`Z_SECURITY_SECRET_SERVER_PORT` 可覆盖）；actuator 只暴露 `health,info`
- **启动**：`mvn -pl z-security-secret-web spring-boot:run`（需先把 core / starter 装进本地仓：`mvn -q install -DskipTests`）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/secret/health` | 健康检查 → `{"status":"UP","module":"z-security-secret"}` |
| GET | `/api/secret/rules` | 规则清单（ruleId / name / kind / severity / enabled / entropyRule / certainty / pattern / 阈值；不含样例值） |
| GET | `/api/secret/sample` | 内置扫描目标清单（path / sourceType；**不下发 content 原文**） |
| POST | `/api/secret/scan` | 请求体可空（空 = 内置样例），或 `{"targets":[{"path":"...","content":"...","sourceType":"..."}],"ruleIds":["..."]}`；返回 `{ok, gateVerdict, summary, findings, ignored}`；非法 JSON / 未知规则 / 缺字段 ⇒ 400 + `{"error":"..."}` |
| POST | `/api/secret/mask` | `{"value":"..."}` → `{"masked":"...","fingerprint":"..."}`（演示掩码口径，**不回显原文**） |

全部端点为纯内存推演（不连库、不写盘、不持久化、不联网），`findings` 的 `maskedValue` / `contextMasked` / `fingerprint` 是掩码与指纹。

## 🖥 前端（suit）

- **路径**：`../_frontend/z-security-secret-suit/`；包名 `@yuku123/z-security-secret-suit`（`private: true`，不发布 npm）
- **页面与路由**（前缀 `/z-security-secret`）：首页 `/home` · 凭据泄露工作台 `/workbench` · 登录 `/login` · 组件文档 `/docs`（菜单末项，每项带 icon）
- **主题**：主题色 `#9d174d`，appTitle `凭据泄露检测台`
- **dev 端口**：`3063`；proxy 把 `/api` 与 `/actuator` 代理到 `http://localhost:8113`
- **启动 / 构建**：`npm install && npm run dev` / `npm run build`（产物 `dist/index.html`）

## 🧪 测试

```
mvn clean test        # 46 例：core 33 + starter 6 + web 7
```

- core：掩码 / 指纹 / 熵、规则库与样例装载、引擎（跨度去重、捕获组、熵封顶、白名单顺序、同文件去重、上下文掩码、准入闸、内置样例全链路）、三个报告器（含「无原文」断言）
- starter：嵌入式装配 bean 齐备、可覆盖、imports 完整性
- web：E2E 覆盖 health / rules / sample / scan 空体（FAIL、CRITICAL、maskedValue 不含原文、ignored 含夹具与 docs 占位符）/ 自定义扫描 / ruleIds 过滤 / 400 错误路径 / mask

## 📚 文档

- [`_doc/001_arch/00-overview.md`](_doc/001_arch/00-overview.md) —— 架构总览、数据流、判定口径、掩码规则与边界

### 素材出处

- l2 笔记 `z-biz-creator-l2-note-loc` → `006_大安全领域/`：
  - `030_Web与应用安全/001_OWASP_Top_10_深度解析.md`（密钥管理不当）
  - `030_Web与应用安全/004_安全编码最佳实践.md`（硬编码密码/密钥自查）
  - `010_密码学基础/012_随机数与CSPRNG.md`（永不在代码中硬编码密钥）
  - `010_密码学基础/017_API安全与认证.md`（密钥泄露）
- 外部权威源：OWASP Secrets Management Cheat Sheet · GitHub Secret Scanning 模式文档 · OWASP ASVS V6（密钥与密码存储）

---

## 文档目录

- [`_doc/001_arch/`](_doc/001_arch/) — 架构与设计文档

<!-- z-opc-foundation-sibling-registry:v1 -->
## 🔗 兄弟仓全景（z-opc-foundation 组织）

本仓隶属于 [z-opc-foundation](https://github.com/orgs/z-opc-foundation/repositories) 组织——一人公司基座的全部自研件（现存 93 仓，含私有仓；口径 2026-12-30 实读 lead 兄弟仓清单）。
> 产品成线后迁出本组织的仓（z-biz-erp / z-biz-rpa 迁入 [z-biz](https://github.com/orgs/z-biz) 组织）不在本清单内；已退役仓（z-agent-proxy / z-kb / z-ontology）迁至 [z-trash](https://github.com/z-trash) 组织 archived 只读。总清单权威持有处在 [z-opc-foundation-lead](https://github.com/z-opc-foundation/z-opc-foundation-lead) `008_组织规范/005_兄弟仓清单.md`。

| 仓 | 一句话说明 |
|---|---|
| [z-agent](https://github.com/z-opc-foundation/z-agent) | 云端 Agent 平台的库与 starter——ReAct/Plan 实现 + 注册中心 + REST 网关 + 只读控制面 |
| [z-agent-kernel](https://github.com/z-opc-foundation/z-agent-kernel) | Agent 框架基座——消息/工具/记忆/provider/会话 SPI + 轻量默认实现（纯 POJO 无 Spring） |
| [z-arthas](https://github.com/z-opc-foundation/z-arthas) | 纯 z-util 生态的 Java 在线诊断工具（对标 Arthas；原名 arthas，2026-12-24 正名）——attach 运行中 JVM，watch/trace/stack/monitor/tt/jad/dump/redefine/mc/ext；1.5.0 纯反射接入 z-jvm guest VM |
| [z-asset](https://github.com/z-opc-foundation/z-asset) | 企业资产台账——实物设备全生命周期 + 域名/证书/许可到期提醒 |
| [z-beat](https://github.com/z-opc-foundation/z-beat) | 轻量服务端日志采集代理（Z-BEAT）——按 z-observer 帧协议采集上报，配 z-observer / z-olap 消费 |
| [z-biz](https://github.com/z-opc-foundation/z-biz) | 商务外壳域——客户/合同/票据/对账四聚合 |
| [z-boot](https://github.com/z-opc-foundation/z-boot) | Spring Boot Starter 聚合仓 + 版本权威（火车制）——唯一消费入口 z-boot-parent |
| [z-bot](https://github.com/z-opc-foundation/z-bot) | 本地 agent 应用——终端 CLI + HTTP/SSE web 控制台 + 多通道 gateway（飞书/钉钉/webhook） |
| [z-cache](https://github.com/z-opc-foundation/z-cache) | RESP2 协议兼容的分布式内存缓存——Java 8 + Netty，Redis 客户端零修改直连 |
| [z-camuda](https://github.com/z-opc-foundation/z-camuda) | 【已退役·归档】基于 Camunda 的工作流封装层（原 z-wf 改名，与现行 z-wf 无共同历史） |
| [z-chaos](https://github.com/z-opc-foundation/z-chaos) | 纯 z-util 生态的 Java 混沌工程/故障注入工具（对标 ChaosBlade 的 JVM 方法级注入面）——attach 运行中 JVM，不改代码不重启，对指定类/方法注入延迟/异常/返回空值/比例抽样故障，destroy/reset 秒级回滚字节码 |
| [z-cognition](https://github.com/z-opc-foundation/z-cognition) | 业务认知域/认知舱——术语/概念/证据链 + memory/kb/ontology 渐进式模块 |
| [z-community](https://github.com/z-opc-foundation/z-community) | 社区线——技术社区/学习专栏/市场资源（自 z-team-org-community 独立成仓） |
| [z-config](https://github.com/z-opc-foundation/z-config) | 分布式配置中心 + 服务注册中心（类 Nacos）——Netty 长连接推送 + React 控制台 |
| [z-coord](https://github.com/z-opc-foundation/z-coord) | 分布式协调基础层（Raft 共识 + MVCC KV + Lease + Watch + Txn + 选主/锁/服务注册 recipe）——对标 etcd/ZooKeeper 内核，z-opcs/z-rpc 已依赖 |
| [z-crm](https://github.com/z-opc-foundation/z-crm) | 客户关系管理（CRM）——客户/联系人/商机/跟进/线索/合同/回款/任务/工单 9 表 + 总览统计，一个依赖拿到全套 `/api/crm/**` 与 `/z-crm/*` 前端面 |
| [z-ctc](https://github.com/z-opc-foundation/z-ctc) | 4A 中心——认证/授权/账户/审计，多租户 JWT + SSO 跨子域 |
| [z-db](https://github.com/z-opc-foundation/z-db) | 自研 Java 17 嵌入式关系型数据库——SQL/索引/事务/WAL+快照持久化 + JDBC 驱动 |
| [z-depot](https://github.com/z-opc-foundation/z-depot) | 自研制品仓库——Maven/npm/OCI 镜像与通用制品托管，替代外部 Nexus（2026-12-30 建仓并推送骨架） |
| [z-dms](https://github.com/z-opc-foundation/z-dms) | 数据源管控底座——统一登记、统一建池、统一探活、变更统一推送 |
| [z-docdb](https://github.com/z-opc-foundation/z-docdb) | 轻量嵌入式文档数据库（JSON 文档 + 过滤器 + 更新算子 + 二级索引 + 聚合）——存储引擎复用 z-util-kv，零第三方运行时依赖 |
| [z-env](https://github.com/z-opc-foundation/z-env) | 本地中间件与基础设施环境——31 个 docker-compose 场景 + make 一键运维 |
| [z-erp](https://github.com/z-opc-foundation/z-erp) | 进销存（ERP）全栈独立仓——物料/供应商/仓库/库存/采购/销售/退货/调拨/盘点 17 表 + 总览，出入库校验库存走事务回滚（⚠ 2026-11-18 旧 z-erp 迁入 z-biz 更名 z-biz-erp；本仓为 2026-12-19 同名重建新仓，与旧仓无共同历史） |
| [z-etl](https://github.com/z-opc-foundation/z-etl) | ETL 引擎——DataX 式线性作业 + Flink 式 DAG 流管道（键控状态/水位/窗口） |
| [z-ext](https://github.com/z-opc-foundation/z-ext) | Java 扩展点框架——@ExtPoint/@ExtImpl 运行期选实现，五档侵入方式 |
| [z-fms](https://github.com/z-opc-foundation/z-fms) | 新制造财务管理系统（FMS）——总账/凭证/科目/账簿/结账/应收应付/往来/资金/费用/成本/固定资产/工资/预算/发票税务/报表/分析/驾驶舱 16 域 + z-meta 元数据仓，`/api/fms/**` 与 `/z-fms/*` |
| [z-frontend-chart](https://github.com/z-opc-foundation/z-frontend-chart) | 平台共享图表包 @yuku123/z-frontend-chart——自研零依赖 Canvas 2D 引擎（16 类图型）+ ECharts 适配层 + ChartOption 契约（2026-12-19 自 z-frontend-render 隔离；0.3.0 图型大扩展） |
| [z-frontend-common](https://github.com/z-opc-foundation/z-frontend-common) | 全仓共享前端基座——AppLayout/LoginPage 等前端规范的唯一承载 |
| [z-frontend-markdown](https://github.com/z-opc-foundation/z-frontend-markdown) | Markdown 通用共享组件包（npm）——MarkdownLiveEditor/NoteMarkdown/MermaidBlock 单一真源 |
| [z-frontend-render](https://github.com/z-opc-foundation/z-frontend-render) | 平台共享前端渲染引擎——后端 schema 是唯一事实源，报表与低代码共用 |
| [z-graph](https://github.com/z-opc-foundation/z-graph) | 独立图数据库——MVCC 版本链存储 + OpenCypher 子集 + Bolt 风格协议 + React 控制台 |
| [z-gw](https://github.com/z-opc-foundation/z-gw) | 自研高性能 API 网关——Netty 手写运行时，Route/Predicate/Filter 模型可嵌 Spring Boot |
| [z-indexer](https://github.com/z-opc-foundation/z-indexer) | 【已抛弃·不克隆】代码索引服务——仓库注册表 + 定时重建索引 + 符号/调用链查询（CEO 2026-12-16 口径已抛弃，能力归 z-cognition 承接） |
| [z-introduce](https://github.com/z-opc-foundation/z-introduce) | 组织仓库展示站——全仓实测元数据汇总成可搜索静态站点 |
| [z-jvm](https://github.com/z-opc-foundation/z-jvm) | 用 Java 写的迷你 JVM——自研类加载 + 字节码解释器 + 宿主互操作；1.1.0 带 guest 诊断桥（可被 z-arthas attach 观测与热替换） |
| [z-kv](https://github.com/z-opc-foundation/z-kv) | 自研 Java 17 嵌入式有序 KV 引擎——LSM-Tree/WAL/SSTable/Bloom 过滤/快照/写批/分级压缩，零第三方运行时依赖（2026-12-30 建仓并推送；此前本地无 .git） |
| [z-laya](https://github.com/z-opc-foundation/z-laya) | 本地决策模型服务与语料/训练管理台——Jev 兼容的结构化判定（choice/score/noul 带概率），自养语料与模型（2026-12-30 建仓并推送；此前本地无 .git） |
| [z-lc](https://github.com/z-opc-foundation/z-lc) | 低代码平台——DB 驱动通用 CRUD 引擎 + 报表/模型设计框架 |
| [z-llm-agent](https://github.com/z-opc-foundation/z-llm-agent) | CLI Agent 服务化——把本机 CLI agent（CC/Hermes/Qoder 等）暴露成 OpenAI 兼容对话 API |
| [z-llm-gateway](https://github.com/z-opc-foundation/z-llm-gateway) | LLM 网关——OpenAI/Anthropic 双协议面 + 多 vendor 凭据池、限流与 token 记账 |
| [z-llm-msghub](https://github.com/z-opc-foundation/z-llm-msghub) | msgHub 中心消息路由——WebSocket 中心枢纽 + Agent 侧客户端 SDK |
| [z-mcp](https://github.com/z-opc-foundation/z-mcp) | MCP 服务端 + 上游聚合网关——Java 8 手写协议层，Spring Boot 自动装配 |
| [z-meta](https://github.com/z-opc-foundation/z-meta) | 元数据管理平台——租户/应用/接口清单登记 + @BizModel 业务模型采集 |
| [z-mill](https://github.com/z-opc-foundation/z-mill) | 资料磨坊——全格式文档转 Markdown/JSON/纯文本/HTML（对标 MinerU） |
| [z-mist](https://github.com/z-opc-foundation/z-mist) | KMS 分布式密钥/秘密管理平台——集中加密存储 + Netty 协议 + starter 嵌入 |
| [z-mq](https://github.com/z-opc-foundation/z-mq) | 自研分布式消息队列——NameServer+Broker+Store，形状对标 RocketMQ、自有 Netty 协议 |
| [z-msg](https://github.com/z-opc-foundation/z-msg) | 多通道消息 + WebSocket 实时下发基础设施——短信/邮件/站内信/Webhook/IM 平台 |
| [z-observer](https://github.com/z-opc-foundation/z-observer) | 可观测性域——指标/日志/链路 + 告警引擎 |
| [z-olap](https://github.com/z-opc-foundation/z-olap) | 自研 Java 17 嵌入式列式分析与日志数仓——时间分区/WAL/列式压缩段 + SQL 分析查询 + 保留与压缩 |
| [z-opc](https://github.com/z-opc-foundation/z-opc) | 一人公司统一后端+统一前端——单 JVM all-in-one 承载协作/Agent/RPA/交易/资产等业务域与自研中间件 |
| [z-opc-foundation-lead](https://github.com/z-opc-foundation/z-opc-foundation-lead) | 组织治理大脑——事实表、强制规范、跨仓工具集、新机器恢复钥匙（本清单权威持有处） |
| [z-opcs](https://github.com/z-opc-foundation/z-opcs) | 任务撮合/服务市场——用户付费发布诉求，持有者接单完成，金额自动瓜分 |
| [z-ops](https://github.com/z-opc-foundation/z-ops) | 个人公司运维平台——部署单元/镜像构建/WebShell/K8s 巡检 + Ops Agent 执行器 |
| [z-oss](https://github.com/z-opc-foundation/z-oss) | 对象存储服务——自持 local 后端 + aliyun/s3 对接层，starter 注入 OssTemplate |
| [z-product](https://github.com/z-opc-foundation/z-product) | 产品设计信息汇总仓（开发域 PM 工件） |
| [z-qa](https://github.com/z-opc-foundation/z-qa) | 步骤式 API 链路测试平台——用例/计划/执行/报告/质量看板（对标 TestRail·MeterSphere） |
| [z-rpc](https://github.com/z-opc-foundation/z-rpc) | Java 8 + Netty RPC 框架——微内核 + SPI 插件化，形状参照 Dubbo/gRPC |
| [z-rtc](https://github.com/z-opc-foundation/z-rtc) | 生产级实时音视频基础层（WebRTC 信令 + SDP/ICE 协商 + SFU 房间转发 + 媒体轨道模型）——对标 LiveKit/Janus 传输面，JDK 17 + Netty，与 z-voice-demo（ASR/TTS 对话）分工不重叠 |
| [z-schedule](https://github.com/z-opc-foundation/z-schedule) | 分布式任务调度中枢（对标 XXL-Job）——选主 + 时间环排期，starter 嵌入宿主 |
| [z-script](https://github.com/z-opc-foundation/z-script) | 多 DSL 脚本平台 + Mock 平台——沙箱执行/版本灰度/可注册 MCP Tool，starter 内嵌 |
| [z-search](https://github.com/z-opc-foundation/z-search) | 自研 Java 17 全文检索与分析引擎——ES 风格 REST API + 控制台 |
| [z-security](https://github.com/z-opc-foundation/z-security) | 安全线缝合层（原名 z-biz-security，2026-12-15 正名）——场景化策略注册 + 四段流水线缝合与拦截判定 |
| [z-security-audit](https://github.com/z-opc-foundation/z-security-audit) | 审计与合规留痕（数据安全线留痕段）——事件模型 + 哈希链 + 事件出口 SPI + 留存期策略（原 z-audit，2026-12-21 核实 org 内已更名） |
| [z-security-baseline](https://github.com/z-opc-foundation/z-security-baseline) | 终端基线合规引擎（终端安全线预防面）——规则库 + 只读探针 + 判定 + 评分 + 报告 + CLI |
| [z-security-cloud](https://github.com/z-opc-foundation/z-security-cloud) | 云安全态势与权限治理工作台（安全线云原生面）——CSPM 配置检查 + CIEM 权限治理 + 暴露路径 |
| [z-security-compliance](https://github.com/z-opc-foundation/z-security-compliance) | 安全合规与治理工作台（安全线编排系统）——等保2.0/ISO27001 控制项 → 跨仓证据 → 四态评估 + 差距分析 |
| [z-security-detect](https://github.com/z-opc-foundation/z-security-detect) | 端点检测引擎（终端安全线判别面）——规则库 + 条件求值 + 窗口阈值 + 告警抑制 |
| [z-security-forensics](https://github.com/z-opc-foundation/z-security-forensics) | 终端取证引擎（终端安全线复盘面）——证据链 + 时间线 + 可核验取证包 |
| [z-security-llm](https://github.com/z-opc-foundation/z-security-llm) | LLM 应用安全守卫与评测工作台（安全线 AI 攻击面）——四点位护栏 + 工具分级策略 + 红队评测 |
| [z-security-mask](https://github.com/z-opc-foundation/z-security-mask) | 脱敏与遮蔽引擎（数据安全线脱敏段）——按敏感命中位置遮蔽，策略即数据（原 z-mask，2026-12-21 核实已更名） |
| [z-security-network](https://github.com/z-opc-foundation/z-security-network) | 网络安全策略审计台（安全线网络面）——规则表审计 + 遮蔽/冗余 + 推断暴露面 + 分段合规 |
| [z-security-redteam](https://github.com/z-opc-foundation/z-security-redteam) | 紫队与检测覆盖度工作台（安全线红队侧）——威胁画像 + 假设 + 覆盖度 + 检测工程待办 |
| [z-security-response](https://github.com/z-opc-foundation/z-security-response) | 响应处置引擎（终端安全线动手面）——剧本 + 审批闸 + 执行器 + 回滚 |
| [z-security-secret](https://github.com/z-opc-foundation/z-security-secret) | 凭据泄露检测台（安全线 secret 扫描面）——规则 + 掩码指纹 + 白名单 + 准入闸（不存原文不验活） **（本仓）** |
| [z-security-sense](https://github.com/z-opc-foundation/z-security-sense) | 敏感识别与分类分级引擎（数据安全线底座）——规则目录 + 可插拔识别器 + 分类分级（原 z-sense，2026-12-21 核实已更名） |
| [z-security-supplychain](https://github.com/z-opc-foundation/z-security-supplychain) | 软件供应链安全与准入工作台（安全线供应链面）——SBOM + 依赖漏洞 + 许可证 + 制品验签 + 准入闸 |
| [z-security-telemetry](https://github.com/z-opc-foundation/z-security-telemetry) | 终端采集与遥测引擎（终端安全线事实来源）——事件模型 + 5 类探测器 + 编排 + 去重 + NDJSON 导出 |
| [z-security-threatintel](https://github.com/z-opc-foundation/z-security-threatintel) | 威胁情报与狩猎工作台（终端安全线情报面）——IOC 库 + 导入校验 + 指标比对 + 狩猎 |
| [z-security-threatmodel](https://github.com/z-opc-foundation/z-security-threatmodel) | 威胁建模与风险评估工作台（安全线设计期）——DFD + STRIDE + 攻击树 + DREAD + 覆盖矩阵 |
| [z-security-vuln](https://github.com/z-opc-foundation/z-security-vuln) | 脆弱性管理工作台（安全线处置闭环）——漏洞/资产目录 + 状态机 + SLA + 例外到期 + 逾期复测 |
| [z-security-watermark](https://github.com/z-opc-foundation/z-security-watermark) | 水印引擎（数据安全线水印段）——显式文字/图片隐写/盲水印，三种技术成对「打+验」（原 z-watermark，2026-12-21 核实已更名） |
| [z-skill](https://github.com/z-opc-foundation/z-skill) | Skill 平台聚合器——归一化各家 Skill 形状，再按各家 API 形状发回 |
| [z-surl](https://github.com/z-opc-foundation/z-surl) | 短网址服务——短码生成/解析/命中统计，starter 一行集成 |
| [z-task](https://github.com/z-opc-foundation/z-task) | 任务协作平台——项目空间/看板/任务卡片（看板范式，对标 Trello·Teambition） |
| [z-team](https://github.com/z-opc-foundation/z-team) | 数字员工协同域——全栈独立仓，自 z-opc 毕业 |
| [z-trade](https://github.com/z-opc-foundation/z-trade) | 交易域独立仓——自 z-opc reactor 迁出 |
| [z-training](https://github.com/z-opc-foundation/z-training) | 培训线——课程/路径/考试/素材/视频/积分（自 z-team-org-learning 独立成仓并更名 training） |
| [z-tsdb](https://github.com/z-opc-foundation/z-tsdb) | 自研 Java 17 嵌入式时序数据库——标签索引/时间分区/WAL/列式压缩段 + 降采样聚合 |
| [z-util](https://github.com/z-opc-foundation/z-util) | 底层 Java 工具库——89 个模块 POM，Java 8/17 口径，按需引用按需升级 |
| [z-vector](https://github.com/z-opc-foundation/z-vector) | 自研 Java 向量数据库——嵌入式+可独立部署，ANN+Payload 过滤，兼容 Qdrant REST |
| [z-voice-demo](https://github.com/z-opc-foundation/z-voice-demo) | 语音链路 demo——流式识别→kernel LLM→流式 TTS→可打断 的契约验证实现 |
| [z-webide](https://github.com/z-opc-foundation/z-webide) | 企业级 WebIDE 后端——Git 仓/共享目录秒变 code-server 实例，全生命周期管理 |
| [z-wf](https://github.com/z-opc-foundation/z-wf) | 自研流程引擎——不依赖 Camunda/Flowable，定义层与运行时全自研 |
