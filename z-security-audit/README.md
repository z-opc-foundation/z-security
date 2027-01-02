# z-security-audit

> **审计与合规留痕** —— 事件模型 + **哈希链** + 事件出口 SPI + 留存期策略。
> 边界一句话：**只证明「发生过什么、没被改过」，不做业务判断、不存业务数据。**

安全线四层能力栈的合规层。同族：`z-security-sense` · `z-security-mask` · `z-security-watermark` · `z-security`（编排）。

立项文档：lead `002_项目需求/001_特性需求/015_z-security_数据安全线`。

## 📋 基本信息

| 项 | 值 |
|---|---|
| 层 | L3 能力仓（可被 Maven Central 口径消费；**本轮不发制品**） |
| 坐标 | `io.github.yuku123:z-security-audit`，版本 `1.0.0` |
| parent | `io.github.yuku123:z-boot-parent:1.2.6`（Java 17 / Spring Boot 3.3.13 火车） |
| 包名 | `com.zifang.z.security.audit.core.*` |
| 端口 | 8097 |
| 库 | 共用单库 `oc`（同 z-biz / z-trade） |
| 模块 | `z-security-audit-core` · `z-security-audit-starter` · `z-security-audit-web` |

## 🎯 能力清单

| 能力 | 状态 | 代码位置 |
|---|---|---|
| 审计事件模型（17 个字段） | ✅ | `domain/AuditEvent` |
| **哈希链**（prevHash + hash，篡改可检出） | ✅ | `domain/AuditEvent#computeHash` / `#verify` |
| 动作枚举（18 种，含出域标记） | ✅ | `domain/AuditAction` |
| 结果枚举（SUCCESS / FAILURE / DENIED） | ✅ | `domain/AuditResult` |
| 事件出口 SPI（落库 / 日志 / 外部，多路） | ✅ | `spi/AuditSink` |
| 查询 SPI（写与读分离） | ✅ | `spi/AuditQuery` |
| 留存期策略（按动作分档） | ✅ | `domain/RetentionPolicy` |
| 落库实现（MyBatis-Plus Mapper） | ✅ | `service/PersistentAuditStore` · `mapper/AuditEventMapper` |
| 内存实现（测试 / 轻量场景） | ✅ | `support/InMemoryAuditStore` |
| REST 端点（记 / 查 / 验链 / 取链尾） | ✅ | `web/api/AuditEventController` |
| **链头锚定**（防尾部截断） | ✅ | `service/ChainAnchorService` · `domain/ChainAnchor` · `spi/ChainAnchorStore` |
| **★ 按追踪码反查**（盲水印溯源的查询侧，M2 #22） | ✅ | `service/AuditTraceService` · `domain/AuditTraceResult` |
| **★ 三态区分**（查到 / 台账没有 / 台账不可用） | ✅ | `domain/AuditTraceResult` + `spi/AuditHealth` |
| **★ 溯源写入端点**（跨域落台账，幂等） | ✅ | `web/api/AuditTraceController`（`POST /z-team/api/audit/trace`） |
| **★ 重启链尾重载**（不链分叉） | ✅ | `service/AuditService#reloadChainTail` + `web/config/AuditChainTailLoader` |
| **★ 落库结果如实反映** | ✅ | `service/AuditService#recordWithOutcome` → `AuditOutcome` |

## 🔑 核心口径

### 哈希链 —— 这才叫「合规留痕」

普通流水只能证明「记过」；哈希链能证明「**没被改过**」。

每条事件带两个哈希字段：

```
prevHash = 上一条事件的 hash
hash     = SHA-256(本条内容 + prevHash)
```

任何一条被改（时间改了 / 操作人改了 / 内容删了），其后所有 `hash` 都对不上 ⇒ **篡改可检出**。

- 参与哈希的字段用**固定顺序 + 明确分隔符**（`\u0001`）拼接
  ⇒ 避免字段拼接歧义（`a="x|b", c="y"` 与 `a="x", b="|y"` 拼出同一串）
- 链头哨兵 = 全零 64 位（`GENESIS_HASH`）

### ⚠ 尾部截断：靠「链头锚定」查出来（M2 已落地）

哈希链能查出「中间被改 / 被删」，**光看链本身查不出「最后几条被删」** ——
因为没有后继记录能证明「本该有第 N 条」。

M2 补上**外部锚定**（`z_audit_chain_anchor` 表，与链**分表存放**）：

| 锚点记三样 | 作用 |
|---|---|
| 链尾 `chainHash` | 证明「锚定时链长这样」 |
| 累计条数 `eventCount` | 证明「锚定时有这么多条」 |
| 锚点时刻 `anchoredAt` | 证明「什么时候打的锚」 |

**关键设计：锚点自身用 fingerprint（内容 SHA-256）绑成不可分割整体。**
篡改者若同时改 `chainHash` 与 `eventCount` 伪装一致 ⇒ 指纹对不上 ⇒ **照样露馅**。

校验判据（`ChainAnchorService#verify`）：

| 情况 | 判定 |
|---|---|
| 锚点指纹不自洽 | **检出篡改** |
| 实际条数 < 锚点条数 | **检出尾部截断** |
| 条数相等但链尾 hash 不同 | **检出链被改** |
| 条数更多 | 从锚点位置往后逐条验链 |
| 链为空 | **检出链被清空** |

#### ★ 「不可判定」是独立状态，不是「通过」

没打锚点 / 没配存储 / 没给查询出口 ⇒ 判 **`indeterminate=true`**，**绝不算通过**。
理由：**宁可说「查不了」，不可说「没问题」** —— 否则「忘了打锚」会被误读成「审计完整」。

### 动作枚举 vs 自由字符串

动作是**合规口径**（内审要按动作维度统计「谁在什么时候导出过数据」）。
自由字符串会出现「EXPORT」「export」「导出」三种写法 ⇒ 统计口径失真。
枚举把口径钉死，未覆盖的动作走 `OTHER` + `detail` 兜底。

`AuditAction#isEgress()` 标出**数据出域**动作（EXPORT / DOWNLOAD / PRINT）——
这类动作留存期最长（3 年）。

### FAILURE 与 DENIED 分开

| 结果 | 含义 | 内审关注点 |
|---|---|---|
| `FAILURE` | 系统尝试了，但执行出错（如下游超时） | 查稳定性 |
| `DENIED` | 权限校验没通过，**根本没执行** | **查越权行为**（合规内审最常看这个） |

### 留存期按动作分档

| 动作 | 留存天数 | 理由 |
|---|---|---|
| EXPORT / DOWNLOAD / PRINT | **1095**（3 年） | 合规基线（数据出域） |
| AUTH_FAILURE / GRANT / REVOKE / CONFIG_CHANGE | 730（2 年） | 高危动作 |
| 其余 | **180**（半年） | 默认档 |

> 按动作分档不只是合规要求，也是**存储成本控制**（审计流水量最大的是读操作）。

### 审计不得拖垮主链路

出口抛异常 ⇒ **吞掉记日志**，审计失败不影响业务。`AuditService#record` 写链三步
（取链尾 ⇒ 算 hash ⇒ 落库）用 `synchronized` 串行化 —— 并发下两条事件拿到同一个
`prevHash` 会**链分叉**（正确性比并发度重要）。

## 🏗️ 项目结构

```
z-security-audit/
├── pom.xml
├── z-security-audit-core/
│   └── src/main/java/com/zifang/z/security/audit/core/
│       ├── domain/    AuditEvent · AuditAction · AuditResult · RetentionPolicy · AuditRecord
│       │              ChainAnchor · ChainAnchorRecord
│       ├── spi/       AuditSink（出口）· AuditQuery（查询）· ChainAnchorStore
│       ├── service/   AuditService（门面）· PersistentAuditStore（落库实现）
│       │              ChainAnchorService · PersistentChainAnchorStore
│       ├── mapper/    AuditEventMapper · ChainAnchorMapper
│       └── support/   InMemoryAuditStore · InMemoryChainAnchorStore
├── z-security-audit-starter/
│   └── src/main/java/com/zifang/z/security/audit/starter/config/
│       ├── AuditStarterAutoConfiguration   引擎装配（仅此一处）+ @Import 本域数据源
│       ├── AuditModuleDataSource           本域数据源（含 @MapperScan，与引擎同生共死）
│       └── AuditChainTailLoader            启动重载链尾（重启后链不能分叉）
├── z-security-audit-web/
│   └── src/main/java/com/zifang/z/security/audit/web/
│       ├── config/    AuditAutoConfiguration（只管部署关切：健康检查，依赖 starter）
│       │              · AuditHealthIndicator
│       └── api/       AuditEventController · ChainAnchorController · ZAuditWebApplication
└── _doc/002_deploy/init.sql    # 2 张表（幂等）
    └── init/002_anchor_fingerprint.sql   # 一次性增量迁移（M1 老库补 fingerprint 列）
```

> **引擎装配只有一处**：本仓 starter 与三个能力仓不同——**自足带走本域数据源**
> （引擎侧存储要构造器注入 Mapper，Mapper 没有 sqlSessionFactory 就是空的
> ⇒ 数据源必须与引擎装配同生共死，拆不进 web）。web 依赖 starter、不重复定义。

## 📡 REST 端点

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/z-team/api/audit/events` | 记一条事件（自动接链 + 算 hash） |
| GET | `/z-team/api/audit/events` | 按条件查（租户/操作人/动作/追踪 ID/对象） |
| GET | `/z-team/api/audit/chain/verify` | 校验哈希链完整性 |
| GET | `/z-team/api/audit/chain/latest` | 取链尾事件 |
| POST | `/z-team/api/audit/chain/anchor` | **打锚点**（记录链尾 hash + 累计条数） |
| GET | `/z-team/api/audit/chain/anchor/verify` | **校验锚点**（查尾部截断 / 锚点篡改） |
| GET | `/z-team/api/audit/chain/anchors` | 列锚点 |
| POST | `/z-team/api/audit/trace` | **★ 溯源写入**（z-security-watermark 打完水印后交过来落台账，幂等键 `WM:<traceId>`） |
| GET | `/z-team/api/audit/trace/{traceId}` | **★ 按追踪码反查**（三态：200 查到 / 404 台账没有 / 503 台账不可用） |
| GET | `/api/audit/health` | 健康检查（**无 /z-team 前缀**，探活路径不带业务前缀） |

> ★ **本域是 `z_audit_event` 表的唯一权威写者**（哈希链要求单写者 ——
> 多写者各持链尾 ⇒ 链分叉）。z-security-watermark 与 z-security 编排层都交给本域写。
> 三模式下这份职责怎么落（谁写、谁只读、怎么防链分叉）见 [`_doc/002_deploy/00-deploy-modes.md`](_doc/002_deploy/00-deploy-modes.md)。

## 🧪 测试

```bash
export JAVA_HOME=/Users/zifang/Library/Java/JavaVirtualMachines/corretto-17.0.19/Contents/Home
mvn -f z-security-audit-core/pom.xml test       # 58 例
mvn -f z-security-audit-starter/pom.xml test    # 3 例（H2 真落库）
mvn -f z-security-audit-web/pom.xml test        # 20 例（H2 真落库）
```

> **CI**：push / PR 自动跑 GitHub Actions（`.github/workflows/ci.yml`：JDK 17 + `mvn -B -ntp verify`）。

**core 58 例**（原 24 + 锚点 18 + 溯源 16）：默认值补全、null 安全、出口异常不外抛、链头哨兵、
链式相连、篡改检出、删除检出、空链完整、无查询出口降级、hash 依赖 prevHash、
verify 自洽、按操作人/动作查询、取链尾、留存期各档、过期判定、可覆盖、枚举解析、出域标记；
**锚点 18 例**：打锚记 hash+条数、空链返 null、同键覆盖、自动键、未变通过、
新增事件后通过、**尾部截断检出**、链整条删空检出、锚点后被改检出、
**锚点自身被篡改检出**、无锚点=不可判定、无存储=不可判定、无查询=不可判定、
指纹绑定内容、无存储指纹时校验 false、列锚点排序、未指定键用最新；
**溯源 16 例**：**三态**（查到 / 台账没有 / 台账不可用）、无 `AuditHealth` 的出口只判「查不到」、
汇总给集合不判单值、**链尾重载**（重启后接旧链、空表保持哨兵）、
**幂等拒收不得推进链尾**、幂等后整链仍完整、**无出口（只算链）模式链尾照常推进**、
**落库结果如实反映**（拒收 / 正常 / 出口抛异常 3 例）。

**web 20 例**（原 5 + 锚点 7 + 溯源 8）：DDL 幂等（建三遍不报错）、POST 真落库 + 链式 prevHash、
GET 过滤、**绕过应用直接改库 ⇒ 检出链断**、取链尾；
**绕过应用直接 DELETE 库 ⇒ 检出尾部截断**、直接 UPDATE 锚点 ⇒ 指纹检出篡改、
同键覆盖只 1 行、列锚点、无锚点 indeterminate、fingerprint 列非空 64 位；
**溯源 8 例**：POST **绕过应用直接查表**验证真落库、单号落 `target_id`、幂等重复提交只有一条、
反查 200 + summary、查不到 404、空码 4xx、**新记录 `prev_hash` 接旧链**、
**响应必含 `trace` 单条视图**（跨域契约）。

> ⚠ web 层测试**从生产 DDL 脚本读表结构**（`AuditTestSchema`），
> 不内嵌第二份 DDL —— 内嵌一份必然漂移 ⇒ 测试全绿但生产炸。

**starter 3 例**（嵌入式装配，宿主模拟应用放 `com.example.embedhost` 无关包树 ⇒ 组件扫描不可能兜底）：
纯宿主只靠 `AutoConfiguration.imports` 装出**引擎全家 + 本域数据源**（门面/反查/锚点/链尾重载器/数据源齐备）、
**嵌入的引擎真落库 + 按追踪码反查**（带链哈希，不是空壳）、
**imports 完整性逐行 `Class.forName` 纯机械校验**（正向用例抓不住包名笔误——Spring 侧有容错，这个才判得红）。

## 📌 踩坑留档

| 坑 | 现象 | 修法 |
|---|---|---|
| **`@ConditionalOnBean` 早于 `@MapperScan`** | 自动装配里判 Mapper 存在 ⇒ 条件恒不成立 ⇒ 服务静默缺失（接口 503） | 改直接构造器注入（`@MapperScan` 注册时机早于本装配的 `@Bean` 求值） |
| **测试删副本没生效** | `store.all()` 返回副本 ⇒ `remove` 没删到真数据 ⇒ 「删除必须被检出」用例假绿 | 加 `removeByEventId()` 专用方法；顺带把「尾部截断不可检出」显式写成用例 |
| **H2 MODE=MySQL 把未加引号的列别名转大写** | `AS tenantId` ⇒ `TENANTID` ⇒ MyBatis 映射成 `Map<String,Object>` 时 `map.get("tenantId")` 恒 null ⇒ 锚点指纹重算必然不匹配 | Mapper **返回实体类**（`ChainAnchorRecord`），不返回 Map；实体映射会归一化列名与属性名 |
| **MySQL 唯一索引里 NULL 与 NULL 不相等** | `(NULL, 'k1')` 可插无限多行 ⇒ upsert 退化成「同键堆积」 | `tenant_id` 统一用空串 `''` 表示「全域」，**禁止用 NULL** |
| **`CREATE TABLE IF NOT EXISTS` 不给已建表加列** | 只改 `init.sql` 只对**新库**生效 ⇒ M1 已建的库缺 `fingerprint` 列 ⇒ 运行时报 `Unknown column` | 另写一次性增量迁移 `init/002_anchor_fingerprint.sql`（查 `INFORMATION_SCHEMA` → `ADD COLUMN`） |
| **`AuditService` 不是 `AuditQuery`** | `setQuery(AuditService)` 编译不过 | 门面不实现查询口 ⇒ 注入 `PersistentAuditStore`（它同时是 Sink 与 Query） |
| **老行 `fingerprint` 为空 ⇒ 锚点判「不可信」** | M1 已有锚点行升级后校验失败 | **故意如此**：要求重新打锚（成本极低），比「默认可信」安全 |
| **★ 幂等拒收推进了链尾 ⇒ 误报链断** | 同一 eventId 交两次 ⇒ 出口拒收但内存链尾已推进 ⇒ 下一条 `prevHash` 指向库里不存在的记录 ⇒ 链校验报「哈希不匹配」，**而台账其实没问题** | 出口拒收 ⇒ 链尾**回退**到本条 `prevHash`，再从库里 `resyncChainTail()` 接真实链尾 |
| **★ 「无出口」与「出口拒收」没区分** | 修上一条时引入误伤：无出口（只算链）模式下 `deliver` 返回 false ⇒ 链尾被回退 ⇒ 链尾**永不推进** | 回退条件加 `!sinks.isEmpty()`；纯内存模式链尾照常推进 |
| **★ `record()` 吞异常但返回非 null** | 出口炸了也返回 event ⇒ 调用方以为写成了 ⇒ **合规缺口被静默掩盖**（打了水印却没留痕） | 加 `recordWithOutcome()` 返回 `AuditOutcome`（事件 + `accepted`）；调用方据此如实标缺口 |
| **★ 跨域反查响应缺 `trace` 单条字段** | 反查响应只给 `events` 数组，水印域 HTTP 客户端读的是 `trace` 对象 ⇒ **真实环境反查永远「查不到」**，而单测走内存台账**不过 HTTP** ⇒ 测不出来 | `toView()` 补 `trace` 单条视图（优先取 `WM:` 行）；加真 HTTP 契约测试（`WatermarkAuditHttpContractTest`）钉住字段名 |

## 文档目录

本项目文档统一收口在 `_doc/` 下（lead 002 规范八类固定编号表，桶按需存在）:

- [`_doc/001_arch/`](_doc/001_arch/) — 架构与不变式：
  - [`00-overview.md`](_doc/001_arch/00-overview.md) — 总体设计（模块与依赖方向、写读分离、链与锚分表、哈希/串行化/不可判定等十条不变式、已知边界）。
- [`_doc/002_deploy/`](_doc/002_deploy/) — 部署资产与初始化 SQL：
  - [`init.sql`](_doc/002_deploy/init.sql) — 2 张表（幂等，可重复执行）。
  - [`init/`](_doc/002_deploy/init/) — 一次性增量迁移（`002_anchor_fingerprint.sql`，**只执行一次**）。
  - [`00-deploy-modes.md`](_doc/002_deploy/00-deploy-modes.md) — 部署三模式（审计域视角：单写者红线、链尾重载、锚点外部化不变式）。
- [`_doc/005_testing/`](_doc/005_testing/) — 验收复跑：
  - [`001_验收复跑.md`](_doc/005_testing/001_验收复跑.md) — 五仓复跑命令、实测读数、已知边界与生产执行清单。

---

<!-- z-opc-foundation-sibling-registry:v1 -->
- [`_doc/003_script/`](_doc/003_script/) — 脚本与工具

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
| [z-security-audit](https://github.com/z-opc-foundation/z-security-audit) | 审计与合规留痕（数据安全线留痕段）——事件模型 + 哈希链 + 事件出口 SPI + 留存期策略（原 z-audit，2026-12-21 核实 org 内已更名） **（本仓）** |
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
| [z-security-secret](https://github.com/z-opc-foundation/z-security-secret) | 凭据泄露检测台（安全线 secret 扫描面）——规则 + 掩码指纹 + 白名单 + 准入闸（不存原文不验活） |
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
