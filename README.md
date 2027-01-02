# z-security

> **安全线单服务 Monorepo** —— 2027-01-02 起原 19 个独立安全能力仓全部收口为 `z-security` 的 Maven 子模块：`z-security-web` 一个进程统一承载数据安全四段流水线（**识别 → 脱敏 → 水印 → 审计**）与全部 15 个安全能力模块的管控面/API，对外只发布 `z-security` 一个部署单元。
> 边界一句话：编排层仍只做缝合（编排与拦截判定），各能力算法保留在对应子模块内。

立项文档：lead `002_项目需求/001_特性需求/015_z-security_数据安全线`。

> 仓名史：2026-10-31 建仓名 `z-biz-security`，2026-12-15 拍板正名 **`z-security`**（与立项名对齐，定位=缝合）。坐标 / 包名 / 模块名 / DDL 表名（`z_security_policy`）/ 配置键（`z.base.db.security.*`）已同步更名；GitHub 侧 `z-security` 仓于 2026-12-15 并入原 `z-biz-security` 线全部历史（旧 URL 自动重定向）。

## 📋 基本信息

| 项 | 值 |
|---|---|
| 层 | **L1 业务编排仓**（`groupId=com.zifang`，内部件口径，同 z-biz） |
| 坐标 | `com.zifang:z-security`，版本 `1.0.0` |
| parent | `io.github.yuku123:z-boot-parent:1.2.6`（Java 17 / Spring Boot 3.3.13 火车） |
| 包名 | `com.zifang.z.security.core.*` |
| 依赖 | 数据安全四引擎 `z-security-{sense,mask,watermark,audit}-web`（自带引擎装配与各自数据源/`sqlSessionFactory` 工厂）· 二期 15 个安全能力 `-web` 模块（由 `SecurityLineWebConfig` 统一导入控制器/自动装配）· `z-util-strategy`（策略决策联动）· `z-etl-core`（数据计算联动） |
| 端口 | 8098 |
| 发布 | **不发 Maven Central**（`maven.deploy.skip=true`，同 z-biz） |
| 模块 | 主服务：`z-security-core` · `z-security-starter` · `z-security-web`；数据安全四引擎子模块：`z-security-audit` · `z-security-mask` · `z-security-sense` · `z-security-watermark`；终端/AI/云/合规等 15 个能力子模块：`z-security-baseline` · `z-security-cloud` · `z-security-compliance` · `z-security-detect` · `z-security-forensics` · `z-security-llm` · `z-security-network` · `z-security-redteam` · `z-security-response` · `z-security-secret` · `z-security-supplychain` · `z-security-telemetry` · `z-security-threatintel` · `z-security-threatmodel` · `z-security-vuln` |
| 前端 | 仓根 `_frontend/` 扁平汇聚 20 对组件层/应用壳（主壳 + 19 能力域），结构对齐 z-cognition；清单与约定见 [`_frontend/README.md`](_frontend/README.md) |

## 🎯 能力清单

| 能力 | 状态 | 代码位置 |
|---|---|---|
| 安全策略模型（场景 / 阶段序列 / 水印类型 / 阈值） | ✅ | `domain/SecurityPolicy` |
| 阶段枚举（SENSE / MASK / WATERMARK / AUDIT） | ✅ | `domain/SecurityStage` |
| 策略注册表（场景 → 策略 + 兜底） | ✅ | `service/SecurityPolicyRegistry` |
| 内置场景策略（5 个） | ✅ | `support/BuiltinSecurityPolicies` |
| 四段流水线编排 | ✅ | `service/SecurityPipeline` |
| **拦截判定**（命中级别 ≥ 阈值 ⇒ 拦，不出域） | ✅ | `service/SecurityPipeline#shouldBlock` |
| 流水线结果模型 | ✅ | `domain/SecurityResult` |
| REST 端点（跑流水线 / 查策略 / 列场景） | ✅ | `web/api/SecurityPipelineController` |
| **策略决策联动**（决策包 / 试运行影子 TRIAL / 灰度 / 可解释轨迹，z-util-strategy） | ✅ | `strategy/SecurityStrategyService` · `strategy/SecurityPolicyDecisionPackages` |
| **数据计算联动**（安全事件按场景 × 级别聚合，走 z-etl 管道） | ✅ | `insight/SecurityInsightService` |
| 策略决策 REST（install / promote / evaluate / state） | ✅ | `web/api/SecurityStrategyController` |
| 数据计算 REST（事件汇总） | ✅ | `web/api/SecurityInsightController` |
| 策略台账化（DB + 热改 + 审批） | ✅ M2 | `service/PolicyLedgerService` · `spi/PolicyStore` · `mapper/SecurityPolicyMapper` |
| 策略版本状态机（DRAFT/PUBLISHED/SUPERSEDED/DISABLED） | ✅ M2 | `domain/PolicyStatus` |
| 策略回滚（**以新版本号重发老内容**） | ✅ M2 | `service/PolicyLedgerService#rollback` |
| 启动装载（台账为唯一权威源 + 首次播种） | ✅ M2 | `service/PolicyLedgerService#bootstrap` · `web/config/PolicyBootstrap` |
| **识别一次脱敏一次**（按命中列表脱敏的重载） | ✅ M2 | MASK 阶段复用 SENSE 的命中列表（`maskService.mask(text, sense)`） |
| **★★ 溯源闭环**（追踪码单一来源 + WM/SEC 两条留痕 + 三态反查） | ✅ M2 #22 | `service/SecurityPipeline` · `service/LocalAuditTraceAdapter` |
| **★ 追踪码单一来源**（结果 ≡ 载荷 ≡ 审计 ≡ 台账） | ✅ M2 #22 | `SecurityPipeline#resolveTraceId` |
| **★ 不重复记账**（`WM:<traceId>` 水印行 + `SEC:<traceId>` 处理行） | ✅ M2 #22 | 两个幂等键各司其职，不撞同一行 |
| **★ 审计真落库**（早先 `new AuditService()` 只算链） | ✅ M2 #22 | `web/config/SecurityAutoConfiguration` → `PersistentAuditStore` |
| 域内 DDL | ✅ M2 | `_doc/002_deploy/init.sql`（`z_security_policy` + `z_audit_event` **副本**） |

## 🔑 核心口径

### 流水线顺序（拦截判定必须在脱敏之前）

```
文本 ──SENSE────▶ 命中列表（位置 + 分级）
       │
       ├─▶ 拦截判定：命中级别 ≥ 策略阈值 ⇒ BLOCKED（**直接返回，不出域**）
       │
       ├─▶ MASK────▶ 脱敏后文本（按命中位置替换）
       │
       ├─▶ WATERMARK▶ 打好溯源水印的文本
       │
       └─▶ AUDIT────▶ 审计留痕（这次处理发生了什么）
```

> ⚠ **拦截判定必须在脱敏前**：拦截的目的是「不让出域」，
> 如果先脱敏再判定，被拦的内容虽然没返回，但也已经算过脱敏了 —— 语义混乱。
>
> 判定本身**不依赖任何下游** ⇒ 即使脱敏 / 水印 / 审计全挂，拦截依然有效。

### 阈值语义：null = 不拦

| 写法 | 含义 |
|---|---|
| `blockThreshold = null` | **永不拦截**（只脱敏） |
| `blockThreshold = "L3"` | 命中 L3 / L4 ⇒ 拦 |
| `blockThreshold = "L4"` | 只有 L4 ⇒ 拦 |

> ⚠ **没有 L5 这一级**（分只有 L1–L4）。「不拦」要写 `null`，别写 `"L5"` ——
> 写 `"L5"` 解析出来是 null，结果虽一样，但读代码的人会以为存在 L5。

### ★ 策略决策联动：场景装了决策包，就按决策包判（z-util-strategy）

- 场景**装了决策包** ⇒ 拦截判定交给决策引擎（`SecurityPolicy` 编译成决策包：`maxLevelRank ≥ 阈值 ⇒ REJECT`、
  `hitCount ≥ 1 ⇒ REVIEW`），结果里带 `strategy` 视图（版本 / 轨迹 / 影子）；
- 场景**没装决策包** ⇒ 保持原阈值判定（向后兼容，既有行为不变）；
- 候选策略两种运行模式：`TRIAL` = 全流量试运行只出影子（`shadowOutcome` / `shadowDiffers`，不生效）；
  `ACTIVE + trafficPercent` = 灰度真生效（`hitGray=true`）；版本与分流**复用 z-util-strategy**，本仓不另写一套；
- 阈值语义不变：**≥ 该级别即拦**（L4 阈值仍拦 L4；不拦写 `null`）；
- 动作映射：`REJECT/MANUAL ⇒ BLOCK`、`REVIEW/SCORE ⇒ MASK`、`PASS ⇒ PASS`。

### ★ 数据计算联动：安全事件聚合走 z-etl（不在本仓手写聚合）

`SecurityInsightService` 把事件行喂进 z-etl 的管道
`inline.source → aggregate(keyBy=[scene, level]) → collect.sink` 算出
`events / blocked / masked`（`aggregate` 是滚动累计 ⇒ 取同键末行做最终值）。

### 引擎实际分级（对齐 z-security-sense）

| 数据类型 | 级别 |
|---|---|
| 详细地址、中文姓名 | L2 内部 |
| **身份证、手机号、邮箱** | **L3 敏感** |
| **银行卡、凭据（密钥 / token）** | **L4 核心** |

⇒ 内置场景策略统一按 **L3 起拦**（个人敏感信息不出域）。

### 各段失败不拖垮整条链

| 段失败 | 降级行为 |
|---|---|
| 识别失败 | 无识别结果 ⇒ 不拦（**但**：识别挂了就等于没防护，见下） |
| 脱敏失败 | **原样返回**（不返回半脱敏的内容） |
| 水印失败 | 不加水印（内容仍可用） |
| 审计失败 | 忽略（审计是辅链路） |

> ⚠ **识别失败 ⇒ 不拦**是个已知风险：识别引擎挂了等于防护失效。
> 生产上应配「识别不可用 ⇒ fail-close（拒绝出域）」的开关。**M1 未做，记在这里。**

### ★ 策略台账化：改策略不用发版（M2 落地）

M1 的策略写死在代码里 ⇒ 改阈值要发版、无历史、无回滚。本轮把策略变成**台账**。

```
z_security_policy（表）
  ├─ policy_id + scene + revision（版本号，只增不减）
  ├─ status：DRAFT / PUBLISHED / SUPERSEDED / DISABLED
  ├─ stages / watermark_type / block_threshold / mask_policy_set_id / enabled
  └─ change_reason + operator_id + created_at（★ 合规三件套）
```

**四条硬口径**：

| 口径 | 为什么 |
|---|---|
| **操作人与变更原因必填** | 没有这两个字段，台账答不出「谁改的、为什么改」⇒ 内审必挂。**服务端直接拒绝**，不靠调用方自觉 |
| **发布 = 新版本**，不是 UPDATE 覆盖 | 覆盖就丢历史 ⇒ 「上次是谁把 L4 改成 L3 的」答不上来 |
| **一场景一版生效** | 发布新版前先把旧的降为 SUPERSEDED ⇒「当前生效的是哪一版」永远唯一 |
| **回滚 = 以新版本号重新发布老内容** | 版本号**不倒流** ⇒ 台账是一条只增不减的时间线，历史一条不丢 |

**热改的原子性**：注册表用 `replaceAll` **一次性换引用**。
若「先清空、再逐条加」，中间窗口内并发请求会看到**空注册表** ⇒ 全部走兜底
⇒ 拦截阈值掉到 L4 ⇒ **本该拦的敏感数据没拦，直接出域**。这个坑只在生产高并发时偶发，
本地压测看不出来 ⇒ 必须原子替换。

#### ★★ 台账读不出时绝不清空注册表

这是本轮踩到的**真 bug**（被 web 层测试抓出来）：台账表不存在 / 库连不上时，
`bootstrap` 拿到空列表 ⇒ 若照样 `replaceAll` ⇒ **内置策略被清空** ⇒ 全部场景降级到
DEFAULT 兜底（阈值 L4）⇒ **身份证 / 手机号这类 L3 数据直接出域**。

修法：**装载不出任何生效策略时就不碰注册表**（保留内置策略继续跑）。
宁可不装载，也不装载成空。

**降级方向的口径**：台账故障 ⇒ 降级到**内置策略**（仍有一层防护），
而不是启动失败（完全没防护）。

#### 启动装载：台账是唯一权威源

`ApplicationReadyEvent` 时从台账读生效策略 ⇒ **热改活过重启**。
台账为空 ⇒ 播种内置策略（rev1 / PUBLISHED / operator=system）⇒ 首次初始化也有台账。

> ⚠ 用 `ApplicationReadyEvent` 而不是 `InitializingBean`：后者在所有 bean 创建完之前跑
> ⇒ 此时 Mapper / DataSource 可能还没就绪 ⇒ 读台账必然失败。

### ★ 编排层只识别一次（M2 落地）

SENSE 阶段跑一次识别拿到分级做**拦截判定**，MASK 阶段把**同一份命中列表**交给
z-security-mask 的「按命中脱敏」重载 ⇒ **全文只扫一遍**。

```java
MaskResult masked = (sense != null)
        ? maskService.mask(current, sense)   // ★ 复用命中，不重扫
        : maskService.mask(current);          // 没跑 SENSE ⇒ 退回自识别
```

**为什么必须只识别一次**（M1 口径下 MASK 会再扫一遍，看似无害，实则有两个真问题）：

| 问题 | 说明 |
|---|---|
| **白扫两遍** | 识别是「全文 × 规则集」线性扫描，规则集上量后是双倍开销 |
| **★ 可能打架** | 两次识别之间若规则集热更，拦截判定用的分级与脱敏用的分级可能来自**不同规则集** ⇒「判了不拦，却按另一套规则脱了」⇒ 口径失真 |

> ⚠ **「真只识别一次」必须用计数识别器验**：光断言「脱出来一样」会被
> 「偷偷识别了第二次但结果碰巧相同」蒙混过去 ⇒ 数调用次数才是唯一可靠判据。
> 已写进 `SecurityPipelineSingleSenseTest`（5 例）。

### ★★ 溯源闭环：追踪码必须只有一个来源（M2 #22 落地）

拿到泄密文件的人提取出盲水印里的**追踪码**，拿这个码反查台账，
还原「谁在什么时候把哪份单号导出去的」。

```
流水线结果 traceId ≡ 水印载荷 traceId ≡ 审计事件 traceId ≡ 台账记录 traceId
```

> ⚠ **这条等式是 #22 的全部价值**：早先实现里流水线自己 `UUID.randomUUID()`、
> 水印用调用方给的 `traceId` ⇒ **两个不同的值** ⇒
> 拿水印里的码去反查审计台账**永远查不到** ⇒ 溯源闭环是断的。
> 而且**从功能上完全看不出来** —— 打水印成功、审计也成功，只有反查时才暴露。
>
> ⇒ 追踪码必须在**任何阶段开始前**定下来（`SecurityPipeline#resolveTraceId`），
> 且必须是**短码**（盲水印容量硬约束：UUID 32 字符需约 141 个词间隔 ⇒ 打不上）。

#### 两条留痕，各司其职

| 行 | 幂等键 | 内容 | 谁写 |
|---|---|---|---|
| **水印溯源行** | `WM:<traceId>` | 这份内容被打了水印：操作人 / 租户 / 单号 / 水印类型 | `LocalAuditTraceAdapter`（`embedTraced` 阶段） |
| **处理审计行** | `SEC:<traceId>` | 这次安全处理发生过：脱敏几处 / 有没有被拦 / 用的哪个策略 | `SecurityPipeline#audit`（AUDIT 阶段） |

> ⚠ **两个前缀 ⇒ 两行不撞同一行，也不丢任何线索**。
> 早先只有一行且语义重叠 ⇒ 要么重复、要么看不出「处理发生过」。

#### 三态反查（404 ≠ 503）

| 情况 | HTTP | 含义 | 处置 |
|---|---|---|---|
| 查到 | **200** | — | 看 summary |
| 台账里没有这条 | **404** | **合规缺口**（打过水印却没留痕，或记录被删） | **报警** |
| 台账不可用 | **503** | **基础设施故障**（库连不上 / SQL 报错） | **修库** |

> ⚠ 两者都返回「空列表」⇒ 运维会误判成「没发生过」⇒ **漏报合规缺口**。

#### ⚠ 单写者口径与部署前提

`z_audit_event` 的**唯一权威写者是 z-security-audit 服务**（哈希链要求单写者 ——
多写者各持链尾 ⇒ 链分叉 ⇒ 校验必然报断）。

**当前实现是「同进程直写」**：编排层与审计域同进程部署时，编排层通过
`PersistentAuditStore` 直写同一张表，并在 `_doc/002_deploy/init.sql` 里
带上 `z_audit_event` 的**定义副本**（否则只部署编排层就没这张表 ⇒
「打了水印却没留痕」）。

> ⚠ **两份定义必须一致**（以 z-security-audit 为权威源）——
> 对账脚本 `.workbuddy/check-audit-ddl-sync.py`（CI 判红）。
>
> ⚠ **分进程部署时编排层不得直写该表** ⇒ 走 HTTP 交给 z-security-audit 写。
> 部署三模式见 **#23**。

## 🎯 内置场景策略（5 个）

| 场景码 | 流水线 | 水印 | 阈值 | 意图 |
|---|---|---|---|---|
| `CONTRACT_VIEW` | 识别+脱敏 | 无 | **不拦** | 内部查看：脱敏即可 |
| `CONTRACT_EXPORT` | 全四段 | 显式文字 | L3 | 导出外发：可溯源 + 个人敏感信息不出域 |
| `INTERNAL_REPORT` | 全四段 | 盲水印 | L3 | 正文不留水印文字，但必须能反查 |
| `PUBLIC_SHARE` | 全四段 | 显式文字 | L3 | 对外分享：显式威慑 |
| `IMAGE_ASSET` | 全四段 | 图片隐写 | L3 | 图片资产：肉眼不可见地溯源 |

未登记的场景 ⇒ 走**兜底策略**（全流水线 + L4 阈值），**保证「没配也能跑」而不是直接失败**。

## 📡 REST 端点

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/z-team/api/security/process` | 跑一条流水线（按场景码） |
| GET | `/z-team/api/security/policies?scene=...` | 查某场景的策略 |
| GET | `/z-team/api/security/scenes` | 列全部已登记场景 |
| **POST** | `/z-team/api/security/policy/publish` | **发布一版策略**（新版本 + 取代旧版 + 热改生效） |
| **POST** | `/z-team/api/security/policy/rollback` | **回滚到历史版本**（以新版本号重发老内容） |
| **POST** | `/z-team/api/security/policy/disable` | **停用某场景**（该场景走兜底） |
| **GET** | `/z-team/api/security/policy/ledger` | **台账全量查询**（所有场景的所有版本） |
| **GET** | `/z-team/api/security/policy/published` | 当前生效策略视图 |
| **POST** | `/z-team/api/security/policy/refresh` | 手动热改刷新（改了库没发版时兜一把） |
| **POST** | `/z-team/api/security/strategy/install/{scene}` | 把注册表场景策略装成当前决策包（ACTIVE） |
| **GET** | `/z-team/api/security/strategy/{scene}` | 查决策状态（当前/候选版本、运行模式、灰度比例） |
| **POST** | `/z-team/api/security/strategy/promote/{scene}` | 晋级候选策略（`trial=true` 试运行影子 / `trial=false` + `percent` 灰度） |
| **POST** | `/z-team/api/security/strategy/evaluate/{scene}` | 用当前决策包评估事实（返回 outcome/action/轨迹/影子） |
| **DELETE** | `/z-team/api/security/strategy/{scene}/candidate` | 清掉候选策略（保留当前） |
| **POST** | `/z-team/api/security/insights/summary` | 安全事件按场景 × 级别汇总（z-etl 管道计算） |
| GET | `/api/security/health` | 健康检查（**无 /z-team 前缀**） |

**业务方怎么用**：只报场景码 + 内容，不自己拼脱敏策略。

```http
POST /z-team/api/security/process
{"scene":"CONTRACT_EXPORT","text":"...","operatorId":"op-1","tenantId":"t-9",
 "bizNo":"B-1","traceId":"trace-1","timestamp":1767225600000}
```

- 命中级别 ≥ 阈值 ⇒ **HTTP 403** + `status=BLOCKED`（业务方据此拒绝出域）
- 否则 HTTP 200 + `status=MASKED` / `PASS` + 处理后内容

## 🏗️ 项目结构

```
z-security/
├── pom.xml
├── z-security-core/
│   └── src/main/java/com/zifang/z/security/core/
│       ├── domain/    SecurityPolicy · SecurityStage · SecurityResult
│       │              PolicyStatus · PolicyRevision · PolicyRevisionRecord
│       ├── spi/       PolicyStore
│       ├── mapper/    SecurityPolicyMapper
│       ├── service/   SecurityPipeline（编排）· SecurityPolicyRegistry
│       │              PolicyLedgerService（台账）· PersistentPolicyStore
│       ├── strategy/  SecurityStrategyService · SecurityPolicyDecisionPackages · StrategyDecisionView · SecurityFacts
│       ├── insight/   SecurityInsightService（z-etl 管道聚合）
│       └── support/   BuiltinSecurityPolicies（5 个内置场景）· InMemoryPolicyStore
├── z-security-starter/
│   └── src/main/java/com/zifang/z/security/starter/config/
│       ├── SecurityStarterAutoConfiguration   编排引擎装配（仅此一处）+ @Import 本域数据源
│       ├── SecurityModuleDataSource           本域数据源（双包 @MapperScan，与引擎同生共死）
│       └── PolicyBootstrap                       策略启动装载（台账为空 ⇒ 播种内置）
├── z-security-web/
│   └── src/main/java/com/zifang/z/security/web/
│       ├── config/    SecurityAutoConfiguration（只管部署关切：健康检查，依赖 starter）
│       │              SecurityLineWebConfig（统一导入 15 个能力模块控制器/自动装配）
│       │              SecurityHealthIndicator
│       └── api/       SecurityPipelineController · SecurityPolicyAdminController
│                      SecurityStrategyController · SecurityInsightController · SecurityHealthController · ZSecurityWebApplication
├── z-security-audit/  z-security-mask/  z-security-sense/  z-security-watermark/   # 四引擎子模块（各自 -core/-starter/-web）
├── z-security-baseline/  z-security-cloud/  z-security-compliance/  z-security-detect/
├── z-security-forensics/  z-security-llm/  z-security-network/  z-security-redteam/
├── z-security-response/  z-security-secret/  z-security-supplychain/  z-security-telemetry/
├── z-security-threatintel/  z-security-threatmodel/  z-security-vuln/              # 15 能力子模块（各自 -core/-starter/-web）
├── _frontend/                         # 全部前端统一收口在这里（20 对，无嵌套子模块 _frontend）
│   ├── z-security-component/          # 主壳组件层（编排控制台）
│   ├── z-security-suit/               # 主壳 SPA
│   ├── z-security-audit-component/    # 审计组件层
│   ├── z-security-audit-suit/         # 审计 SPA
│   └── ...                            # 其余 18 个能力域同形：z-security-<域>-component / -suit
├── build-tools/safe-vite-plugin.mjs   # 前端共享 vite 防误删插件
├── deploy/k8s/                        # 单服务 k8s 部署清单（namespace/service/deployment）
└── _doc/                              # 架构、部署、测试与脚本（含 002_deploy/init.sql，1 张表幂等）
```

> **编排引擎装配只有一处**：本仓 starter **自足带走本域数据源**
> （引擎侧存储要构造器注入 Mapper，Mapper 没有 sqlSessionFactory 就是空的
> ⇒ 数据源必须与引擎装配同生共死）。依赖上引入四引擎子模块的 **`-web`** 完整模块（传递带
> starter/core）：**各 `-web` 自带各自的引擎自动装配与数据源工厂（各自 `*ModuleDataSource` + 各自
> `sqlSessionFactory`，配置键 `z.base.db.security-sense|mask|watermark|audit.*`）**；
> 本仓 starter 只装配编排层自己的部分（策略台账数据源只扫 `security.core.mapper`）——
> 审计表 `z_audit_event` 的 Mapper 绑定交给 z-security-audit 自己的工厂，编排层不再代管审计域数据源。
> 水印溯源通过 `LocalAuditTraceAdapter` 桥接 bean（水印 starter 用 `ObjectProvider` 自动挂上）
> ⇒ `WM:` 行与 `SEC:` 行仍走同一个 `AuditService`，共享链尾。

## 🖥️ 前端

与 `z-cognition` 同形，全部前端集中在仓根 `_frontend/`，**子模块内不再保留 `_frontend/`**：

- **主壳**：`_frontend/z-security-component`（库，导出 `./pages` 路由/菜单清单） + `_frontend/z-security-suit`（SPA，`AppLayout + manifest`，dev 端口 3041，路由前缀 `/z-security`）。
- **19 个能力域**：每个域一对 `_frontend/z-security-<域>-component` / `_frontend/z-security-<域>-suit`（`audit`/`baseline`/`cloud`/`compliance`/`detect`/`forensics`/`llm`/`mask`/`network`/`redteam`/`response`/`secret`/`sense`/`supplychain`/`telemetry`/`threatintel`/`threatmodel`/`vuln`/`watermark`），组件层为 library mode，应用壳为独立 SPA（`private: true`）。
- **构建**：先组件后应用壳，例如 `cd _frontend/z-security-component && npm install --no-audit --no-fund && npm run build && cd ../z-security-suit && npm install --no-audit --no-fund && npm run build`；带域同理（可加 `LOCAL_SIBLINGS=1` 联调本地组件与工作区 `z-frontend-common/src`）。
- **规范**：各 suit 的 `npm test` 运行 `frontend-conventions.test.mjs`（路由唯一、菜单前缀/icon、组件文档末项、共享基座依赖）；清单与完整约定见 [`_frontend/README.md`](_frontend/README.md)。
- **安全红线**：界面无明文口令输入框，凭据仅通过 `credentialRef` 选择器；脱敏结果不回显敏感原文。

## 🧪 测试

```bash
export JAVA_HOME=/Users/zifang/Library/Java/JavaVirtualMachines/corretto-17.0.19/Contents/Home
mvn -f z-security-core/pom.xml test       # 85 例
mvn -f z-security-starter/pom.xml test    # 5 例（H2 真落库）
mvn -f z-security-web/pom.xml test        # 28 例（H2 + 真 HTTP）
```

> **CI**：push / PR 自动跑 GitHub Actions（`.github/workflows/ci.yml`：JDK 17 + `mvn -B -ntp verify -Dz-util.version=1.2.19`）。
> 因内部制品与四引擎均**未发 Central**，CI 先按固定提交从源码装 z-boot-parent / z-util / z-meta / z-ext / z-ctc / z-etl-core，
> 再检出四个兄弟仓装 `*-web`，最后构建本仓 —— 组织各仓均已 public，无需 PAT / Secrets。

**core 85 例**（21 + 5 + 26 + 9 + 9 + **15 策略联动**）：识别+脱敏、普通文本零改动、null 安全、禁用策略透传、
拦截（≥ 阈值）、**阈值区分 L3/L4**、null 阈值永不拦、拦截不外泄原文、
水印阶段生效/不生效、先脱敏后水印、审计留痕/不审计、拦截也留痕（DENIED）、
策略注册表（按场景 / 兜底）、内置 5 场景、查看场景不拦、阶段解析、默认阶段顺序、结果视图；
**「只识别一次」5 例**：全文只识别一次（计数验）、只跑 SENSE 也只一次、
只跑 MASK ⇒ 退回自识别一次（不是零次）、**规则中途变化 ⇒ 拦截与脱敏仍同源**、
拦截时命中数一致；
**「策略台账」26 例**：发布建版、操作人/原因必填、一场景一版、版本号只增、
按场景解析、阶段非法 ⇒ 整条不可用、回滚建新版、回滚留痕、停用、
原子替换、阶段编解码、**台账读空不清空注册表**、播种、不重复播种、**重启策略不丢**、
读回副本、PUBLISHED 不可删；
**「溯源闭环」9 例**（`SecurityPipelineTraceIdTest`）：追踪码自动补 + 回写载荷、
**结果/载荷/审计事件/台账四处完全一致**、调用方给码则全链路用它、
**水印里提取的码能反查到审计记录**、WM 与 SEC 不撞行、同 traceId 跑两次只留一条、
审计事件带租户/单号/操作人、台账炸了 ⇒ `traceError` 非空但水印仍生效、
无水印阶段 ⇒ 不产生溯源记录；
**「溯源台账适配器」9 例**（`LocalAuditTraceAdapterTest`）：**WM 行真落台账**、
幂等、空码拒写、反查命中、查不到返 null、**查不了抛异常**、
优先取 WM 行、**出口抛异常仍如实报 false**、事件按时间正序。

**「策略决策联动」15 例**（core）：策略装包评估（L3 拦 / L2 脱敏 / 无命中放行 + 轨迹）、
阈值 L4 只脱敏、**试运行 TRIAL 只出影子不改生效**、灰度 100% 真生效 + `hitGray` + 清候选回滚、
未安装守护、`blockThreshold=null` 只脱敏；**流水线 × 决策包 5 例**：装了决策包按决策包判且带 `strategy` 视图、
试运行影子写进结果、没装决策包保持原阈值、L4 阈值仍拦 L4；**数据计算 4 例**（z-etl 管道汇总 / overview / 空事件 / 缺省归 UNKNOWN-NONE）。

**web 28 例**（8 + 10 + 5 + **5 新**）：查看场景只脱敏、导出场景脱敏+水印、导出场景 L3 ⇒ **403**、
导出场景 L4 ⇒ 403、未登记场景走兜底、策略查询端点、场景列表端点、健康检查可路由；
**「策略台账」10 例**：发布落库 + 热改生效、**操作人为空 400 且不落库**、
**变更原因为空 400**、一场景一版、**回滚建新版且历史不丢**、台账全量查询（含原因/操作人）、
停用、DDL 幂等、**重启后策略不丢**、**台账为空 ⇒ 播种内置 5 场景**；
**「溯源闭环 E2E」5 例**（`SecurityTraceClosureE2ETest`，真落库）：
**两条行都在**（WM + SEC）、水印行带单号/操作人/租户、**无溯源缺口**（`traceError` 为空）、
反查 200 + `trace` 单条视图、查不到 ⇒ **404**；
**「策略决策网关」5 例**（`SecurityStrategyApiE2ETest`）：install→evaluate 网关真 HTTP、
promote TRIAL 影子 / 灰度 100% / DELETE 清候选、错误路径 400（未安装评估 / 非法 percent）、
数据计算汇总、events 非数组 ⇒ 400。

**starter 5 例**（嵌入式装配，宿主模拟应用放 `com.example.embedhost` 无关包树 ⇒ 组件扫描不可能兜底）：
纯宿主只靠 `AutoConfiguration.imports` 装出**编排引擎全家 + 本域数据源**（流水线/台账/装载器/审计/数据源齐备）、
**嵌入的流水线真跑**（查看场景 L3 身份证被遮蔽）+ **编排层直写台账可反查**（带链哈希）、
**imports 完整性逐行 `Class.forName` 纯机械校验**（实测：正向用例抓不住包名笔误——
Spring 侧有容错；本仓 web 的 imports 曾有真实斜杠笔误且管控面测试全绿，此护栏钉住后必判红）。

## 📌 踩坑留档

| 坑 | 现象 | 修法 |
|---|---|---|
| **测试数据校验位不对** | 身份证 `11010119900307123X` 校验位不过 ⇒ 引擎不命中 ⇒ 用例假红 | 换成 z-security-sense 里已验证的 `110101199003078515` |
| **分级假设错** | 以为身份证是 L4，实际引擎口径是 **L3**（银行卡/凭据才是 L4） | 改测试阈值并**同步改内置策略**（导出场景改 L3 起拦） |
| **骨架生成器包名笔误** | `com.zifang.z.biz/security.web.api`（斜杠混进包名）⇒ 编译期 `';' expected` | 全五仓扫 `com\.zifang\.z\.[a-z-]+/` 批量修 |
| **★★ imports 文件斜杠笔误（编译期看不见）** | web 的 `AutoConfiguration.imports` 里是 `com.zifang.z.biz/security.web.config...` —— 编译器不管资源文件 ⇒ 编译过；管控面测试走**同包组件扫描兜底** ⇒ **一个测试都没让它变红** | 改成点号；starter 的宿主模拟放无关包树（扫描兜不了底）+ **imports 完整性测试逐行 `Class.forName`**（纯机械校验，变异验证过：常态绿 / 斜杠变异红） |
| **测试断言写歪** | 期望 `status=PASS` 但实际 `MASKED`（有脱敏就是 MASKED）；导出场景用身份证 ⇒ 被 L3 阈值拦 ⇒ 403 | 改期望值；改用 L2 地址验证「脱敏+水印」两件事同时生效 |
| **`SensitiveDetector` 不是函数式接口** | 有 `detect` + `name` 两个方法 ⇒ 不能用 lambda 构造「坏识别器」 | 写匿名内部类实现两个方法 |
| **重叠消解口径与 z-security-sense 不一致** | z-security-sense 是「级别高者**替换**旧命中」，自己实现成「先占位者一律留」⇒ 上游已消解的命中被再消一次可能消出不同结果 ⇒ 错位遮蔽 | 与 `SenseResult#addHit` **逐条比对同算法**，并写单测钉住 |
| **★★ 台账读空 ⇒ 注册表被清空** | 启动装载时台账表不存在 ⇒ 拿到空列表 ⇒ `replaceAll(空)` ⇒ **内置 5 场景全没** ⇒ 全部降级 DEFAULT（阈值 L4）⇒ L3 身份证/手机号直接出域 | **装载不出任何生效策略时就不碰注册表**；web 层热改同样加这个守卫 |
| **原子替换被中途态打断** | 热改若「先清空再逐条加」⇒ 并发窗口内看到空注册表 ⇒ 阈值掉到 L4 ⇒ 敏感数据出域 | `replaceAll` 先构造新表再一次性换引用 |
| **`InitializingBean` 里读台账** | 上下文未就绪 ⇒ Mapper / DataSource 可能没起来 ⇒ 读台账必失败 | 改用 `ApplicationReadyEvent` |
| **★★ 追踪码两处各自生成** | 流水线 `UUID.randomUUID()` + 水印用调用方 traceId ⇒ **两个值** ⇒ 反查永远查不到，而**功能上看不出来**（打水印成功、审计也成功） | **追踪码在任何阶段开始前定下来**（`resolveTraceId`），四处用同一个值 |
| **★★ 编排层审计只算链不落库** | `new AuditService()` 无 Sink ⇒ 编排层的安全事件**一条都没进台账** ⇒ 「打了水印却没留痕」 | 挂 `PersistentAuditStore` 落库；并把 `z_audit_event` 加进本域 `init.sql`（否则只部署本域就缺表） |
| **编排层漏挂水印溯源出口** | `embedTraced` 每次标「未配置溯源台账出口」⇒ WM 行**永远缺位** | `LocalAuditTraceAdapter` 把 `WatermarkTrace` 转 `AuditEvent` 交给**同一个** `AuditService`（共享链尾 ⇒ 链不分叉） |
| **幂等命中被误报成「落库失败」** | 出口 `accept()` 返回 false 时不告诉你是「已在库里」还是「写失败」 ⇒ 重复提交会误报合规缺口 | 回查台账判「是否已在」；已在 ⇒ 算成功（**留痕在**），不在 ⇒ 如实报缺口 |
| **`z_audit_event` DDL 两份会漂移** | 本域 `init.sql` 带了表定义副本 ⇒ 改了 z-security-audit 那边不同步 ⇒ 一边能跑一边炸，**且不会有测试变红** | 对账脚本 `.workbuddy/check-audit-ddl-sync.py`（CI 判红） |

## 文档目录

本项目文档统一收口在 `_doc/` 下（lead 002 规范八类固定编号表，桶按需存在）:

- [`_doc/001_arch/`](_doc/001_arch/) — 架构与不变式：
  - [`00-overview.md`](_doc/001_arch/00-overview.md) — 总体设计（四段流水线、引入四仓 -web 完整模块各带各自数据源工厂、注册表/台账双权威源、十二条不变式含「台账读不出绝不清空注册表」、已知边界）。
- [`_doc/002_deploy/`](_doc/002_deploy/) — 部署资产与初始化 SQL：
  - [`init.sql`](_doc/002_deploy/init.sql) — 策略台账表 `z_security_policy`（幂等）。
  - [`00-deploy-modes.md`](_doc/002_deploy/00-deploy-modes.md) — 部署三模式（同进程直写 / 分进程 HTTP / 独立审计域：单写者归属、配置键、防链分叉禁配清单、代码现状与缺口）。
- [`_doc/005_testing/`](_doc/005_testing/) — 验收复跑：
  - [`001_验收复跑.md`](_doc/005_testing/001_验收复跑.md) — 五仓复跑命令、实测读数、已知边界与生产执行清单。
- [`_doc/003_script/`](_doc/003_script/) — 仓内工具脚本：
  - [`arch-gate/`](_doc/003_script/arch-gate/) — 架构棘轮守门人（CI 用，工具 + 基线 gate-baseline.json）。
- [`_frontend/`](_frontend/) — 全部前端组件层/应用壳（20 对，见 [`_frontend/README.md`](_frontend/README.md)）。
- [`build-tools/`](build-tools/) — 前端共享构建工具：`safe-vite-plugin.mjs`（vite 防误删 outDir，只移不删，绕沙箱批量删除闸）。


---

<!-- z-opc-foundation-sibling-registry:v1 -->
## 🔗 兄弟仓全景（z-opc-foundation 组织）

本仓隶属于 [z-opc-foundation](https://github.com/orgs/z-opc-foundation/repositories) 组织——一人公司基座的全部自研件。**2027-01-02 安全线收口**：原 19 个独立安全能力仓已迁入 [z-trash](https://github.com/z-trash) archived，并成为本仓 Maven 子模块；下表安全线旧仓条目仅留历史索引。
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
| [z-security](https://github.com/z-opc-foundation/z-security) | **安全线单服务 Monorepo（本仓）**——原名 z-biz-security，2026-12-15 正名；2027-01-02 收口原 19 个安全独立仓为子模块，单进程提供四段流水线 + 全部 15 个安全能力管控面 |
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
