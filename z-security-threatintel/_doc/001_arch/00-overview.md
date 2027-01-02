# z-security-threatintel 架构总览

> 威胁情报与狩猎工作台：**指标管理 → 事件比对 → 假设查询**。终端安全线的「情报面」。

## 一、它在哪

```
终端安全线（能力仓族，命名统一 z-security-*）
├─ z-security-baseline    终端基线 / 加固合规（预防面）
├─ z-security-telemetry   终端采集与遥测（事实来源）
├─ z-security-detect      端点检测引擎（规则 + ATT&CK 映射）
├─ z-security-response    响应处置（隔离 / 终止 / 封禁 / 剧本）
├─ z-security-forensics   终端取证（证据链 / 时间线）
└─ z-security-threatintel ← 本仓：威胁情报与狩猎（IOC 库 / ATT&CK 元模型 / 狩猎）
```

## 二、数据流

```
情报 JSON ─→ IocImporter ─→(accepted / rejected+原因)─→ IocLibrary ──┐
                                                                    │
事件流 ────────────────────────────────────────────────────────────┼─→ MatchEngine ─→ IocMatch[]
                                                                    │
内置 ATT&CK 目录(JSON) ─→ AttackCatalog ──────────────────────────┤
                                                                    │
事件流 + HuntQuery ───────────────────────────────────────────────┴─→ HuntEngine ─→ HuntFinding
```

- **导入层**：逐类型格式校验，被拒条目带理由与序号，不静默丢弃。
- **指标库**：SPI 化，宿主可换内存 / 数据库 / MISP 同步；同 (类型, 值) 保留高可信度那条。
- **比对层**：精确 + IPv4 CIDR + 域名及子域；只报事实命中，不定性不处置。
- **狩猎层**：类别 + 字段 + 算子 + 时间窗的最小假设查询。
- **元模型层**：ATT&CK 技术号 → 战术 / 取数来源，供检测仓与复盘反查。

### 模块与管控面

| 模块 | 角色 |
|---|---|
| `z-security-threatintel-core` | 领域模型（Ioc / IocMatch / AttackTechnique / HuntQuery / HuntFinding）+ 引擎（导入 / 库 / 比对 / ATT&CK 目录 / 狩猎） |
| `z-security-threatintel-starter` | 自动装配（IocLibrary / IocImporter / MatchEngine / HuntEngine / AttackCatalog），宿主放 jar 即生效 |
| `z-security-threatintel-web` | 管控面：`/api/threatintel/**` REST + actuator，端口 8106（独立进程启动类 `ZSecurityThreatIntelWebApplication`；控制器构造注入 starter 装配的引擎 bean） |
| `../_frontend/z-security-threatintel-suit` | 威胁情报台控制台：vite dev 3056，`/api`+`/actuator` 代理到 8106；页面 = 首页 / 情报工作台（指标库 + 导入校验 + ATT&CK 目录 + 事件比对）/ 服务状态 / 组件文档 |

## 三、比对口径

| 指标类型 | 命中条件 |
|---|---|
| IP | 精确相等；指标写 CIDR 时段内地址命中 |
| 域名 | 精确相等，或事件值是该域的子域（`a.evil.com` 命中 `evil.com`） |
| SHA-256 | 包含匹配（大小写不敏感） |
| URL | 包含匹配（大小写不敏感） |
| CVE | 包含匹配（大小写不敏感） |
| 邮箱 | 包含匹配（大小写不敏感） |

比对面 = 事件客体 + 事件主体 + 全部属性值。

## 四、边界（明确不做）

| 不做 | 归属 |
|---|---|
| 采集事件 | z-security-telemetry |
| 规则匹配与告警分级 | z-security-detect |
| 隔离 / 终止 / 封禁 | z-security-response |
| 证据固化与时间线 | z-security-forensics |
| 情报源订阅 / 定时同步 / MISP 对接 | M2，宿主职责 |
| 定性（这个命中算不算攻击） | 检测仓；本仓只报命中事实 |
| 与其它仓共用事件类 | 跨仓走 NDJSON 数据契约 |

## 五、素材出处

来自 l2 笔记 `z-biz-creator-l2-note-loc`：

- `yuque/开发分类/006_大安全领域/130_威胁情报/001_MITRE_ATTACK框架详解.md` —— ATT&CK 元模型与战术口径
- `.../130_威胁情报/002_威胁情报收集与分析.md` —— 指标类型、来源与可信度口径
- `.../130_威胁情报/003_威胁狩猎实战指南.md` —— 指标格式校验与误报控制
- `.../110_攻击技术/033_Linux提权全技法.md`、`034_Windows提权全技法.md` —— 指标取值实例
- `.../080_安全运营/002_SIEM与日志分析.md` —— 狩猎与检测的分工口径
