# z-security-telemetry 架构总览

> 终端采集与遥测引擎：**只读取事实 → 规范化成事件**。终端安全线的「事实来源」。

## 一、它在哪

```
终端安全线（能力仓族，命名统一 z-security-*）
├─ z-security-baseline    终端基线 / 加固合规（预防面）
├─ z-security-telemetry   ← 本仓：终端采集与遥测（事实来源）
├─ z-security-detect      端点检测引擎（规则 + ATT&CK 映射）
├─ z-security-response    响应处置（隔离 / 终止 / 封禁 / 剧本）
├─ z-security-forensics   终端取证（证据链 / 时间线）
└─ z-security-threatintel 威胁情报与狩猎（IOC 库 / ATT&CK 元模型 / 狩猎）
```

- **不设缝合层**（2026-12-15 决策）：先做能力仓，聚合形态待能力长出来再定。
- 与数据安全线（`z-security-sense` / `z-security-mask` / `z-security-watermark` / `z-security-audit`）**不重叠**：那条管「内容出域」，这条管「设备本身」。

## 二、数据流

```
TelemetrySource × 5 ─→ TelemetryCollector ─→ EventDeduplicator ─→ TelemetryBatch
   ▲                        │                                            │
   │ CommandRunner（只读）    │                                            ▼
   └─ 本机命令 / 文件                                            NdjsonExporter ─→ NDJSON 行
```

- **探测器**：一个源只产一类事实（进程 / 端口 / 登录 / 服务 / 配置漂移），不跨类取数。
- **编排器**：单源失败只丢那源，不影响其余。
- **去重层**：同事实不重复上报，变化必上报；事件 id 按内容派生（跨轮次稳定）。
- **导出**：NDJSON 一行一条，供检测仓流式消费、供日志采集器落地。

### 模块

| 模块 | 说明 |
|---|---|
| `z-security-telemetry-core` | 事件模型 + 5 个遥测源 + 采集编排 + 去重 + NDJSON 导出 |
| `z-security-telemetry-starter` | Spring Boot 自动装配（`TelemetryCollector` / 探测源 / `EventDeduplicator`） |
| `z-security-telemetry-web` | 管控面：`/api/telemetry/**`（health / sources / collect），默认端口 8102，actuator 仅暴露 health,info |
| `../_frontend/z-security-telemetry-suit` | suit 前端壳（dev 端口 3052，proxy `/api`、`/actuator` → 8102）：首页 / 遥测工作台（遥测源 + 本机只读采集）/ 服务状态 / 组件文档 |

## 三、事件模型

| 字段 | 含义 |
|---|---|
| `eventId` | 按内容派生的稳定 id（同事实同 id） |
| `deviceId` | 设备标识 |
| `timestamp` | 事件时间 |
| `category` | 事件类别（PROCESS/FILE/NETWORK/LOGIN/AUTH/SERVICE/CONFIG/SYSTEM） |
| `action` | 动作（如 LISTEN / LOGIN / CHANGE / RUNNING） |
| `subject` / `object` | 主体 / 客体（谁对谁做了什么） |
| `outcome` | 结果（SUCCESS / FAILURE / UNKNOWN） |
| `source` | 来源探测器名（便于溯源排障） |
| `attributes` | 附加属性（pid / port / 路径 / 指纹 …） |

## 四、边界（明确不做）

| 不做 | 归属 |
|---|---|
| 判定「配得对不对」 | z-security-baseline |
| 行为检测、规则匹配、告警分级 | z-security-detect |
| 隔离/终止/封禁/修复 | z-security-response |
| 证据采集、哈希链、时间线 | z-security-forensics |
| IOC 匹配、狩猎查询 | z-security-threatintel |
| 任何写操作 | 全仓只读；上报通道属宿主职责 |
| 与其它仓共用事件类 | 跨仓走 NDJSON 数据契约，各自独立定义模型 |

## 五、素材出处

来自 l2 笔记 `z-biz-creator-l2-note-loc`：

- `yuque/开发分类/006_大安全领域/040_系统与终端安全/003_EDR与XDR技术.md` —— 终端数据面与采集维度
- `.../040_系统与终端安全/001_操作系统安全加固.md` —— 可采集的系统事实面
- `.../080_安全运营/002_SIEM与日志分析.md` —— 事件规范化与字段口径
- `.../100_安全合规与治理/002_等保2.0与ISO27001深度解析.md` —— 审计留痕要求（事件需可追溯）
