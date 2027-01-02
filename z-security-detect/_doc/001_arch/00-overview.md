# z-security-detect 架构总览

> 端点检测引擎：**规则匹配 → 告警**。终端安全线的「判别面」。

## 一、它在哪

```
终端安全线（能力仓族，命名统一 z-security-*）
├─ z-security-baseline    终端基线 / 加固合规（预防面）
├─ z-security-telemetry   终端采集与遥测（事实来源）
├─ z-security-detect      ← 本仓：端点检测引擎（规则 + ATT&CK 映射）
├─ z-security-response    响应处置（隔离 / 终止 / 封禁 / 剧本）
├─ z-security-forensics   终端取证（证据链 / 时间线）
└─ z-security-threatintel 威胁情报与狩猎（IOC 库 / ATT&CK 元模型 / 狩猎）
```

## 二、数据流

```
事件流(NDJSON) ─→ DetectionEngine ─→ Detection[] ─→ AlertSuppressor ─→ 告警
                    ▲
规则库(YAML) ──────┘
```

- **规则**：查什么（dataSource + conditions）+ 多久算（windowSeconds）+ 几次算（threshold）
  + 多严重（severity）+ 建议怎么处置（recommendation）+ 依据（references）。
- **引擎**：按 `dataSource` 取事件，逐条求值，按窗口聚簇计数，达阈值出告警。
- **抑制层**：`规则号 + 设备号` 在抑制窗口内只放行第一条。

## 三、判定口径

| 项 | 口径 |
|---|---|
| 条件组合 | AND（全部满足才命中） |
| 取数范围 | 单类别（`dataSource`），不跨类 |
| 命中判定 | `windowSeconds` 内命中次数 ≥ `threshold` |
| 告警证据 | 必带 `matchedEventIds` + `evidence` 摘要 |
| ATT&CK 映射 | `technique`（技术号）+ `tactics`（战术），可空但建议填 |
| 重复告警 | 抑制窗口内按 `规则号+设备号` 收敛 |

## 四、边界（明确不做）

| 不做 | 归属 |
|---|---|
| 采集事件 | z-security-telemetry |
| 判定「配得对不对」 | z-security-baseline |
| 隔离/终止/封禁等处置动作 | z-security-response |
| 证据固化、哈希链、时间线 | z-security-forensics |
| IOC 库维护、狩猎查询 | z-security-threatintel |
| 告警落库 / 通知外发 / 规则热更新 | M2，宿主职责 |
| 与其它仓共用事件类 | 跨仓走 NDJSON 数据契约 |


## 五、素材出处

来自 l2 笔记 `z-biz-creator-l2-note-loc`：

- `yuque/开发分类/006_大安全领域/040_系统与终端安全/003_EDR与XDR技术.md` —— 检测能力与告警分级口径
- `.../040_系统与终端安全/004_Linux安全体系深度解析.md` —— 可检测的异常面
- `.../040_系统与终端安全/005_Windows安全体系深度解析.md` —— 可检测的异常面
- `.../110_攻击技术/033_Linux提权全技法.md`、`034_Windows提权全技法.md` —— 反推检测点
- `.../130_威胁情报/001_MITRE_ATTACK框架详解.md` —— ATT&CK 映射口径
- `.../080_安全运营/002_SIEM与日志分析.md` —— 告警噪声与抑制的现实约束

## 六、模块与接入形态

| 模块 | 角色 | 说明 |
|---|---|---|
| `z-security-detect-core` | 引擎内核 | 领域模型 + `DetectionEngine` + `ConditionEvaluator` + `AlertSuppressor` + `RuleLoader`（内置 `detection.yaml` 6 条规则） |
| `z-security-detect-starter` | 自动装配 | `DetectAutoConfiguration` 装配 `DetectionEngine` 与 `AlertSuppressor`（`@ConditionalOnMissingBean`），宿主放 starter jar 即生效 |
| `z-security-detect-web` | 管控面 | 独立启动类 `ZSecurityDetectWebApplication` + `DetectApiController`（`/api/detect/**`）；构造注入 starter 装配的引擎与抑制器，只读调用，不改系统状态 |
| `../_frontend/z-security-detect-suit` | 控制台前端 | React + antd + vite 独立壳：首页 / 检测工作台（规则库 + 事件评估，真实调用 web 端点）/ 服务状态 / 组件文档；dev 端口 3053，代理 `/api`、`/actuator` 到 8103 |

数据流补一拍：

```
规则库(YAML) ─→ DetectionEngine ─→ Detection[] ─→ AlertSuppressor ─→ 告警
                     ▲                   │
    /api/detect/evaluate（事件 JSON 数组）  └─→ /api/detect/rules（只读规则列表）
```
