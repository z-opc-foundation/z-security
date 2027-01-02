# z-security-baseline 架构总览

> 终端基线合规引擎：**只读取事实 → 判定 → 出整改建议**。终端安全线的「预防面」。

## 一、它在哪

```
终端安全线（能力仓族，命名统一 z-security-*）
├─ z-security-baseline    ← 本仓：基线 / 加固合规（预防面）
├─ z-security-telemetry   终端采集与遥测（事实来源）
├─ z-security-detect      端点检测引擎（规则 + ATT&CK 映射）
├─ z-security-response    响应处置（隔离 / 终止 / 封禁 / 剧本）
├─ z-security-forensics   终端取证（证据链 / 时间线）
└─ z-security-threatintel 威胁情报与狩猎（IOC 库 / ATT&CK 元模型 / 狩猎）
```

- **不设缝合层**（2026-12-15 决策）：先做能力仓，聚合形态（产品化/管控面）待能力长出来再定。
- 六块能力仓 2026-12-15 同日交付 M1（远端仓待人工创建）。
- 与数据安全线（`z-security-sense` / `z-security-mask` / `z-security-watermark` / `z-security-audit`）**不重叠**：那条管「内容出域」，
  这条管「设备本身」。

## 二、数据流

```
规则库(YAML)  ─┐
                ├─→ BaselineEngine ─→ BaselineReport ─→ Markdown / JSON
系统事实(探针) ─┘
   ▲
   └─ SystemProbe（只读）：命令 / 文件 / 权限位 / 进程 / 监听端口
```

- **规则库**：每条规则 = 查什么（target）+ 怎么查（kind）+ 期望什么（expect）+ 不合格怎么改（remediation）
  + 依据（references）。装载期强制校验质量，坏规则不许进内存。
- **探针**：取事实的那一层，SPI 化——真机跑本机实现，测试跑替身，规则判定与「怎么取」解耦。
- **引擎**：判定口径写死在代码里，规则文件改不了判定标准。

### 模块

| 模块 | 说明 |
|---|---|
| `z-security-baseline-core` | 领域模型 + 规则库装载 + 探针 SPI + 引擎 + 评分 + 报告 |
| `z-security-baseline-starter` | Spring Boot 自动装配（`BaselineEngine` / `LocalSystemProbe`）+ 可跑 CLI |
| `z-security-baseline-web` | 管控面：`/api/baseline/**`（health / rules / evaluate），默认端口 8101，actuator 仅暴露 health,info |
| `../_frontend/z-security-baseline-suit` | suit 前端壳（dev 端口 3051，proxy `/api`、`/actuator` → 8101）：首页 / 基线工作台（规则库 + 本机只读评估）/ 服务状态 / 组件文档 |

## 三、判定口径

| 情形 | 结论 | 扣分 |
|---|---|---|
| 事实取到且符合期望 | PASS | — |
| 事实取到但不符合期望 | FAIL | 按级别扣（HIGH 10 / MEDIUM 4 / LOW 1） |
| 文件不存在、配置键未设置、命令缺失、**权限不足被拒** | UNKNOWN | 不扣分 |
| INVENTORY 类规则（只列现状） | PASS（清单） | 不扣分 |

评分 = `100 − Σ(不通过项权重)`，下限 0；等级 A≥95 / B≥85 / C≥70 / D。

> 为什么 UNKNOWN 不扣分：判不了 ≠ 不合规。把它算成不通过会凭空造整改工单，
> 报告一旦失真，整条基线能力就没人信。

## 四、边界（明确不做）

| 不做 | 归属 |
|---|---|
| 采集进程/文件/网络事件 | z-security-telemetry |
| 行为检测、规则匹配、告警分级 | z-security-detect |
| 隔离/终止/封禁/修复等处置动作 | z-security-response |
| 证据采集、哈希链、攻击时间线 | z-security-forensics |
| IOC 库维护、指标比对、狩猎查询 | z-security-threatintel |
| 应用层权限模型（RBAC/ABAC） | 已有 z-ctc 4A 与 z-opc 权限域 |
| DLP 内容面 | 已有 z-security-mask / z-security（出域内容治理） |
| 密码学原语 / 密钥库 | 复用 z-util / z-env 的 SecretResolver |
| 任何写操作 | 全仓只读；写动作不在本仓 |

## 五、素材出处

规则条目来自 l2 笔记 `z-biz-creator-l2-note-loc`：

- `yuque/开发分类/006_大安全领域/040_系统与终端安全/001_操作系统安全加固.md` —— 加固项与整改建议
- `.../040_系统与终端安全/004_Linux安全体系深度解析.md` —— DAC/Capabilities/MAC/内核参数加固
- `.../040_系统与终端安全/005_Windows安全体系深度解析.md` —— Windows 加固清单
- `.../040_系统与终端安全/003_EDR与XDR技术.md` —— 终端检测与响应的能力边界（划界用）
- `.../080_安全运营/002_SIEM与日志分析.md` —— 日志标准化与关联口径
- `.../130_威胁情报/001_MITRE_ATTACK框架详解.md` —— 后续检测仓的映射元模型
- `.../110_攻击技术/033_Linux提权全技法.md`、`034_Windows提权全技法.md` —— 反推检测点与加固项
- `.../100_安全合规与治理/002_等保2.0与ISO27001深度解析.md` —— 等保差距分析口径

> 引用只写「标准名 + 控制域」，不写精确条款号：条款号随标准版本漂移，写死即假引用。
