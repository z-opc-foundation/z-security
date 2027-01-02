# z-security-response 架构总览

> 响应处置引擎：**剧本驱动 → 审批 → 执行 → 可回滚**。终端安全线的「动手面」。

## 一、它在哪

```
终端安全线（能力仓族，命名统一 z-security-*）
├─ z-security-baseline    终端基线 / 加固合规（预防面）
├─ z-security-telemetry   终端采集与遥测（事实来源）
├─ z-security-detect      端点检测引擎（规则 + ATT&CK 映射）
├─ z-security-response    ← 本仓：响应处置（隔离 / 终止 / 封禁 / 剧本）
├─ z-security-forensics   终端取证（证据链 / 时间线）
└─ z-security-threatintel 威胁情报与狩猎（IOC 库 / ATT&CK 元模型 / 狩猎）
```

## 二、数据流

```
告警 / 剧本 ─→ ResponseEngine ─→ ApprovalGate ─→ ActionExecutor ─→ ActionResult[]
                    │                    │                │
                    │                    │                └─ 本机：终止进程 / 隔离文件 / 取证
                    │                    └─ 默认 DENY_ALL ⇒ PENDING_APPROVAL
                    └─ 剧本库(YAML)：步骤顺序即语义
                                          │
                                   UndoService ← 回滚令牌（可撤销动作）
```

## 三、状态口径

| 状态 | 含义 |
|---|---|
| `SUCCESS` | 动作真的执行了 |
| `FAILED` | 尝试了但没成功，附失败原因 |
| `PENDING_APPROVAL` | 需要人工审批且未获批——**不代批** |
| `NOT_SUPPORTED` | 本仓不做（特权动作 / 未实现类型）——**不假装成功** |
| `SKIPPED` | 上游步骤失败导致本步跳过 |

## 四、边界（明确不做）

| 不做 | 归属 |
|---|---|
| 采集事件 | z-security-telemetry |
| 判定是否该处置 | z-security-detect 报告警，人或宿主决策 |
| 证据固化与哈希链 | z-security-forensics |
| 跨主机编排、分布式锁、变更窗口 | M2 |
| 断网 / 封禁 / 停服务 / 通知 | 需特权，交宿主通道（本仓判 NOT_SUPPORTED） |
| 自动审批 | **永不**；审批只在宿主侧 |


## 五、素材出处

来自 l2 笔记 `z-biz-creator-l2-note-loc`：

- `yuque/开发分类/006_大安全领域/040_系统与终端安全/003_EDR与XDR技术.md` —— 响应处置能力边界
- `.../080_安全运营/003_应急响应与数字取证.md` —— 处置顺序与人工确认口径
- `.../080_安全运营/002_SIEM与日志分析.md` —— 处置留痕与审计要求
- `.../110_攻击技术/033_Linux提权全技法.md`、`034_Windows提权全技法.md` —— 反推处置动作类型

## 六、模块与接入形态

| 模块 | 角色 | 说明 |
|---|---|---|
| `z-security-response-core` | 引擎内核 | 领域模型 + `ResponseEngine` + `UndoService` + `LocalActionExecutor` + `PlaybookLoader`（内置 `playbooks.yaml` 3 个剧本） |
| `z-security-response-starter` | 自动装配 | `ResponseAutoConfiguration` 装配 `ActionExecutor`（`LocalActionExecutor`）/ `ApprovalGate`（`DENY_ALL`）/ `ResponseEngine` / `UndoService` |
| `z-security-response-web` | 管控面 | 独立启动类 `ZSecurityResponseWebApplication` + `ResponseApiController`（`/api/response/**`）+ `ReadOnlyActionExecutor`；构造注入 starter 的 `ApprovalGate`，执行走核心 `ResponseEngine` 的只读模式（证据采集限临时目录、其余动作 `NOT_SUPPORTED`），不执行破坏性动作 |
| `../_frontend/z-security-response-suit` | 控制台前端 | React + antd + vite 独立壳：首页 / 处置工作台（剧本库 + 执行结果，真实调用 web 端点）/ 服务状态 / 组件文档；dev 端口 3054，代理 `/api`、`/actuator` 到 8104 |

数据流补一拍：

```
剧本库(YAML) ─→ ResponseEngine ─→ ApprovalGate ─→ ActionExecutor ─→ ActionResult[]
                     ▲                  │                │
   POST /api/response/execute           │                └─ web：ReadOnlyActionExecutor（只读）
   （playbookId 或 steps）              └─ 默认 DENY_ALL ⇒ PENDING_APPROVAL
```
