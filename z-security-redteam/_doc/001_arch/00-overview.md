# z-security-redteam 架构总览

> 紫队工作台：**威胁画像 → 威胁假设 → 攻击路径编排 → 检测覆盖度 → 检测工程待办**。
> 安全线的「红队侧」。

## 一、它在哪

```
安全线（能力仓族，命名统一 z-security-*）
├─ z-security-baseline    终端基线 / 加固合规（预防面）
├─ z-security-telemetry   终端采集与遥测（事实来源）
├─ z-security-detect      端点检测引擎（规则 + ATT&CK 映射）
├─ z-security-response    响应处置（隔离 / 终止 / 封禁 / 剧本）
├─ z-security-forensics   终端取证（证据链 / 时间线）
├─ z-security-threatintel 威胁情报与狩猎（IOC 库 / ATT&CK 元模型 / 狩猎）
├─ z-security-llm         LLM 应用安全守卫与评测（AI 攻击面）
├─ z-security-threatmodel 威胁建模与风险评估（设计期）
├── z-security-redteam   ← 本仓：紫队与检测覆盖度（红队侧）
└─ z-security-supplychain  软件供应链安全与准入（供应链面）
```

本仓管的是**「我方能不能发现」**这一段：
threatmodel 说「这里有攻击面」，detect 说「这里有规则」，
本仓说「**这两件事对起来，攻击链上哪几步是瞎的**」。

## 二、数据流

```
ThreatProfileCatalog（YAML：技术条目 + 画像 + 假设）
   │
   ├─→ CoverageAnalyzer ──× CapabilityCatalog（我方检测能力登记）
   │        │
   │        └─→ CoverageAssessment[]  ← 未覆盖 / 部分覆盖 / 已覆盖
   │
   ├─→ AttackPathPlanner ──→ AttackPath（按攻击链顺序的验证步骤 + 授权边界）
   │
   └─→ BacklogBuilder ──→ DetectionBacklog（缺口 ⇒ 该建什么检测）
                              │
                              ▼
                     PurpleTeamReport ─→ Markdown（缺口优先）/ JSON / 待办 CSV
```

## 三、判定口径

| 项 | 口径 |
|---|---|
| 覆盖状态 | 三档：未覆盖 / 部分覆盖 / 已覆盖；**部分覆盖不算已覆盖** |
| 只留痕 | `LOG_ONLY` 能力**不算覆盖**——人没看就等于没有 |
| 战术缺口 | 能力登记了战术而技术涉及的战术没被覆盖 ⇒ 部分覆盖 |
| 能力没写战术 | 视为覆盖该技术全部战术（登记宽松时不反过来判缺口） |
| 路径排序 | 按技术所属战术的攻击链位置；多战术取**最早**那个 |
| 覆盖率 | 已覆盖 / 技术总数（部分覆盖不计入分子） |
| 待办优先级 | 假设关注度打底 + 缺口档位加权 + 关键技术再加，封顶 10 |
| 建议规则 | **草稿**：阈值与排除条件须用真实数据标定后才可上线 |

## 四、边界（明确不做）

| 不做 | 归属 |
|---|---|
| 真实攻击执行、exploit 生成、凭据提取 | 不做（本仓只推演不攻击） |
| BAS 持续自动化重放（L5 紫队） | 后续能力 |
| 端点检测规则本身的编写与执行 | `z-security-detect` |
| IOC 采集、威胁情报收集 | `z-security-threatintel` |
| 响应处置剧本执行 | `z-security-response` |
| 渗透测试执行 | 线下流程，本仓只给检测验证步骤 |

## 五、管控面与前端（web + suit）

| 模块 | 位置 | 说明 |
|---|---|---|
| 管控面 `z-security-redteam-web` | `z-security-redteam-web/` | 独立 Spring Boot 进程（端口 8109）：`/api/redteam/**` 只读 REST（health / profiles / evaluate）+ actuator `health,info`；构造注入 starter 装配的 `ThreatProfileCatalog` / `CapabilityCatalog` / `PurpleTeamEngine` |
| 前端 `z-security-redteam-suit` | `../_frontend/z-security-redteam-suit/` | React 19 + antd 6 独立壳（dev 3059，proxy → 8109）：首页 / 紫队工作台（画像·假设·能力目录 + 覆盖度评估）/ 服务状态 / 组件文档 |

数据流：浏览器 → `/api/redteam/profiles`、`/api/redteam/evaluate` → `RedteamApiController` → 内置 YAML 目录 + `PurpleTeamEngine` → 报告 JSON / Markdown / 待办 CSV（无持久化）。

## 六、素材出处

来自 l2 笔记 `z-biz-creator-l2-note-loc` → `006_大安全领域`：

- `120_渗透测试与红蓝对抗/008_紫队与威胁假设驱动红蓝.md` —— 威胁假设驱动、ATT&CK 评估、
  紫队成熟度模型（L1-L5）、**检测工程 backlog** 作为产出落点
- `130_威胁情报/001_MITRE_ATTACK框架详解.md` —— ATT&CK 技术号与战术口径
- `001_安全基础与入门/002_威胁建模方法论.md` —— 威胁建模方法论（threatmodel 仓的素材）

> l2 给的是**方法论**，不是可直接跑的实现；本仓把其中可执行的部分
> （画像 × 能力 ⇒ 覆盖度 ⇒ 待办）落成代码，
> 而 BAS 自动化、工具链集成这类需要基础设施的部分留在方法论层，不硬做成代码。
