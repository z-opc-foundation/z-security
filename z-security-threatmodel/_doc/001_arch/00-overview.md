# z-security-threatmodel 架构总览

> 威胁建模与风险评估工作台：**DFD → STRIDE 候选 → 攻击树路径 → 覆盖矩阵 → 风险登记册**。安全线的「设计期」。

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
├─ z-security-threatmodel  ← 本仓：威胁建模与风险评估（设计期）
├── z-security-redteam   紫队与检测覆盖度（红队侧）
└─ z-security-supplychain  软件供应链安全与准入（供应链面）
```

本仓是**设计期**能力：终端安全线六块管的是**运行中的设备**，
本仓管的是**还没上线的设计**。两者时间点不同，不重叠。

## 二、数据流

```
DFD（元素 + 流 + 信任边界）
   │
   ├─→ StrideAnalyzer ─→ 候选威胁[]  ← ThreatTemplateCatalog（模板库 YAML）
   │
   ├─→ AttackTreeEvaluator ─→ 攻击路径[]
   │
   └─→ CoverageAnalyzer ← Mitigation[] ─→ SecurityControlMatrix（覆盖 + 缺口）
                    │
                    ▼
              RiskRegister ─→ Markdown（缺口优先） / JSON / 控制矩阵 CSV
```

模块与前端壳（web / suit）：

| 模块 / 壳 | 角色 | 入口与端口 |
|---|---|---|
| `z-security-threatmodel-core` | 领域模型 + 引擎（STRIDE 推导 / 攻击树 / 覆盖度 / 报告） | 被 starter / web 依赖 |
| `z-security-threatmodel-starter` | 自动装配引擎 bean（宿主嵌入用） | `ThreatModelAutoConfiguration` |
| `z-security-threatmodel-web` | 管控面：`/api/threatmodel/**`（示例 DFD / DFD 分析 / 报告产物） | `ZSecurityThreatmodelWebApplication`，端口 `8108`，actuator 仅 `health,info` |
| `../_frontend/z-security-threatmodel-suit` | 控制台（威胁建模台）：首页 / 建模工作台 / 服务状态 / 登录 / 组件文档 | vite dev 端口 `3058`，proxy `/api`、`/actuator` → `http://localhost:8108` |

## 三、判定口径

| 项 | 口径 |
|---|---|
| 威胁性质 | 全部标 `candidate=true`（候选），置信度为启发式初值，**须人工复核** |
| DREAD | 五维 1-10 取均值；8-10 极高 / 5-7 高 / 1-4 中低 |
| 置信度 | 0-100，与 DREAD 不同量纲，夹取函数分开 |
| 攻击树可行性 | 与门取**子节点最小**，或门取**子节点最大** |
| 路径枚举 | 或门分支、与门串联（与门各子分支做组合，组合数上限 500） |
| 覆盖 | 「有措施」= 有归属；「已落实」= 已实施或已接受风险，才算真覆盖 |

## 四、边界（明确不做）

| 不做 | 归属 |
|---|---|
| 真实攻击执行、exploit 生成、渗透测试 | 不做（本仓只推演不攻击） |
| 红队演练编排与检测覆盖度评估 | 后续仓（紫队方向） |
| 终端采集 / 检测 / 响应 / 取证 / 情报 | `z-security-*` 家族其余仓 |
| LLM 应用护栏 | `z-security-llm` |
| 合规条款映射与等保条目 | 已有 z-security-audit / 等保材料；本仓只做技术风险 |

## 五、素材出处

来自 l2 笔记 `z-biz-creator-l2-note-loc` → `006_大安全领域/001_安全基础与入门`：

- `002_威胁建模方法论.md` —— STRIDE / PASTA / 攻击树 / DREAD 四套方法与实战流程
- `003_风险评估与管理.md` —— NIST SP 800-30 / FAIR / ISO 27005 框架与定性定量半定量评估
- `004_安全学习路线图与能力成长阶梯.md` —— 能力分层口径

> l2 给的是**方法论**，不是可直接跑的实现；本仓把其中可执行的部分（DFD → STRIDE → DREAD → 覆盖度）
> 落成代码，把 PASTA 这类需要人工组织流程的部分留在方法论层，不硬做成代码。
