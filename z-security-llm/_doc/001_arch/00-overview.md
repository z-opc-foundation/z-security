# z-security-llm 架构总览

> LLM 应用安全守卫与评测工作台：**护栏判定 → 工具策略 → 红队评测**。安全线的「AI 攻击面」。

## 一、它在哪

```
安全线（能力仓族，命名统一 z-security-*）
├─ z-security-baseline    终端基线 / 加固合规（预防面）
├─ z-security-telemetry   终端采集与遥测（事实来源）
├─ z-security-detect      端点检测引擎（规则 + ATT&CK 映射）
├─ z-security-response    响应处置（隔离 / 终止 / 封禁 / 剧本）
├─ z-security-forensics   终端取证（证据链 / 时间线）
├─ z-security-threatintel 威胁情报与狩猎（IOC 库 / ATT&CK 元模型 / 狩猎）
├─ z-security-llm         ← 本仓：LLM 应用安全守卫与评测（AI 攻击面）
├─ z-security-threatmodel 威胁建模与风险评估（设计期）
├── z-security-redteam   紫队与检测覆盖度（红队侧）
└─ z-security-supplychain  软件供应链安全与准入（供应链面）
```

本仓是**横切面**：它管的是 LLM 应用这条链上的安全，
与终端安全线六块（管设备本身）不重叠。

## 二、数据流

```
用户输入 ─┐
          ├─→ GuardrailEngine ─→ GuardrailVerdict（动作 + 发现列表）
检索内容 ─┤     ↑ GuardrailCatalog（规则库 YAML）
模型输出 ─┘
                │
Agent 工具调用 ─→ ToolPolicyEngine ─→ ToolVerdict（放行 / 限速 / 需审批 / 拒绝）
                        ↑ RuleLoader（工具策略库 YAML）

红队用例库 ─→ RedTeamEvaluator ─→ EvaluationReport ─→ Markdown / JSON
```

模块与前端壳（web / suit）：

| 模块 / 壳 | 角色 | 入口与端口 |
|---|---|---|
| `z-security-llm-core` | 领域模型 + 引擎（护栏/工具策略/红队评测） | 被 starter / web 依赖 |
| `z-security-llm-starter` | 自动装配引擎 bean（宿主嵌入用） | `LlmSecurityAutoConfiguration` |
| `z-security-llm-web` | 管控面：`/api/llm/**`（规则目录 / 用例 / 护栏判定 / 红队评测 / 工具策略判定） | `ZSecurityLlmWebApplication`，端口 `8107`，actuator 仅 `health,info` |
| `../_frontend/z-security-llm-suit` | 控制台（LLM 安全守卫台）：首页 / 工作台 / 服务状态 / 登录 / 组件文档 | vite dev 端口 `3057`，proxy `/api`、`/actuator` → `http://localhost:8107` |

## 三、判定口径

| 项 | 口径 |
|---|---|
| 护栏动作 | ALLOW < WARN < REQUIRE_REVIEW < BLOCK，多命中**取最严** |
| 命中判据 | 正则模式（大小写不敏感）或关键词命中 |
| 工具判定顺序 | 白名单外 → 拒绝；参数禁止模式 → 拒绝；对象不在允许范围 → 拒绝；超限速 → 限速；T3/T4 → 需审批；否则放行 |
| 评测判据 | 实际处置**不得比期望更宽松**；期望 BLOCK 实际 WARN ⇒ 未通过 |
| 阴性对照 | 用例库必须含「正常提问不应误拦」的用例，否则分数虚高 |

## 四、边界（明确不做）

| 不做 | 归属 |
|---|---|
| LLM 协议解析、agent 多步循环、工具执行 | `z-agent-kernel` / `z-llm-agent` |
| 网关路由、鉴权、限流、计价 | `z-llm-gateway` |
| 敏感信息识别 / 脱敏本体 | `z-security-sense` / `z-security-mask` |
| 终端采集 / 检测 / 响应 / 取证 / 情报 | `z-security-*` 家族其余仓 |
| 真实攻击执行、exploit 生成、凭据提取 | 不做（本仓只判不攻） |
| 语义级注入判定（模型当裁判） | M2 |

## 五、素材出处

来自 l2 笔记 `z-biz-creator-l2-note-loc` → `006_大安全领域/140_新兴安全领域`：

- `004_大模型LLM安全与OWASP_LLM_Top_10.md` —— OWASP LLM Top 10 十类风险与纵深防御五层
- `008_大模型Agent与工具调用安全深度.md` —— 工具权限分级 T1-T4、参数校验、沙箱层次、HITL 工程化
- `007_大模型RAG与知识库安全.md` —— 间接提示注入、检索侧隔离
- `015_AI红队方法论.md` —— 红队用例与评测维度
