# z-security-compliance 架构总览

> 安全合规与治理工作台：**控制项库（等保 2.0 / ISO 27001）+ 跨仓 finding 证据 → 等级过滤 → 四态评估 → 差距分析 → 合规报告**。
> 安全线的「编排系统」。

## 一、定位

```
安全线（能力仓族，命名统一 z-security-*）
├─ z-security-baseline     终端基线 / 加固合规（预防面）        ── 证据源
├─ z-security-network      网络架构 / 边界 / 审计               ── 证据源
├─ z-security-secret       密钥 / 凭据扫描                      ── 证据源
├─ z-security-vuln         脆弱性管理 / 处置闭环（SLA / 状态机）── 证据源
├─ z-security-cloud        云配置 / 备份 / 资产                 ── 证据源
├─ z-security-supplychain  软件供应链安全与准入（SBOM / 制品）  ── 证据源
├─ ...
└─ z-security-compliance   ← 本仓：安全合规与治理工作台（等保 2.0 / ISO 27001 评估与报告）
```

前面各块管「扫描 / 检测 / 处置」；本仓管**合规编排**：把各仓 finding 证据映射到控制项，给出四态结论、
差距清单与报告。**合规是编排层，不是新扫描器**：不做扫描引擎、不重复实现判定规则。

## 二、数据流

```
控制项库 controls.yaml（DJCP_2_0 16 项 + ISO_27001 13 项）
        │
        ▼
ComplianceSpecParser.controlsFromYaml ──→ List<ControlItem>（controlId / framework / minLevel / mapsTo / severity / guidance）
        │
证据样例 findings.yaml（19 条，来自 6 个安全仓） 或 宿主注入
        │
        ▼
ComplianceSpecParser.findingsFromYaml ──→ List<FindingEvidence>（evidenceId / sourceRepo / kind / severity / passed / observedValue）
        │
        ▼
ComplianceEngine.assess(controls, evidence, framework, targetLevel)
        ├─ 过滤：framework == 目标框架 且 minLevel <= targetLevel（或 minLevel==0）
        ├─ 匹配：control.mapsTo ∩ evidence.kind
        ├─ 四态：无匹配 ⇒ NOT_ASSESSED；全 passed ⇒ COMPLIANT；有 failed 无 passed ⇒ NON_COMPLIANT；passed+failed ⇒ PARTIAL
        ├─ passRate：compliant / (compliant + partial + nonCompliant)（未评估不进分母）
        ├─ 缺口：GapItem（PARTIAL + NON_COMPLIANT + NOT_ASSESSED），严重度 = max(声明, 失败证据最高)
        └─ 汇总：byCategory / bySeverity / assessments / gaps
                │
                ▼
        ComplianceReport ─→ MarkdownReportWriter（缺口分列 + 未评估声明）
                        ─→ JsonReportWriter（summary / byCategory / gaps / assessments + 证据引用）
                        ─→ GapCsvWriter（一行一适用控制项，RFC 4180 转义）
```

模块与前端壳（web / suit）：

| 模块 / 壳 | 角色 | 入口与端口 |
|---|---|---|
| `z-security-compliance-core` | 领域模型 + 引擎（解析 / 评估 / 差距 / 三报告器） | 被 starter / web 依赖 |
| `z-security-compliance-starter` | 自动装配引擎与报告器（宿主嵌入用） | `ComplianceAutoConfiguration` |
| `z-security-compliance-web` | 管控面：`/api/compliance/**`（health / sample / controls / assess） | `ZSecurityComplianceWebApplication`，端口 `8115`，actuator 仅 `health,info` |
| `../_frontend/z-security-compliance-suit` | 控制台（安全合规治理台）：首页 / 合规治理工作台 / 服务状态 / 登录 / 组件文档 | vite dev 端口 `3065`，proxy `/api`、`/actuator` → `http://localhost:8115` |

数据流（管控面）：浏览器 → `/api/compliance/sample`、`/api/compliance/assess`（或 `/api/compliance/controls`）
→ `ComplianceApiController` → `ComplianceEngine` → 视图 / 汇总 / Markdown 报告（**进程内无状态，不落库**）。

## 三、四态判定口径（唯一真源）

| 匹配证据情况 | 状态 | 说明 |
|---|---|---|
| 无任何 `kind ∈ control.mapsTo` 的证据 | `NOT_ASSESSED` | **未提供证据，绝不默认合规**；单列、不进 passRate 分母 |
| 有证据且全部 `passed=true` | `COMPLIANT` | 无失败证据 ⇒ 合规 |
| 有证据、有 `failed`、且无 `passed` | `NON_COMPLIANT` | 只有失败证据 ⇒ 不合规 |
| 有证据、既有 `passed` 又有 `failed` | `PARTIAL` | 部分满足 ⇒ 部分合规 |

补充口径：

| 项 | 口径 |
|---|---|
| 目标等级 | 等保 `targetLevel` 默认 `LEVEL_3`；仅纳入 `minLevel <= targetLevel` 或 `minLevel==0` 的控制项；不适用项不计入任何统计；ISO 27001 不区分等级（`targetLevel=0`） |
| passRate | `compliant / (compliant + partial + nonCompliant)`；**分母只算已评估项**，`notAssessed` 单列不计入；分母为 0 ⇒ `0.0` |
| 缺口严重度 | `max(控制项声明 severity, 所有失败证据 severity)`（只升不降）；未评估 / 合规 ⇒ 控制项声明值 |
| 证据可追溯 | 每条结论带 `evidenceRefs`（`sourceRepo:evidenceId`）与 `failedRefs`；无证据项 `evidenceRefs` 为空并在缺口说明标注期望 kind |
| 缺口清单 | `gaps = PARTIAL + NON_COMPLIANT + NOT_ASSESSED`；报告四个分节（不合规 / 部分合规 / 未评估 / 合规）分列 |
| 非法输入 | 非法 YAML/JSON、重复 controlId / evidenceId、缺必填字段、未知框架、非法 minLevel / targetLevel ⇒ `IllegalArgumentException`（web 400 + `{ok:false, error}`） |

## 四、内置样例期望（固定断言）

**等保 2.0（DJCP_2_0）LEVEL_3**：库内 16 项，适用 15 项（L4 的 `DJCP-8.1.3.6` 不适用），
`COMPLIANT=6`、`PARTIAL=4`、`NON_COMPLIANT=3`、`NOT_ASSESSED=2`、`assessed=13`、`passRate=6/13≈0.4615`、`gaps=9`。
- L2：仅 `DJCP-8.1.1.2`、`DJCP-8.1.8.3`（1 合规 + 1 未评估）
- L4：16 项全纳入，`DJCP-8.1.3.6` 未评估

**ISO 27001（ISO_27001）**：库内 13 项，适用 13 项，
`COMPLIANT=5`、`PARTIAL=1`、`NON_COMPLIANT=3`、`NOT_ASSESSED=4`、`assessed=9`、`passRate=5/9≈0.5556`。

**证据样例（19 条，6 个来源仓）**：z-security-baseline（5）、z-security-network（6）、z-security-secret（1）、
z-security-vuln（2）、z-security-cloud（3）、z-security-supplychain（2）。

## 五、边界（明确不做）与分工

| 不做 | 归属 |
|---|---|
| 扫描器 / 检测引擎（主机、网络、密钥、漏洞、云、供应链） | 各安全仓（baseline / network / secret / vuln / cloud / supplychain 等）；本仓只吃其 finding 证据 |
| 重新判定 finding 是否成立 | 各安全仓；本仓只按 `passed` 映射与汇总 |
| 漏洞目录 / 资产目录 / SLA / 状态机 | `z-security-vuln`（本仓消费其处置结果作为证据） |
| SBOM / 制品准入 | `z-security-supplychain` |
| 持久化 / 工单 / 整改排期 | 宿主 / 工单系统（web 只保留进程内推演，不落库） |
| 制度评审 / 培训台账 / 应急演练记录 | GRC 流程与人工组织（控制项 `guidance` 说明期望证据来源） |
| 密钥 / 证书管理 | `z-mist`（KMS） |

## 六、素材出处

来自 l2 笔记 `z-biz-creator-l2-note-loc`（`yuque/开发分类/`）：

- `006_大安全领域/100_安全合规与治理/002_等保2.0与ISO27001深度解析.md` —— 等保 2.0 等级划分（一至五级）与五个层面（物理 / 网络 / 主机 / 应用 / 数据）、
  合规流程（定级备案 → 差距分析 → 整改实施 → 等级测评 → 持续改进）、ISO 27001 控制域（策略 / 组织 / 资产 / 访问控制 / 运营安全 / 通信安全 / 开发 / 事件 / 合规）
- `006_大安全领域/100_安全合规与治理/001_安全合规与治理基础.md` —— 安全合规与治理基础概念

外部权威源：

- **GB/T 22239-2019**（网络安全等级保护基本要求）—— 8.1.x 控制编号与要求要点
- **ISO/IEC 27001:2013 Annex A** —— A.x 控制编号与要求要点

> l2 给的是**方法论**，不是可直接跑的实现；本仓把其中可执行的部分
> （控制项库 → 等级过滤 → 跨仓证据映射 → 四态判定 → 差距分析 → 报告）落成代码，
> 把需要人工组织流程的部分（制度评审、培训、演练、整改审批）留在流程与 `guidance` 字段层。
