# z-security-supplychain 架构总览

> 软件供应链安全工作台：**SBOM → 依赖漏洞匹配 → 许可证判定 → 制品签名验签 → 准入闸**。
> 安全线的「供应链面」。

## 一、它在哪

```
安全线（能力仓族，命名统一 z-security-*）
├─ z-security-baseline     终端基线 / 加固合规（预防面）
├─ z-security-telemetry    终端采集与遥测（事实来源）
├─ z-security-detect       端点检测引擎（规则 + ATT&CK 映射）
├─ z-security-response     响应处置（隔离 / 终止 / 封禁 / 剧本）
├─ z-security-forensics    终端取证（证据链 / 时间线）
├─ z-security-threatintel  威胁情报与狩猎（IOC 库 / ATT&CK 元模型 / 狩猎）
├─ z-security-llm          LLM 应用安全守卫与评测（AI 攻击面）
├─ z-security-threatmodel  威胁建模与风险评估（设计期）
├─ z-security-redteam      紫队与检测覆盖度（红队侧）
└─ z-security-supplychain  ← 本仓：软件供应链安全与准入
```

前面九块管的是「系统跑起来以后」和「设计期」；
本仓管的是「**这个构建产物能不能进生产**」——时间点在**上线前的那道闸**。

## 二、数据流

```
CycloneDX SBOM JSON ──→ SbomParser ──→ Sbom（组件 + 依赖图 + 完整性）
                                          │
                                          ├─→ VulnerabilityMatcher ──× VulnerabilityDb（YAML）
                                          │        └─→ VulnerabilityFinding[]（精确 / 不确定 / 不受影响）
                                          │
                                          ├─→ LicenseClassifier ──× LicensePolicy（YAML）
                                          │        └─→ LicenseFinding[]（许可 / 禁止 / 待复核 / 未知）
                                          │
Artifact + 内容 + 期望摘要 + 公钥 ──→ ArtifactVerifier
                                          └─→ ArtifactVerification（摘要 / 签名 分开报）
                                          │
                                          ▼
                                   SupplyChainEngine（准入闸）
                                          │
                                          ├─→ 阻断项 / 待复核项 → 结论（拒绝 / 待复核 / 放行）
                                          └─→ SupplyChainReport ─→ Markdown / JSON / 漏洞 CSV
```

辅助：`DependencyAnalyzer` 用依赖图做**影响面分析**（正向传递依赖 / 反向 blast radius / 影响面排名）。

## 三、判定口径

| 项 | 口径 |
|---|---|
| 清单完整性 | `COMPLETE` / `PARTIAL` / `UNKNOWN`；**SBOM 没声明 ⇒ UNKNOWN，不默认完整** |
| 版本匹配 | 三档：精确命中 / 不确定 / 不受影响；没有数字的版本（`latest` / `SNAPSHOT`）⇒ 不确定 |
| 区间边界 | `introduced` 含、`fixed` 不含、`lastAffected` 含 |
| 漏洞级别 | 只写 CVSS 分数，级别由 CVSS v3 分档派生（9+ 严重 / 7+ 高 / 4+ 中 / 0.1+ 低） |
| 许可证 | 先黑后白；双许可里一个禁用就不放行；没声明与认不出分开 |
| 摘要核对 | 重新算实际内容摘要，与期望值、制品声明值任一对不上 ⇒ 不一致 |
| 签名验签 | `VERIFIED` / `INVALID` / `UNSIGNED` / `UNVERIFIABLE`；**验不出来 ≠ 没签** |
| 准入结论 | 任一阻断 ⇒ 拒绝；无阻断但有不确定 ⇒ 待复核；否则 ⇒ 放行 |
| 待处置漏洞 | 「精确命中」与「不确定」都算待处置；「不受影响」不算 |

## 四、边界（明确不做）

| 不做 | 归属 |
|---|---|
| 生成 SBOM | 构建工具（syft / cyclonedx-cli） |
| 扫描容器镜像、主机运行时漏洞 | 后续能力（云原生线） |
| 漏洞库订阅与定时同步（OSV / NVD） | 宿主职责；本仓只吃注入的库 |
| 修复依赖、自动升级 | 不做（本仓只判放行与否） |
| 制品仓库 / 分发 | `z-oss` |
| 密钥管理 / 证书签发 | `z-mist`（KMS） |

## 五、管控面与前端（web + suit）

| 模块 | 位置 | 说明 |
|---|---|---|
| 管控面 `z-security-supplychain-web` | `z-security-supplychain-web/` | 独立 Spring Boot 进程（端口 8110）：`/api/supplychain/**` 只读 REST（health / sample / evaluate）+ actuator `health,info`；构造注入 starter 装配的 `SupplyChainEngine` / `VulnerabilityDb` / `LicensePolicy` / `AdmissionPolicy` |
| 前端 `z-security-supplychain-suit` | `../_frontend/z-security-supplychain-suit/` | React 19 + antd 6 独立壳（dev 3060，proxy → 8110）：首页 / 供应链准入工作台（样例概览 + SBOM 准入评估）/ 服务状态 / 组件文档 |

数据流：浏览器 → `/api/supplychain/sample`、`/api/supplychain/evaluate` → `SupplychainApiController` → `SbomParser` + `SupplyChainEngine` → 结论 / 发现 / Markdown 报告（无持久化）。

## 六、素材出处

来自 l2 笔记 `z-biz-creator-l2-note-loc` → `006_大安全领域/090_DevSecOps`：

- `001_DevSecOps基础.md` —— DevSecOps 全流程与各阶段分工
- `003_SCA与依赖安全.md` —— SCA 流程（依赖识别 → 漏洞匹配 → 许可证管理 → 报告 → 修复建议）、
  SBOM 生成、依赖类型与风险、CI 集成

> l2 给的是**方法论**，不是可直接跑的实现；本仓把其中可执行的部分
> （SBOM → 匹配 → 许可证 → 验签 → 准入）落成代码。
> 外部权威源：CycloneDX 1.5 规范、CVSS v3 分档、SPDX 许可证标识。
