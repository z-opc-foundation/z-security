# z-security-network 架构总览

> 网络安全策略审计台：**规则表 + 区域 + 分段策略 → 首条命中审计 → 遮蔽 / 冗余 / 暴露面推断 / 分段合规 → 报告**。
> 安全线的「网络面」。

## 一、定位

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
├─ z-security-supplychain  软件供应链安全与准入（供应链面）
├─ z-security-vuln         脆弱性管理工作台（处置闭环）
├─ z-security-secret       凭据泄露检测（secret 扫描面）
└─ z-security-network      ← 本仓：网络安全策略审计台（网络面：策略写得对不对）
```

本仓管的是**防火墙策略表本身**：这条规则会不会被前序规则吞掉、哪些端口被推断暴露在互联网、
有没有违反分段策略、是否声明了默认拒绝、某条流量究竟命中哪条规则。
不连设备、不做可达性探测、不读流量日志、不改配置。

## 二、数据流

```
zones.yaml ───────────────┐
firewall-rules.yaml ──────┼─→ NetworkSampleLoader ─→ NetworkSample（Ruleset + SegmentationPolicy）
segmentation.yaml ────────┘        （或 NetworkSpecParser 直接解析请求体 Map）
                                                  │
                                                  ▼
                                         FirewallAuditor
                                         ├─ audit(ruleset, segmentation)
                                         │     ├─ validateZones        UNSUPPORTED_VALUE
                                         │     ├─ checkAnyAllow        ANY_ALLOW_SCOPE
                                         │     ├─ checkExposure        推断暴露面 + ADMIN_PORT_EXPOSED / OVERLY_BROAD_SOURCE
                                         │     ├─ checkLog             NO_LOG_ON_ALLOW
                                         │     ├─ checkShadowing       SHADOWED_RULE / REDUNDANT_RULE
                                         │     ├─ checkSegmentation    SEGMENTATION_VIOLATION
                                         │     ├─ checkDefaultPolicy   MISSING_DEFAULT_DENY
                                         │     └─ checkRequiredFlows   REQUIRED_FLOW_MISSING
                                         └─ match(ruleset, src, dst, protocol, port)  首条命中即停
                                                  │
                                                  ▼
                                         NetworkAuditReport ─→ Markdown / JSON / CSV 报告
```

模块与前端壳（web / suit）：

| 模块 / 壳 | 角色 | 入口与端口 |
|---|---|---|
| `z-security-network-core` | 领域模型 + 审计引擎 + 样例 + 报告器 | 被 starter / web 依赖 |
| `z-security-network-starter` | 自动装配审计引擎 / 样例装载器 / 三套报告器 | `NetworkAutoConfiguration` |
| `z-security-network-web` | 管控面：`/api/network/**`（health / sample / audit / match） | `ZSecurityNetworkWebApplication`，端口 `8112`，actuator 仅 `health,info` |
| `../_frontend/z-security-network-suit` | 控制台（网络安全审计台）：首页 / 工作台 / 服务状态 / 登录 / 组件文档 | vite dev 端口 `3062`，proxy `/api`、`/actuator` → `http://localhost:8112` |

数据流（管控面）：浏览器 → `/api/network/sample`、`/api/network/audit`、`/api/network/match`
→ `NetworkApiController` → `FirewallAuditor` → 视图 / 汇总 / Markdown 报告（**进程内纯内存，无持久化**）。

## 三、领域模型

| 类型 | 说明 |
|---|---|
| `Zone` | 区域（zoneId / name / trust 0..100 / internetFacing） |
| `Ipv4Cidr` | IPv4 CIDR；掩码 `(0xFFFFFFFFL << (32-prefix)) & 0xFFFFFFFFL`；`contains` 要求 `other.prefix >= this.prefix` |
| `MatchValue` | `ANY` 或 CIDR；`covers` 判定完整包含 |
| `PortRange` | 闭区间 0..65535；`any`/`*`/空 → ANY；`intersects` 用于分段与暴露面 |
| `Protocol` | TCP / UDP / ICMP / ANY；`ANY` 覆盖具体协议 |
| `RuleAction` | ALLOW / DENY / DROP / LOG；只有前三个 `terminating()` |
| `FirewallRule` | ruleId / order(≥1) / name / fromZone / toZone / src / dst / protocol / ports / action / enabled / log |
| `Ruleset` | 规则按 order 排序且 order 唯一；区域 map 不可重复；`defaultPolicy` 缺省 UNKNOWN |
| `SegmentationPolicy` | `forbidden(from,to,ports,reason)` + `requiredFlows(from,to,protocol,ports)` |
| `AuditFinding` | kind / severity / ruleId(可空) / evidence / remediation / inferred |
| `ExposureEntry` | ruleId / fromZone / toZone / protocol / portLabel / sensitivity / inferred（恒为 true） |
| `MatchResult` | input / matchedRuleId / action(UNKNOWN 兜底时为 null) / logRuleIds / defaultPolicy / note |
| `NetworkAuditReport` | ruleCount / findings / exposure / defaultPolicy + `countBySeverity` / `ruleIdsOf` / `summaryView` |

## 四、审计发现类型（FindingKind）

| kind | 级别 | 触发 |
|---|---|---|
| `ANY_ALLOW_SCOPE` | CRITICAL | `ALLOW` 且 src=any、dst=any、ports=any（全协议） |
| `ADMIN_PORT_EXPOSED` | CRITICAL | 互联网源放行管理/数据面端口，或放行全端口 |
| `SEGMENTATION_VIOLATION` | HIGH | `ALLOW` 命中 `forbidden` 区域对且端口有交集 |
| `SHADOWED_RULE` | HIGH | 被前序终止规则完整覆盖且动作不同（永不命中） |
| `MISSING_DEFAULT_DENY` | HIGH / CRITICAL | 缺省策略 UNKNOWN（HIGH）或 DECLARED_ALLOW（CRITICAL） |
| `OVERLY_BROAD_SOURCE` | MEDIUM | 互联网源放行非公共服务端口，或公网服务源前缀 ≤ /8 |
| `NO_LOG_ON_ALLOW` | MEDIUM | `ALLOW` 规则 `log=false` |
| `REDUNDANT_RULE` | MEDIUM | 被前序终止规则完整覆盖且动作相同 |
| `UNSUPPORTED_VALUE` | MEDIUM | 规则引用未登记区域 |
| `REQUIRED_FLOW_MISSING` | INFO | `requiredFlows` 无 `ALLOW` 规则覆盖（配置缺口，不是漏洞） |

## 五、口径守则（改代码必须守住）

1. **首条命中即停**：`LOG` 只记录不终止；被覆盖规则按动作同异判冗余 / 遮蔽；部分重叠不判。
2. **包含判定判不出就不出结论**：只在 CIDR、协议、端口、区域对全部完整包含时才下遮蔽/冗余结论。
3. **缺省策略未声明 ⇒ UNKNOWN**：不假设 deny；`/match` 无命中时 `action=null`。
4. **暴露面是规则推断**：全部 `inferred=true`，不是实测可达；界面文案固定为「规则推断」。
5. **缺口 ≠ 漏洞**：必需通路缺失只报 INFO。
6. **非法输入抛异常**：不静默当 ANY；web 层转 400 并带 `error` 原因。

## 六、测试

| 模块 | 用例数 | 重点 |
|---|---|---|
| core | 27 | `/0` 与 `/32` 边界、位掩码、端口/协议、样例 13 发现与 6 暴露面、遮蔽 vs 冗余 vs 部分重叠、缺省三态、分段与必需通路、未登记区域、解析默认值与非法输入、三套报告器（含 CSV 转义） |
| starter | 4 | 自动装配 bean、宿主覆盖、`AutoConfiguration.imports` 完整性、嵌入式审计 |
| web | 6 | health / sample / audit（空体 13 发现、自定义体 0 发现）/ audit 400 / match（R-01 首条命中、R-08 遮蔽不命中、R-12 兜底吞任意协议、端口越界 400） |
