# z-security-secret 架构总览

> 凭据泄露检测台：**注入内容 → 规则库扫描 → 掩码/指纹证据 → 准入闸**。
> 安全线的「凭据卫生面」：只管「给进来的文本里有没有像凭据的东西」，不管别的。

## 一、定位

- **做什么**：对**注入进来的内容**（`.env` / 配置 / 脚本 / 代码 / 日志等，路径 + 正文）做静态凭据扫描——
  规则结构命中（regex）+ 通用高熵可疑（Shannon 熵），产出**只有掩码值与指纹**的发现清单与准入结论（FAIL / REVIEW / PASS）。
- **怎么定位**：CI / 提交前 / 配置发布前的「凭据泄露闸」；纯内存、无状态、不联网、不落盘。
- **不做什么**：见 §五 边界。

## 二、数据流

```
ScanTarget[]（path + content + sourceType）
        │
        ▼
SecretScanEngine.scan(targets, rules, allowlist)
        │
        ├─ 按行扫描：每条 enabled 规则
        │     ├─ 结构规则：regex 命中（有捕获组 1 时组 1 是凭据值）→ CONFIRMED_PATTERN
        │     └─ 熵规则：token 长度 ≥ minLength(32) 且 Shannon 熵 ≥ threshold(4.5)
        │                  → SUSPECTED_ENTROPY（severity 封顶 MEDIUM）
        │
        ├─ 行内跨度去重：重叠区段只留最左最长；同跨度结构命中优先于熵可疑
        ├─ 掩码 / 指纹：mask(value)、SHA-256 前 12 位 hex
        ├─ contextMasked：整行内所有命中区段替换为掩码
        ├─ 白名单判定：路径白名单 > 值占位符/规则 allowlistPatterns > fingerprint 白名单
        │     └─ 命中 ⇒ ignored=true + ignoreReason（仍进已忽略清单）
        ├─ 同文件同 fingerprint 只报一条（重复次数 → duplicates）
        │
        ▼
ScanReport（findings 全量含已忽略 + summary 计数 + gateVerdict）
        │
        ├─→ MarkdownReportWriter（§一 阻断项 / §二 待复核 / §三 已忽略 / §四 规则与口径）
        ├─→ JsonReportWriter
        ├─→ FindingsCsvWriter（path,line,rule,kind,severity,certainty,masked,fingerprint,duplicates,ignored）
        └─→ SecretApiController（/api/secret/**：health / rules / sample / scan / mask）
```

辅助：`SecretMasker`（掩码 / 指纹 / 熵）；`RuleCatalogLoader` 读 `secret/rules/secret-rules.yaml`；
`AllowlistPolicyLoader` 读 `secret/allowlist/allowlist.yaml`；`SampleTargetsLoader` 读 `secret/samples/scan-targets.yaml`。

## 三、判定口径表

| 项 | 口径 |
|---|---|
| 结构命中 | `CONFIRMED_PATTERN`；regex 声明捕获组 1 时组 1 为凭据值（连接串只取密码段），否则整个匹配 |
| 熵可疑 | 仅 `SUSPECTED_ENTROPY`；token 字符集 `[A-Za-z0-9+/_-]`（不含 `=`，避免 `KEY=value` 整段成 token 吞掉结构命中） |
| 确定性 | `CONFIRMED_PATTERN` 与 `SUSPECTED_ENTROPY` **不混报** |
| 熵封顶 | 熵可疑 severity **最高 MEDIUM**（规则声明成 CRITICAL/HIGH 也会被封顶） |
| 行内去重 | 同一行重叠区段只留**最左最长**；同跨度结构命中优先于熵可疑；再按规则声明顺序 |
| 白名单顺序 | **路径白名单 > 值占位符 / 规则 allowlistPatterns > fingerprint 白名单** |
| 白名单效果 | `ignored=true` + `ignoreReason`，仍出现在已忽略清单（不静默丢） |
| 去重键 | 同文件同 fingerprint 只报一条；重复出现次数记入 `duplicates` |
| 证据字段 | 只有 `maskedValue` / `contextMasked` / `fingerprint`；`verified` 恒 false |
| 阻断项 | 未忽略 + `CONFIRMED_PATTERN` + severity `CRITICAL`/`HIGH` |
| 待人工复核 | 未忽略的非阻断项（熵可疑 / MEDIUM 以下） |
| 准入闸 | 任一阻断项 ⇒ `FAIL`；否则有未忽略项 ⇒ `REVIEW`；无 ⇒ `PASS`；**熵可疑永不单独判 FAIL** |
| 验证状态 | 不联网验证，文案固定「结构命中，未联网验证有效性」 |
| 严重级别 | 规则声明（静态扫描类别），不由 CVSS 派生 |

## 四、掩码规则

| 对象 | 规则 |
|---|---|
| `mask(value)` | 前 4 + `*` 重复 `max(4, len-8)` + 后 4；**长度不足 8 全 `*`**（长度与原文一致） |
| 示例（40 位高熵假串） | 保留前 4 与后 4，中间 32 个 `*`（总长与原文一致） |
| 示例（短值 7 位） | `*******` |
| `fingerprint(value)` | `SHA-256(value)` 的前 **12 位 hex**（小写），仅用于同值判重 / 白名单比对 |
| `contextMasked` | 整行里所有命中区段都替换为掩码；其余上下文保留（可能含用户名、主机名等非凭据上下文） |
| `findingId` | `SF-` + `SHA-256(path + "\0" + fingerprint)` 前 12 位（稳定可复现） |
| 接口侧 | `/api/secret/sample` 不下发 content；`/api/secret/mask` 只回掩码与指纹；400 错误体不回显请求体内容 |

> **为什么不用原文做证据**：报告 / 工单 / 日志会被复制、截图、转发；原文一旦进报告等于二次泄露。
> 掩码给人「认出是哪个值」，指纹给机器「判重与白名单」，两者都不泄露可用凭据。

## 五、边界（明确不做）

| 不做 | 归属 |
|---|---|
| vault / KMS（托管密钥、加密存储、下发） | `z-mist` |
| 密钥轮换 / 吊销 / 生命周期管理 | `z-mist` / `z-env` |
| 运行时流量检测（出站流量里发现凭据外发） | `z-security-detect` |
| 依赖 / 制品扫描（SBOM、依赖漏洞、许可证） | `z-security-supplychain` |
| 代码仓库平台集成与历史扫描（GitHub / GitLab 全历史遍历） | 不做——**本仓只吃注入内容**（CI 或宿主自己把目标内容注入进来） |
| 联网验证凭据有效性（问 provider） | 不做——那会把凭据发出去；`verified=false` 恒成立 |
| 凭据原文落盘 / 持久化 / 入库 | 不做——引擎只在内存里比对 |
| 自动修复 / 自动替换凭据 | 不做——本仓只判「有没有、要不要拦」 |

## 六、管控面与前端（web + suit）

| 模块 | 位置 | 说明 |
|---|---|---|
| 管控面 `z-security-secret-web` | `z-security-secret-web/` | 独立 Spring Boot 进程（端口 8113）：`/api/secret/**` 只读 REST（health / rules / sample / scan / mask）+ actuator `health,info`；构造注入 starter 装配的 `SecretScanEngine` / `RuleCatalog` / `AllowlistPolicy` |
| 前端 `z-security-secret-suit` | `../_frontend/z-security-secret-suit/` | React 19 + antd 6 独立壳（dev 3063，proxy → 8113）：首页 / 凭据泄露工作台（规则库与样例概览 + 掩码扫描与准入闸）/ 登录 / 组件文档 |

数据流：浏览器 → `/api/secret/rules`、`/api/secret/sample`、`POST /api/secret/scan` → `SecretApiController` → `SecretScanEngine` → 结论 / 掩码发现 / 已忽略清单（无持久化）。

## 七、素材出处

来自 l2 笔记 `z-biz-creator-l2-note-loc`（真实文件）：

- `006_大安全领域/030_Web与应用安全/001_OWASP_Top_10_深度解析.md` —— 密钥管理不当
- `006_大安全领域/030_Web与应用安全/004_安全编码最佳实践.md` —— 硬编码密码/密钥自查
- `006_大安全领域/010_密码学基础/012_随机数与CSPRNG.md` —— 永不在代码中硬编码密钥
- `006_大安全领域/010_密码学基础/017_API安全与认证.md` —— 密钥泄露

外部权威源：

- OWASP Secrets Management Cheat Sheet
- GitHub Secret Scanning 模式文档
- OWASP ASVS V6（密钥与密码存储）

> l2 给的是**方法论与自查口径**，不是可直接跑的实现；本仓把其中可执行的部分
> （规则结构命中 + 高熵可疑 + 掩码/指纹证据 + 白名单 + 准入闸）落成代码与内置规则库。
