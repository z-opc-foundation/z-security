# z-security-forensics 架构总览

> 终端取证引擎：**证据采集 → 摘要固化 → 清单导出 → 可核验**。终端安全线的「复盘面」。

## 一、它在哪

```
终端安全线（能力仓族，命名统一 z-security-*）
├─ z-security-baseline    终端基线 / 加固合规（预防面）
├─ z-security-telemetry   终端采集与遥测（事实来源）
├─ z-security-detect      端点检测引擎（规则 + ATT&CK 映射）
├─ z-security-response    响应处置（隔离 / 终止 / 封禁 / 剧本）
├─ z-security-forensics   ← 本仓：终端取证（证据链 / 时间线）
└─ z-security-threatintel 威胁情报与狩猎（IOC 库 / ATT&CK 元模型 / 狩猎）
```

## 二、数据流

```
CommandRunner（只读）─→ EvidenceCollector ─→ Evidence[]
                              │                  │
                       TimelineBuilder            ▼
                              │          EvidenceManifest
                              ▼                  │
                        TimelineEntry[]     ForensicsPackageWriter
                                                 │
                                                 ▼
                              case-001/ (manifest.json + checksums.sha256 + evidence/)
                                                 │
                                                 ▼
                                        verify() ← 第三方亦可用 sha256sum -c 核验
```

### 模块与管控面

| 模块 | 角色 |
|---|---|
| `z-security-forensics-core` | 领域模型（Evidence / TimelineEntry / Manifest）+ 引擎（证据采集 / 时间线 / 取证包） |
| `z-security-forensics-starter` | 自动装配（CommandRunner / EvidenceCollector / ForensicsPackageWriter），宿主放 jar 即生效 |
| `z-security-forensics-web` | 管控面：`/api/forensics/**` REST + actuator，端口 8105（独立进程启动类 `ZSecurityForensicsWebApplication`；控制器构造注入 starter 装配的引擎 bean） |
| `../_frontend/z-security-forensics-suit` | 终端取证台控制台：vite dev 3055，`/api`+`/actuator` 代理到 8105；页面 = 首页 / 取证工作台（只读采集 + 取证包自校验 + 时间线）/ 服务状态 / 组件文档 |

## 三、口径

| 项 | 口径 |
|---|---|
| 证据摘要 | 每份证据带 SHA-256；无摘要者标不可核验，校验时跳过而非假装可核 |
| 校验清单 | `sha256sum` 兼容格式，第三方可独立核验，不依赖本仓 |
| 证据副本 | 文件类证据复制进 `evidence/`，文件名由证据号安全化而来 |
| 时间线 | 多源事实按时间升序合并，条目带 `source` 指回证据号 / 事件 id |
| 现场 | 只读采集，不删不改——动现场就是毁证据链 |

## 四、边界（明确不做）

| 不做 | 归属 |
|---|---|
| 常规遥测采集 | z-security-telemetry |
| 判定是否该处置 | z-security-detect |
| 隔离 / 终止 / 修复（变更动作） | z-security-response |
| IOC 匹配、狩猎 | z-security-threatintel |
| 远程取证 / 内存取证 / 磁盘镜像 | M2 |
| 把取证材料上传外部 | 属宿主职责，本仓只落本地目录 |

## 五、素材出处

来自 l2 笔记 `z-biz-creator-l2-note-loc`：

- `yuque/开发分类/006_大安全领域/040_系统与终端安全/003_EDR与XDR技术.md` —— 取证与证据链口径
- `.../080_安全运营/003_应急响应与数字取证.md` —— 应急取证与复盘流程
- `.../080_安全运营/002_SIEM与日志分析.md` —— 日志留存与时间线口径
- `.../130_威胁情报/001_MITRE_ATTACK框架详解.md` —— 复盘时回溯攻击技术的口径
