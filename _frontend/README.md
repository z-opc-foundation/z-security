# z-security 前端

> **2027-01-02 前端汇聚**：原 19 个安全能力子模块内的 `_frontend/` 已全部迁入本目录，与主壳 `z-security-component` / `z-security-suit` 扁平并列；子模块目录不再保留独立前端。形态对齐 `z-cognition`（组件层 + 应用壳，统一收口在仓根 `_frontend/`）。

## 目录清单

| 域 | 组件层（library，npm 包 `@yuku123/*`） | 应用层（独立 SPA，private） |
|---|---|---|
| 主壳（编排） | `z-security-component`（`@yuku123/z-security-component`） | `z-security-suit`（`@yuku123/z-security-suit`） |
| 审计留痕 | `z-security-audit-component` | `z-security-audit-suit` |
| 终端基线 | `z-security-baseline-component` | `z-security-baseline-suit` |
| 云安全 | `z-security-cloud-component` | `z-security-cloud-suit` |
| 合规治理 | `z-security-compliance-component` | `z-security-compliance-suit` |
| 端点检测 | `z-security-detect-component` | `z-security-detect-suit` |
| 终端取证 | `z-security-forensics-component` | `z-security-forensics-suit` |
| LLM 安全 | `z-security-llm-component` | `z-security-llm-suit` |
| 脱敏遮蔽 | `z-security-mask-component` | `z-security-mask-suit` |
| 网络安全 | `z-security-network-component` | `z-security-network-suit` |
| 紫队覆盖 | `z-security-redteam-component` | `z-security-redteam-suit` |
| 响应处置 | `z-security-response-component` | `z-security-response-suit` |
| 凭据泄露 | `z-security-secret-component` | `z-security-secret-suit` |
| 敏感识别 | `z-security-sense-component` | `z-security-sense-suit` |
| 软件供应链 | `z-security-supplychain-component` | `z-security-supplychain-suit` |
| 终端遥测 | `z-security-telemetry-component` | `z-security-telemetry-suit` |
| 威胁情报 | `z-security-threatintel-component` | `z-security-threatintel-suit` |
| 威胁建模 | `z-security-threatmodel-component` | `z-security-threatmodel-suit` |
| 脆弱性管理 | `z-security-vuln-component` | `z-security-vuln-suit` |
| 水印溯源 | `z-security-watermark-component` | `z-security-watermark-suit` |

每个组件层 package.json 含 `build`（vite library mode，导出 `.` 与 `./pages`）；每个应用壳含 `dev` / `build`，路由与菜单清单在组件层 `src/pages-manifest.jsx`，应用壳只组装 `AppLayout + BrowserRouter + manifest`。

## 约定

- **先组件、后应用壳**：`suit` 消费对应 `component` 的 `pages` 导出；本地联调可对 suit 设置 `LOCAL_SIBLINGS=1`，直接 alias 到相邻 `../z-security-*-component/src` 与工作区 `z-frontend-common/src`。
- **统一构建插件**：全部 vite 配置从仓根 `../build-tools/safe-vite-plugin.mjs` 取 `safeEmptyOutDir()`（只移不删，避免沙箱批量删目录）。
- **不发布 shell**：所有 `*-suit` 均为 `private: true`，只作为独立运行壳或内嵌面；组件包按需发 npm。
- **安全红线**：界面全链路不出现明文口令输入框，凭据只走 `credentialRef` 选择器；脱敏/扫描结果不得回显敏感原文。
- **规范守卫**：各 suit 的 `frontend-conventions.test.mjs`（`npm test`）校验路由唯一、菜单 icon/前缀、组件文档末项与共享基座依赖。

## 构建示例

```bash
# 主壳（安全线编排）
cd _frontend/z-security-component && npm install --no-audit --no-fund && npm run build
cd ../z-security-suit && npm install --no-audit --no-fund && npm run build

# 任一带域（以 audit 为例）
cd _frontend/z-security-audit-component && npm install --no-audit --no-fund && npm run build
cd ../z-security-audit-suit && LOCAL_SIBLINGS=1 npm install --no-audit --no-fund && LOCAL_SIBLINGS=1 npm run build

# 规范测试
cd _frontend/z-security-audit-suit && npm test
```
