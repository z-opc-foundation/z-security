# z-security-supplychain-suit

z-security-supplychain（软件供应链安全工作台）的**独立运行壳**（suit）：
登录、首页、供应链准入工作台（样例 SBOM / 漏洞库 / 许可证策略概览 + SBOM 准入评估）、服务状态与组件文档。

- **npm 包名**：`@yuku123/z-security-supplychain-suit`（`private: true`，**不发布 npm**）
- **宿主接入**：无（独立壳）。对外出口是 `src/index.js`（页面清单 + 文档页）
- **后端**：`z-security-supplychain-web`（`/api/supplychain/**`），dev proxy 把 `/api` 与 `/actuator`
  代理到 `http://localhost:8110`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite（应用层，基座内联进 bundle）

---

## 一、能力概览

路由前缀 `/z-security-supplychain`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-supplychain/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 供应链准入工作台 | `/z-security-supplychain/workbench` | `src/pages/SupplychainWorkbench.jsx` | 读内置样例 SBOM / 漏洞库 / 许可证与准入策略；编辑 SBOM JSON 提交评估，展示准入结论（拒绝 / 待复核 / 放行）、阻断与待复核理由、漏洞发现、许可证判定、制品核验、Markdown 报告 |
| 服务状态 | `/z-security-supplychain/status` | `src/StatusPage.jsx` + `src/Status.jsx` | 读 actuator 探针显示健康状态 / 构建信息，10 秒轮询 |
| 登录 | `/z-security-supplychain/login` | `src/LoginPage.jsx` | mock 登录（在 `App.jsx` 里注册路由，不在路由表里） |
| 组件文档 | `/z-security-supplychain/docs` | `src/pages/ComponentDoc.jsx` | 本文件渲染页（左侧 240px TOC + 右侧正文），**菜单最后一项** |

> 路由清单导出的名字是 **`routeTable`**（不是 `routes`），`src/App.jsx` 按这个名字消费。
> 请求封装在 `src/api.js`（`requestJson`：非 2xx 时读取响应体 `error` 字段抛错）。

## 二、导出面

```js
// 仓内出口（src/index.js）
import {menuItems, routeTable, appMeta, HomePage, LoginPage, ComponentDocPage} from './src/index.js'

// 单个页面（直接引源文件）
import SupplychainWorkbench from './src/pages/SupplychainWorkbench.jsx'
import StatusPage from './src/StatusPage.jsx'
```

`src/index.js` 是本壳**唯一的 barrel**：整份转发 `src/pages-manifest.jsx`，文档页统一以 `ComponentDocPage` 暴露。

## 三、API 端点

### 3.1 本壳实际调用的

| 方法 | 路径 | 调用位置 | 说明 |
|---|---|---|---|
| GET | `/api/supplychain/sample` | `SupplychainWorkbench` | 内置样例 SBOM + 漏洞库 + 许可证策略 + 准入策略 + 计数汇总 |
| POST | `/api/supplychain/evaluate` | `SupplychainWorkbench` | 请求体是 CycloneDX SBOM JSON；返回 `decision` / `decisionLabel` / `admitted` / `blockingReasons` / `reviewReasons` / `vulnerabilities` / `licenseFindings` / `verification` / `sbom` / `markdown` |
| GET | `/actuator/health` | `Status` | 健康探针 |
| GET | `/actuator/info` | `Status` | 构建元信息 |
| GET | `/actuator/mappings` | `Status`（仅跳转链接） | HTTP 路由清单（未暴露，默认 404） |
| GET | `/actuator/env` | `Status`（仅跳转链接） | 环境变量与配置（未暴露，默认 404） |

### 3.2 `z-security-supplychain-web` 提供的全部接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/supplychain/health` | 健康检查 → `{"status":"UP","module":"z-security-supplychain"}` |
| GET | `/api/supplychain/sample` | 同 3.1 |
| POST | `/api/supplychain/evaluate` | 同 3.1；非法 JSON / 顶层非对象 / 缺 name、version / 空体 → `400` + `{"error":"..."}` |
| GET | `/actuator/health` · `/actuator/info` | Spring Boot Actuator（仅暴露 health,info） |

`evaluate` 走内置严格准入策略（`maxBlockingCvss=7.0`、要求签名与完整清单、未知许可证阻断、不确定匹配阻断），
请求体只含 SBOM，因此制品核验如实报 `UNSIGNED` / `UNVERIFIABLE`（不假装验过）。

## 四、页面说明

### 4.1 首页

登录后着陆页。顶部欢迎语读 `localStorage.userInfo`；下方按 `menuItems`（剔除自身）渲染快捷入口卡片，点击即 `navigate(m.key)`。

### 4.2 供应链准入工作台

两块：**内置样例与策略概览**（加载 `GET /api/supplychain/sample`）与**准入评估**（提交 `POST /api/supplychain/evaluate`）。

四态：

- **loading**：样例首次加载显示 `Skeleton`；评估进行中按钮 `loading`，无历史结果时显示 `Skeleton`。
- **error**：两块都用 `Alert type="error"` 展示错误信息（读响应体 `error` / `message`），带**重试**按钮（自增 `retry` state 或重跑评估）。请求全部走 `AbortController` + 请求序号，过期响应直接丢弃。
- **empty**：样例数据为空时显示 `Empty`；未评估时显示引导 `Empty`；漏洞库 / 漏洞发现 / 许可证判定无行时各自显示对应 `Empty`。
- **normal**：样例统计、许可证策略（白/黑名单 + unknownVerdict）、准入策略 `Descriptions`、可折叠漏洞库 `Table`；评估结果含结论 `Tag`、阻断 / 待复核 `Alert` 列表、漏洞发现 `Table`、许可证判定 `Table`、制品核验与 SBOM 摘要 `Descriptions`、Markdown 报告。SBOM 文本框预填内置样例，可直接改后提交。

### 4.3 服务状态

读 `/actuator/health` + `/actuator/info`，展示健康状态、构建版本、构建时间，并列出 actuator 常用端点跳转；后端未起时降级为 UNKNOWN，每 10 秒轮询。

### 4.4 登录

**mock 登录**：账号由构建期注入 `VITE_MOCK_USER / VITE_MOCK_PASSWORD`（未注入时提示未配置），成功后写 `localStorage.token`（值形如 `mock-admin`）与 `localStorage.userInfo`，整页跳 `/z-security-supplychain/home`。

### 4.5 组件文档

本文件。内容以 `?raw` 在编译期内联，零额外请求；左侧 240px TOC 随滚动联动。

## 五、配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| dev server port | `3060` | `vite.config.js` 的 `server.port` |
| dev proxy `/api` | `http://localhost:8110` | 指向 `z-security-supplychain-web`；可用 `SUIT_WEB_TARGET` 覆盖 |
| dev proxy `/actuator` | `http://localhost:8110` | 同上 |
| `LOCAL_SIBLINGS=1` | 关 | 开启后走 `alias` 指向工作区 `z-frontend-common` 源码 |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |
| `appTitle` | `供应链准入台` | `App.jsx` 里 `AppLayout` 的标题（主题色 `#047857`） |
| `appShort` | `z-security-supplychain` | `AppLayout` 短名 |

## 六、已知限制

- **登录是 mock**，没有真实鉴权；`ProtectedShell` 只判断 `localStorage.token` 是否存在。
- **无持久化**：评估结果只存在页面内存中，刷新即丢；后端不落库、不存档历史评估。
- **只评估 SBOM 侧**：请求体只含 SBOM，制品摘要 / 签名 / 公钥不由页面提供，制品核验固定走「未签名 + 摘要无法核对」分支，严格策略下必然拒绝（这如实反映「只给清单不能放行」的口径）。
- **内置样例库**：漏洞库为内置 6 条样例、许可证策略为内置 YAML，页面不支持编辑策略（需改 YAML 重启），也不做漏洞库订阅同步。
- **不生成 SBOM、不修依赖**：只读入与判定。
- **actuator 仅暴露 health,info**：服务状态页上 `/actuator/mappings` 与 `/actuator/env` 两个跳转链接默认 404（页面只 fetch health 与 info）。
- `Status` 页用相对路径 `fetch('/actuator/health')`，要求前后端同域（或 dev proxy）；分域部署会 404。
- `Status` 页 10 秒轮询 actuator，页面常开时会持续打后端。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 供应链准入工作台（样例概览 + SBOM 准入评估）/ 服务状态 / mock 登录 / 组件文档 |
