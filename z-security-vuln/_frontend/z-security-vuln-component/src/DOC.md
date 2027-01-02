# z-security-vuln-suit

z-security-vuln（脆弱性管理工作台）的**独立运行壳**（suit）：
登录、首页、脆弱性工作台（逾期 / 例外到期 / 待复测 / 高优先 / 未定级 + SLA 达成率 + 内置样例目录）、服务状态与组件文档。

- **npm 包名**：`@yuku123/z-security-vuln-suit`（`private: true`，**不发布 npm**）
- **宿主接入**：无（独立壳）。对外出口是 `src/index.js`（页面清单 + 文档页）
- **后端**：`z-security-vuln-web`（`/api/vuln/**`），dev proxy 把 `/api` 与 `/actuator`
  代理到 `http://localhost:8111`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite（应用层，基座内联进 bundle）

---

## 一、能力概览

路由前缀 `/z-security-vuln`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-vuln/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 脆弱性工作台 | `/z-security-vuln/workbench` | `src/pages/VulnWorkbench.jsx` | 调 `/api/vuln/sample` 与 `/api/vuln/evaluate`：顶部统计卡（总数 / 逾期 / 例外到期 / 待复测 / 高优先 / 未定级 / SLA 达成率）；逾期表、例外到期表、高优先表（来自后端）；折叠区含待复测 / 未定级 / 按 owner 汇总 / Markdown 报告与内置样例目录（漏洞目录 / 资产目录 / SLA 策略 / findings 视图） |
| 服务状态 | `/z-security-vuln/status` | `src/StatusPage.jsx` + `src/Status.jsx` | 读 actuator 探针显示健康状态 / 构建信息，10 秒轮询 |
| 登录 | `/z-security-vuln/login` | `src/LoginPage.jsx` | mock 登录（在 `App.jsx` 里注册路由，不在路由表里） |
| 组件文档 | `/z-security-vuln/docs` | `src/pages/ComponentDoc.jsx` | 本文件渲染页（左侧 240px TOC + 右侧正文），**菜单最后一项** |

> 路由清单导出的名字是 **`routeTable`**（不是 `routes`），`src/App.jsx` 按这个名字消费。
> 请求封装在 `src/api.js`（`requestJson`：非 2xx 时读取响应体 `error` 字段抛错）。

## 二、导出面

```js
// 仓内出口（src/index.js）
import {menuItems, routeTable, appMeta, HomePage, LoginPage, ComponentDocPage} from './src/index.js'

// 单个页面（直接引源文件）
import VulnWorkbench from './src/pages/VulnWorkbench.jsx'
import StatusPage from './src/StatusPage.jsx'
```

`src/index.js` 是本壳**唯一的 barrel**：整份转发 `src/pages-manifest.jsx`，文档页统一以 `ComponentDocPage` 暴露。

## 三、API 端点

### 3.1 本壳实际调用的

| 方法 | 路径 | 调用位置 | 说明 |
|---|---|---|---|
| GET | `/api/vuln/sample` | `VulnWorkbench` | 内置样例：`vulns`（漏洞目录 6 条）/ `assets`（资产目录 5 台）/ `slaPolicy`（days + shortenRule）/ `findings`（视图 8 条）/ `summary` / `sla` / `evaluatedAt` |
| POST | `/api/vuln/evaluate` | `VulnWorkbench`（空体） | 返回 `ok` / `summary`（total, overdue, acceptanceExpired, pendingVerify, highPriority, unrated, slaRate）/ `overdue` / `acceptanceExpired` / `pendingVerify` / `highPriority` / `unrated` / `findings` / `byOwner` / `sla`（achieved, denominator, rate, basis）/ `reportMarkdown`；请求体可空（空 ⇒ 用后端当前 findings），或 `{"findings":[...]}` |
| GET | `/actuator/health` | `Status` | 健康探针 |
| GET | `/actuator/info` | `Status` | 构建元信息 |
| GET | `/actuator/mappings` | `Status`（仅跳转链接） | HTTP 路由清单（未暴露，默认 404） |
| GET | `/actuator/env` | `Status`（仅跳转链接） | 环境变量与配置（未暴露，默认 404） |

### 3.2 `z-security-vuln-web` 提供的全部接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/vuln/health` | 健康检查 → `{"status":"UP","module":"z-security-vuln"}` |
| GET | `/api/vuln/sample` | 同 3.1 |
| POST | `/api/vuln/evaluate` | 同 3.1；非法 JSON / 顶层非对象 / 缺 `findings` 数组 / 未知资产或漏洞 id / 缺 `detectedAt` / 例外到期时间不合法 ⇒ `400` + `{"status":400,"error":"...","module":"z-security-vuln"}` |
| POST | `/api/vuln/transition` | 请求体 `{"findingId":"F-002","to":"VERIFIED","at":"ISO 时间或省略=now","note":".."}`；成功返回 `{"ok":true,"finding":视图}`；非法迁移（例如 FIXED 直接 → CLOSED）/ 未知 findingId / 非法目标状态 ⇒ `400` + 错误体（带回引擎拒绝原因） |
| GET | `/actuator/health` · `/actuator/info` | Spring Boot Actuator（仅暴露 health,info） |

`evaluate` 空体走的是后端**当前内存态 findings**（进程启动时载入内置 8 条样例；`/transition` 只改进程内内存态，重启即回到样例）。

## 四、页面说明

### 4.1 首页

登录后着陆页。顶部欢迎语读 `localStorage.userInfo`；下方按 `menuItems`（剔除自身）渲染快捷入口卡片，点击即 `navigate(m.key)`。

### 4.2 脆弱性工作台

两块数据源：`GET /api/vuln/sample`（内置目录与 SLA 策略）与 `POST /api/vuln/evaluate`（空体的处置评估），首次进入并行拉取。
三张主表（逾期 / 例外到期 / 高优先）全部来自后端 `evaluate` 的对应数组，**不写死数据**。

四态齐全（`sample` 与 `evaluate` 各自独立四态，互不拖累）：

- **loading**：首次加载时展示 `Skeleton`（总览卡 / 各表 / 样例卡各自渲染）。
- **error**：`Alert type="error"` 展示错误信息（`requestJson` 读响应体 `error` / `message` 字段），每块都带**重试**按钮（自增 `retry` 重新拉取，或 `runEvaluate` 重跑评估）。
- **empty**：评估结果 `total === 0` 时总览显示 `Empty`；三张主表无数据时各自显示 `Empty`（如「无逾期项」「无到期的例外」「无高优先项」）；样例为空时显示 `Empty`；折叠区内各清单无数据时也显示对应 `Empty`。
- **normal**：顶部统计卡（总数 / 逾期 / 例外到期 / 待复测 / 高优先 / 未定级 / SLA 达成率 + 达成/分母口径）；逾期表、例外到期表、高优先表（含风险分与因子）；折叠区「待复测 / 未定级 / 按 owner 汇总 / Markdown 报告」；内置样例折叠区「漏洞目录 / 资产目录 / SLA 策略 / findings 视图」。

防过期响应：每次请求用 `AbortController` + 递增请求序号（`seqRef`），组件卸载即 `abort()`，序号不匹配的迟到响应直接丢弃。

### 4.3 服务状态

读 `/actuator/health` + `/actuator/info`，展示健康状态、构建版本、构建时间，并列出 actuator 常用端点跳转；后端未起时降级为 UNKNOWN，每 10 秒轮询。

### 4.4 登录

**mock 登录**：账号由构建期注入 `VITE_MOCK_USER / VITE_MOCK_PASSWORD`（未注入时提示未配置），成功后写 `localStorage.token`（值形如 `mock-admin`）与 `localStorage.userInfo`，整页跳 `/z-security-vuln/home`。

### 4.5 组件文档

本文件。内容以 `?raw` 在编译期内联，零额外请求；左侧 240px TOC 随滚动联动。

## 五、配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| dev server port | `3061` | `vite.config.js` 的 `server.port` |
| dev proxy `/api` | `http://localhost:8111` | 指向 `z-security-vuln-web`；可用 `SUIT_WEB_TARGET` 覆盖 |
| dev proxy `/actuator` | `http://localhost:8111` | 同上 |
| `LOCAL_SIBLINGS=1` | 关 | 开启后走 `alias` 指向工作区 `z-frontend-common` 源码 |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |
| `appTitle` | `脆弱性管理台` | `App.jsx` 里 `AppLayout` 的标题（主题色 `#b45309`） |
| `appShort` | `z-security-vuln` | `AppLayout` 短名 |

## 六、已知限制

- **登录是 mock**，没有真实鉴权；`ProtectedShell` 只判断 `localStorage.token` 是否存在。
- **无持久化**：页面状态只在内存；后端也不落库，`/api/vuln/transition` 只改进程内内存态，重启回到内置样例。
- **页面不提供状态迁移操作**：工作台只读展示评估结果；迁移要走 `POST /api/vuln/transition`（见 3.2）。
- **内置目录是样例**：漏洞目录 6 条、资产目录 5 台、findings 8 条；不做漏洞库订阅同步、不做资产发现，页面不支持编辑目录（需宿主注入）。
- **无 CVSS 不猜级别**：漏洞目录里 `cvss: null` 的条目级别恒为 UNKNOWN，不自动给 SLA（`dueAt` 为空），也不进 SLA 达成率分母。
- **actuator 仅暴露 health,info**：服务状态页上 `/actuator/mappings` 与 `/actuator/env` 两个跳转链接默认 404（页面只 fetch health 与 info）。
- `Status` 页用相对路径 `fetch('/actuator/health')`，要求前后端同域（或 dev proxy）；分域部署会 404。
- `Status` 页 10 秒轮询 actuator，页面常开时会持续打后端。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 脆弱性工作台（统计卡 + 逾期/例外到期/高优先表 + 待复测/未定级/按 owner/报告/样例目录）/ 服务状态 / mock 登录 / 组件文档 |
