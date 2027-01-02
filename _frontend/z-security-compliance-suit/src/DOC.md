# z-security-compliance-suit

z-security-compliance（安全合规治理台）的**独立运行壳**（suit）：
登录、首页、合规治理工作台（等保 2.0 / ISO 27001 控制项 → 按等级过滤 → 跨仓 finding 证据映射 → 四态评估 → 差距分析 → 报告）、服务状态与组件文档。

- **npm 包名**：`@yuku123/z-security-compliance-suit`（`private: true`，**不发布 npm**）
- **宿主接入**：无（独立壳）。对外出口是 `src/index.js`（页面清单 + 文档页）
- **后端**：`z-security-compliance-web`（`/api/compliance/**`），dev proxy 把 `/api` 与 `/actuator`
  代理到 `http://localhost:8115`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite（应用层，基座内联进 bundle）

---

## 一、能力概览

路由前缀 `/z-security-compliance`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-compliance/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 合规治理工作台 | `/z-security-compliance/workbench` | `src/pages/ComplianceWorkbench.jsx` | 调 `/api/compliance/sample` 与 `/api/compliance/assess`：框架 / 目标等级切换；顶部统计卡（适用控制项 / 合规 / 部分合规 / 不合规 / 未评估 / passRate 与分母口径）；不合规、部分合规、未评估三张主表；折叠区含差距清单 / 合规控制项 / 全部明细 / Markdown 报告；内置控制项库与跨仓证据样例 |
| 服务状态 | `/z-security-compliance/status` | `src/StatusPage.jsx` + `src/Status.jsx` | 读 actuator 探针显示健康状态 / 构建信息，10 秒轮询 |
| 登录 | `/z-security-compliance/login` | `src/LoginPage.jsx` | mock 登录（在 `App.jsx` 里注册路由，不在路由表里） |
| 组件文档 | `/z-security-compliance/docs` | `src/pages/ComponentDoc.jsx` | 本文件渲染页（左侧 240px TOC + 右侧正文），**菜单最后一项** |

> 路由清单导出的名字是 **`routeTable`**（不是 `routes`），`src/App.jsx` 按这个名字消费。
> 请求封装在 `src/api.js`（`requestJson`：非 2xx 时读取响应体 `error` 字段抛错）。

## 二、导出面

```js
// 仓内出口（src/index.js）
import {menuItems, routeTable, appMeta, HomePage, LoginPage, ComponentDocPage} from './src/index.js'

// 单个页面（直接引源文件）
import ComplianceWorkbench from './src/pages/ComplianceWorkbench.jsx'
import StatusPage from './src/StatusPage.jsx'
```

`src/index.js` 是本壳**唯一的 barrel**：整份转发 `src/pages-manifest.jsx`，文档页统一以 `ComponentDocPage` 暴露。

## 三、API 端点

### 3.1 本壳实际调用的

| 方法 | 路径 | 调用位置 | 说明 |
|---|---|---|---|
| GET | `/api/compliance/sample` | `ComplianceWorkbench` | 内置样例：`frameworks`（两框架计数）/ `controls`（控制项库 29 项）/ `findings`（证据样例 19 条）/ `counts`（含 `sourceRepos`、`repos`） |
| POST | `/api/compliance/assess` | `ComplianceWorkbench`（带 `framework` + `targetLevel`） | 返回 `ok` / `framework` / `targetLevel` / `summary`（totalControls, applicableControls, compliant, partial, nonCompliant, notAssessed, assessed, gapCount, passRate, rateBasis, bySeverity）/ `assessments` / `gaps` / `byCategory` / `markdown`；请求体可空（空 ⇒ 内置证据按默认等保 LEVEL_3） |
| GET | `/actuator/health` | `Status` | 健康探针 |
| GET | `/actuator/info` | `Status` | 构建元信息 |
| GET | `/actuator/mappings` | `Status`（仅跳转链接） | HTTP 路由清单（未暴露，默认 404） |
| GET | `/actuator/env` | `Status`（仅跳转链接） | 环境变量与配置（未暴露，默认 404） |

### 3.2 `z-security-compliance-web` 提供的全部接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/compliance/health` | 健康检查 → `{"status":"UP","module":"z-security-compliance"}` |
| GET | `/api/compliance/sample` | 同 3.1 |
| GET | `/api/compliance/controls?framework=DJCP_2_0&level=3` | 按框架（可选）与等级（可选）查询控制项库 |
| POST | `/api/compliance/assess` | 同 3.1；非法 JSON / 顶层非对象 / 未知框架 / 非法 targetLevel / 控制项或证据缺字段 / 重复 id ⇒ `400` + `{"ok":false,"status":400,"error":"...","module":"z-security-compliance"}` |
| GET | `/actuator/health` · `/actuator/info` | Spring Boot Actuator（仅暴露 health,info） |

## 四、页面说明

### 4.1 首页

登录后着陆页。顶部欢迎语读 `localStorage.userInfo`；下方按 `menuItems`（剔除自身）渲染快捷入口卡片，点击即 `navigate(m.key)`。

### 4.2 合规治理工作台

两块数据源：`GET /api/compliance/sample`（控制项库与跨仓证据样例）与 `POST /api/compliance/assess`（带 `framework` + `targetLevel` 的评估），首次进入并行拉取；切换框架/等级会自动重新评估。
三张主表（不合规 / 部分合规 / 未评估）全部来自后端 `assess` 的 `assessments` 按 `status` 过滤，**不写死数据**。

四态齐全（`sample` 与 `assess` 各自独立四态，互不拖累）：

- **loading**：首次加载时展示 `Skeleton`。
- **error**：`Alert type="error"` 展示错误信息（`requestJson` 读响应体 `error` 字段），带重试按钮。
- **empty**：`applicableControls === 0` 时总览显示 `Empty`；三张主表无数据时各自显示 `Empty`；折叠区与样例卡同样有空态。
- **normal**：顶部统计卡（适用控制项 / 合规 / 部分合规 / 不合规 / 未评估 / passRate 与分母口径）；三张主表；折叠区「差距清单 / 合规控制项 / 全部明细 / Markdown 报告」；样例折叠区「控制项库 / 跨仓证据样例」。

防过期响应：每次请求用 `AbortController` + 递增请求序号（`seqRef`），组件卸载或条件切换即 `abort()`，序号不匹配的迟到响应直接丢弃。

### 4.3 服务状态

读 `/actuator/health` + `/actuator/info`，展示健康状态、构建版本、构建时间，并列出 actuator 常用端点跳转；后端未起时降级为 UNKNOWN，每 10 秒轮询。

### 4.4 登录

**mock 登录**：账号由构建期注入 `VITE_MOCK_USER / VITE_MOCK_PASSWORD`（未注入时提示未配置），成功后写 `localStorage.token`（值形如 `mock-admin`）与 `localStorage.userInfo`，整页跳 `/z-security-compliance/home`。

### 4.5 组件文档

本文件。内容以 `?raw` 在编译期内联，零额外请求；左侧 240px TOC 随滚动联动。

## 五、配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| dev server port | `3065` | `vite.config.js` 的 `server.port` |
| dev proxy `/api` | `http://localhost:8115` | 指向 `z-security-compliance-web`；可用 `SUIT_WEB_TARGET` 覆盖 |
| dev proxy `/actuator` | `http://localhost:8115` | 同上 |
| `LOCAL_SIBLINGS=1` | 关 | 开启后走 `alias` 指向工作区 `z-frontend-common` 源码 |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |
| `appTitle` | `安全合规治理台` | `App.jsx` 里 `AppLayout` 的标题（主题色 `#6d28d9`） |
| `appShort` | `z-security-compliance` | `AppLayout` 短名 |

## 六、已知限制

- **登录是 mock**，没有真实鉴权；`ProtectedShell` 只判断 `localStorage.token` 是否存在。
- **无持久化**：页面状态只在内存；后端也不落库，重启回到内置控制项库与证据样例。
- **工作台不提供控制项 / 证据编辑**：只读展示评估结果；自定义 controls/findings 要走 `POST /api/compliance/assess`（见 3.2）。
- **内置库是样例**：等保 2.0 16 项、ISO 27001 13 项、证据 19 条；真实控制项与跨仓证据由宿主/K8s 注入。
- **未提供证据 ⇒ NOT_ASSESSED**：无条件当作合规的分母以外项不计入 passRate；页面把未评估单列。
- **actuator 仅暴露 health,info**：服务状态页上 `/actuator/mappings` 与 `/actuator/env` 两个跳转链接默认 404（页面只 fetch health 与 info）。
- `Status` 页用相对路径 `fetch('/actuator/health')`，要求前后端同域（或 dev proxy）；分域部署会 404。
- `Status` 页 10 秒轮询 actuator，页面常开时会持续打后端。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 合规治理工作台（框架与等级切换 + 统计卡 + 不合规/部分合规/未评估表 + 差距清单/合规/明细/报告/样例库）/ 服务状态 / mock 登录 / 组件文档 |
