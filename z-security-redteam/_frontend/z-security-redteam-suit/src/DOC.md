# z-security-redteam-suit

z-security-redteam（威胁假设驱动的紫队与检测覆盖度工作台）的**独立运行壳**（suit）：
登录、首页、紫队覆盖度工作台（画像 / 假设 / 检测能力目录 + 覆盖度评估）、服务状态与组件文档。

- **npm 包名**：`@yuku123/z-security-redteam-suit`（`private: true`，**不发布 npm**）
- **宿主接入**：无（独立壳）。对外出口是 `src/index.js`（页面清单 + 文档页）
- **后端**：`z-security-redteam-web`（`/api/redteam/**`），dev proxy 把 `/api` 与 `/actuator`
  代理到 `http://localhost:8109`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite（应用层，基座内联进 bundle）

---

## 一、能力概览

路由前缀 `/z-security-redteam`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-redteam/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 紫队工作台 | `/z-security-redteam/workbench` | `src/pages/RedteamWorkbench.jsx` | 读画像 / 假设 / 技术 / 检测能力目录；按假设或全部跑紫队评估，展示三档覆盖评估、缺口说明、检测工程待办 backlog、演练路径与 Markdown/CSV 报告 |
| 服务状态 | `/z-security-redteam/status` | `src/StatusPage.jsx` + `src/Status.jsx` | 读 actuator 探针显示健康状态 / 构建信息，10 秒轮询 |
| 登录 | `/z-security-redteam/login` | `src/LoginPage.jsx` | mock 登录（在 `App.jsx` 里注册路由，不在路由表里） |
| 组件文档 | `/z-security-redteam/docs` | `src/pages/ComponentDoc.jsx` | 本文件渲染页（左侧 240px TOC + 右侧正文），**菜单最后一项** |

> 路由清单导出的名字是 **`routeTable`**（不是 `routes`），`src/App.jsx` 按这个名字消费。
> 请求封装在 `src/api.js`（`requestJson`：非 2xx 时读取响应体 `error` 字段抛错）。

## 二、导出面

```js
// 仓内出口（src/index.js）
import {menuItems, routeTable, appMeta, HomePage, LoginPage, ComponentDocPage} from './src/index.js'

// 单个页面（直接引源文件）
import RedteamWorkbench from './src/pages/RedteamWorkbench.jsx'
import StatusPage from './src/StatusPage.jsx'
```

`src/index.js` 是本壳**唯一的 barrel**：整份转发 `src/pages-manifest.jsx`，文档页统一以 `ComponentDocPage` 暴露。

## 三、API 端点

### 3.1 本壳实际调用的

| 方法 | 路径 | 调用位置 | 说明 |
|---|---|---|---|
| GET | `/api/redteam/profiles` | `RedteamWorkbench` | 画像 + 假设 + ATT&CK 技术条目 + 检测能力目录 + 计数汇总 |
| POST | `/api/redteam/evaluate` | `RedteamWorkbench` | 请求体 `{"hypothesisId":"HYP-RANSOM-001"}` 评估单个假设；空体/`{}` 评估全部；返回 `{count, reports:[{report, markdown, backlogCsv}]}` |
| GET | `/actuator/health` | `Status` | 健康探针 |
| GET | `/actuator/info` | `Status` | 构建元信息 |
| GET | `/actuator/mappings` | `Status`（仅跳转链接） | HTTP 路由清单（未暴露，默认 404） |
| GET | `/actuator/env` | `Status`（仅跳转链接） | 环境变量与配置（未暴露，默认 404） |

### 3.2 `z-security-redteam-web` 提供的全部接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/redteam/health` | 健康检查 → `{"status":"UP","module":"z-security-redteam"}` |
| GET | `/api/redteam/profiles` | 同 3.1 |
| POST | `/api/redteam/evaluate` | 同 3.1；未知假设号 / 非法 JSON / 非对象体 → `400` + `{"error":"..."}` |
| GET | `/actuator/health` · `/actuator/info` | Spring Boot Actuator（仅暴露 health,info） |

`report` 字段说明：`hypothesis`（假设）、`assessments[]`（逐技术覆盖评估：`technique` / `status` ∈ `COVERED|PARTIAL|UNCOVERED` / `capabilities` / `matchedTactics` / `missingTactics` / `gaps`）、`backlog.items[]`（待办：`id` / `technique` / `tactic` / `coverage` / `suggestedDataSource` / `suggestedRule` / `priority` / `rationale`）、`attackPath.steps[]`（演练验证步骤 + `boundary` 授权边界）、`summary`（`totalTechniques` / `covered` / `partial` / `uncovered` / `coverageRatio`）。

## 四、页面说明

### 4.1 首页

登录后着陆页。顶部欢迎语读 `localStorage.userInfo`；下方按 `menuItems`（剔除自身）渲染快捷入口卡片，点击即 `navigate(m.key)`。

### 4.2 紫队工作台

两块：**目录与能力登记**（加载 `GET /api/redteam/profiles`）与**覆盖度评估**（提交 `POST /api/redteam/evaluate`）。

四态：

- **loading**：目录首次加载显示 `Skeleton`；评估进行中按钮 `loading`，无历史结果时显示 `Skeleton`。
- **error**：两块都用 `Alert type="error"` 展示错误信息（读响应体 `error` / `message`），带**重试**按钮（自增 `retry` state 或重跑评估）。请求全部走 `AbortController` + 请求序号，过期响应直接丢弃。
- **empty**：目录四份数据全为空时显示 `Empty`；评估未运行显示引导 `Empty`；某张表无行（如无缺口待办）显示对应 `Empty`。
- **normal**：四个统计数 + `Tabs`（威胁画像 / 威胁假设 / 检测能力 / 技术条目表格）；评估结果按假设分 Tab，含汇总 `Statistic`、逐技术覆盖 `Table`、检测工程待办 `Table`、演练路径 `Table` + 授权边界提示、Markdown 报告与待办 CSV。

### 4.3 服务状态

读 `/actuator/health` + `/actuator/info`，展示健康状态、构建版本、构建时间，并列出 actuator 常用端点跳转；后端未起时降级为 UNKNOWN，每 10 秒轮询。

### 4.4 登录

**mock 登录**：账号由构建期注入 `VITE_MOCK_USER / VITE_MOCK_PASSWORD`（未注入时提示未配置），成功后写 `localStorage.token`（值形如 `mock-admin`）与 `localStorage.userInfo`，整页跳 `/z-security-redteam/home`。

### 4.5 组件文档

本文件。内容以 `?raw` 在编译期内联，零额外请求；左侧 240px TOC 随滚动联动。

## 五、配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| dev server port | `3059` | `vite.config.js` 的 `server.port` |
| dev proxy `/api` | `http://localhost:8109` | 指向 `z-security-redteam-web`；可用 `SUIT_WEB_TARGET` 覆盖 |
| dev proxy `/actuator` | `http://localhost:8109` | 同上 |
| `LOCAL_SIBLINGS=1` | 关 | 开启后走 `alias` 指向工作区 `z-frontend-common` 源码 |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |
| `appTitle` | `紫队覆盖度台` | `App.jsx` 里 `AppLayout` 的标题（主题色 `#be123c`） |
| `appShort` | `z-security-redteam` | `AppLayout` 短名 |

## 六、已知限制

- **登录是 mock**，没有真实鉴权；`ProtectedShell` 只判断 `localStorage.token` 是否存在。
- **无持久化**：评估结果只存在页面内存中，刷新即丢；后端不落库、不存档历史评估。
- **只推演不攻击**：演练路径是检测验证步骤的描述，不含 exploit、不触碰任何主机。
- **覆盖度是「按登记口径」**：能力目录来自内置 YAML，只在 `POST /api/redteam/evaluate` 时按内置能力目录评估，页面不支持编辑能力登记（需改 YAML 重启）。
- **actuator 仅暴露 health,info**：服务状态页上 `/actuator/mappings` 与 `/actuator/env` 两个跳转链接默认 404（页面只 fetch health 与 info）。
- `Status` 页用相对路径 `fetch('/actuator/health')`，要求前后端同域（或 dev proxy）；分域部署会 404。
- `Status` 页 10 秒轮询 actuator，页面常开时会持续打后端。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 紫队工作台（画像 + 假设 + 能力目录 + 覆盖度评估）/ 服务状态 / mock 登录 / 组件文档 |
