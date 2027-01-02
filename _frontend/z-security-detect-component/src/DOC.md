# z-security-detect-suit

z-security-detect（端点检测引擎）的**独立运行壳**（suit）：提供登录、首页快捷入口、端点检测工作台
（规则库 + 事件流评估）与服务状态（actuator 探针）。

- **npm 包名**：`@yuku123/z-security-detect-suit`（`private: true`，**不发布 npm**）
- **后端**：`z-security-detect-web`（`/api/detect/**`），dev proxy 代理 `/api` 与 `/actuator` 到 `http://localhost:8103`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite（应用层，基座内联进 bundle）

> ⚠ 本仓**没有**独立 component 包：页面代码住在本壳 `src/` 下，本文档描述的是**本壳自身的能力**。

---

## 一、能力概览

路由前缀 `/z-security-detect`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-detect/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 检测工作台 | `/z-security-detect/workbench` | `src/pages/WorkbenchPage.jsx` | 读检测规则库（`/api/detect/rules`）；编辑事件 JSON 数组提交评估（`/api/detect/evaluate`），展示原始告警 / 抑制后放行 / 证据链 |
| 服务状态 | `/z-security-detect/status` | `src/StatusPage.jsx` + `src/Status.jsx` | 读 actuator 探针显示健康状态 / 构建信息，10 秒轮询 |
| 登录 | `/z-security-detect/login` | `src/LoginPage.jsx` | mock 登录（**直接在 `App.jsx` 里注册路由，不在路由表里**） |
| 组件文档 | `/z-security-detect/docs` | `src/pages/ComponentDoc.jsx` | 本文件渲染页（左侧 240px TOC + 右侧正文），菜单最后一项 |

> ⚠ 路由清单导出的名字是 **`routeTable`**（不是 `routes`）——`src/App.jsx` 按这个名字消费，改名字会直接让壳起不来。

## 二、导出面

```js
// 仓内出口（src/index.js）
import { menuItems, routeTable, appMeta, HomePage, LoginPage, ComponentDocPage } from './src/index.js'

// 单个页面（直接引源文件）
import WorkbenchPage from './src/pages/WorkbenchPage.jsx'
import StatusPage from './src/StatusPage.jsx'
```

`src/index.js` 是本壳**唯一的 barrel**：把 `src/pages-manifest.jsx` 的清单整份转发，并让文档页以统一名字 `ComponentDocPage` 暴露。

## 三、API 端点

### 3.1 本壳页面实际调用的（全部为 `z-security-detect-web` 提供的端点）

| 方法 | 路径 | 调用方 | 说明 |
|---|---|---|---|
| GET | `/api/detect/rules` | `WorkbenchPage` | 已装载检测规则列表（规则号 / 标题 / 级别 / 数据源 / 条件 / 窗口 / 阈值 / ATT&CK / 建议） |
| POST | `/api/detect/evaluate` | `WorkbenchPage` | 请求体为事件 JSON 数组 → `DetectionEngine.detect` 得 `detections`，再经 `AlertSuppressor` 得 `alerts`；返回 `evaluatedEvents/detectionCount/alertCount/suppressedCount/detections/alerts`；非法输入 400 + `{ok:false,error}` |
| GET | `/actuator/health` | `Status` | 健康探针 |
| GET | `/actuator/info` | `Status` | 构建元信息 |

`/actuator/mappings` 与 `/actuator/env` 在 Status 页仅提供跳转链接，**不在** actuator 暴露面（仅暴露 `health,info`）。

### 3.2 本仓 web 提供、本壳未调用的端点

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/detect/health` | 管控面健康检查：`{status:"UP",module:"z-security-detect"}` |

## 四、页面说明（四态）

### 4.1 检测工作台

- **规则库卡片**：`GET /api/detect/rules`
  - loading：首次加载显示 `Skeleton`（刷新时 Table 自带 loading）
  - error：`Alert type="error"` + 「重试」按钮（自增 state 重新请求）
  - empty：`rules` 为空数组时显示 `Empty description="规则库为空"`
  - normal：`Table`（规则号 / 标题 / 级别 Tag / 数据源 / 条件 / 窗口与阈值 / ATT&CK / 处置建议）
- **事件流评估卡片**：`POST /api/detect/evaluate`
  - 输入区：`TextArea` 预填可编辑的示例事件 JSON（输入而非展示数据，可一键「恢复示例事件」）
  - loading：`Skeleton`
  - error：`Alert type="error"` + 「重试」（重发同一 payload，自增 tick 触发）
  - empty：响应 `detections` 为空时显示 `Empty description="未命中任何检测规则（0 告警）"`；未提交时提示先提交
  - normal：`Descriptions` + `Statistic` 汇总（事件数 / 原始告警 / 放行告警 / 被抑制）+ 告警 `Table`（规则 / 设备 / 级别 / ATT&CK / 命中事件 / 证据摘要 / 抑制结果 / 建议）
  - 所有表格内容均来自 fetch 响应；请求用 `AbortController` 并在响应过期时忽略

> ⚠ `AlertSuppressor` 是**有状态**的（同规则同设备 15 分钟抑制窗口）：同一批事件 15 分钟内重复评估，`alerts` 会变成 0、`suppressedCount` 递增；这是后端真实行为，页面如实展示。

### 4.2 首页

登录后着陆页。顶部欢迎语读 `localStorage.userInfo`，下方按 `menuItems`（剔除自身）渲染快捷入口卡片。

### 4.3 服务状态

读 `/actuator/health` + `/actuator/info`，展示健康状态 / 构建版本 / 构建时间；后端未起时优雅降级（Skeleton + warn），每 10 秒轮询。

### 4.4 登录

mock 登录：账号由构建期注入 `VITE_MOCK_USER / VITE_MOCK_PASSWORD`（未注入时提示未配置），成功后写 `localStorage.token` / `localStorage.userInfo` 并跳 `/z-security-detect/home`。

### 4.5 组件文档

本文件。内容以 `?raw` 在编译期内联，零额外请求；左侧 TOC 随滚动联动，菜单最后一项。

## 五、配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| dev server port | `3053` | `vite.config.js` 的 `server.port` |
| dev proxy `/api` | `http://localhost:8103` | 指向本仓 `z-security-detect-web` |
| dev proxy `/actuator` | `http://localhost:8103` | 同上 |
| 后端端口 | `8103` | `Z_SECURITY_DETECT_SERVER_PORT` 可覆盖（`application.yml`） |
| `LOCAL_SIBLINGS=1` | 关 | 开启后走 `z-frontend-common` 源码 alias |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |
| `appTitle` | `端点检测台` | `App.jsx` 里 `AppLayout` 的标题 |
| `appShort` | `z-security-detect` | 同上 |
| 主题色 | `#b91c1c` | 首页欢迎卡渐变 / 快捷卡顶边 / 登录按钮 |

## 六、已知限制

- **登录是 mock（账号由环境变量注入）**，没有真实鉴权；`ProtectedShell` 只判断 `localStorage.token` 是否存在。
- **无持久化**：规则库是 classpath 内置 YAML（`detection.yaml` 6 条），评估结果不落库、不审计；`AlertSuppressor` 抑制状态仅在进程内存中，重启即清空。
- **单机内存状态**：评估端点为只读计算，不保存事件流；多实例部署时抑制状态不共享。
- `Status` 页用相对路径 `fetch('/actuator/health')`，要求前后端同域托管（dev 走 proxy）；`/actuator/mappings`、`/actuator/env` 默认 404。
- `Status` 页 10 秒轮询一次 actuator，页面常开时会持续打后端。
- 管控面端点**无鉴权**，仅用于内网 / 本机开发自测，勿直接暴露公网。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 检测工作台（真实调用 `/api/detect/rules`、`/api/detect/evaluate`）/ 服务状态 / mock 登录 / 组件文档页 |
