# z-security-response-suit

z-security-response（响应处置引擎）的**独立运行壳**（suit）：提供登录、首页快捷入口、响应处置工作台
（剧本库 + 只读模式执行）与服务状态（actuator 探针）。

- **npm 包名**：`@yuku123/z-security-response-suit`（`private: true`，**不发布 npm**）
- **后端**：`z-security-response-web`（`/api/response/**`），dev proxy 代理 `/api` 与 `/actuator` 到 `http://localhost:8104`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite（应用层，基座内联进 bundle）

> ⚠ 本仓**没有**独立 component 包：页面代码住在本壳 `src/` 下，本文档描述的是**本壳自身的能力**。

---

## 一、能力概览

路由前缀 `/z-security-response`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-response/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 处置工作台 | `/z-security-response/workbench` | `src/pages/WorkbenchPage.jsx` | 读处置剧本库（`/api/response/playbooks`）；按剧本号或自定义动作列表执行（`/api/response/execute`，只读模式），展示每步 `ActionResult` 与状态汇总 |
| 服务状态 | `/z-security-response/status` | `src/StatusPage.jsx` + `src/Status.jsx` | 读 actuator 探针显示健康状态 / 构建信息，10 秒轮询 |
| 登录 | `/z-security-response/login` | `src/LoginPage.jsx` | mock 登录（**直接在 `App.jsx` 里注册路由，不在路由表里**） |
| 组件文档 | `/z-security-response/docs` | `src/pages/ComponentDoc.jsx` | 本文件渲染页（左侧 240px TOC + 右侧正文），菜单最后一项 |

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

### 3.1 本壳页面实际调用的（全部为 `z-security-response-web` 提供的端点）

| 方法 | 路径 | 调用方 | 说明 |
|---|---|---|---|
| GET | `/api/response/playbooks` | `WorkbenchPage` | 已装载处置剧本列表（剧本号 / 标题 / 说明 / 步骤（类型、对象、参数、是否需审批、是否可撤销、是否特权）/ 依据）+ `mode:"read-only"` |
| POST | `/api/response/execute` | `WorkbenchPage` | 请求体 `{playbookId:"PB-..."}` 或 `{steps:[{id,type,target,parameters,requireApproval,reversible}]}` → `ResponseEngine` + `ReadOnlyActionExecutor` 返回 `results`（每步 `ActionResult`）与 `summary`（按状态计数）；未知剧本 / 非法 JSON / 非法动作类型 / 缺参均 400 + `{ok:false,error}` |
| GET | `/actuator/health` | `Status` | 健康探针 |
| GET | `/actuator/info` | `Status` | 构建元信息 |

`/actuator/mappings` 与 `/actuator/env` 在 Status 页仅提供跳转链接，**不在** actuator 暴露面（仅暴露 `health,info`）。

### 3.2 本仓 web 提供、本壳未调用的端点

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/response/health` | 管控面健康检查：`{status:"UP",module:"z-security-response"}` |

### 3.3 状态口径（执行结果）

| 状态 | 含义 |
|---|---|
| `SUCCESS` | 动作真的执行了（只读模式下仅临时目录内文件的证据采集） |
| `FAILED` | 尝试了但没成功，附失败原因 |
| `PENDING_APPROVAL` | 需要人工审批且未获批——默认审批闸门恒不批准，**不代批** |
| `NOT_SUPPORTED` | 本仓不做 / 管控面只读模式不执行（特权动作、终止进程、隔离文件等）——**不假装成功** |
| `SKIPPED` | 上游步骤失败导致本步跳过 |

## 四、页面说明（四态）

### 4.1 处置工作台

- **剧本库卡片**：`GET /api/response/playbooks`
  - loading：首次加载 `Skeleton`（刷新时按钮带 loading）
  - error：`Alert type="error"` + 「重试」按钮（自增 state 重新请求）
  - empty：`playbooks` 为空数组时 `Empty description="剧本库为空"`
  - normal：每个剧本一张卡片（标题 + 步骤 `Table`：动作号 / 类型 / 对象 / 参数 / 需审批 / 可撤销，附依据）
- **执行卡片**：`POST /api/response/execute`
  - 输入区：剧本下拉 `Select`（选项来自剧本库响应）+ 自定义动作 JSON `TextArea`（占位示例，非展示数据）；两个提交按钮
  - loading：`Skeleton`
  - error：`Alert type="error"` + 「重试」（重发同一 payload，自增 tick 触发；前端 JSON 语法错误也走同一错误 Alert）
  - empty：响应 `results` 为空时 `Empty`；未执行时提示先选择剧本或填写自定义动作
  - normal：`Descriptions`（模式 / 剧本 / 步骤数 / 结果数）+ 按状态 `Statistic` 汇总 + 结果 `Table`（动作号 / 类型 / 对象 / 状态 Tag / 结果说明 / 执行时间 / 回滚令牌）
  - 所有表格/卡片内容均来自 fetch 响应；请求用 `AbortController`，过期响应忽略

> ⚠ **只读模式**：后端 `ReadOnlyActionExecutor` 对 `COLLECT_EVIDENCE` 仅允许临时目录内普通文件（委托核心 `LocalActionExecutor` 真实算 SHA-256），其余动作一律返回 `NOT_SUPPORTED`。因此页面执行内置剧本时多数步骤为 `NOT_SUPPORTED` 或 `PENDING_APPROVAL`，这是真实且预期的安全行为。

### 4.2 首页

登录后着陆页。顶部欢迎语读 `localStorage.userInfo`，下方按 `menuItems`（剔除自身）渲染快捷入口卡片。

### 4.3 服务状态

读 `/actuator/health` + `/actuator/info`，展示健康状态 / 构建版本 / 构建时间；后端未起时优雅降级（Skeleton + warn），每 10 秒轮询。

### 4.4 登录

mock 登录：账号由构建期注入 `VITE_MOCK_USER / VITE_MOCK_PASSWORD`（未注入时提示未配置），成功后写 `localStorage.token` / `localStorage.userInfo` 并跳 `/z-security-response/home`。

### 4.5 组件文档

本文件。内容以 `?raw` 在编译期内联，零额外请求；左侧 TOC 随滚动联动，菜单最后一项。

## 五、配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| dev server port | `3054` | `vite.config.js` 的 `server.port` |
| dev proxy `/api` | `http://localhost:8104` | 指向本仓 `z-security-response-web` |
| dev proxy `/actuator` | `http://localhost:8104` | 同上 |
| 后端端口 | `8104` | `Z_SECURITY_RESPONSE_SERVER_PORT` 可覆盖（`application.yml`） |
| `LOCAL_SIBLINGS=1` | 关 | 开启后走 `z-frontend-common` 源码 alias |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |
| `appTitle` | `响应处置台` | `App.jsx` 里 `AppLayout` 的标题 |
| `appShort` | `z-security-response` | 同上 |
| 主题色 | `#c2410c` | 首页欢迎卡渐变 / 快捷卡顶边 / 登录按钮 |

## 六、已知限制

- **登录是 mock（账号由环境变量注入）**，没有真实鉴权；`ProtectedShell` 只判断 `localStorage.token` 是否存在。
- **管控面为只读模式**：`POST /api/response/execute` 不会真的终止进程 / 隔离文件 / 封禁地址 / 隔离设备；这些动作一律 `NOT_SUPPORTED`，真实执行需由宿主接入 `ActionExecutor` 通道。
- **默认审批闸门恒不批准**：`requireApproval=true` 的步骤恒为 `PENDING_APPROVAL`，管控面没有审批流、不能代批。
- **无持久化**：剧本库是 classpath 内置 YAML（`playbooks.yaml` 3 个剧本），执行结果不落库、不审计；`UndoService` 回滚令牌未在管控面端点暴露。
- `Status` 页用相对路径 `fetch('/actuator/health')`，要求前后端同域托管（dev 走 proxy）；`/actuator/mappings`、`/actuator/env` 默认 404。
- `Status` 页 10 秒轮询一次 actuator，页面常开时会持续打后端。
- 管控面端点**无鉴权**，仅用于内网 / 本机开发自测，勿直接暴露公网。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 处置工作台（真实调用 `/api/response/playbooks`、`/api/response/execute`）/ 服务状态 / mock 登录 / 组件文档页 |
