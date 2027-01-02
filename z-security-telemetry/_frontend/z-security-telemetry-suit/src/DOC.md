# z-security-telemetry-suit

z-security-telemetry（终端采集与遥测引擎）的**独立运行壳**（suit）：登录 + 首页 + **遥测工作台**（遥测源清单 + 本机只读采集一回合）+ 服务状态 + 组件文档。

- **npm 包名**：`@yuku123/z-security-telemetry-suit`（`private: true`，**不发布 npm**）
- **宿主接入**：无（独立壳）。仓内对外出口是 `src/index.js`（页面清单 + 文档页）
- **后端**：`z-security-telemetry-web`（`/api/telemetry/**`，默认端口 `8102`）；dev proxy 把 `/api` 与 `/actuator` 都代理到 `http://localhost:8102`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite（**应用层**，基座内联进 bundle）

---

## 一、能力概览

路由前缀 `/z-security-telemetry`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装（菜单末项固定为组件文档）。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-telemetry/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 遥测工作台 | `/z-security-telemetry/workbench` | `src/pages/TelemetryWorkbench.jsx` | ① 遥测源清单（已装配的 5 个探测源）；② 本机只读采集一回合（可填 deviceId / 勾选重置去重状态，展示批次事件表） |
| 服务状态 | `/z-security-telemetry/status` | `src/StatusPage.jsx` + `src/Status.jsx` | 读 actuator 探针显示健康状态 / 构建信息，10 秒轮询 |
| 登录 | `/z-security-telemetry/login` | `src/LoginPage.jsx` | mock 登录（**直接在 `App.jsx` 里注册路由，不在路由表里**） |
| 组件文档 | `/z-security-telemetry/docs` | `src/pages/ComponentDoc.jsx` + `src/DOC.md` | 本文件渲染页（左侧 240px TOC + 右侧正文） |

> ⚠ 路由清单导出的名字是 **`routeTable`**（不是 `routes`）——`src/App.jsx` 按这个名字消费，改名字会直接让壳起不来。

## 二、导出面

```js
// 仓内出口（src/index.js）——转发 pages-manifest.jsx 的全部导出
import {
  menuItems, routeTable, appMeta,
  HomePage, LoginPage, StatusPage, TelemetryWorkbenchPage, ComponentDocPage,
} from './src/index.js'

// 单个页面（直接引源文件）
import TelemetryWorkbenchPage from './src/pages/TelemetryWorkbench.jsx'
```

`src/index.js` 是唯一的 barrel：把 `src/pages-manifest.jsx` 的清单整份转发，文档页统一以 `ComponentDocPage` 这个名字暴露，业务工作台页以 `TelemetryWorkbenchPage` 暴露。

## 三、API 端点

### 3.1 本壳实际调用的

下表路径是本壳页面**实际调用**的路径（全部走相对路径，由 dev proxy 或同域托管转发到 `z-security-telemetry-web`）。

| 方法 | 路径 | 调用方 | 说明 |
|---|---|---|---|
| GET | `/api/telemetry/sources` | 工作台 · 遥测源 | 列出自动装配的探测源；返回 `{ok, count, items:[{name,type}]}` |
| POST | `/api/telemetry/collect` | 工作台 · 采集 | 请求体可省略，或 `{"deviceId":"web-01","reset":false}`；返回批次事件 |
| POST | `/api/telemetry/insights/summary` | 数据计算（z-etl） | 请求体 `{"events":[...]}`；返回按 类别×来源 汇总的 `{events, failures, rows[]}` |
| GET | `/actuator/health` | 服务状态页 | 健康探针 |
| GET | `/actuator/info` | 服务状态页 | 构建元信息 |
| GET | `/actuator/mappings`、`/actuator/env` | 服务状态页（仅跳转链接） | 默认**不在**暴露面，会 404（见「六、已知限制」） |

#### `POST /api/telemetry/collect` 请求与响应主要字段

请求体字段（均可省略）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `deviceId` | string | 设备标识；给空串 ⇒ 400「设备 id 不能为空」；不给 ⇒ 以本机主机名为设备 id |
| `hostname` | string | 主机名（给了 `deviceId` 时作为附加信息） |
| `os` | string | OS 标识（可选，缺省 `unknown` 或自动探测） |
| `reset` | boolean | `true` ⇒ 采集前清空去重器已见事实表（跨轮去重状态），便于重新观察全量快照 |

响应主要字段：

| 字段 | 含义 |
|---|---|
| `ok` | 是否成功 |
| `deviceId` | 本次采集使用的设备标识 |
| `collectedAt` | 采集完成时间（ISO-8601） |
| `count` | 本批事件数（与 `events.length` 一致） |
| `events[]` | 每条：`eventId`（32 位内容派生摘要）、`deviceId`、`timestamp`、`category`、`categoryLabel`、`action`、`subject`、`object`、`outcome`、`source`、`attributes` |

### 3.2 本仓 web（`z-security-telemetry-web`，端口 8102）提供的全部接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/telemetry/health` | 健康检查：`{"status":"UP","module":"z-security-telemetry"}` |
| GET | `/api/telemetry/sources` | 已装配的遥测源列表（`process / port / login / service / config-drift`） |
| POST | `/api/telemetry/collect` | 真实调用 `TelemetryCollector.collect(DeviceContext)` 采集一回合 |
| POST | `/api/telemetry/insights/summary` | 安全事件按类别×来源聚合（z-etl 管道计算） |
| GET | `/actuator/health` | actuator 健康探针（暴露面仅 `health,info`） |
| GET | `/actuator/info` | actuator 信息端点 |

错误体统一为 `{"ok":false,"error":"…"}` + HTTP 400（非法 JSON、空 `deviceId`、字段类型不对等），不返回 500 堆栈。

## 四、页面说明

### 4.1 遥测工作台（核心业务页）

页面有**两块独立取数区**，各自具备四态：

- **已装配的遥测源**（`GET /api/telemetry/sources`，刷新按钮可重试）：
  - **loading**：`Skeleton`；
  - **error**：`Alert type="error"` + 「重试」按钮（state 自增重新触发请求）；
  - **empty**：源数组为空 ⇒ `Empty`；
  - **normal**：`Table`（探测器名 `Tag` + 实现类）。
- **采集一回合**（表单：`deviceId` 输入框 + 「重置去重状态」复选框 + 「采集」按钮，发 `POST /api/telemetry/collect`）：
  - **loading**：等待时 `Skeleton`（按钮 `loading`）；
  - **error**：`Alert type="error"` 展示后端错误信息（如「设备 id 不能为空」）+ 「重试」按钮（用上次参数重发）；
  - **empty**：尚未采集时为 `Empty` 引导；采集结果 `events` 为空时也显示 `Empty`（提示跨轮去重后相同事实不再上报，可勾选「重置去重状态」重采）；
  - **normal**：`Descriptions`（设备 ID / 采集时间 / 事件数）+ 事件 `Table`（类别 / 动作 / 主体 / 客体 / 结果 / 来源 / 属性 / 事件 ID），可展开行看完整事件 ID、时间与属性 JSON。

> 去重说明：后端 `EventDeduplicator` 是跨轮有状态 bean（同事实不重复、属性变化标 `CHANGE`）。因此不勾选「重置去重状态」连续点击「采集」，第二轮通常返回更少事件甚至 0 条——这是真实去重行为，不是故障。

所有展示数据均来自上述接口响应，页面里**没有写死假数据**；请求用 `AbortController` + 请求序号忽略过期响应，非 2xx 读取后端 `error` 字段按错误展示。采集只调用只读探测源（`ps` / `lsof` / `who` / `launchctl list` 与只读配置文件指纹），不写系统。

### 4.2 首页

登录后着陆页。顶部欢迎语读 `localStorage.userInfo`，下方按 `menuItems`（剔除自身）渲染快捷入口卡片（顶边为主题色 `#0369a1`），点击即 `navigate(m.key)`。

### 4.3 服务状态

读 `/actuator/health` + `/actuator/info`，展示健康状态、构建版本、构建时间，并列出 actuator 常用端点跳转。后端未起时优雅降级（loading skeleton + warn，不抛红）；每 10 秒轮询一次。

### 4.4 登录

**mock 登录**：账号由构建期注入 `VITE_MOCK_USER / VITE_MOCK_PASSWORD`（未注入时登录页提示未配置），成功后写 `localStorage.token`（值形如 `mock-admin`）与 `localStorage.userInfo`，再整页跳 `/z-security-telemetry/home`。CTC/SSO 接入后应换共享 `LoginPage` 的 `loginApi`。

### 4.5 组件文档

本文件。内容以 `?raw` 在编译期内联，零额外请求；左侧 240px TOC 随滚动联动。

## 五、配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| dev server port | `3052` | `vite.config.js` 的 `server.port` |
| dev proxy `/api` | `http://localhost:8102` | 指向本仓 `z-security-telemetry-web` |
| dev proxy `/actuator` | `http://localhost:8102` | 服务状态页探针 |
| 后端端口覆盖 | `Z_SECURITY_TELEMETRY_SERVER_PORT=8102` | `z-security-telemetry-web` 的 `application.yml` |
| `LOCAL_SIBLINGS=1` | 关 | 开启后走 `alias` 指向工作区 `z-frontend-common` 源码 |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |
| `appTitle` | `终端遥测台` | `App.jsx` 里 `AppLayout` 的标题（`appMeta.title` 同值） |
| `appShort` | `z-security-telemetry` | `App.jsx` 里 `AppLayout` 的短名 |
| 主题色 | `#0369a1` | 首页欢迎卡渐变、登录卡按钮/logo、快捷卡顶边 |
| mock 账号注入（构建期） | 空 | `VITE_MOCK_USER` / `VITE_MOCK_PASSWORD`，不落仓 |

启动与构建：

```bash
cd _frontend/z-security-telemetry-suit
npm install
npm run dev      # http://localhost:3052（需先起后端 8102）
npm run build    # 产出 dist/index.html
```

后端启动：`mvn -pl z-security-telemetry-web spring-boot:run`（需先 `mvn install` 本仓 core/starter）。

## 六、已知限制

- **mock 登录，无真实鉴权**：账号由 `VITE_MOCK_USER / VITE_MOCK_PASSWORD` 构建期注入；`ProtectedShell` 只判断 `localStorage.token` 是否存在，后端接口无鉴权拦截。
- **无持久化**：采集批次只存在页面内存，刷新即失；不落库、不做常驻采集守护与远端上报（属 M2），去重状态仅存活在后端进程内存，重启即清空。
- **采集结果受本机条件影响**：探测器只跑只读命令与只读文件，某命令在本机不存在/无权限时该源产出空列表（单源失败不拖垮整批）；macOS 上 `launchctl list` 可能返回大量服务事件，事件表会很长。
- **去重不是故障**：不勾选「重置去重状态」时第二轮采集可能 0 条或显著变少，这是 `EventDeduplicator` 的真实行为。
- **actuator 暴露面受限**：web 模块 `management.endpoints.web.exposure.include=health,info`，服务状态页上 `/actuator/mappings` 与 `/actuator/env` 两个跳转链接默认会 404（页面本身不受影响）。
- **`Status` 页用相对路径 `fetch('/actuator/health')`**：要求前后端同域（dev 下靠 vite proxy），分域部署会 404（此时降级为 UNKNOWN）。
- **`Status` 页每 10 秒轮询一次 actuator**，页面常开时会持续打后端。
- **事件列表在前端分页**：接口一次性返回整批事件（本机可达上千条），事件量大时单次响应较大。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 遥测工作台（遥测源 + 本机只读采集，四态齐全）/ 服务状态 / mock 登录 / 组件文档 + manifest |
