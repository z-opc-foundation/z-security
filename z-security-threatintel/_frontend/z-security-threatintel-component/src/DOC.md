# z-security-threatintel-suit

z-security-threatintel（威胁情报与狩猎工作台）的**独立运行壳**（suit）：一个「情报工作台」形态的控制台，
提供登录、首页快捷入口、情报工作台（IOC 库 / 导入校验 / ATT&CK 目录 / 事件比对）与服务状态（actuator 探针）。

- **npm 包名**：`@yuku123/z-security-threatintel-suit`（`private: true`，**不发布 npm**）
- **宿主接入**：无（独立壳）。仓内对外出口是 `src/index.js`（页面清单 + 文档页）
- **后端**：`z-security-threatintel-web`（`/api/threatintel/**` + actuator），dev proxy 同时代理
  `/api` 与 `/actuator` 到 `http://localhost:8106`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite（**应用层**，基座内联进 bundle）

> ⚠ 本仓**没有** `z-security-threatintel-component` 包：页面代码住在本壳 `src/` 下，
> 因此本文档描述的是**本壳自身的能力**。

---

## 一、能力概览

路由前缀 `/z-security-threatintel`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-threatintel/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 情报工作台 | `/z-security-threatintel/workbench` | `src/pages/ThreatIntelWorkbench.jsx` | 指标库列表、指标导入（逐类型校验 + 拒绝理由）、ATT&CK 技术目录、事件比对命中 |
| 服务状态 | `/z-security-threatintel/status` | `src/StatusPage.jsx` + `src/Status.jsx` | 读 actuator 探针显示健康状态 / 构建信息，10 秒轮询 |
| 登录 | `/z-security-threatintel/login` | `src/LoginPage.jsx` | mock 登录（**直接在 `App.jsx` 里注册路由，不在路由表里**） |
| 组件文档 | `/z-security-threatintel/docs` | `src/pages/ComponentDoc.jsx` | 本文件渲染页（左侧 240px TOC + 右侧正文） |

> ⚠ 本壳的路由清单导出的名字是 **`routeTable`**（不是 `routes`）——`src/App.jsx` 按这个名字消费，
> 改名字会直接让壳起不来。新增路由时沿用 `routeTable`，且组件文档必须是菜单最后一项。

## 二、导出面

```js
// 仓内出口（src/index.js）
import {menuItems, routeTable, appMeta, ComponentDocPage} from './src/index.js'

// 单个页面（直接引源文件）
import HomePage from './src/HomePage.jsx'
import StatusPage from './src/StatusPage.jsx'
import ThreatIntelWorkbenchPage from './src/pages/ThreatIntelWorkbench.jsx'
```

`src/index.js` 是本壳**唯一的 barrel**：把 `src/pages-manifest.jsx` 的清单整份转发，再具名再导出 `ComponentDocPage`
（与其它仓「文档页统一叫 `ComponentDocPage`」的口径一致，宿主/主壳可以按同一个名字取）。

## 三、API 端点

### 3.1 本壳实际调用的

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/threatintel/iocs` | 指标库全量列表（`{count, iocs[]}`） |
| POST | `/api/threatintel/iocs` | 导入指标（请求体 = 指标 JSON 数组；返回 accepted / rejected+理由 / librarySize） |
| GET | `/api/threatintel/techniques` | ATT&CK 技术目录（内置 12 条） |
| POST | `/api/threatintel/match` | 事件 JSON 数组 → 指标命中（只报事实命中） |
| GET | `/api/threatintel/sample` | 内置示例（指标 + 事件），供页面「载入示例」按钮填入 |
| GET | `/actuator/health` | 服务状态页健康探针（`Status` 内直接 `fetch`） |
| GET | `/actuator/info` | 服务状态页构建元信息（`Status` 内直接 `fetch`） |

### 3.2 本仓 web 提供、本壳未直接调用的

`z-security-threatintel-web` 的 `ThreatIntelApiController`（`@RequestMapping("/api/threatintel")`）对外端点：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/threatintel/health` | `{"status":"UP","module":"z-security-threatintel"}`（本壳服务状态页走 actuator，不直连此端点） |
| GET | `/api/threatintel/iocs` | 同上 3.1 |
| POST | `/api/threatintel/iocs` | 同上 3.1 |
| GET | `/api/threatintel/techniques` | 同上 3.1 |
| POST | `/api/threatintel/match` | 同上 3.1 |
| GET | `/api/threatintel/sample` | 同上 3.1 |

出错统一返回 **4xx/5xx + `{"error": "错误信息"}`**（JSON 非法 / 顶层非数组 / 事件缺字段为 400），页面按错误态展示。

## 四、页面说明（四态）

### 4.1 首页

登录后着陆页。顶部欢迎语读 `localStorage.userInfo`，下方按 `menuItems`（剔除自身）渲染快捷入口卡片，点击即 `navigate(m.key)`。

### 4.2 情报工作台（核心业务页）

四块卡片，全部数据来自真实接口，**无任何写死的假数据**：

- **指标库**：`GET /api/threatintel/iocs`，卡片标题带条数。四态：loading = `Skeleton`；error = `Alert type="error"` + 「重试」（`iocsRetry` 自增重新触发）；empty = `Empty`（库确实为空时，提示先导入）；normal = `Table`（指标号 / 类型 / 值（可复制）/ 严重级别 / 可信度 / 标签 / 来源）。
- **导入指标**：`POST /api/threatintel/iocs`。textarea 输入指标 JSON 数组。四态：loading = `Skeleton`；error = `Alert type="error"` + 「重试」，并展示后端返回的被拒明细；empty 由后端拒绝列表覆盖（被拒条目一律带序号与理由，不静默丢弃）；normal = `Alert type="success"` 汇总新增 / 被拒 / 库内条数。导入成功后自动刷新指标库。
- **ATT&CK 技术目录**：`GET /api/threatintel/techniques`。四态：loading = `Skeleton`；error = `Alert type="error"` + 「重试」；empty = `Empty`；normal = `Table`（技术号 / 名称 / 战术 / 取数来源 / 说明）。
- **事件比对**：`POST /api/threatintel/match`。textarea 输入事件 JSON 数组（timestamp 支持 epoch millis 与 ISO-8601）。四态：loading = `Skeleton`；error = `Alert type="error"` + 「重试」；empty = `Empty`（后端返回 0 命中时明确说「本次比对无命中」）；normal = `Descriptions`（事件数 / 库内指标 / 命中数）+ 命中 `Table`。

「载入示例」按钮拉取 `GET /api/threatintel/sample` 填入两个 textarea（示例数据来自后端，不写死在前端）。
所有 fetch 都带 `AbortController`（示例请求新请求取消旧请求），非 2xx 读响应体里的 `error` 字段按错误展示。

### 4.3 服务状态

读 `/actuator/health` + `/actuator/info`，展示健康状态、构建版本、构建时间，并列出 actuator 常用端点跳转。
**后端未起时优雅降级**（loading skeleton + warn，不抛红）；每 10 秒轮询一次。

### 4.4 登录

**mock 登录**：账号由构建期注入 `VITE_MOCK_USER / VITE_MOCK_PASSWORD`（未注入时登录页提示未配置），成功后写
`localStorage.token`（值形如 `mock-<user>`）与 `localStorage.userInfo`，再整页跳 `/z-security-threatintel/home`。

### 4.5 组件文档

本文件。内容以 `?raw` 在编译期内联，零额外请求；左侧 240px TOC 随滚动联动。

## 五、配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| dev server port | `3056` | `vite.config.js` 的 `server.port` |
| dev proxy `/api` | `http://localhost:8106` | 指向本仓 `z-security-threatintel-web` |
| dev proxy `/actuator` | `http://localhost:8106` | 服务状态页探针 |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |
| `appTitle` | `威胁情报台` | `App.jsx` 里 `AppLayout` 的标题 |
| `appShort` | `z-security-threatintel` | 顶栏短名 |
| `appVersion` | `package.json` 的 `version`（0.1.0） | 顶栏版本号只认 package.json |

后端端口由 `application.yml` 的 `server.port: ${Z_SECURITY_THREATINTEL_SERVER_PORT:8106}` 控制；
actuator 只暴露 `health,info`。

## 六、已知限制

- **登录是 mock（账号由环境变量注入）**，没有真实鉴权；`App.jsx` 的 `ProtectedShell` 只判断 `localStorage.token` 是否存在。
- **指标库无持久化**：starter 装配的是内存实现（`InMemoryIocLibrary`），服务重启指标即清空；
  没有数据库 / MISP 同步，也没有导入历史。
- **本壳没有狩猎查询入口**：core 的 `HuntEngine` 已实现并有测试，但本轮 web 管控面未暴露 `/api/threatintel/hunt`，
  页面只能做「指标比对」，不能带假设翻历史。
- **比对只报事实命中**，不定性、不处置；命中不等于攻击成立。
- 事件时间戳必须是合法的 epoch millis 或 ISO-8601，否则该条请求整体 400。
- 表格 `pagination=false`（数据量小，不做分页）；没有搜索/过滤。
- 前端直接 `fetch` 相对路径，**要求前后端同域托管**（dev 由 vite proxy 满足；生产需反代 `/api` 与 `/actuator`）。
- 服务状态页 10 秒轮询一次 actuator，页面常开时会持续打后端。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 情报工作台（指标库 + 导入校验 + ATT&CK 目录 + 事件比对）/ 服务状态 / mock 登录 / 组件文档 + manifest |
