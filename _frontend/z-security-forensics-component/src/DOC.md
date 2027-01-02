# z-security-forensics-suit

z-security-forensics（终端取证引擎）的**独立运行壳**（suit）：一个「取证工作台」形态的控制台，
提供登录、首页快捷入口、取证工作台（只读证据采集 / 取证包自校验 / 时间线）与服务状态（actuator 探针）。

- **npm 包名**：`@yuku123/z-security-forensics-suit`（`private: true`，**不发布 npm**）
- **宿主接入**：无（独立壳）。仓内对外出口是 `src/index.js`（页面清单 + 文档页）
- **后端**：`z-security-forensics-web`（`/api/forensics/**` + actuator），dev proxy 同时代理
  `/api` 与 `/actuator` 到 `http://localhost:8105`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite（**应用层**，基座内联进 bundle）

> ⚠ 本仓**没有** `z-security-forensics-component` 包：页面代码住在本壳 `src/` 下，
> 因此本文档描述的是**本壳自身的能力**。

---

## 一、能力概览

路由前缀 `/z-security-forensics`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-forensics/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 取证工作台 | `/z-security-forensics/workbench` | `src/pages/ForensicsWorkbench.jsx` | 能力概览（证据类型 / 执行器 / 临时目录根）、只读采集证据、取证包自校验结果、时间线构建 |
| 服务状态 | `/z-security-forensics/status` | `src/StatusPage.jsx` + `src/Status.jsx` | 读 actuator 探针显示健康状态 / 构建信息，10 秒轮询 |
| 登录 | `/z-security-forensics/login` | `src/LoginPage.jsx` | mock 登录（**直接在 `App.jsx` 里注册路由，不在路由表里**） |
| 组件文档 | `/z-security-forensics/docs` | `src/pages/ComponentDoc.jsx` | 本文件渲染页（左侧 240px TOC + 右侧正文） |

> ⚠ 本壳的路由清单导出的名字是 **`routeTable`**（不是 `routes`）——`src/App.jsx` 按这个名字消费，
> 改名字会直接让壳起不来。新增路由时沿用 `routeTable`，且组件文档必须是菜单最后一项。

## 二、导出面

```js
// 仓内出口（src/index.js）
import {menuItems, routeTable, appMeta, ComponentDocPage} from './src/index.js'

// 单个页面（直接引源文件）
import HomePage from './src/HomePage.jsx'
import StatusPage from './src/StatusPage.jsx'
import ForensicsWorkbenchPage from './src/pages/ForensicsWorkbench.jsx'
```

`src/index.js` 是本壳**唯一的 barrel**：把 `src/pages-manifest.jsx` 的清单整份转发，再具名再导出 `ComponentDocPage`
（与其它仓「文档页统一叫 `ComponentDocPage`」的口径一致，宿主/主壳可以按同一个名字取）。

## 三、API 端点

### 3.1 本壳实际调用的

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/forensics/overview` | 工作台「能力概览」卡：证据类型枚举、命令执行器可用性、临时目录白名单根、取证包结构 |
| POST | `/api/forensics/collect` | 采集证据（`caseId/deviceId/paths/processSnapshot/networkSnapshot/writePackage`）→ 证据列表 + 取证包 + 自校验报告 |
| POST | `/api/forensics/timeline` | 时间线构建（`{entries, evidences}` → 按时间升序合并） |
| GET | `/actuator/health` | 服务状态页健康探针（`Status` 内直接 `fetch`） |
| GET | `/actuator/info` | 服务状态页构建元信息（`Status` 内直接 `fetch`） |

### 3.2 本仓 web 提供、本壳未直接调用的

`z-security-forensics-web` 的 `ForensicsApiController`（`@RequestMapping("/api/forensics")`）对外端点：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/forensics/health` | `{"status":"UP","module":"z-security-forensics"}`（本壳服务状态页走 actuator，不直连此端点） |
| GET | `/api/forensics/overview` | 同上 3.1 |
| POST | `/api/forensics/collect` | 同上 3.1 |
| POST | `/api/forensics/timeline` | 同上 3.1 |

出错统一返回 **4xx/5xx + `{"error": "错误信息"}`**（解析失败、路径越界为 400），页面按错误态展示。

## 四、页面说明（四态）

### 4.1 首页

登录后着陆页。顶部欢迎语读 `localStorage.userInfo`，下方按 `menuItems`（剔除自身）渲染快捷入口卡片，点击即 `navigate(m.key)`。

### 4.2 取证工作台（核心业务页）

三块卡片，全部数据来自真实接口，**无任何写死的假数据**：

- **能力概览**：`GET /api/forensics/overview`。四态：loading = `Skeleton`；error = `Alert type="error"` + 「重试」按钮（`overviewRetry` 自增重新触发 effect）；empty = `Empty`（响应缺少数据时）；normal = `Descriptions`（证据类型 Tag / 执行器可用性 / 临时目录根 / 取证包结构 / 采集范围）。
- **采集证据**：`POST /api/forensics/collect`。表单给用户输入案件号、设备号、路径列表（textarea，每行一个，**后端硬限制必须位于临时目录内**）、进程/网络快照开关。四态：loading = `Skeleton`；error = `Alert type="error"` + 「重试」（重发同一份表单）；empty = 证据表 `Empty`（采集结果没有证据）；normal = `Descriptions` + 证据 `Table`（证据号 / 类型 / 名称 / SHA-256（可复制）/ 大小 / 可核验 / 采集时间 / 属性）+ 取证包内嵌卡（目录、收录范围、收录/未收录证据、`verify` 自校验结果 success/error）。
- **时间线**：`POST /api/forensics/timeline`，「用最近一次采集的证据构建」按钮。四态：loading = `Skeleton`；error = `Alert type="error"` + 「重试」；empty = `Empty`（后端返回空时间线）；normal = `Table`（时间 / 类别 / 标题 / 详情 / 来源）。

所有 fetch 都带 `AbortController`（新请求取消旧请求、卸载即 abort），非 2xx 读响应体里的 `error` 字段按错误展示。

### 4.3 服务状态

读 `/actuator/health` + `/actuator/info`，展示健康状态、构建版本、构建时间，并列出 actuator 常用端点跳转。
**后端未起时优雅降级**（loading skeleton + warn，不抛红）；每 10 秒轮询一次。

### 4.4 登录

**mock 登录**：账号由构建期注入 `VITE_MOCK_USER / VITE_MOCK_PASSWORD`（未注入时登录页提示未配置），成功后写
`localStorage.token`（值形如 `mock-<user>`）与 `localStorage.userInfo`，再整页跳 `/z-security-forensics/home`。

### 4.5 组件文档

本文件。内容以 `?raw` 在编译期内联，零额外请求；左侧 240px TOC 随滚动联动。

## 五、配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| dev server port | `3055` | `vite.config.js` 的 `server.port` |
| dev proxy `/api` | `http://localhost:8105` | 指向本仓 `z-security-forensics-web` |
| dev proxy `/actuator` | `http://localhost:8105` | 服务状态页探针 |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |
| `appTitle` | `终端取证台` | `App.jsx` 里 `AppLayout` 的标题 |
| `appShort` | `z-security-forensics` | 顶栏短名 |
| `appVersion` | `package.json` 的 `version`（0.1.0） | 顶栏版本号只认 package.json |

后端端口由 `application.yml` 的 `server.port: ${Z_SECURITY_FORENSICS_SERVER_PORT:8105}` 控制；
actuator 只暴露 `health,info`。

## 六、已知限制

- **登录是 mock（账号由环境变量注入）**，没有真实鉴权；`App.jsx` 的 `ProtectedShell` 只判断 `localStorage.token` 是否存在。
- **采集范围受限**：后端的文件 / 目录路径必须落在 JVM 临时目录（`java.io.tmpdir`）内，不能采任意现场路径；超出返回 400。
- **取证包只收文件类证据**（`FILE_EVIDENCE_ONLY`）：core 的 `checksums.sha256` 只登记「有副本可重算」的证据，
  快照类证据写进包必然校验失败，因此留在清单响应里但不进包；响应里的 `includedEvidenceIds / excludedEvidenceIds` 如实列出。
- **无持久化、无取证包列表**：每次采集写入一个新的临时目录并返回路径，服务重启不保留历史索引；临时目录需人工清理。
- **网络快照依赖本机 `lsof`**：容器内或权限受限时返回 `UNAVAILABLE` 证据（如实标注，不假装成功）。
- **远程取证 / 内存镜像 / 磁盘镜像** 属 M2，本壳没有对应入口。
- 表格 `pagination=false`（取证场景数据量小，不做分页）；没有搜索/过滤。
- 前端直接 `fetch` 相对路径，**要求前后端同域托管**（dev 由 vite proxy 满足；生产需反代 `/api` 与 `/actuator`）。
- 服务状态页 10 秒轮询一次 actuator，页面常开时会持续打后端。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 取证工作台（概览 + 只读采集 + 取证包自校验 + 时间线）/ 服务状态 / mock 登录 / 组件文档 + manifest |
