# z-security-baseline-suit

z-security-baseline（终端基线合规引擎）的**独立运行壳**（suit）：登录 + 首页 + **基线工作台**（规则库浏览 + 本机只读基线评估）+ 服务状态 + 组件文档。

- **npm 包名**：`@yuku123/z-security-baseline-suit`（`private: true`，**不发布 npm**）
- **宿主接入**：无（独立壳）。仓内对外出口是 `src/index.js`（页面清单 + 文档页）
- **后端**：`z-security-baseline-web`（`/api/baseline/**`，默认端口 `8101`）；dev proxy 把 `/api` 与 `/actuator` 都代理到 `http://localhost:8101`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite（**应用层**，基座内联进 bundle）

---

## 一、能力概览

路由前缀 `/z-security-baseline`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装（菜单末项固定为组件文档）。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-baseline/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 基线工作台 | `/z-security-baseline/workbench` | `src/pages/BaselineWorkbench.jsx` | ① 规则库浏览（可按 OS 过滤，展开看整改建议/依据）；② 本机只读基线评估（得分 / 等级 / 状态计数 / findings 表） |
| 服务状态 | `/z-security-baseline/status` | `src/StatusPage.jsx` + `src/Status.jsx` | 读 actuator 探针显示健康状态 / 构建信息，10 秒轮询 |
| 登录 | `/z-security-baseline/login` | `src/LoginPage.jsx` | mock 登录（**直接在 `App.jsx` 里注册路由，不在路由表里**） |
| 组件文档 | `/z-security-baseline/docs` | `src/pages/ComponentDoc.jsx` + `src/DOC.md` | 本文件渲染页（左侧 240px TOC + 右侧正文） |

> ⚠ 路由清单导出的名字是 **`routeTable`**（不是 `routes`）——`src/App.jsx` 按这个名字消费，改名字会直接让壳起不来。

## 二、导出面

```js
// 仓内出口（src/index.js）——转发 pages-manifest.jsx 的全部导出
import {
  menuItems, routeTable, appMeta,
  HomePage, LoginPage, StatusPage, BaselineWorkbenchPage, ComponentDocPage,
} from './src/index.js'

// 单个页面（直接引源文件）
import BaselineWorkbenchPage from './src/pages/BaselineWorkbench.jsx'
```

`src/index.js` 是唯一的 barrel：把 `src/pages-manifest.jsx` 的清单整份转发，文档页统一以 `ComponentDocPage` 这个名字暴露，业务工作台页以 `BaselineWorkbenchPage` 暴露。

## 三、API 端点

### 3.1 本壳实际调用的

下表路径是本壳页面**实际调用**的路径（全部走相对路径，由 dev proxy 或同域托管转发到 `z-security-baseline-web`）。

| 方法 | 路径 | 调用方 | 说明 |
|---|---|---|---|
| GET | `/api/baseline/rules`（可选 `?os=linux\|macos\|windows`） | 工作台 · 规则库 | 列出引擎装载的内置规则（可按 OS 过滤）；返回 `{ok, os, count, items[]}` |
| POST | `/api/baseline/evaluate` | 工作台 · 评估 | 请求体 `{}`（扫描本机）或 `{"os":"linux"}`（指定 OS 族）；返回报告 + findings |
| GET | `/actuator/health` | 服务状态页 | 健康探针 |
| GET | `/actuator/info` | 服务状态页 | 构建元信息 |
| GET | `/actuator/mappings`、`/actuator/env` | 服务状态页（仅跳转链接） | 默认**不在**暴露面，会 404（见「六、已知限制」） |

#### `POST /api/baseline/evaluate` 响应主要字段

| 字段 | 含义 |
|---|---|
| `ok` | 是否成功 |
| `target` | 本次扫描的目标 OS 族（`linux` / `macos` / `windows`） |
| `score` / `grade` | 评分（0–100）与等级（A≥95 / B≥85 / C≥70 / 否则 D） |
| `total` / `failed` / `unknown` | 检查项总数 / 不通过数 / 判不了（UNKNOWN）数 |
| `highestFailedSeverity` | 不通过项中最高风险级别（无不通过项为 `null`） |
| `statusCounts` | `{PASS, FAIL, UNKNOWN, NOT_APPLICABLE}` 计数 |
| `findings[]` | 每条：`ruleId, title, os, severity, category, status, actual, expected, remediation, references[]` |

### 3.2 本仓 web（`z-security-baseline-web`，端口 8101）提供的全部接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/baseline/health` | 健康检查：`{"status":"UP","module":"z-security-baseline"}` |
| GET | `/api/baseline/rules` | 规则列表；`?os=plan9` 等未知 OS ⇒ 400 |
| POST | `/api/baseline/evaluate` | 真实调用 `BaselineEngine.scanCurrentHost()`（或指定 OS）返回报告 + findings |
| GET | `/actuator/health` | actuator 健康探针（暴露面仅 `health,info`） |
| GET | `/actuator/info` | actuator 信息端点 |

错误体统一为 `{"ok":false,"error":"…"}` + HTTP 400（非法 JSON、未知 OS 族等），不返回 500 堆栈。

## 四、页面说明

### 4.1 基线工作台（核心业务页）

页面有**两块独立取数区**，各自具备四态：

- **内置规则库**（`GET /api/baseline/rules`，按 OS 下拉切换自动重新请求，刷新按钮可重试）：
  - **loading**：`Skeleton`；
  - **error**：`Alert type="error"` + 「重试」按钮（state 自增重新触发请求）；
  - **empty**：规则数组为空（或所选 OS 下无规则）⇒ `Empty`；
  - **normal**：`Table`（规则号 / 标题 / OS / 风险 / 分类 / 检查方式 / 判定式），可展开行看检查目标、整改建议、依据条目。
- **本机基线评估**（点击「开始评估」发 `POST /api/baseline/evaluate`，可选择「本机（自动识别 OS）」或指定 OS 族）：
  - **loading**：等待时 `Skeleton`（按钮 `loading`）；
  - **error**：`Alert type="error"` 展示后端错误信息 + 「重试」按钮（用上次参数重发）；
  - **empty**：尚未评估时为 `Empty` 引导；评估结果 `findings` 为空时也显示 `Empty`；
  - **normal**：`Statistic` 行（目标 OS / 得分 / 等级 / 检查项 / 不通过 / 未知）+ 状态计数 `Tag` + findings `Table`（可按结论筛选，展开行看期望判定式 / 实测值 / 整改建议 / 依据）。

所有展示数据均来自上述接口响应，页面里**没有写死假数据**；请求用 `AbortController` + 请求序号忽略过期响应，非 2xx 读取后端 `error` 字段按错误展示。评估只调用只读探针（`LocalSystemProbe`），不改系统。

### 4.2 首页

登录后着陆页。顶部欢迎语读 `localStorage.userInfo`，下方按 `menuItems`（剔除自身）渲染快捷入口卡片（顶边为主题色 `#0f766e`），点击即 `navigate(m.key)`。

### 4.3 服务状态

读 `/actuator/health` + `/actuator/info`，展示健康状态、构建版本、构建时间，并列出 actuator 常用端点跳转。后端未起时优雅降级（loading skeleton + warn，不抛红）；每 10 秒轮询一次。

### 4.4 登录

**mock 登录**：账号由构建期注入 `VITE_MOCK_USER / VITE_MOCK_PASSWORD`（未注入时登录页提示未配置），成功后写 `localStorage.token`（值形如 `mock-admin`）与 `localStorage.userInfo`，再整页跳 `/z-security-baseline/home`。CTC/SSO 接入后应换共享 `LoginPage` 的 `loginApi`。

### 4.5 组件文档

本文件。内容以 `?raw` 在编译期内联，零额外请求；左侧 240px TOC 随滚动联动。

## 五、配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| dev server port | `3051` | `vite.config.js` 的 `server.port` |
| dev proxy `/api` | `http://localhost:8101` | 指向本仓 `z-security-baseline-web` |
| dev proxy `/actuator` | `http://localhost:8101` | 服务状态页探针 |
| 后端端口覆盖 | `Z_SECURITY_BASELINE_SERVER_PORT=8101` | `z-security-baseline-web` 的 `application.yml` |
| `LOCAL_SIBLINGS=1` | 关 | 开启后走 `alias` 指向工作区 `z-frontend-common` 源码 |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |
| `appTitle` | `基线合规台` | `App.jsx` 里 `AppLayout` 的标题（`appMeta.title` 同值） |
| `appShort` | `z-security-baseline` | `App.jsx` 里 `AppLayout` 的短名 |
| 主题色 | `#0f766e` | 首页欢迎卡渐变、登录卡按钮/logo、快捷卡顶边 |
| mock 账号注入（构建期） | 空 | `VITE_MOCK_USER` / `VITE_MOCK_PASSWORD`，不落仓 |

启动与构建：

```bash
cd _frontend/z-security-baseline-suit
npm install
npm run dev      # http://localhost:3051（需先起后端 8101）
npm run build    # 产出 dist/index.html
```

后端启动：`mvn -pl z-security-baseline-web spring-boot:run`（需先 `mvn install` 本仓 core/starter）。

## 六、已知限制

- **mock 登录，无真实鉴权**：账号由 `VITE_MOCK_USER / VITE_MOCK_PASSWORD` 构建期注入；`ProtectedShell` 只判断 `localStorage.token` 是否存在，后端接口无鉴权拦截。
- **无持久化**：评估报告、规则筛选等状态只存在页面内存，刷新即失；不落库、不做基线快照与历史差分。
- **只读探针受本机条件影响**：部分规则依赖本机命令/文件/权限（如 `auditd`、`systemctl`、特定配置文件），取不到事实时如实判 `UNKNOWN`（不扣分）；因此不同机器上的 findings 会不同。
- **规则库只读内置**：页面只展示 `BaselineEngine` 装载的三份内置 YAML 规则（linux / macos / windows），不支持在页面上传或编辑规则，也不提供整改执行（处置属 `z-security-response`）。
- **actuator 暴露面受限**：web 模块 `management.endpoints.web.exposure.include=health,info`，服务状态页上 `/actuator/mappings` 与 `/actuator/env` 两个跳转链接默认会 404（页面本身不受影响）。
- **`Status` 页用相对路径 `fetch('/actuator/health')`**：要求前后端同域（dev 下靠 vite proxy），分域部署会 404（此时降级为 UNKNOWN）。
- **`Status` 页每 10 秒轮询一次 actuator**，页面常开时会持续打后端。
- **规则/评估接口不做分页**：规则表与 findings 表在前端分页；规则条数增多时单次响应会变大。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 基线工作台（规则库 + 本机只读评估，四态齐全）/ 服务状态 / mock 登录 / 组件文档 + manifest |
