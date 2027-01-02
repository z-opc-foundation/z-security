# z-security-threatmodel-suit

z-security-threatmodel（威胁建模与风险评估工作台）的**独立运行壳**（lead 005 §9.1 suit）。
本壳是「威胁建模台」控制台：把后端 `z-security-threatmodel-web` 的 `/api/threatmodel/**` 管控面
（示例 DFD、DFD 分析、STRIDE 候选威胁、覆盖矩阵、风险报告）接成可操作页面——所有表格与报告都来自真实接口响应，**没有静态假数据**。

- **npm 包名**：`@yuku123/z-security-threatmodel-suit`（`private: true`，**不发布 npm**）
- **宿主接入**：无（独立壳）。仓内对外出口是 `src/index.js`（页面清单 + 文档页）
- **后端**：`z-security-threatmodel-web`（`/api/threatmodel/**`），dev proxy 的 `/api`、`/actuator` 指向 `http://localhost:8108`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite（**应用层**，基座内联进 bundle）

> ⚠ 本仓**没有** `z-security-threatmodel-component` 包：页面代码住在本壳 `src/` 下，
> 因此本文档描述的是**本壳自身的能力**。

---

## 一、能力概览

路由前缀 `/z-security-threatmodel`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-threatmodel/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 建模工作台 | `/z-security-threatmodel/workbench` | `src/pages/WorkbenchPage.jsx` | 内置示例 DFD / DFD JSON 编辑 / 威胁建模分析 / 候选威胁清单 / 缓解措施 / Markdown 报告 / 控制矩阵 CSV |
| 服务状态 | `/z-security-threatmodel/status` | `src/StatusPage.jsx` + `src/Status.jsx` | 读 actuator 探针显示健康状态 / 构建信息，10 秒轮询 |
| 登录 | `/z-security-threatmodel/login` | `src/LoginPage.jsx` | mock 登录（**直接在 `App.jsx` 里注册路由，不在路由表里**） |
| 组件文档 | `/z-security-threatmodel/docs` | `src/pages/ComponentDoc.jsx` | 本文件渲染页（左侧 240px TOC + 右侧正文） |

> ⚠ 本壳的路由清单导出的名字是 **`routeTable`**（不是 `routes`）——`src/App.jsx` 按这个名字消费，
> 改名字会直接让壳起不来。新增路由时沿用 `routeTable`。

## 二、导出面

```js
// 仓内出口（src/index.js）
import {menuItems, routeTable, appMeta, ComponentDocPage} from './src/index.js'

// 单个页面（直接引源文件）
import HomePage from './src/HomePage.jsx'
import WorkbenchPage from './src/pages/WorkbenchPage.jsx'
import StatusPage from './src/StatusPage.jsx'
```

`src/index.js` 是本壳**唯一的 barrel**：把 `src/pages-manifest.jsx` 的清单整份转发，再具名再导出 `ComponentDocPage`
（与其它仓「文档页统一叫 `ComponentDocPage`」的口径一致，宿主/主壳可以按同一个名字取）。

## 三、API 端点

### 3.1 本壳实际调用的

| 方法 | 路径 | 说明 | 调用位置 |
|---|---|---|---|
| GET | `/api/threatmodel/sample` | 内置示例 DFD（name/elements/flows + 元素类型标签 + 模板库条数） | 工作台「内置示例 DFD」卡片（并填入输入框） |
| POST | `/api/threatmodel/analyze` | DFD JSON（可选 `mitigations` 数组）→ 候选威胁 / 覆盖矩阵 / 风险登记册 | 工作台「开始威胁建模」按钮 |
| GET | `/actuator/health` | 健康探针（`Status` 内直接 `fetch`） | 服务状态页 |
| GET | `/actuator/info` | 构建元信息（`Status` 内直接 `fetch`） | 服务状态页 |

### 3.2 本仓 web 提供、本壳全部消费

`z-security-threatmodel-web` 的 `ThreatmodelApiController`（`@RequestMapping("/api/threatmodel")`）对外三个端点：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/threatmodel/health` | 健康检查（`{status:"UP", module:"z-security-threatmodel"}`） |
| GET | `/api/threatmodel/sample` | 内置示例 DFD（可直接回贴给 `/analyze`） |
| POST | `/api/threatmodel/analyze` | 威胁建模：`{name,elements,flows[,mitigations]}` → `{systemName,topLevel,threatCount,candidateCount,coverageRatio,uncoveredThreats,byCategory,byLevel,threats,matrix,markdown,matrixCsv}` |

`/analyze` 的响应字段口径：

- `threats`：按风险等级从高到低排序（CRITICAL → LOW），每条含 `category/categoryLabel`、`targetElementId`、`flowId`、
  `attackVector`、`description`、`confidence`、`candidate`（本仓产出**全部是候选**）、`level/levelLabel`、`dread`（五维 + 均值）。
- `matrix`：`{threatCount,mitigationCount,uncoveredThreats,uncoveredCount,coverageRatio,mitigations}`。
- `markdown` / `matrixCsv`：core 的 `MarkdownReportWriter` / `ControlMatrixCsvWriter` 原始产物。

非法输入（DFD 缺字段 / 非法元素类型 / 非法 mitigations / 非法 JSON）返回 **400 + `{status,error}`**，不抛 500 堆栈。

⚠ `z-security-threatmodel-web` 是**可独立启动的应用**（`ZSecurityThreatmodelWebApplication`）：
本壳 dev 模式经 vite proxy 直连它；分域部署时需要替换 proxy 目标或改为同域托管。

## 四、页面说明

### 4.1 首页

登录后着陆页。顶部欢迎语读 `localStorage.userInfo`，下方按 `menuItems`（剔除自身）渲染快捷入口卡片，点击即 `navigate(m.key)`。

### 4.2 建模工作台（核心页）

| 区块 | 数据来源 | loading | error | empty | normal |
|---|---|---|---|---|---|
| 内置示例 DFD | `GET /api/threatmodel/sample` | `Skeleton` | `Alert type="error"` + 重试（tick 自增重发） | 元素与流皆为空 → `Empty` | Descriptions（系统名/元素/流/模板库）+ 元素类型标签 |
| DFD 输入 | 本地 state（初值 = 示例 DFD 的 JSON） | — | 本地 JSON 解析失败 → `Alert type="warning"`（不发请求） | — | 可编辑 TextArea（等宽字体）+「载入示例」「开始威胁建模」 |
| 建模结果 | `POST /api/threatmodel/analyze` | `Skeleton` | `Alert type="error"` + 重试（复用最后一次请求体） | 未分析过 → `Empty` 提示先提交；`threatCount=0` → `Empty` 说明没有数据流 | 结论 Descriptions + 类别/等级标签 + 未覆盖威胁清单 + Tabs（候选威胁清单 / 缓解措施 / Markdown 报告 / 控制矩阵 CSV） |

所有请求都用 `fetch` + `AbortController`，并按请求序号丢弃过期响应；非 2xx 读 body 里的 `error`/`message` 展示。
「未覆盖的威胁」为空时展示 `Alert type="success"`（全部已有已落实措施），非空时逐个 `Tag color="red"` 列出。

### 4.3 服务状态

读 `/actuator/health` + `/actuator/info`，展示健康状态、构建版本、构建时间，并列出 actuator 常用端点跳转。
**后端未起时优雅降级**（loading skeleton + warn，不抛红）；每 10 秒轮询一次。

### 4.4 登录

**mock 登录**：账号由构建期注入 `VITE_MOCK_USER / VITE_MOCK_PASSWORD`（未注入时登录页提示未配置），成功后写
`localStorage.token`（值形如 `mock-admin`）与 `localStorage.userInfo`，再整页跳 `/z-security-threatmodel/home`。
CTC/SSO 接入后应换共享 `LoginPage` 的 `loginApi`。

### 4.5 组件文档

本文件。内容以 `?raw` 在编译期内联，零额外请求；左侧 240px TOC 随滚动联动。

## 五、配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| dev server port | `3058` | `vite.config.js` 的 `server.port` |
| dev proxy `/api` | `http://localhost:8108` | 指向 `z-security-threatmodel-web`（可用 `Z_SECURITY_THREATMODEL_SERVER_PORT` 改端口） |
| dev proxy `/actuator` | `http://localhost:8108` | 同上 |
| `LOCAL_SIBLINGS=1` | 关 | 开启后从工作区 `z-frontend-common/src` 直取基座（联调基座用） |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |
| `appTitle` | `威胁建模台` | `App.jsx` 里 `AppLayout` 的标题；`appShort` = `z-security-threatmodel` |
| 主题色 | `#1d4ed8`（深色 `#1e40af`） | 首页欢迎卡渐变、登录按钮/logo、快捷卡顶边 |

启动与构建：

```bash
cd _frontend/z-security-threatmodel-suit
npm install --registry=https://registry.npmmirror.com   # .npmrc 已指向 npmmirror
npm run dev     # http://localhost:3058/z-security-threatmodel/login
npm run build   # 产出 dist/index.html
```

## 六、已知限制

- **登录是 mock（账号由环境变量注入）**，没有真实鉴权；`App.jsx` 的 `ProtectedShell` 只判断 `localStorage.token` 是否存在。
- **无持久化**：每次分析都在内存里现算，刷新页面即回到示例 DFD；不落库、不记分析历史。
- **产出是「候选攻击面」**：STRIDE 推导全部标 `candidate=true`，置信度是启发式初值，**必须人工复核**；页面不做定性。
- **DFD 可视化未实现**（M2 项）：本壳只提供 JSON 文本编辑，没有图形化 DFD 编辑器。
- **`mitigations` 需要手工写进请求体**：默认示例不带措施，所以首次覆盖率多为 0%；威胁号（TH-xxx）在每次分析时按流顺序生成。
- **`/api/threatmodel/**` 端点无鉴权、无租户隔离**，只允许在内网 dev / 受控环境暴露；对外部署必须前置网关鉴权。
- `Status` 页用相对路径 `fetch('/actuator/health')`，**要求前后端同域托管**；分域部署会 404（此时降级为 UNKNOWN）。
- `Status` 页 10 秒轮询一次 actuator，页面常开时会持续打后端。
- `/actuator/mappings`、`/actuator/env` 不在暴露面内（`application.yml` 只开 `health,info`），页面上的跳转链接默认会 404。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 建模工作台（示例 DFD、DFD 分析、候选威胁清单、缓解措施、Markdown 报告、控制矩阵 CSV）/ 服务状态 / mock 登录 + manifest；对接 `z-security-threatmodel-web` 真实接口 |
