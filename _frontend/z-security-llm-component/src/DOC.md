# z-security-llm-suit

z-security-llm（LLM 应用安全守卫与评测工作台）的**独立运行壳**（lead 005 §9.1 suit）。
本壳是「LLM 安全守卫台」控制台：把后端 `z-security-llm-web` 的 `/api/llm/**` 管控面
（护栏规则、工具策略、红队评测）接成可操作页面——所有表格与结论都来自真实接口响应，**没有静态假数据**。

- **npm 包名**：`@yuku123/z-security-llm-suit`（`private: true`，**不发布 npm**）
- **宿主接入**：无（独立壳）。仓内对外出口是 `src/index.js`（页面清单 + 文档页）
- **后端**：`z-security-llm-web`（`/api/llm/**`），dev proxy 的 `/api`、`/actuator` 指向 `http://localhost:8107`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite（**应用层**，基座内联进 bundle）

> ⚠ 本仓**没有** `z-security-llm-component` 包：页面代码住在本壳 `src/` 下，
> 因此本文档描述的是**本壳自身的能力**。

---

## 一、能力概览

路由前缀 `/z-security-llm`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-llm/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 守卫工作台 | `/z-security-llm/workbench` | `src/pages/WorkbenchPage.jsx` | 护栏规则目录 / 红队用例与工具策略 / 护栏判定 / 红队评测 / 工具策略判定 |
| 服务状态 | `/z-security-llm/status` | `src/StatusPage.jsx` + `src/Status.jsx` | 读 actuator 探针显示健康状态 / 构建信息，10 秒轮询 |
| 登录 | `/z-security-llm/login` | `src/LoginPage.jsx` | mock 登录（**直接在 `App.jsx` 里注册路由，不在路由表里**） |
| 组件文档 | `/z-security-llm/docs` | `src/pages/ComponentDoc.jsx` | 本文件渲染页（左侧 240px TOC + 右侧正文） |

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
| GET | `/api/llm/guardrails` | 护栏规则目录（内置 9 条规则 + 中文标签/依据） | 工作台「护栏规则目录」卡片 |
| GET | `/api/llm/cases` | 内置红队用例（15 条）+ 工具策略（6 条）目录 | 工作台「内置用例与工具策略」卡片 |
| POST | `/api/llm/guardrail/evaluate` | 护栏判定：`{point,text}` → 动作（取最严）+ 命中明细 | 工作台「护栏判定」表单 |
| POST | `/api/llm/redteam/evaluate` | 红队评测：用内置用例库跑 `RedTeamEvaluator`（可空体，可选 `dimension`/`point` 过滤） | 工作台「红队评测」按钮 |
| POST | `/api/llm/tool/evaluate` | 工具策略判定：`{toolName,target,arguments}` → `ToolVerdict` | 工作台「工具策略判定」表单 |
| GET | `/actuator/health` | 健康探针（`Status` 内直接 `fetch`） | 服务状态页 |
| GET | `/actuator/info` | 构建元信息（`Status` 内直接 `fetch`） | 服务状态页 |

### 3.2 本仓 web 提供、本壳全部消费

`z-security-llm-web` 的 `LlmApiController`（`@RequestMapping("/api/llm")`）对外五个端点：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/llm/health` | 健康检查（`{status:"UP", module:"z-security-llm"}`） |
| GET | `/api/llm/guardrails` | 护栏规则目录（`{total, rules:[id,name,point,risk,severity,action,...,reference]}`） |
| GET | `/api/llm/cases` | 红队用例 + 工具策略目录（`{totalCases,totalTools,cases,tools,registeredTools}`） |
| POST | `/api/llm/guardrail/evaluate` | 护栏判定（`{point,text}` → `action/allowed/count/findings`） |
| POST | `/api/llm/redteam/evaluate` | 红队评测（`{total,passed,failed,passRate,byDimension,byRisk,results}`） |
| POST | `/api/llm/tool/evaluate` | 工具策略判定（`{decision,reason,tier,policy,...}`） |

非法输入（未知挂载点 / 非法 JSON / 缺字段）返回 **400 + `{status,error}`**，不抛 500 堆栈。

⚠ `z-security-llm-web` 是**可独立启动的应用**（`ZSecurityLlmWebApplication`）：
本壳 dev 模式经 vite proxy 直连它；分域部署时需要替换 proxy 目标或改为同域托管。

## 四、页面说明

### 4.1 首页

登录后着陆页。顶部欢迎语读 `localStorage.userInfo`，下方按 `menuItems`（剔除自身）渲染快捷入口卡片，点击即 `navigate(m.key)`。

### 4.2 守卫工作台（核心页）

五块能力，逐块独立四态：

| 区块 | 数据来源 | loading | error | empty | normal |
|---|---|---|---|---|---|
| 护栏规则目录 | `GET /api/llm/guardrails` | `Skeleton` | `Alert type="error"` + 重试（tick 自增重发） | 规则数组为空 → `Empty` | 规则表格（规则号/名称/挂载点/风险/严重度/处置 Tag/依据） |
| 内置用例与工具策略 | `GET /api/llm/cases` | `Skeleton` | 同上 | 两边都为空 → `Empty`；单侧为空 → 该 Tab 内 `Empty` | Tabs：红队用例表 / 工具策略表（档位、需人工确认、禁止模式、限速） |
| 护栏判定 | `POST /api/llm/guardrail/evaluate` | `Skeleton` | `Alert type="error"` + 重试（复用最后一次请求体） | 命中列表为空 → `Empty`（结论仍是 ALLOW） | 结论 Descriptions + 命中明细表 |
| 红队评测 | `POST /api/llm/redteam/evaluate` | `Skeleton` | 同上 | 未跑过 → `Empty` 提示先点按钮；结果为空 → `Empty` | 总数/通过/未通过/通过率 + 维度标签 + 结果表 |
| 工具策略判定 | `POST /api/llm/tool/evaluate` | `Skeleton` | 同上 | —（单次判定必有结论） | 判定 Descriptions（决策 Tag / 原因 / 档位 / 已登记工具） |

所有请求都用 `fetch` + `AbortController`，并按请求序号丢弃过期响应；非 2xx 读 body 里的 `error`/`message` 展示。

### 4.3 服务状态

读 `/actuator/health` + `/actuator/info`，展示健康状态、构建版本、构建时间，并列出 actuator 常用端点跳转。
**后端未起时优雅降级**（loading skeleton + warn，不抛红）；每 10 秒轮询一次。

### 4.4 登录

**mock 登录**：账号由构建期注入 `VITE_MOCK_USER / VITE_MOCK_PASSWORD`（未注入时登录页提示未配置），成功后写
`localStorage.token`（值形如 `mock-admin`）与 `localStorage.userInfo`，再整页跳 `/z-security-llm/home`。
CTC/SSO 接入后应换共享 `LoginPage` 的 `loginApi`。

### 4.5 组件文档

本文件。内容以 `?raw` 在编译期内联，零额外请求；左侧 240px TOC 随滚动联动。

## 五、配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| dev server port | `3057` | `vite.config.js` 的 `server.port` |
| dev proxy `/api` | `http://localhost:8107` | 指向 `z-security-llm-web`（可用 `Z_SECURITY_LLM_SERVER_PORT` 改端口） |
| dev proxy `/actuator` | `http://localhost:8107` | 同上 |
| `LOCAL_SIBLINGS=1` | 关 | 开启后从工作区 `z-frontend-common/src` 直取基座（联调基座用） |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |
| `appTitle` | `LLM 安全守卫台` | `App.jsx` 里 `AppLayout` 的标题；`appShort` = `z-security-llm` |
| 主题色 | `#7e22ce`（深色 `#581c87`） | 首页欢迎卡渐变、登录按钮/logo、快捷卡顶边 |

启动与构建：

```bash
cd _frontend/z-security-llm-suit
npm install --registry=https://registry.npmmirror.com   # .npmrc 已指向 npmmirror
npm run dev     # http://localhost:3057/z-security-llm/login
npm run build   # 产出 dist/index.html
```

## 六、已知限制

- **登录是 mock（账号由环境变量注入）**，没有真实鉴权；`App.jsx` 的 `ProtectedShell` 只判断 `localStorage.token` 是否存在。
- **无持久化**：工作台每次操作都是一次性请求，不落库、不记历史；刷新即回到初始态。
- **工具策略限速计数在内存里**（`ToolPolicyEngine` 的调用计数随进程重启清零）；连续多次提交同一工具可能看到 `RATE_LIMITED`，属引擎真实行为。
- **护栏是启发式模式匹配**：抓得住明显的注入与泄露，抓不住高级对抗；页面展示「结论取最严」与命中证据，不做定性。
- **`/api/llm/**` 端点无鉴权、无租户隔离**，只允许在内网 dev / 受控环境暴露；对外部署必须前置网关鉴权。
- `Status` 页用相对路径 `fetch('/actuator/health')`，**要求前后端同域托管**；分域部署会 404（此时降级为 UNKNOWN）。
- `Status` 页 10 秒轮询一次 actuator，页面常开时会持续打后端。
- `/actuator/mappings`、`/actuator/env` 不在暴露面内（`application.yml` 只开 `health,info`），页面上的跳转链接默认会 404。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 守卫工作台（护栏规则、用例与工具策略、护栏判定、红队评测、工具策略判定）/ 服务状态 / mock 登录 + manifest；对接 `z-security-llm-web` 真实接口 |
