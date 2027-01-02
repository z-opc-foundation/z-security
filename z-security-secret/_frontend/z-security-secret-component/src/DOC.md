# z-security-secret-suit

z-security-secret（凭据泄露检测台）的**独立运行壳**（suit）：
登录、首页、凭据泄露工作台（规则库 / 内置样例概览 + 掩码扫描与准入闸）与组件文档。

- **npm 包名**：`@yuku123/z-security-secret-suit`（`private: true`，**不发布 npm**）
- **宿主接入**：无（独立壳）。对外出口是 `src/index.js`（页面清单 + 文档页）
- **后端**：`z-security-secret-web`（`/api/secret/**`），dev proxy 把 `/api` 与 `/actuator`
  代理到 `http://localhost:8113`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite（应用层，基座内联进 bundle）

---

## 一、能力概览

路由前缀 `/z-security-secret`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-secret/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 凭据泄露工作台 | `/z-security-secret/workbench` | `src/pages/SecretWorkbench.jsx` | 读规则库与内置样例清单；扫描内置样例或提交自定义 JSON，展示准入结论（FAIL / REVIEW / PASS）、统计、阻断项表、待复核表、已忽略清单（含原因） |
| 登录 | `/z-security-secret/login` | `src/LoginPage.jsx` | mock 登录（在 `App.jsx` 里注册路由，不在路由表里） |
| 组件文档 | `/z-security-secret/docs` | `src/pages/ComponentDoc.jsx` | 本文件渲染页（左侧 240px TOC + 右侧正文），**菜单最后一项** |

> 路由清单导出的名字是 **`routeTable`**（不是 `routes`），`src/App.jsx` 按这个名字消费。
> 请求封装在 `src/api.js`（`requestJson`：非 2xx 时读取响应体 `error` 字段抛错）。

## 二、导出面

```js
// 仓内出口（src/index.js）
import {menuItems, routeTable, appMeta, HomePage, LoginPage, ComponentDocPage} from './src/index.js'

// 单个页面（直接引源文件）
import SecretWorkbench from './src/pages/SecretWorkbench.jsx'
```

`src/index.js` 是本壳**唯一的 barrel**：整份转发 `src/pages-manifest.jsx`，文档页统一以 `ComponentDocPage` 暴露。

## 三、API 端点

### 3.1 本壳实际调用的

| 方法 | 路径 | 调用位置 | 说明 |
|---|---|---|---|
| GET | `/api/secret/rules` | `SecretWorkbench` | 规则清单（ruleId / name / kind / severity / enabled / entropyRule / pattern / 熵阈值） |
| GET | `/api/secret/sample` | `SecretWorkbench` | 内置扫描目标清单（只给 path / sourceType，**不下发 content 原文**） |
| POST | `/api/secret/scan` | `SecretWorkbench` | 空体 ⇒ 扫描内置样例；或 `{"targets":[{"path":"...","content":"...","sourceType":"..."}],"ruleIds":["..."]}`；返回 `gateVerdict` / `summary` / `findings` / `ignored` |
| GET | `/actuator/health` | 运维探针 | Spring Boot Actuator |

### 3.2 `z-security-secret-web` 提供的全部接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/secret/health` | 健康检查 → `{"status":"UP","module":"z-security-secret"}` |
| GET | `/api/secret/rules` | 同 3.1 |
| GET | `/api/secret/sample` | 同 3.1 |
| POST | `/api/secret/scan` | 同 3.1；非法 JSON / 顶层非对象 / 未知规则 / 缺 targets 或缺 path、content / 非法 sourceType → `400` + `{"error":"..."}`（错误体不回显请求体内容） |
| POST | `/api/secret/mask` | `{"value":"..."}` → 只返回 `masked`（掩码）与 `fingerprint`（SHA-256 前 12 位），**不回显原文** |
| GET | `/actuator/health` · `/actuator/info` | Spring Boot Actuator（仅暴露 health,info） |

`findings` 是未命中白名单的命中（含阻断项与待复核项），`ignored` 是命中白名单的命中（`ignored=true` + `ignoreReason`）。
每条 finding 的证据字段只有 `maskedValue` / `contextMasked` / `fingerprint`；`verified` 恒为 `false`，文案固定「结构命中，未联网验证有效性」。

## 四、页面说明

### 4.1 首页

登录后着陆页。顶部欢迎语读 `localStorage.userInfo`；下方按 `menuItems`（剔除自身）渲染快捷入口卡片，点击即 `navigate(m.key)`。

### 4.2 凭据泄露工作台

两块：**规则库与内置样例概览**（并行加载 `GET /api/secret/rules` 与 `GET /api/secret/sample`）与**凭据扫描与准入闸**（`POST /api/secret/scan`）。

- 顶部：准入结论 `Tag`（FAIL 红 / REVIEW 金 / PASS 绿）+ 统计（文件 / 命中 / 临界 / 高 / 中 / 低 / 已忽略 / 熵可疑）。
- 三张表：**阻断项表**（masked 值 + fingerprint + 已掩码上下文）、**待复核表**（熵可疑与 MEDIUM 以下）、**已忽略清单**（含忽略原因）。
- 操作：「扫描内置样例」按钮（POST 空体）与自定义 JSON 输入框（可选，含「扫描自定义 JSON」「清空自定义 JSON」）。

四态：

- **loading**：概览首次加载显示 `Skeleton`；扫描进行中按钮 `loading`，无历史结果时显示 `Skeleton`。
- **error**：两块都用 `Alert type="error"` 展示错误信息（读响应体 `error` / `message`），带**重试**按钮（自增 `overviewRetry` 或按上次 payload 重跑扫描）。请求全部走 `AbortController` + 请求序号，过期响应直接丢弃。
- **empty**：概览为空显示 `Empty`；未扫描时显示引导 `Empty`；扫描结果零命中零忽略时显示 `Empty`；三张表无行时各自显示对应 `Empty`。
- **normal**：规则统计、样例目标标签清单、可折叠规则表（regex 可回显）；扫描结果含结论 `Tag`、统计行、三张明细表。

### 4.3 登录

**mock 登录**：账号由构建期注入 `VITE_MOCK_USER / VITE_MOCK_PASSWORD`（未注入时提示未配置），成功后写 `localStorage.token`（值形如 `mock-admin`）与 `localStorage.userInfo`，整页跳 `/z-security-secret/home`。

### 4.4 组件文档

本文件。内容以 `?raw` 在编译期内联，零额外请求；左侧 240px TOC 随滚动联动。

## 五、配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| dev server port | `3063` | `vite.config.js` 的 `server.port` |
| dev proxy `/api` | `http://localhost:8113` | 指向 `z-security-secret-web`；可用 `SUIT_WEB_TARGET` 覆盖 |
| dev proxy `/actuator` | `http://localhost:8113` | 同上 |
| `LOCAL_SIBLINGS=1` | 关 | 开启后走 `alias` 指向工作区 `z-frontend-common` 源码 |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |
| `appTitle` | `凭据泄露检测台` | `App.jsx` 里 `AppLayout` 的标题（主题色 `#9d174d`） |
| `appShort` | `z-security-secret` | `AppLayout` 短名 |

## 六、已知限制

- **登录是 mock**，没有真实鉴权；`ProtectedShell` 只判断 `localStorage.token` 是否存在。
- **无持久化**：扫描结果只存在页面内存中，刷新即丢；后端不落库、不存档历史扫描。
- **不联网验证**：`verified` 恒为 `false`，页面不展示任何「有效 / 失效」结论；结构命中不等于有效，熵可疑不等于无效。
- **不回显原文**：工作台只展示掩码值与指纹；`/sample` 不下发 content，因此页面不展示样例原文。
- **前端不做规则编辑**：规则库与白名单来自后端内置 YAML，改规则需改 YAML 重启。
- **不做代码仓库集成 / 历史扫描**：本仓只吃注入内容（页面提供自定义 JSON 输入框）。
- **熵可疑不能单独判 FAIL**：只有未忽略的结构命中且级别为 CRITICAL/HIGH 才会出现 FAIL。
- `actuator` 仅暴露 health,info，本壳没有单独的服务状态页。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 凭据泄露工作台（规则库与样例概览 + 掩码扫描与准入闸）/ mock 登录 / 组件文档 |
