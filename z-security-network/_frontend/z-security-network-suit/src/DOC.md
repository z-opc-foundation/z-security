# z-security-network-suit

z-security-network（网络安全策略审计台）的**独立运行壳**（suit）：
登录、首页、网络安全审计工作台（样例规则表概览 + 策略审计 + 推断暴露面 + 首条命中匹配）、服务状态与组件文档。

- **npm 包名**：`@yuku123/z-security-network-suit`（`private: true`，**不发布 npm**）
- **宿主接入**：无（独立壳）。对外出口是 `src/index.js`（页面清单 + 文档页）
- **后端**：`z-security-network-web`（`/api/network/**`），dev proxy 把 `/api` 与 `/actuator`
  代理到 `http://localhost:8112`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite（应用层，基座内联进 bundle）

---

## 一、能力概览

路由前缀 `/z-security-network`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-network/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 网络安全审计工作台 | `/z-security-network/workbench` | `src/pages/NetworkWorkbench.jsx` | 读内置样例区域 / 规则表 / 分段策略；触发策略审计并展示统计、审计发现、推断暴露面与 Markdown 报告；按首条命中语义测试一条流量的匹配结果 |
| 服务状态 | `/z-security-network/status` | `src/StatusPage.jsx` + `src/Status.jsx` | 读 actuator 探针显示健康状态 / 构建信息，10 秒轮询 |
| 登录 | `/z-security-network/login` | `src/LoginPage.jsx` | mock 登录（在 `App.jsx` 里注册路由，不在路由表里） |
| 组件文档 | `/z-security-network/docs` | `src/pages/ComponentDoc.jsx` | 本文件渲染页（左侧 240px TOC + 右侧正文），**菜单最后一项** |

> 路由清单导出的名字是 **`routeTable`**（不是 `routes`），`src/App.jsx` 按这个名字消费。
> 请求封装在 `src/api.js`（`requestJson`：非 2xx 时读取响应体 `error` 字段抛错）。

## 二、导出面

```js
// 仓内出口（src/index.js）
import {menuItems, routeTable, appMeta, HomePage, LoginPage, ComponentDocPage} from './src/index.js'

// 单个页面（直接引源文件）
import NetworkWorkbench from './src/pages/NetworkWorkbench.jsx'
import StatusPage from './src/StatusPage.jsx'
```

`src/index.js` 是本壳**唯一的 barrel**：整份转发 `src/pages-manifest.jsx`，文档页统一以 `ComponentDocPage` 暴露。

## 三、API 端点

### 3.1 本壳实际调用的

| 方法 | 路径 | 调用位置 | 说明 |
|---|---|---|---|
| GET | `/api/network/sample` | `NetworkWorkbench` | 内置样例：`zones` / `defaultPolicy` / `rules` / `segmentation{forbidden, requiredFlows}` |
| POST | `/api/network/audit` | `NetworkWorkbench` | 空体即审计内置样例；返回 `summary` / `findings` / `exposure` / `markdown` |
| POST | `/api/network/match` | `NetworkWorkbench` | 请求体 `{src, dst, protocol, port}`；返回 `matchedRuleId` / `action` / `logRuleIds` / `defaultPolicy` / `note` |
| GET | `/actuator/health` | `Status` | 健康探针 |
| GET | `/actuator/info` | `Status` | 构建元信息 |
| GET | `/actuator/mappings` | `Status`（仅跳转链接） | HTTP 路由清单（未暴露，默认 404） |
| GET | `/actuator/env` | `Status`（仅跳转链接） | 环境变量与配置（未暴露，默认 404） |

### 3.2 `z-security-network-web` 提供的全部接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/network/health` | 健康检查 → `{"status":"UP","module":"z-security-network"}` |
| GET | `/api/network/sample` | 同 3.1 |
| POST | `/api/network/audit` | 同 3.1；请求体可选覆盖 `rules`（可带 `defaultPolicy`）与 `segmentation`；非法 JSON / 非法 CIDR / 非法端口 / 缺 action / order 重复 → `400` + `{"error":"..."}` |
| POST | `/api/network/match` | 同 3.1；非法 IP / 端口越界 / 非法协议 → `400` |
| GET | `/actuator/health` · `/actuator/info` | Spring Boot Actuator（仅暴露 health,info） |

审计口径（核心语义，界面文案与之一致）：

- **首条命中即停**：规则按 `order` 升序匹配，`LOG` 只记日志不终止；被前序规则完全覆盖且动作不同的规则判 `SHADOWED_RULE`（永不命中），动作相同判 `REDUNDANT_RULE`。
- **缺省策略未声明 `UNKNOWN`**：不假设 deny，报 `MISSING_DEFAULT_DENY`（HIGH）；`/match` 无命中时不给动作结论。
- **暴露面是规则推断（`inferred=true`）**：仅依据规则源/区域推断，不做真实可达性探测；管理/数据面端口公网可达判 CRITICAL，80/443 判 INFO。
- **分段**：放行规则命中 `forbidden` 区域对判 `SEGMENTATION_VIOLATION`（HIGH）；`requiredFlows` 无放行覆盖只报 `REQUIRED_FLOW_MISSING`（INFO，配置缺口不算漏洞）。

内置样例刻意包含 12 条问题规则（全放行 R-12、管理端口暴露 R-03/R-07、遮蔽 R-08、冗余 R-09、分段违规 R-06/R-07、无日志 R-03/R-06/R-12 等），审计结果为 13 条发现（critical 4 / high 4 / medium 4 / info 1）、6 条推断暴露面。

## 四、页面说明

### 4.1 首页

登录后着陆页。顶部欢迎语读 `localStorage.userInfo`；下方按 `menuItems`（剔除自身）渲染快捷入口卡片，点击即 `navigate(m.key)`。

### 4.2 网络安全审计工作台

三块：**内置样例概览**（`GET /api/network/sample`）、**策略审计**（`POST /api/network/audit`）、**规则命中测试**（`POST /api/network/match`）。

四态：

- **loading**：样例首次加载显示 `Skeleton`；审计进行中按钮 `loading`，无历史结果时显示 `Skeleton`；匹配请求按钮 `loading`。
- **error**：三块均用 `Alert type="error"` 展示错误信息（读响应体 `error` / `message`），样例与审计带**重试**按钮。样例请求走 `AbortController` + 请求序号，过期响应丢弃。
- **empty**：样例无区域/规则时显示 `Empty`；未审计时显示引导 `Empty`；发现 / 暴露面 / 禁用对 / 必需通路 / 区域 / 规则无行时各自 `Empty`；未做匹配测试时显示引导 `Empty`。
- **normal**：样例区含 `Descriptions`（区域数 / 规则数 / 缺省策略 Tag）、区域 `Table`、规则 `Table`（顺序 / 规则 / 名称 / 区域 / 源→目的 / 协议 / 端口 / 动作 / 日志 / 启用）、分段禁用对与必需通路两张小表；审计区含 10 个统计卡片（规则数 / 发现总数 / 严重 / 高 / 中 / 提示 / 暴露服务 / 遮蔽规则 / 冗余规则 / 分段违规）、发现 `Table`（级别 / 类型 / 规则 / 依据 / 整改建议）、暴露面 `Table`（规则 / 路径 / 协议端口 / 敏感度 / 结论性质固定展示「规则推断」）、可折叠 Markdown 报告；匹配区展示输入、命中规则、动作、命中前 LOG 规则、缺省策略与说明。

### 4.3 服务状态

读 `/actuator/health` + `/actuator/info`，展示健康状态、构建版本、构建时间，并列出 actuator 常用端点跳转；后端未起时降级为 UNKNOWN，每 10 秒轮询。

### 4.4 登录

**mock 登录**：账号由构建期注入 `VITE_MOCK_USER / VITE_MOCK_PASSWORD`（未注入时提示未配置），成功后写 `localStorage.token`（值形如 `mock-admin`）与 `localStorage.userInfo`，整页跳 `/z-security-network/home`。

### 4.5 组件文档

本文件。内容以 `?raw` 在编译期内联，零额外请求；左侧 240px TOC 随滚动联动。

## 五、配置

| 配置项 | 默认值 | 说明 |
|---|---|---|
| dev server port | `3062` | `vite.config.js` 的 `server.port` |
| dev proxy `/api` | `http://localhost:8112` | 指向 `z-security-network-web`；可用 `SUIT_WEB_TARGET` 覆盖 |
| dev proxy `/actuator` | `http://localhost:8112` | 同上 |
| `LOCAL_SIBLINGS=1` | 关 | 开启后走 `alias` 指向工作区 `z-frontend-common` 源码 |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |
| `appTitle` | `网络安全审计台` | `App.jsx` 里 `AppLayout` 的标题（主题色 `#0e7490`） |
| `appShort` | `z-security-network` | `AppLayout` 短名 |

## 六、已知限制

- **登录是 mock**，没有真实鉴权；`ProtectedShell` 只判断 `localStorage.token` 是否存在。
- **无持久化**：审计结果与匹配结果只存在页面内存中，刷新即丢；后端不落库。
- **只基于内置样例**：页面不做规则表编辑 / 上传，审计与匹配都针对后端内置样例；自定义规则表只能直接调 `POST /api/network/audit`。
- **暴露面是规则推断**：界面上暴露面固定标注「规则推断」，不代表实测可达；不做任何主动探测或连通性验证。
- **规则匹配忽略区域**：`/match` 只按地址 / 协议 / 端口首条命中，不校验 fromZone→toZone 的路径。
- **actuator 仅暴露 health,info**：服务状态页上 `/actuator/mappings` 与 `/actuator/env` 两个跳转链接默认 404（页面只 fetch health 与 info）。
- `Status` 页用相对路径 `fetch('/actuator/health')`，要求前后端同域（或 dev proxy）；分域部署会 404。
- `Status` 页 10 秒轮询 actuator，页面常开时会持续打后端。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 网络安全审计工作台（样例规则表概览 + 策略审计 + 推断暴露面 + 命中测试）/ 服务状态 / mock 登录 / 组件文档 |
