# z-security-cloud-suit

z-security-cloud（云安全态势与权限治理工作台）的**独立运行壳**（suit）：
登录、首页、云安全态势工作台（CSPM 配置态势 / CIEM 权限治理 / 公网暴露路径 / UNKNOWN 单列 / 内置样例）、服务状态与组件文档。

- **npm 包名**：`@yuku123/z-security-cloud-suit`（`private: true`，**不发布 npm**）
- **宿主接入**：无（独立壳）。对外出口是 `src/index.js`（页面清单 + 文档页）
- **后端**：`z-security-cloud-web`（`/api/cloud/**`），dev proxy 把 `/api` 与 `/actuator`
  代理到 `http://localhost:8114`
- **技术栈**：React 19 + antd 6 + react-router-dom 7 + vite 6（应用层，基座内联进 bundle）

---

## 一、能力概览

路由前缀 `/z-security-cloud`，菜单与路由都在 `src/pages-manifest.jsx` 里声明，`src/App.jsx` 读数组自己组装。

| 页面 | 路由 | 源文件 | 能力 |
|------|------|--------|------|
| 首页 | `/z-security-cloud/home` | `src/HomePage.jsx` | 欢迎语 + 按 `menuItems` 渲染的快捷入口卡片 |
| 云安全态势工作台 | `/z-security-cloud/workbench` | `src/pages/CloudWorkbench.jsx` | 调 `/api/cloud/sample` 与 `POST /api/cloud/audit`：顶部统计卡（资源 / 检查条数 / FAIL 发现 / CRITICAL·HIGH / PASS·UNKNOWN / 通过率）；FAIL 发现表、暴露路径表、UNKNOWN 清单、CIEM 权限治理（主体表 + 不可评估提示 + 最小权限剪裁建议）；折叠区含 PASS 清单 / Markdown 报告与内置样例（资源快照 / 调用记录） |
| 服务状态 | `/z-security-cloud/status` | `src/StatusPage.jsx` + `src/Status.jsx` | 读 actuator 探针显示健康状态 / 构建信息，10 秒轮询 |
| 登录 | `/z-security-cloud/login` | `src/LoginPage.jsx` | mock 登录（在 `App.jsx` 里注册路由，不在路由表里） |
| 组件文档 | `/z-security-cloud/docs` | `src/pages/ComponentDoc.jsx` | 本文件渲染页（左侧 240px TOC + 右侧正文），**菜单最后一项** |

> 路由清单导出的名字是 **`routeTable`**（不是 `routes`），`src/App.jsx` 按这个名字消费。
> 请求封装在 `src/api.js`（`requestJson`：非 2xx 时读取响应体 `error` 字段抛错）。

## 二、导出面

```js
// 仓内出口（src/index.js）
import {menuItems, routeTable, appMeta, HomePage, LoginPage, ComponentDocPage} from './src/index.js'

// 单个页面（直接引源文件）
import CloudWorkbench from './src/pages/CloudWorkbench.jsx'
import StatusPage from './src/StatusPage.jsx'
```

`src/index.js` 是本壳**唯一的 barrel**：整份转发 `src/pages-manifest.jsx`，文档页统一以 `ComponentDocPage` 暴露。

## 三、后端 API 契约（工作台消费的）

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/cloud/health` | GET | `{"status":"UP","module":"z-security-cloud"}` |
| `/api/cloud/sample` | GET | `{ok, snapshot, usage, counts}`：内置快照（16 资源）+ 调用记录（4 principal / 7 动作） |
| `/api/cloud/audit` | POST | 请求体可空（审计内置样例）或 `{snapshot:{resources:[...]}, usage:{...}}`；返回 `{ok, summary, findings, checks, passed, unknownItems, exposurePaths, ciem, markdown}`；非法输入 400 + `{ok:false,error}` |
| `/api/cloud/ciem/analyze` | POST | 请求体 `{principals:[...]}` 或 `{resources:[...]}`（IAM 资源）+ 可选 `usage`；不可评估主体记 `unassessable` |

`summary` 字段：`resources / checks / totalFindings / critical / high / medium / low / info / passed / unknown / passRate / passRateDenominator / passRateBasis / exposurePaths`。

## 四、核心口径（页面展示中同样遵守）

1. **只读快照推演**：不连任何云 API、不主动探测、不回写；所有结论 `inferred`（配置推断而非实测）。
2. **缺字段 ≠ 合规**：检查所需字段缺失/不可解析 ⇒ `UNKNOWN`，不判 PASS、不计入通过率分母（`passRateDenominator = PASS + FAIL`），在 UNKNOWN 清单单列。
3. **严重级别静态声明**：CRITICAL/HIGH/MEDIUM/LOW/INFO 由检查项规则声明，不派生自 CVSS。
4. **授予 ≠ 使用**：`usage` 中无该 principal 的记录 ⇒ `unassessable`（不判未使用、也不视为安全，建议人工核对）。
5. **通配符判定**：`*:*` / `Action:"*"` ⇒ ANY_ADMIN_PERMISSION CRITICAL；前缀通配 / `Resource:"*"` ⇒ OVERLY_PERMISSIVE_POLICY HIGH；无法解析的动作 ⇒ UNKNOWN。
6. **公网暴露判定**：0.0.0.0/0 入站按端口敏感度分级（管理/数据端口 CRITICAL；80/443 INFO；其他 LOW）；存储桶 publicAcl / 未开 public access block ⇒ FAIL。

## 五、主题与配置

| 项 | 值 | 位置 |
|---|---|---|
| 路由前缀 | `/z-security-cloud` | `src/App.jsx` `ROUTE_PREFIX` |
| `appTitle` | `云安全态势台` | `src/App.jsx` `APP_TITLE` |
| `appShort` | `z-security-cloud` | `src/App.jsx` `appShort` |
| 主题色 | `#1d4ed8`（深蓝 `#1e3a8a`） | `App.jsx` / `HomePage.jsx` / `LoginPage.jsx` / `Status.jsx` / `CloudWorkbench.jsx` |
| dev 端口 | `3064` | `vite.config.js` |
| proxy | `/api`、`/actuator` → `http://localhost:8114`（`SUIT_WEB_TARGET` 可覆盖） | `vite.config.js` |
| mock 登录 | `VITE_MOCK_USER` / `VITE_MOCK_PASSWORD`（构建期注入，不落仓） | `src/LoginPage.jsx` |
| token 存储键 | `token` | `localStorage` |
| userInfo 存储键 | `userInfo` | `localStorage`，JSON 串；解析失败降级为 `{name: raw}` |

## 六、已知限制

- **登录是 mock**，没有真实鉴权；`ProtectedShell` 只判断 `localStorage.token` 是否存在。
- **无持久化**：页面状态只在内存；后端也不落库、不写盘、不连库。
- **工作台只读展示**：不提供快照编辑/提交表单；自定义快照审计走 `POST /api/cloud/audit`（见 3.2）。
- **内置样例是虚构数据**：16 个 AWS 风格资源 + 4 个 principal 调用记录；不连真实云 API、不做资源发现。
- **暴露路径是推断**：只基于快照里的安全组规则 + 挂载关系 + 高危角色，不探测可达性（`inferred=true`）。
- **无调用记录的主体不评估**：CIEM 只对提供 `usage` 记录的主体判未使用/过宽，其余记 `unassessable`。
- **actuator 仅暴露 health,info**：服务状态页上 `/actuator/mappings` 与 `/actuator/env` 两个跳转链接默认 404（页面只 fetch health 与 info）。
- `Status` 页用相对路径 `fetch('/actuator/health')`，要求前后端同域（或 dev proxy）；分域部署会 404。
- `Status` 页 10 秒轮询 actuator，页面常开时会持续打后端。

## 七、变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 首版：首页 / 云安全态势工作台（统计卡 + FAIL 发现 / 暴露路径 / UNKNOWN / CIEM 主体与最小权限建议 / PASS / Markdown 报告 / 内置样例）/ 服务状态 / mock 登录 / 组件文档 |
