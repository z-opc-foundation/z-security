import { ExperimentOutlined, HomeOutlined, MonitorOutlined, ReadOutlined } from '@ant-design/icons'
import HomePage from './HomePage'
import StatusPage from './StatusPage'
import RedteamWorkbench from './pages/RedteamWorkbench.jsx'
import ComponentDocPage from './pages/ComponentDoc.jsx'

/** 菜单 + 路由清单（suit 内联形态；组件文档必须是最后一项）。 */
export const appMeta = { title: '紫队覆盖度台', short: 'z-security-redteam' }

export const menuItems = [
    { key: '/z-security-redteam/home', label: '首页', icon: <HomeOutlined />, desc: '欢迎语与快捷入口' },
    { key: '/z-security-redteam/workbench', label: '紫队工作台', icon: <ExperimentOutlined />, desc: '威胁画像 / 覆盖度评估 / 检测工程待办' },
    { key: '/z-security-redteam/status', label: '服务状态', icon: <MonitorOutlined />, desc: 'actuator 探针（10 秒轮询）' },
    { key: '/z-security-redteam/docs', label: '组件文档', icon: <ReadOutlined />, desc: '本壳能力、API 与已知限制' },
]

export const routeTable = [
    { path: '/z-security-redteam/home', Component: HomePage },
    { path: '/z-security-redteam/workbench', Component: RedteamWorkbench },
    { path: '/z-security-redteam/status', Component: StatusPage },
    { path: '/z-security-redteam/docs', Component: ComponentDocPage },
]

export { default as HomePage } from './HomePage'
export { default as LoginPage } from './LoginPage'
// 主壳接线用：文档页统一以 ComponentDocPage 这个名字从主入口导出。
export { default as ComponentDocPage } from './pages/ComponentDoc.jsx'

export const routes = routeTable
