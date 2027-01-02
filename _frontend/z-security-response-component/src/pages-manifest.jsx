import { HomeOutlined, MonitorOutlined, ReadOutlined, ThunderboltOutlined } from '@ant-design/icons'
import HomePage from './HomePage'
import StatusPage from './StatusPage'
import WorkbenchPage from './pages/WorkbenchPage.jsx'
import ComponentDocPage from './pages/ComponentDoc.jsx'

/** 菜单 + 路由清单（lead 008 §10/§14/§16 批量落地，suit 内联形态）。 */
export const appMeta = { title: '响应处置台', short: 'z-security-response' }

export const menuItems = [
    { key: '/z-security-response/home', label: '首页', icon: <HomeOutlined /> },
    { key: '/z-security-response/workbench', label: '处置工作台', icon: <ThunderboltOutlined />, desc: '剧本库 + 只读模式执行（ResponseEngine / ApprovalGate）' },
    { key: '/z-security-response/status', label: '服务状态', icon: <MonitorOutlined /> },
    { key: '/z-security-response/docs', label: '组件文档', icon: <ReadOutlined /> },
]

export const routeTable = [
    { path: '/z-security-response/home', Component: HomePage },
    { path: '/z-security-response/workbench', Component: WorkbenchPage },
    { path: '/z-security-response/status', Component: StatusPage },
    { path: '/z-security-response/docs', Component: ComponentDocPage },
]

export { default as HomePage } from './HomePage'
export { default as LoginPage } from './LoginPage'
// 主壳接线用：文档页统一以 ComponentDocPage 这个名字从主入口导出。
export { default as ComponentDocPage } from './pages/ComponentDoc.jsx'

export const routes = routeTable
