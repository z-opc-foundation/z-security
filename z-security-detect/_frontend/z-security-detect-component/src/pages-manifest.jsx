import { HomeOutlined, MonitorOutlined, ReadOutlined, RadarChartOutlined } from '@ant-design/icons'
import HomePage from './HomePage'
import StatusPage from './StatusPage'
import WorkbenchPage from './pages/WorkbenchPage.jsx'
import ComponentDocPage from './pages/ComponentDoc.jsx'

/** 菜单 + 路由清单（lead 008 §10/§14/§16 批量落地，suit 内联形态）。 */
export const appMeta = { title: '端点检测台', short: 'z-security-detect' }

export const menuItems = [
    { key: '/z-security-detect/home', label: '首页', icon: <HomeOutlined /> },
    { key: '/z-security-detect/workbench', label: '检测工作台', icon: <RadarChartOutlined />, desc: '规则库 + 事件流评估（DetectionEngine / AlertSuppressor）' },
    { key: '/z-security-detect/status', label: '服务状态', icon: <MonitorOutlined /> },
    { key: '/z-security-detect/docs', label: '组件文档', icon: <ReadOutlined /> },
]

export const routeTable = [
    { path: '/z-security-detect/home', Component: HomePage },
    { path: '/z-security-detect/workbench', Component: WorkbenchPage },
    { path: '/z-security-detect/status', Component: StatusPage },
    { path: '/z-security-detect/docs', Component: ComponentDocPage },
]

export { default as HomePage } from './HomePage'
export { default as LoginPage } from './LoginPage'
// 主壳接线用：文档页统一以 ComponentDocPage 这个名字从主入口导出。
export { default as ComponentDocPage } from './pages/ComponentDoc.jsx'

export const routes = routeTable
