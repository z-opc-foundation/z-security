import { GlobalOutlined, HomeOutlined, MonitorOutlined, ReadOutlined } from '@ant-design/icons'
import HomePage from './HomePage'
import StatusPage from './StatusPage'
import ThreatIntelWorkbenchPage from './pages/ThreatIntelWorkbench.jsx'
import ComponentDocPage from './pages/ComponentDoc.jsx'

/** 菜单 + 路由清单（suit 内联形态；组件文档必须放最后一项）。 */
export const appMeta = { title: '威胁情报台', short: 'z-security-threatintel' }

export const menuItems = [
    { key: '/z-security-threatintel/home', label: '首页', icon: <HomeOutlined /> },
    { key: '/z-security-threatintel/workbench', label: '情报工作台', icon: <GlobalOutlined />, desc: 'IOC 库 · 导入校验 · ATT&CK 目录 · 事件比对' },
    { key: '/z-security-threatintel/status', label: '服务状态', icon: <MonitorOutlined />, desc: 'actuator 探针' },
    { key: '/z-security-threatintel/docs', label: '组件文档', icon: <ReadOutlined /> },
]

export const routeTable = [
    { path: '/z-security-threatintel/home', Component: HomePage },
    { path: '/z-security-threatintel/workbench', Component: ThreatIntelWorkbenchPage },
    { path: '/z-security-threatintel/status', Component: StatusPage },
    { path: '/z-security-threatintel/docs', Component: ComponentDocPage },
]

export { default as HomePage } from './HomePage'
export { default as LoginPage } from './LoginPage'
// 主壳接线用：文档页统一以 ComponentDocPage 这个名字从主入口导出。
export { default as ComponentDocPage } from './pages/ComponentDoc.jsx'

export const routes = routeTable
