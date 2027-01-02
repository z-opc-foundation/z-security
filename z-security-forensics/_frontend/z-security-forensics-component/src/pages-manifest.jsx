import { ExperimentOutlined, HomeOutlined, MonitorOutlined, ReadOutlined } from '@ant-design/icons'
import HomePage from './HomePage'
import StatusPage from './StatusPage'
import ForensicsWorkbenchPage from './pages/ForensicsWorkbench.jsx'
import ComponentDocPage from './pages/ComponentDoc.jsx'

/** 菜单 + 路由清单（suit 内联形态；组件文档必须放最后一项）。 */
export const appMeta = { title: '终端取证台', short: 'z-security-forensics' }

export const menuItems = [
    { key: '/z-security-forensics/home', label: '首页', icon: <HomeOutlined /> },
    { key: '/z-security-forensics/workbench', label: '取证工作台', icon: <ExperimentOutlined />, desc: '只读证据采集 · 取证包自校验 · 时间线' },
    { key: '/z-security-forensics/status', label: '服务状态', icon: <MonitorOutlined />, desc: 'actuator 探针' },
    { key: '/z-security-forensics/docs', label: '组件文档', icon: <ReadOutlined /> },
]

export const routeTable = [
    { path: '/z-security-forensics/home', Component: HomePage },
    { path: '/z-security-forensics/workbench', Component: ForensicsWorkbenchPage },
    { path: '/z-security-forensics/status', Component: StatusPage },
    { path: '/z-security-forensics/docs', Component: ComponentDocPage },
]

export { default as HomePage } from './HomePage'
export { default as LoginPage } from './LoginPage'
// 主壳接线用：文档页统一以 ComponentDocPage 这个名字从主入口导出。
export { default as ComponentDocPage } from './pages/ComponentDoc.jsx'

export const routes = routeTable
