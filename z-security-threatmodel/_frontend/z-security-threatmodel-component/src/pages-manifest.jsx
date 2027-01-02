import { ApartmentOutlined, HomeOutlined, MonitorOutlined, ReadOutlined } from '@ant-design/icons'
import HomePage from './HomePage'
import StatusPage from './StatusPage'
import WorkbenchPage from './pages/WorkbenchPage'
import ComponentDocPage from './pages/ComponentDoc.jsx'

/** 菜单 + 路由清单（lead 008 §10/§14/§16 批量落地，suit 内联形态）。 */
export const appMeta = { title: '威胁建模台', short: 'z-security-threatmodel' }

export const menuItems = [
    { key: '/z-security-threatmodel/home', label: '首页', icon: <HomeOutlined />, desc: '总览与快捷入口' },
    { key: '/z-security-threatmodel/workbench', label: '建模工作台', icon: <ApartmentOutlined />, desc: 'DFD 分析 / STRIDE 候选 / 覆盖矩阵' },
    { key: '/z-security-threatmodel/status', label: '服务状态', icon: <MonitorOutlined />, desc: 'actuator 探针' },
    // 文档必须是菜单最后一项（lead 008 §7）
    { key: '/z-security-threatmodel/docs', label: '组件文档', icon: <ReadOutlined />, desc: '能力、API 与已知限制' },
]

export const routeTable = [
    { path: '/z-security-threatmodel/home', Component: HomePage },
    { path: '/z-security-threatmodel/workbench', Component: WorkbenchPage },
    { path: '/z-security-threatmodel/status', Component: StatusPage },
    { path: '/z-security-threatmodel/docs', Component: ComponentDocPage },
]

export { default as HomePage } from './HomePage'
export { default as LoginPage } from './LoginPage'
// 主壳接线用：文档页统一以 ComponentDocPage 这个名字从主入口导出。
export { default as ComponentDocPage } from './pages/ComponentDoc.jsx'

export const routes = routeTable
