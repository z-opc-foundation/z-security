import { HomeOutlined, MonitorOutlined, ReadOutlined, SafetyOutlined } from '@ant-design/icons'
import HomePage from './HomePage'
import StatusPage from './StatusPage'
import CloudWorkbench from './pages/CloudWorkbench.jsx'
import ComponentDocPage from './pages/ComponentDoc.jsx'

/** 菜单 + 路由清单（suit 内联形态；组件文档必须是最后一项）。 */
export const appMeta = { title: '云安全态势台', short: 'z-security-cloud' }

export const menuItems = [
    { key: '/z-security-cloud/home', label: '首页', icon: <HomeOutlined />, desc: '欢迎语与快捷入口' },
    { key: '/z-security-cloud/workbench', label: '云安全态势工作台', icon: <SafetyOutlined />, desc: 'CSPM 配置态势 / CIEM 权限治理 / 公网暴露路径（只读快照推演）' },
    { key: '/z-security-cloud/status', label: '服务状态', icon: <MonitorOutlined />, desc: 'actuator 探针（10 秒轮询）' },
    { key: '/z-security-cloud/docs', label: '组件文档', icon: <ReadOutlined />, desc: '本壳能力、API 与已知限制' },
]

export const routeTable = [
    { path: '/z-security-cloud/home', Component: HomePage },
    { path: '/z-security-cloud/workbench', Component: CloudWorkbench },
    { path: '/z-security-cloud/status', Component: StatusPage },
    { path: '/z-security-cloud/docs', Component: ComponentDocPage },
]

export { default as HomePage } from './HomePage'
export { default as LoginPage } from './LoginPage'
// 主壳接线用：文档页统一以 ComponentDocPage 这个名字从主入口导出。
export { default as ComponentDocPage } from './pages/ComponentDoc.jsx'

export const routes = routeTable
