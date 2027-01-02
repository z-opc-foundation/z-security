import { HomeOutlined, MonitorOutlined, ReadOutlined, SafetyOutlined } from '@ant-design/icons'
import HomePage from './HomePage'
import StatusPage from './StatusPage'
import VulnWorkbench from './pages/VulnWorkbench.jsx'
import ComponentDocPage from './pages/ComponentDoc.jsx'

/** 菜单 + 路由清单（suit 内联形态；组件文档必须是最后一项）。 */
export const appMeta = { title: '脆弱性管理台', short: 'z-security-vuln' }

export const menuItems = [
    { key: '/z-security-vuln/home', label: '首页', icon: <HomeOutlined />, desc: '欢迎语与快捷入口' },
    { key: '/z-security-vuln/workbench', label: '脆弱性工作台', icon: <SafetyOutlined />, desc: '逾期 / 例外到期 / 待复测 / 高优先 / 未定级与 SLA 达成率' },
    { key: '/z-security-vuln/status', label: '服务状态', icon: <MonitorOutlined />, desc: 'actuator 探针（10 秒轮询）' },
    { key: '/z-security-vuln/docs', label: '组件文档', icon: <ReadOutlined />, desc: '本壳能力、API 与已知限制' },
]

export const routeTable = [
    { path: '/z-security-vuln/home', Component: HomePage },
    { path: '/z-security-vuln/workbench', Component: VulnWorkbench },
    { path: '/z-security-vuln/status', Component: StatusPage },
    { path: '/z-security-vuln/docs', Component: ComponentDocPage },
]

export { default as HomePage } from './HomePage'
export { default as LoginPage } from './LoginPage'
// 主壳接线用：文档页统一以 ComponentDocPage 这个名字从主入口导出。
export { default as ComponentDocPage } from './pages/ComponentDoc.jsx'

export const routes = routeTable
