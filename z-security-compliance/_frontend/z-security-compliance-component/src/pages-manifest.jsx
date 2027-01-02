import { AuditOutlined, HomeOutlined, MonitorOutlined, ReadOutlined } from '@ant-design/icons'
import HomePage from './HomePage'
import StatusPage from './StatusPage'
import ComplianceWorkbench from './pages/ComplianceWorkbench.jsx'
import ComponentDocPage from './pages/ComponentDoc.jsx'

/** 菜单 + 路由清单（suit 内联形态；组件文档必须是最后一项）。 */
export const appMeta = { title: '安全合规治理台', short: 'z-security-compliance' }

export const menuItems = [
    { key: '/z-security-compliance/home', label: '首页', icon: <HomeOutlined />, desc: '欢迎语与快捷入口' },
    { key: '/z-security-compliance/workbench', label: '合规治理工作台', icon: <AuditOutlined />, desc: '等保 2.0 / ISO 27001 控制项 → 四态评估 → 差距分析 → 报告' },
    { key: '/z-security-compliance/status', label: '服务状态', icon: <MonitorOutlined />, desc: 'actuator 探针（10 秒轮询）' },
    { key: '/z-security-compliance/docs', label: '组件文档', icon: <ReadOutlined />, desc: '本壳能力、API 与已知限制' },
]

export const routeTable = [
    { path: '/z-security-compliance/home', Component: HomePage },
    { path: '/z-security-compliance/workbench', Component: ComplianceWorkbench },
    { path: '/z-security-compliance/status', Component: StatusPage },
    { path: '/z-security-compliance/docs', Component: ComponentDocPage },
]

export { default as HomePage } from './HomePage'
export { default as LoginPage } from './LoginPage'
// 主壳接线用：文档页统一以 ComponentDocPage 这个名字从主入口导出。
export { default as ComponentDocPage } from './pages/ComponentDoc.jsx'

export const routes = routeTable
