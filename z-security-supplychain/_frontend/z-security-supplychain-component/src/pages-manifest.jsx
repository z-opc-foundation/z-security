import { HomeOutlined, MonitorOutlined, ReadOutlined, SafetyCertificateOutlined } from '@ant-design/icons'
import HomePage from './HomePage'
import StatusPage from './StatusPage'
import SupplychainWorkbench from './pages/SupplychainWorkbench.jsx'
import ComponentDocPage from './pages/ComponentDoc.jsx'

/** 菜单 + 路由清单（suit 内联形态；组件文档必须是最后一项）。 */
export const appMeta = { title: '供应链准入台', short: 'z-security-supplychain' }

export const menuItems = [
    { key: '/z-security-supplychain/home', label: '首页', icon: <HomeOutlined />, desc: '欢迎语与快捷入口' },
    { key: '/z-security-supplychain/workbench', label: '供应链准入工作台', icon: <SafetyCertificateOutlined />, desc: '样例 SBOM / 漏洞库 / 许可证策略 / 准入闸评估' },
    { key: '/z-security-supplychain/status', label: '服务状态', icon: <MonitorOutlined />, desc: 'actuator 探针（10 秒轮询）' },
    { key: '/z-security-supplychain/docs', label: '组件文档', icon: <ReadOutlined />, desc: '本壳能力、API 与已知限制' },
]

export const routeTable = [
    { path: '/z-security-supplychain/home', Component: HomePage },
    { path: '/z-security-supplychain/workbench', Component: SupplychainWorkbench },
    { path: '/z-security-supplychain/status', Component: StatusPage },
    { path: '/z-security-supplychain/docs', Component: ComponentDocPage },
]

export { default as HomePage } from './HomePage'
export { default as LoginPage } from './LoginPage'
// 主壳接线用：文档页统一以 ComponentDocPage 这个名字从主入口导出。
export { default as ComponentDocPage } from './pages/ComponentDoc.jsx'

export const routes = routeTable
