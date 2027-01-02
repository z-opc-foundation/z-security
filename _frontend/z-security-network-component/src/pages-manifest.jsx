import { HomeOutlined, MonitorOutlined, ReadOutlined, SafetyCertificateOutlined } from '@ant-design/icons'
import HomePage from './HomePage'
import StatusPage from './StatusPage'
import NetworkWorkbench from './pages/NetworkWorkbench.jsx'
import ComponentDocPage from './pages/ComponentDoc.jsx'

/** 菜单 + 路由清单（suit 内联形态；组件文档必须是最后一项）。 */
export const appMeta = { title: '网络安全审计台', short: 'z-security-network' }

export const menuItems = [
    { key: '/z-security-network/home', label: '首页', icon: <HomeOutlined />, desc: '欢迎语与快捷入口' },
    { key: '/z-security-network/workbench', label: '网络安全审计工作台', icon: <SafetyCertificateOutlined />, desc: '样例规则表 / 策略审计 / 推断暴露面 / 首条命中匹配' },
    { key: '/z-security-network/status', label: '服务状态', icon: <MonitorOutlined />, desc: 'actuator 探针（10 秒轮询）' },
    { key: '/z-security-network/docs', label: '组件文档', icon: <ReadOutlined />, desc: '本壳能力、API 与已知限制' },
]

export const routeTable = [
    { path: '/z-security-network/home', Component: HomePage },
    { path: '/z-security-network/workbench', Component: NetworkWorkbench },
    { path: '/z-security-network/status', Component: StatusPage },
    { path: '/z-security-network/docs', Component: ComponentDocPage },
]

export { default as HomePage } from './HomePage'
export { default as LoginPage } from './LoginPage'
// 主壳接线用：文档页统一以 ComponentDocPage 这个名字从主入口导出。
export { default as ComponentDocPage } from './pages/ComponentDoc.jsx'

export const routes = routeTable
