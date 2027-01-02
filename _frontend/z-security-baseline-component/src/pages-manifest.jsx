import { HomeOutlined, AuditOutlined, MonitorOutlined, ReadOutlined } from '@ant-design/icons'
import HomePage from './HomePage'
import StatusPage from './StatusPage'
import BaselineWorkbenchPage from './pages/BaselineWorkbench.jsx'
import ComponentDocPage from './pages/ComponentDoc.jsx'

/** 菜单 + 路由清单（lead 008 §10/§14/§16 批量落地，suit 内联形态）。 */
export const appMeta = { title: '基线合规台', short: 'z-security-baseline' }

export const menuItems = [
    { key: '/z-security-baseline/home', label: '首页', icon: <HomeOutlined />, desc: '基线合规台导航与快捷入口' },
    { key: '/z-security-baseline/workbench', label: '基线工作台', icon: <AuditOutlined />, desc: '规则库浏览 + 本机只读基线评估（报告 / findings）' },
    { key: '/z-security-baseline/status', label: '服务状态', icon: <MonitorOutlined />, desc: '后端 actuator 健康探针' },
    { key: '/z-security-baseline/docs', label: '组件文档', icon: <ReadOutlined />, desc: '本壳能力 / 端点 / 配置说明' },
]

export const routeTable = [
    { path: '/z-security-baseline/home', Component: HomePage },
    { path: '/z-security-baseline/workbench', Component: BaselineWorkbenchPage },
    { path: '/z-security-baseline/status', Component: StatusPage },
    { path: '/z-security-baseline/docs', Component: ComponentDocPage },
]

export { default as HomePage } from './HomePage'
export { default as LoginPage } from './LoginPage'
export { default as StatusPage } from './StatusPage'
export { default as BaselineWorkbenchPage } from './pages/BaselineWorkbench.jsx'
// 主壳接线用：文档页统一以 ComponentDocPage 这个名字从主入口导出。
export { default as ComponentDocPage } from './pages/ComponentDoc.jsx'

export const routes = routeTable
