import { HomeOutlined, RadarChartOutlined, MonitorOutlined, ReadOutlined } from '@ant-design/icons'
import HomePage from './HomePage'
import StatusPage from './StatusPage'
import TelemetryWorkbenchPage from './pages/TelemetryWorkbench.jsx'
import ComponentDocPage from './pages/ComponentDoc.jsx'

/** 菜单 + 路由清单（lead 008 §10/§14/§16 批量落地，suit 内联形态）。 */
export const appMeta = { title: '终端遥测台', short: 'z-security-telemetry' }

export const menuItems = [
    { key: '/z-security-telemetry/home', label: '首页', icon: <HomeOutlined />, desc: '终端遥测台导航与快捷入口' },
    { key: '/z-security-telemetry/workbench', label: '遥测工作台', icon: <RadarChartOutlined />, desc: '遥测源清单 + 本机只读采集一回合（批次事件）' },
    { key: '/z-security-telemetry/status', label: '服务状态', icon: <MonitorOutlined />, desc: '后端 actuator 健康探针' },
    { key: '/z-security-telemetry/docs', label: '组件文档', icon: <ReadOutlined />, desc: '本壳能力 / 端点 / 配置说明' },
]

export const routeTable = [
    { path: '/z-security-telemetry/home', Component: HomePage },
    { path: '/z-security-telemetry/workbench', Component: TelemetryWorkbenchPage },
    { path: '/z-security-telemetry/status', Component: StatusPage },
    { path: '/z-security-telemetry/docs', Component: ComponentDocPage },
]

export { default as HomePage } from './HomePage'
export { default as LoginPage } from './LoginPage'
export { default as StatusPage } from './StatusPage'
export { default as TelemetryWorkbenchPage } from './pages/TelemetryWorkbench.jsx'
// 主壳接线用：文档页统一以 ComponentDocPage 这个名字从主入口导出。
export { default as ComponentDocPage } from './pages/ComponentDoc.jsx'

export const routes = routeTable
