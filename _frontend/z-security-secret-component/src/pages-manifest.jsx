import { HomeOutlined, KeyOutlined, ReadOutlined } from '@ant-design/icons'
import HomePage from './HomePage'
import SecretWorkbench from './pages/SecretWorkbench.jsx'
import ComponentDocPage from './pages/ComponentDoc.jsx'

/** 菜单 + 路由清单（suit 内联形态；组件文档必须是最后一项）。 */
export const appMeta = { title: '凭据泄露检测台', short: 'z-security-secret' }

export const menuItems = [
    { key: '/z-security-secret/home', label: '首页', icon: <HomeOutlined />, desc: '欢迎语与快捷入口' },
    { key: '/z-security-secret/workbench', label: '凭据泄露工作台', icon: <KeyOutlined />, desc: '规则库 / 内置样例 / 掩码扫描与准入闸' },
    { key: '/z-security-secret/docs', label: '组件文档', icon: <ReadOutlined />, desc: '本壳能力、API 与已知限制' },
]

export const routeTable = [
    { path: '/z-security-secret/home', Component: HomePage },
    { path: '/z-security-secret/workbench', Component: SecretWorkbench },
    { path: '/z-security-secret/docs', Component: ComponentDocPage },
]

export { default as HomePage } from './HomePage'
export { default as LoginPage } from './LoginPage'
// 主壳接线用：文档页统一以 ComponentDocPage 这个名字从主入口导出。
export { default as ComponentDocPage } from './pages/ComponentDoc.jsx'

export const routes = routeTable
