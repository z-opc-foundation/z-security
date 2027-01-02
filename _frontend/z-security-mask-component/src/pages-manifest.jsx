import { HomeOutlined, EyeInvisibleOutlined, ReadOutlined } from '@ant-design/icons'
import HomePage from './pages/HomePage'
import LoginPage from './pages/LoginPage'
import ComponentDocPage from './pages/ComponentDoc.jsx'
import ApplyPage from './pages/ApplyPage.jsx'

/** 菜单 + 路由清单（lead 005 §8.3：主壳按本清单重组）。App 壳在 suit 侧组装。 */
export const appMeta = { title: 'z-security-mask 脱敏', short: 'z-security-mask' }

export const menuItems = [
    { key: '/z-security-mask/home', label: '首页', icon: <HomeOutlined /> },
    { key: '/z-security-mask/apply', label: '脱敏执行', icon: <EyeInvisibleOutlined /> },
    { key: '/z-security-mask/docs', label: '组件文档', icon: <ReadOutlined /> },
]

export const routes = [
    { path: '/z-security-mask/home', Component: HomePage },
    { path: '/z-security-mask/apply', Component: ApplyPage },
    { path: '/z-security-mask/docs', Component: ComponentDocPage },
]

export { HomePage, LoginPage, ComponentDocPage }
