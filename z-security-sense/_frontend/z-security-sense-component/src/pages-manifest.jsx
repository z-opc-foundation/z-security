import { HomeOutlined, ScanOutlined, ReadOutlined } from '@ant-design/icons'
import HomePage from './pages/HomePage'
import LoginPage from './pages/LoginPage'
import ComponentDocPage from './pages/ComponentDoc.jsx'
import DetectPage from './pages/DetectPage.jsx'

/** 菜单 + 路由清单（lead 005 §8.3：主壳按本清单重组）。App 壳在 suit 侧组装。 */
export const appMeta = { title: 'z-security-sense 识别底座', short: 'z-security-sense' }

export const menuItems = [
    { key: '/z-security-sense/home', label: '首页', icon: <HomeOutlined /> },
    { key: '/z-security-sense/detect', label: '敏感识别', icon: <ScanOutlined /> },
    { key: '/z-security-sense/docs', label: '组件文档', icon: <ReadOutlined /> },
]

export const routes = [
    { path: '/z-security-sense/home', Component: HomePage },
    { path: '/z-security-sense/detect', Component: DetectPage },
    { path: '/z-security-sense/docs', Component: ComponentDocPage },
]

export { HomePage, LoginPage, ComponentDocPage }
