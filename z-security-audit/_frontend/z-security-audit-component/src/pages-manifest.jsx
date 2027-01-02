import { HomeOutlined, FileSearchOutlined, LinkOutlined, ReadOutlined } from '@ant-design/icons'
import HomePage from './pages/HomePage'
import LoginPage from './pages/LoginPage'
import ComponentDocPage from './pages/ComponentDoc.jsx'
import EventsPage from './pages/EventsPage.jsx'
import ChainPage from './pages/ChainPage.jsx'

/** 菜单 + 路由清单（lead 005 §8.3：主壳按本清单重组）。App 壳在 suit 侧组装。 */
export const appMeta = { title: 'z-security-audit 审计', short: 'z-security-audit' }

export const menuItems = [
    { key: '/z-security-audit/home', label: '首页', icon: <HomeOutlined /> },
    { key: '/z-security-audit/events', label: '事件查询', icon: <FileSearchOutlined /> },
    { key: '/z-security-audit/chain', label: '哈希链核验', icon: <LinkOutlined /> },
    { key: '/z-security-audit/docs', label: '组件文档', icon: <ReadOutlined /> },
]

export const routes = [
    { path: '/z-security-audit/home', Component: HomePage },
    { path: '/z-security-audit/events', Component: EventsPage },
    { path: '/z-security-audit/chain', Component: ChainPage },
    { path: '/z-security-audit/docs', Component: ComponentDocPage },
]

export { HomePage, LoginPage, ComponentDocPage }
