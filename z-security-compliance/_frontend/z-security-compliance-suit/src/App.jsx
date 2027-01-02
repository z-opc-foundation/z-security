import { useEffect, useState } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AppLayout, ErrorBoundary } from '@yuku123/z-frontend-common'
import { menuItems, routeTable, LoginPage } from './pages-manifest'
import { Result, Button } from 'antd'
// 版本号只认 package.json，避免顶栏版本与发版号两处各写一遍慢慢漂移。
import { version as appVersion } from '../package.json'

const ROUTE_PREFIX = '/z-security-compliance'
const APP_TITLE = '安全合规治理台'
const BRAND = '#6d28d9'

function NotFound() {
    return (
        <Result
            status="404"
            title="页面不存在"
            subTitle="路由表里没有这条路径。"
            extra={<Button type="primary" onClick={() => { window.location.href = `${ROUTE_PREFIX}/home` }}>去首页</Button>}
        />
    )
}

// CTC/SSO 接入前的 mock 登录（账号由构建期 VITE_MOCK_USER / VITE_MOCK_PASSWORD 注入）
function LoginRoute() {
    return <LoginPage />
}

function ProtectedShell() {
    const [user, setUser] = useState(null)
    const [ready, setReady] = useState(false)

    useEffect(() => {
        if (!localStorage.getItem('token')) {
            window.location.replace(`${ROUTE_PREFIX}/login`)
            return
        }
        const raw = localStorage.getItem('userInfo')
        if (raw) { try { setUser(JSON.parse(raw)) } catch { setUser({ name: raw }) } }
        setReady(true)
    }, [])

    if (!ready) return null

    return (
        <AppLayout
            menuItems={menuItems}
            appTitle={APP_TITLE}
            appShort="z-security-compliance"
            appVersion={appVersion}
            appUser={user}
            appIcon={{ icon: <img src="/icon.png" alt={APP_TITLE} style={{ width: '100%', height: '100%', objectFit: 'cover', borderRadius: 8 }}/>, color: BRAND, label: APP_TITLE }}
        />
    )
}

/** suit 一次整合：登录路由 + 鉴权壳 + URL 即状态。 */
export default function App() {
    return (
        <ErrorBoundary>
            <BrowserRouter>
                <Routes>
                    <Route path={`${ROUTE_PREFIX}/login`} element={<LoginRoute />} />
                    <Route element={<ProtectedShell />}>
                        <Route path="/" element={<Navigate to={menuItems[0].key} replace />} />
                        {routeTable.map((r) => (
                            <Route key={r.path} path={r.path} element={<r.Component />} />
                        ))}
                        <Route path="*" element={<NotFound />} />
                    </Route>
                </Routes>
            </BrowserRouter>
        </ErrorBoundary>
    )
}
