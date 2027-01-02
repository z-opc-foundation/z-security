import {defineConfig} from 'vite'
import react from '@vitejs/plugin-react'
import {resolve} from 'node:path'
import {fileURLToPath} from 'node:url'
import {safeEmptyOutDir} from '../../build-tools/safe-vite-plugin.mjs'

const localSiblings = process.env.LOCAL_SIBLINGS === '1'
const frontendRoot = fileURLToPath(new URL('../', import.meta.url))
const workspaceRoot = fileURLToPath(new URL('../../../', import.meta.url))
// 本仓管控面（z-security-supplychain-web）默认端口 8110
const WEB_TARGET = process.env.SUIT_WEB_TARGET || 'http://localhost:8110'

export default defineConfig({
  plugins: [safeEmptyOutDir(), react()],
  resolve: {
    dedupe: ['react', 'react-dom', 'react-router-dom', 'antd', '@ant-design/icons', 'axios'],
    alias: localSiblings ? {
      '@yuku123/z-frontend-common/ui': resolve(workspaceRoot, 'z-frontend-common/src/components/ui/index.js'),
      '@yuku123/z-frontend-common': resolve(workspaceRoot, 'z-frontend-common/src/index.js'),
    } : {},
  },
  server: {
    port: 3060,
    fs: {allow: [localSiblings ? workspaceRoot : frontendRoot]},
    proxy: {
      '/api': {target: WEB_TARGET, changeOrigin: true},
      '/actuator': {target: WEB_TARGET, changeOrigin: true},
    },
  },
})
