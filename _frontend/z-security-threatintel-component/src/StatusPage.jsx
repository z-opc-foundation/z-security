import { Card, Space, Typography } from 'antd'
import Status from './Status'

const { Title, Paragraph } = Typography

/** 服务状态页（actuator 探针）。 */
export default function StatusPage() {
    return (
        <Space direction="vertical" size="large" style={{ width: '100%' }}>
            <Card>
                <Title level={3} style={{ margin: 0 }}>威胁情报台</Title>
                <Paragraph type="secondary" style={{ marginBottom: 0 }}>
                    z-security-threatintel 控制台 · 后端 actuator 探针见下方（dev 由 vite proxy 转发 /actuator）
                </Paragraph>
            </Card>
            <Status/>
        </Space>
    )
}
