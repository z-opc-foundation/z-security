import { useCallback, useEffect, useRef, useState } from 'react'
import {
    Alert, Button, Card, Checkbox, Descriptions, Empty, Input, Space, Skeleton, Statistic,
    Table, Tag, Typography,
} from 'antd'
import { PlayCircleOutlined, RadarChartOutlined, ReloadOutlined } from '@ant-design/icons'

const { Title, Paragraph, Text } = Typography

const CATEGORY_COLORS = {
    PROCESS: 'blue',
    FILE: 'purple',
    NETWORK: 'cyan',
    LOGIN: 'green',
    AUTH: 'geekblue',
    SERVICE: 'magenta',
    CONFIG: 'orange',
    SYSTEM: 'default',
}

/** 读错误信息：优先用后端 body 里的 error / message，读不到再退回 HTTP 状态码。 */
async function readError(response) {
    let detail = ''
    try {
        const data = await response.json()
        if (data && typeof data === 'object') {
            detail = data.error || data.message || data.detail || ''
        }
    } catch {
        // body 不是 JSON：忽略，退回 HTTP 状态码
    }
    return detail || `HTTP ${response.status}`
}

async function fetchJson(url, options = {}) {
    const response = await fetch(url, options)
    if (!response.ok) throw new Error(await readError(response))
    const data = await response.json()
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
        throw new Error('响应不是有效 JSON 对象')
    }
    return data
}

function attributesText(attributes) {
    if (!attributes || typeof attributes !== 'object') return '—'
    const entries = Object.entries(attributes)
    if (!entries.length) return '—'
    return entries.map(([key, value]) => `${key}=${value}`).join(' ')
}

const SOURCE_COLUMNS = [
    { title: '探测器名', dataIndex: 'name', key: 'name', width: 180,
        render: (value) => <Tag color="blue">{value}</Tag> },
    { title: '实现类', dataIndex: 'type', key: 'type' },
]

const EVENT_COLUMNS = [
    { title: '类别', dataIndex: 'category', key: 'category', width: 150, fixed: 'left',
        render: (value, record) => (
            <Tag color={CATEGORY_COLORS[value] || 'default'}>{value}{record.categoryLabel ? ` · ${record.categoryLabel}` : ''}</Tag>
        ) },
    { title: '动作', dataIndex: 'action', key: 'action', width: 100 },
    { title: '主体', dataIndex: 'subject', key: 'subject', width: 140, ellipsis: true },
    { title: '客体', dataIndex: 'object', key: 'object', width: 240, ellipsis: true },
    { title: '结果', dataIndex: 'outcome', key: 'outcome', width: 100,
        render: (value) => <Tag color={value === 'SUCCESS' ? 'green' : value === 'FAILURE' ? 'red' : 'default'}>{value}</Tag> },
    { title: '来源', dataIndex: 'source', key: 'source', width: 120,
        render: (value) => <Text code>{value}</Text> },
    { title: '属性', dataIndex: 'attributes', key: 'attributes', width: 280, ellipsis: true,
        render: (value) => <Text type="secondary" style={{fontSize: 12}}>{attributesText(value)}</Text> },
    { title: '事件 ID', dataIndex: 'eventId', key: 'eventId', width: 180, ellipsis: true,
        render: (value) => <Text code style={{fontSize: 12}}>{value}</Text> },
]

/** 遥测工作台：遥测源清单（GET /api/telemetry/sources）+ 本机只读采集（POST /api/telemetry/collect）。 */
export default function TelemetryWorkbenchPage() {
    // ---- 遥测源：loading / error / empty / normal 四态 ----
    const [sources, setSources] = useState(null)
    const [sourcesLoading, setSourcesLoading] = useState(true)
    const [sourcesError, setSourcesError] = useState(null)
    const [sourcesRetry, setSourcesRetry] = useState(0)
    const sourcesRequest = useRef(0)

    useEffect(() => {
        const request = ++sourcesRequest.current
        const controller = new AbortController()
        setSourcesLoading(true)
        setSourcesError(null)
        fetchJson('/api/telemetry/sources', {signal: controller.signal})
            .then((data) => {
                if (request !== sourcesRequest.current) return
                setSources(Array.isArray(data.items) ? data.items : [])
                setSourcesLoading(false)
            })
            .catch((err) => {
                if (err?.name === 'AbortError' || request !== sourcesRequest.current) return
                setSourcesError(err?.message || String(err))
                setSourcesLoading(false)
            })
        return () => controller.abort()
    }, [sourcesRetry])

    // ---- 采集：表单输入（deviceId / reset）+ POST，含 loading / error / empty / normal ----
    const [deviceId, setDeviceId] = useState('')
    const [resetDedup, setResetDedup] = useState(false)
    const [batch, setBatch] = useState(null)
    const [collectLoading, setCollectLoading] = useState(false)
    const [collectError, setCollectError] = useState(null)
    const lastParams = useRef({deviceId: '', reset: false})
    const collectController = useRef(null)
    const collectRequest = useRef(0)

    const runCollect = useCallback(async (params) => {
        lastParams.current = params
        const request = ++collectRequest.current
        collectController.current?.abort()
        const controller = new AbortController()
        collectController.current = controller
        setCollectLoading(true)
        setCollectError(null)
        try {
            const body = {}
            if (params.deviceId && params.deviceId.trim()) body.deviceId = params.deviceId.trim()
            if (params.reset) body.reset = true
            const data = await fetchJson('/api/telemetry/collect', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify(body),
                signal: controller.signal,
            })
            if (request !== collectRequest.current) return
            setBatch(data)
            setCollectLoading(false)
        } catch (err) {
            if (err?.name === 'AbortError' || request !== collectRequest.current) return
            setCollectError(err?.message || String(err))
            setCollectLoading(false)
        }
    }, [])

    useEffect(() => () => collectController.current?.abort(), [])

    const events = Array.isArray(batch?.events) ? batch.events : []

    return (
        <Space direction="vertical" size="large" style={{width: '100%'}}>
            <Card>
                <Space direction="vertical" size={4}>
                    <Title level={3} style={{margin: 0}}>
                        <RadarChartOutlined style={{color: '#0369a1', marginRight: 8}}/>
                        遥测工作台
                    </Title>
                    <Paragraph type="secondary" style={{marginBottom: 0}}>
                        遥测源与采集批次来自 <Text code>TelemetryCollector</Text>；探测器只跑只读命令
                        （ps / lsof / who / launchctl）与只读配置文件指纹，不写系统。
                    </Paragraph>
                </Space>
            </Card>

            {/* 采集区 */}
            <Card
                title="采集一回合"
                extra={(
                    <Space wrap>
                        <Input
                            value={deviceId}
                            onChange={(e) => setDeviceId(e.target.value)}
                            placeholder="deviceId（留空=本机主机名）"
                            allowClear
                            style={{width: 240}}
                        />
                        <Checkbox checked={resetDedup} onChange={(e) => setResetDedup(e.target.checked)}>
                            重置去重状态
                        </Checkbox>
                        <Button type="primary" icon={<PlayCircleOutlined/>} loading={collectLoading}
                                onClick={() => runCollect({deviceId, reset: resetDedup})}>
                            采集
                        </Button>
                    </Space>
                )}
            >
                {collectLoading && <Skeleton active paragraph={{rows: 4}}/>}

                {!collectLoading && collectError && (
                    <Alert
                        type="error" showIcon message="采集失败" description={collectError}
                        action={<Button size="small" icon={<ReloadOutlined/>}
                                        onClick={() => runCollect(lastParams.current)}>重试</Button>}
                    />
                )}

                {!collectLoading && !collectError && !batch && (
                    <Empty description="尚未采集：点击「采集」调用本机只读探测源产出一批终端事件"/>
                )}

                {!collectLoading && !collectError && batch && (
                    <Space direction="vertical" size="middle" style={{width: '100%'}}>
                        <Descriptions column={{xs: 1, sm: 1, md: 3}} size="small" bordered
                                      styles={{label: {width: 96, whiteSpace: 'nowrap'}, content: {overflowWrap: 'anywhere'}}}>
                            <Descriptions.Item label="设备 ID">{batch.deviceId}</Descriptions.Item>
                            <Descriptions.Item label="采集时间">{batch.collectedAt}</Descriptions.Item>
                            <Descriptions.Item label="事件数">
                                <Statistic value={batch.count ?? events.length} valueStyle={{fontSize: 16, fontWeight: 600}}/>
                            </Descriptions.Item>
                        </Descriptions>
                        {events.length === 0 ? (
                            <Empty description="本轮没有事件：跨轮去重后相同事实不再上报，勾选「重置去重状态」后可重新拿全量快照"/>
                        ) : (
                            <Table
                                rowKey="eventId"
                                size="small"
                                columns={EVENT_COLUMNS}
                                dataSource={events}
                                scroll={{x: 1400}}
                                pagination={{pageSize: 10, showSizeChanger: true, showTotal: (n) => `共 ${n} 条事件`}}
                                expandable={{
                                    expandedRowRender: (record) => (
                                        <Descriptions column={1} size="small" bordered
                                                      styles={{label: {width: 110, whiteSpace: 'nowrap'}, content: {overflowWrap: 'anywhere'}}}>
                                            <Descriptions.Item label="事件 ID">
                                                <Text code>{record.eventId}</Text>
                                            </Descriptions.Item>
                                            <Descriptions.Item label="时间">{record.timestamp}</Descriptions.Item>
                                            <Descriptions.Item label="属性">
                                                <pre style={{margin: 0, fontSize: 12, whiteSpace: 'pre-wrap'}}>
                                                    {JSON.stringify(record.attributes || {}, null, 2)}
                                                </pre>
                                            </Descriptions.Item>
                                        </Descriptions>
                                    ),
                                }}
                            />
                        )}
                    </Space>
                )}
            </Card>

            {/* 遥测源 */}
            <Card
                title="已装配的遥测源"
                extra={(
                    <Button icon={<ReloadOutlined/>} onClick={() => setSourcesRetry((v) => v + 1)} loading={sourcesLoading}>
                        刷新
                    </Button>
                )}
            >
                {sourcesLoading && <Skeleton active paragraph={{rows: 4}}/>}

                {!sourcesLoading && sourcesError && (
                    <Alert
                        type="error" showIcon message="遥测源加载失败" description={sourcesError}
                        action={<Button size="small" icon={<ReloadOutlined/>}
                                        onClick={() => setSourcesRetry((v) => v + 1)}>重试</Button>}
                    />
                )}

                {!sourcesLoading && !sourcesError && sources && sources.length === 0 && (
                    <Empty description="没有已装配的遥测源"/>
                )}

                {!sourcesLoading && !sourcesError && sources && sources.length > 0 && (
                    <Table
                        rowKey="name"
                        size="small"
                        columns={SOURCE_COLUMNS}
                        dataSource={sources}
                        pagination={false}
                    />
                )}
            </Card>
        </Space>
    )
}
