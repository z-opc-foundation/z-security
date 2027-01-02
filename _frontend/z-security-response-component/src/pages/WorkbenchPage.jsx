import { useEffect, useRef, useState } from 'react'
import {
    Alert, Button, Card, Col, Descriptions, Empty, Input, Row, Select, Skeleton, Space,
    Statistic, Table, Tag, Typography,
} from 'antd'
import { PlayCircleOutlined, ReloadOutlined, ThunderboltOutlined } from '@ant-design/icons'

const { Title, Paragraph, Text } = Typography
const { TextArea } = Input

const THEME = '#c2410c'

const STATUS_COLOR = {
    SUCCESS: 'green',
    FAILED: 'red',
    PENDING_APPROVAL: 'gold',
    NOT_SUPPORTED: 'default',
    SKIPPED: 'blue',
}
const STATUS_LABEL = {
    SUCCESS: '成功',
    FAILED: '失败',
    PENDING_APPROVAL: '待审批',
    NOT_SUPPORTED: '不支持',
    SKIPPED: '已跳过',
}

const CUSTOM_STEPS_PLACEHOLDER = JSON.stringify([
    { id: 's1', type: 'COLLECT_EVIDENCE', target: '/tmp/suspect.bin' },
    { id: 's2', type: 'BLOCK_ADDRESS', target: '203.0.113.66', requireApproval: true },
    { id: 's3', type: 'KILL_PROCESS', target: '12345' },
], null, 2)

/** 从非 2xx 响应里读后端错误信息（后端统一 {ok:false, error:"..."}）。 */
async function readError(response) {
    try {
        const data = await response.json()
        if (data && typeof data === 'object') {
            if (typeof data.error === 'string' && data.error) return data.error
            if (typeof data.message === 'string' && data.message) return data.message
        }
    } catch {
        // 非 JSON 错误体：退回状态码
    }
    return `HTTP ${response.status}`
}

/** 响应处置工作台：真实调用 /api/response/playbooks 与 /api/response/execute，四态齐全。 */
export default function WorkbenchPage() {
    // ---------- 剧本库：GET /api/response/playbooks ----------
    const [playbooksReload, setPlaybooksReload] = useState(0)
    const [playbooksState, setPlaybooksState] = useState({ loading: true, error: null, data: null })

    useEffect(() => {
        const controller = new AbortController()
        let active = true
        setPlaybooksState((prev) => ({ ...prev, loading: true, error: null }))
        fetch('/api/response/playbooks', { signal: controller.signal })
            .then(async (response) => {
                if (!response.ok) throw new Error(await readError(response))
                const data = await response.json()
                if (!active) return
                setPlaybooksState({ loading: false, error: null, data })
            })
            .catch((err) => {
                if (!active || err.name === 'AbortError') return
                setPlaybooksState({ loading: false, error: err.message || String(err), data: null })
            })
        return () => {
            active = false
            controller.abort()
        }
    }, [playbooksReload])

    // ---------- 执行：POST /api/response/execute ----------
    const [selectedPlaybookId, setSelectedPlaybookId] = useState(undefined)
    const [customStepsText, setCustomStepsText] = useState('')
    const [execPayload, setExecPayload] = useState(null)
    const [execTick, setExecTick] = useState(0)
    const [execState, setExecState] = useState({ loading: false, error: null, data: null })
    const execSeq = useRef(0)

    useEffect(() => {
        if (execPayload === null) return undefined
        const controller = new AbortController()
        const seq = ++execSeq.current
        setExecState({ loading: true, error: null, data: null })
        fetch('/api/response/execute', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: execPayload,
            signal: controller.signal,
        })
            .then(async (response) => {
                if (!response.ok) throw new Error(await readError(response))
                const data = await response.json()
                if (seq !== execSeq.current) return
                setExecState({ loading: false, error: null, data })
            })
            .catch((err) => {
                if (err.name === 'AbortError' || seq !== execSeq.current) return
                setExecState({ loading: false, error: err.message || String(err), data: null })
            })
        return () => controller.abort()
    }, [execTick, execPayload])

    const submitPlaybook = () => {
        if (!selectedPlaybookId) return
        setExecPayload(JSON.stringify({ playbookId: selectedPlaybookId }))
        setExecTick((n) => n + 1)
    }
    const submitCustomSteps = () => {
        const raw = customStepsText.trim()
        if (!raw) return
        let steps
        try {
            steps = JSON.parse(raw)
        } catch (e) {
            setExecState({ loading: false, error: `自定义动作 JSON 解析失败: ${e.message}`, data: null })
            return
        }
        if (!Array.isArray(steps) || steps.length === 0) {
            setExecState({ loading: false, error: '自定义动作必须是非空 JSON 数组', data: null })
            return
        }
        setExecPayload(JSON.stringify({ steps }))
        setExecTick((n) => n + 1)
    }
    const retryExecute = () => {
        if (execPayload === null) return
        setExecTick((n) => n + 1)
    }

    const playbooks = playbooksState.data?.playbooks || []
    const results = execState.data?.results || []
    const summary = execState.data?.summary || {}

    const playbookOptions = playbooks.map((pb) => ({
        value: pb.id,
        label: `${pb.id} · ${pb.title}`,
    }))

    const stepColumns = [
        { title: '动作号', dataIndex: 'id', key: 'id', width: 90, render: (v, _, idx) => <Text code>{v || `step-${idx + 1}`}</Text> },
        {
            title: '类型', key: 'type', width: 200,
            render: (_, r) => (
                <Space size={4} wrap>
                    <Text>{r.typeLabel || r.type}</Text>
                    <Text type="secondary" style={{ fontSize: 12 }}>{r.type}</Text>
                </Space>
            ),
        },
        { title: '作用对象', dataIndex: 'target', key: 'target', width: 180, render: (v) => <Text code>{v}</Text> },
        {
            title: '参数', dataIndex: 'parameters', key: 'parameters', width: 120,
            render: (p) => {
                const entries = Object.entries(p || {})
                if (entries.length === 0) return <Text type="secondary">—</Text>
                return entries.map(([k, v]) => <div key={k}><Text type="secondary">{k}=</Text><Text>{v}</Text></div>)
            },
        },
        {
            title: '需审批', dataIndex: 'requireApproval', key: 'requireApproval', width: 80,
            render: (v) => (v ? <Tag color="gold">是</Tag> : <Tag>否</Tag>),
        },
        {
            title: '可撤销', dataIndex: 'reversible', key: 'reversible', width: 80,
            render: (v) => (v ? <Tag color="blue">是</Tag> : <Tag>否</Tag>),
        },
    ]

    const resultColumns = [
        { title: '动作号', dataIndex: 'actionId', key: 'actionId', width: 100, render: (v) => <Text code>{v}</Text> },
        {
            title: '类型', key: 'type', width: 190,
            render: (_, r) => (
                <Space direction="vertical" size={0}>
                    <Text>{r.typeLabel || r.type}</Text>
                    <Text type="secondary" style={{ fontSize: 12 }}>{r.type}</Text>
                </Space>
            ),
        },
        { title: '作用对象', dataIndex: 'target', key: 'target', width: 180, render: (v) => <Text code>{v}</Text> },
        {
            title: '状态', dataIndex: 'status', key: 'status', width: 110,
            render: (v) => <Tag color={STATUS_COLOR[v] || 'default'}>{STATUS_LABEL[v] || v}</Tag>,
        },
        {
            title: '结果说明', dataIndex: 'message', key: 'message', width: 360,
            render: (v) => <Text style={{ fontSize: 12 }}>{v}</Text>,
        },
        {
            title: '执行时间', dataIndex: 'executedAt', key: 'executedAt', width: 190,
            render: (v) => (v ? new Date(v).toLocaleString() : '—'),
        },
        {
            title: '回滚令牌', dataIndex: 'undoToken', key: 'undoToken', width: 150,
            render: (v) => (v ? <Text code>{v}</Text> : <Text type="secondary">—</Text>),
        },
    ]

    return (
        <Space direction="vertical" size="large" style={{ width: '100%' }}>
            <Card>
                <Space align="start" size="middle">
                    <ThunderboltOutlined style={{ fontSize: 30, color: THEME }} />
                    <div>
                        <Title level={3} style={{ margin: 0 }}>响应处置工作台</Title>
                        <Paragraph type="secondary" style={{ marginBottom: 0 }}>
                            剧本库来自 <Text code>/api/response/playbooks</Text>；执行走 <Text code>/api/response/execute</Text>（ResponseEngine 按序驱动 + ApprovalGate 审批闸门；管控面为<Text strong>只读模式</Text>）
                        </Paragraph>
                    </div>
                </Space>
            </Card>

            <Alert
                type="info" showIcon
                message="管控面只读模式"
                description="需审批的动作（requireApproval=true）由引擎判 PENDING_APPROVAL（默认审批闸门恒不批准）；证据采集仅允许临时目录内文件（真实计算 SHA-256）；终止进程 / 隔离文件等破坏性动作一律判 NOT_SUPPORTED，不会改动本机状态。"
            />

            <Card
                title="处置剧本库"
                extra={<Button size="small" icon={<ReloadOutlined />} loading={playbooksState.loading} onClick={() => setPlaybooksReload((n) => n + 1)}>刷新剧本</Button>}
            >
                {playbooksState.loading && !playbooksState.data && <Skeleton active paragraph={{ rows: 6 }} />}
                {playbooksState.error && (
                    <Alert
                        type="error" showIcon message="剧本加载失败" description={playbooksState.error}
                        action={<Button size="small" onClick={() => setPlaybooksReload((n) => n + 1)}>重试</Button>}
                    />
                )}
                {!playbooksState.loading && !playbooksState.error && playbooks.length === 0 && (
                    <Empty description="剧本库为空" />
                )}
                {!playbooksState.error && playbooks.length > 0 && (
                    <Row gutter={[16, 16]}>
                        {playbooks.map((pb) => (
                            <Col key={pb.id} xs={24} xl={12}>
                                <Card
                                    type="inner"
                                    title={<Space wrap><Text code>{pb.id}</Text><Text strong>{pb.title}</Text></Space>}
                                    extra={<Tag color="blue">{pb.steps.length} 步</Tag>}
                                    style={{ height: '100%', borderTop: `3px solid ${THEME}` }}
                                >
                                    <Paragraph type="secondary" style={{ marginBottom: 12 }}>{pb.description}</Paragraph>
                                    <Table
                                        rowKey="id"
                                        size="small"
                                        columns={stepColumns}
                                        dataSource={pb.steps}
                                        pagination={false}
                                        scroll={{ x: 640 }}
                                    />
                                    {(pb.references || []).length > 0 && (
                                        <div style={{ marginTop: 8 }}>
                                            {(pb.references || []).map((ref, i) => (
                                                <div key={i}><Text type="secondary" style={{ fontSize: 12 }}>依据：{ref}</Text></div>
                                            ))}
                                        </div>
                                    )}
                                </Card>
                            </Col>
                        ))}
                    </Row>
                )}
            </Card>

            <Card title="执行处置">
                <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                    <Space wrap style={{ width: '100%' }}>
                        <Select
                            style={{ minWidth: 320 }}
                            placeholder="选择剧本（来自 /api/response/playbooks）"
                            options={playbookOptions}
                            value={selectedPlaybookId}
                            onChange={setSelectedPlaybookId}
                            allowClear
                            loading={playbooksState.loading}
                        />
                        <Button
                            type="primary" icon={<PlayCircleOutlined />} loading={execState.loading}
                            disabled={!selectedPlaybookId} onClick={submitPlaybook}
                            style={{ background: THEME, borderColor: THEME }}
                        >
                            执行所选剧本
                        </Button>
                    </Space>

                    <div>
                        <Paragraph type="secondary" style={{ marginBottom: 6 }}>
                            或直接提交动作列表（自定义 <Text code>steps</Text> JSON 数组，覆盖剧本模式）：
                        </Paragraph>
                        <TextArea
                            rows={7}
                            value={customStepsText}
                            onChange={(e) => setCustomStepsText(e.target.value)}
                            spellCheck={false}
                            style={{ fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', fontSize: 12 }}
                            placeholder={CUSTOM_STEPS_PLACEHOLDER}
                        />
                        <Space wrap style={{ marginTop: 8 }}>
                            <Button
                                icon={<PlayCircleOutlined />} loading={execState.loading}
                                disabled={!customStepsText.trim()} onClick={submitCustomSteps}
                            >
                                执行自定义动作
                            </Button>
                            <Button onClick={() => setCustomStepsText('')} disabled={!customStepsText}>清空自定义</Button>
                        </Space>
                    </div>

                    {execState.error && (
                        <Alert
                            type="error" showIcon message="执行失败" description={execState.error}
                            action={<Button size="small" loading={execState.loading} onClick={retryExecute}>重试</Button>}
                        />
                    )}

                    {execState.loading && <Skeleton active paragraph={{ rows: 4 }} />}

                    {!execState.loading && !execState.error && execState.data && (
                        <>
                            <Descriptions bordered size="small" column={{ xs: 1, sm: 2, md: 4 }}>
                                <Descriptions.Item label="模式">{execState.data.mode}</Descriptions.Item>
                                <Descriptions.Item label="剧本">{execState.data.playbookId} · {execState.data.title}</Descriptions.Item>
                                <Descriptions.Item label="步骤数">{execState.data.stepCount}</Descriptions.Item>
                                <Descriptions.Item label="结果数">{results.length}</Descriptions.Item>
                            </Descriptions>

                            <Row gutter={[16, 16]}>
                                {Object.entries(summary).map(([status, count]) => (
                                    <Col key={status} xs={12} md={4}>
                                        <Statistic
                                            title={<Tag color={STATUS_COLOR[status] || 'default'}>{STATUS_LABEL[status] || status}</Tag>}
                                            value={count}
                                            valueStyle={{ color: status === 'SUCCESS' && count > 0 ? '#3f8600' : status === 'FAILED' && count > 0 ? '#cf1322' : undefined }}
                                        />
                                    </Col>
                                ))}
                            </Row>

                            {results.length === 0 ? (
                                <Empty description="没有任何动作结果" />
                            ) : (
                                <Table
                                    rowKey="actionId"
                                    size="small"
                                    columns={resultColumns}
                                    dataSource={results}
                                    pagination={false}
                                    scroll={{ x: 1250 }}
                                />
                            )}
                        </>
                    )}

                    {!execState.loading && !execState.error && !execState.data && (
                        <Empty description="尚未执行：选择剧本或填写自定义动作后点击执行" />
                    )}
                </Space>
            </Card>
        </Space>
    )
}
