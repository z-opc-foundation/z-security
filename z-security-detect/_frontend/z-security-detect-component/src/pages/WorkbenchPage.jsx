import { useEffect, useRef, useState } from 'react'
import {
    Alert, Button, Card, Col, Descriptions, Empty, Input, Row, Skeleton, Space, Statistic,
    Table, Tag, Typography,
} from 'antd'
import { PlayCircleOutlined, RadarChartOutlined, ReloadOutlined } from '@ant-design/icons'

const { Title, Paragraph, Text } = Typography
const { TextArea } = Input

const THEME = '#b91c1c'

const SEVERITY_COLOR = { HIGH: 'red', MEDIUM: 'orange', LOW: 'gold', INFO: 'default' }
const SEVERITY_LABEL = { HIGH: '高', MEDIUM: '中', LOW: '低', INFO: '信息' }

const SAMPLE_EVENTS = JSON.stringify([
    { eventId: 'evt-1', deviceId: 'device-demo-1', timestamp: 1735689600000, category: 'LOGIN', action: 'LOGIN', subject: 'alice', object: 'sshd', outcome: 'FAILURE', attributes: { srcIp: '203.0.113.9' } },
    { eventId: 'evt-2', deviceId: 'device-demo-1', timestamp: 1735689610000, category: 'LOGIN', action: 'LOGIN', subject: 'alice', object: 'sshd', outcome: 'FAILURE', attributes: { srcIp: '203.0.113.9' } },
    { eventId: 'evt-3', deviceId: 'device-demo-1', timestamp: 1735689620000, category: 'LOGIN', action: 'LOGIN', subject: 'alice', object: 'sshd', outcome: 'FAILURE', attributes: { srcIp: '203.0.113.9' } },
    { eventId: 'evt-4', deviceId: 'device-demo-1', timestamp: 1735689630000, category: 'LOGIN', action: 'LOGIN', subject: 'alice', object: 'sshd', outcome: 'FAILURE', attributes: { srcIp: '203.0.113.9' } },
    { eventId: 'evt-5', deviceId: 'device-demo-1', timestamp: 1735689640000, category: 'LOGIN', action: 'LOGIN', subject: 'alice', object: 'sshd', outcome: 'FAILURE', attributes: { srcIp: '203.0.113.9' } },
    { eventId: 'evt-6', deviceId: 'device-demo-1', timestamp: 1735689650000, category: 'PROCESS', action: 'EXEC', subject: 'root', object: '/tmp/dropper.sh', outcome: 'SUCCESS', attributes: { pid: '4242' } },
    { eventId: 'evt-7', deviceId: 'device-demo-1', timestamp: 1735689660000, category: 'NETWORK', action: 'LISTEN', subject: 'sshd', object: '/usr/sbin/sshd', outcome: 'SUCCESS', attributes: { port: '445' } },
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

/** 端点检测工作台：真实调用 /api/detect/rules 与 /api/detect/evaluate，四态齐全。 */
export default function WorkbenchPage() {
    // ---------- 规则列表：GET /api/detect/rules ----------
    const [rulesReload, setRulesReload] = useState(0)
    const [rulesState, setRulesState] = useState({ loading: true, error: null, data: null })

    useEffect(() => {
        const controller = new AbortController()
        let active = true
        setRulesState((prev) => ({ ...prev, loading: true, error: null }))
        fetch('/api/detect/rules', { signal: controller.signal })
            .then(async (response) => {
                if (!response.ok) throw new Error(await readError(response))
                const data = await response.json()
                if (!active) return
                setRulesState({ loading: false, error: null, data })
            })
            .catch((err) => {
                if (!active || err.name === 'AbortError') return
                setRulesState({ loading: false, error: err.message || String(err), data: null })
            })
        return () => {
            active = false
            controller.abort()
        }
    }, [rulesReload])

    // ---------- 事件评估：POST /api/detect/evaluate ----------
    const [eventsText, setEventsText] = useState(SAMPLE_EVENTS)
    const [evalPayload, setEvalPayload] = useState(null)
    const [evalTick, setEvalTick] = useState(0)
    const [evalState, setEvalState] = useState({ loading: false, error: null, data: null })
    const evalSeq = useRef(0)

    useEffect(() => {
        if (evalPayload === null) return undefined
        const controller = new AbortController()
        const seq = ++evalSeq.current
        setEvalState({ loading: true, error: null, data: null })
        fetch('/api/detect/evaluate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: evalPayload,
            signal: controller.signal,
        })
            .then(async (response) => {
                if (!response.ok) throw new Error(await readError(response))
                const data = await response.json()
                if (seq !== evalSeq.current) return
                setEvalState({ loading: false, error: null, data })
            })
            .catch((err) => {
                if (err.name === 'AbortError' || seq !== evalSeq.current) return
                setEvalState({ loading: false, error: err.message || String(err), data: null })
            })
        return () => controller.abort()
    }, [evalTick, evalPayload])

    const submitEvaluate = () => {
        setEvalPayload(eventsText)
        setEvalTick((n) => n + 1)
    }
    const retryEvaluate = () => {
        if (evalPayload === null) return
        setEvalTick((n) => n + 1)
    }

    const rules = rulesState.data?.rules || []
    const detections = evalState.data?.detections || []
    const keptIds = new Set((evalState.data?.alerts || []).map((a) => a.detectionId))

    const ruleColumns = [
        { title: '规则号', dataIndex: 'id', key: 'id', width: 130, render: (v) => <Text code>{v}</Text> },
        { title: '标题', dataIndex: 'title', key: 'title', width: 180 },
        {
            title: '级别', dataIndex: 'severity', key: 'severity', width: 70,
            render: (v) => <Tag color={SEVERITY_COLOR[v] || 'default'}>{SEVERITY_LABEL[v] || v}</Tag>,
        },
        { title: '数据源', dataIndex: 'dataSource', key: 'dataSource', width: 95, render: (v) => <Tag>{v}</Tag> },
        {
            title: '条件（AND）', dataIndex: 'conditions', key: 'conditions', width: 300,
            render: (conditions) => (conditions || []).map((c, i) => (
                <div key={i}><Text code>{c.field} {c.operator} {c.value === '' ? '(空)' : c.value}</Text></div>
            )),
        },
        {
            title: '窗口 / 阈值', key: 'window', width: 120,
            render: (_, r) => `${r.windowSeconds}s / ≥${r.threshold}次`,
        },
        {
            title: 'ATT&CK', key: 'attack', width: 170,
            render: (_, r) => (
                <Space direction="vertical" size={0}>
                    <Text>{r.technique || '—'}</Text>
                    <Text type="secondary" style={{ fontSize: 12 }}>{(r.tactics || []).join(', ') || '—'}</Text>
                </Space>
            ),
        },
        {
            title: '处置建议', dataIndex: 'recommendation', key: 'recommendation', width: 300,
            render: (v) => <Text style={{ fontSize: 12 }}>{v}</Text>,
        },
    ]

    const detectionColumns = [
        {
            title: '规则', key: 'rule', width: 210,
            render: (_, r) => (
                <Space direction="vertical" size={0}>
                    <Text strong>{r.ruleTitle}</Text>
                    <Text code>{r.ruleId}</Text>
                </Space>
            ),
        },
        { title: '设备', dataIndex: 'deviceId', key: 'deviceId', width: 130 },
        {
            title: '级别', dataIndex: 'severity', key: 'severity', width: 70,
            render: (v) => <Tag color={SEVERITY_COLOR[v] || 'default'}>{SEVERITY_LABEL[v] || v}</Tag>,
        },
        {
            title: 'ATT&CK', key: 'attack', width: 160,
            render: (_, r) => `${r.technique || '—'} / ${(r.tactics || []).join(', ') || '—'}`,
        },
        {
            title: '命中事件', dataIndex: 'matchedEventIds', key: 'matchedEventIds', width: 200,
            render: (ids) => (ids || []).map((id) => <Tag key={id} style={{ marginBottom: 4 }}>{id}</Tag>),
        },
        {
            title: '证据摘要', dataIndex: 'evidence', key: 'evidence', width: 240,
            render: (evidence) => Object.entries(evidence || {}).map(([k, v]) => (
                <div key={k}><Text type="secondary">{k}=</Text><Text>{v}</Text></div>
            )),
        },
        {
            title: '抑制结果', key: 'suppress', width: 90,
            render: (_, r) => (keptIds.has(r.detectionId) ? <Tag color="green">放行</Tag> : <Tag>已抑制</Tag>),
        },
        {
            title: '处置建议', dataIndex: 'recommendation', key: 'recommendation', width: 280,
            render: (v) => <Text style={{ fontSize: 12 }}>{v}</Text>,
        },
    ]

    return (
        <Space direction="vertical" size="large" style={{ width: '100%' }}>
            <Card>
                <Space align="start" size="middle">
                    <RadarChartOutlined style={{ fontSize: 30, color: THEME }} />
                    <div>
                        <Title level={3} style={{ margin: 0 }}>端点检测工作台</Title>
                        <Paragraph type="secondary" style={{ marginBottom: 0 }}>
                            规则库来自 <Text code>/api/detect/rules</Text>；事件流评估走 <Text code>/api/detect/evaluate</Text>（DetectionEngine 逐规则评估 → AlertSuppressor 15 分钟窗口抑制）
                        </Paragraph>
                    </div>
                </Space>
            </Card>

            <Card
                title="检测规则库"
                extra={<Button size="small" icon={<ReloadOutlined />} loading={rulesState.loading} onClick={() => setRulesReload((n) => n + 1)}>刷新规则</Button>}
            >
                {rulesState.loading && !rulesState.data && <Skeleton active paragraph={{ rows: 6 }} />}
                {rulesState.error && (
                    <Alert
                        type="error" showIcon message="规则加载失败" description={rulesState.error}
                        action={<Button size="small" onClick={() => setRulesReload((n) => n + 1)}>重试</Button>}
                    />
                )}
                {!rulesState.loading && !rulesState.error && rules.length === 0 && (
                    <Empty description="规则库为空" />
                )}
                {!rulesState.error && rules.length > 0 && (
                    <Table
                        rowKey="id"
                        size="small"
                        columns={ruleColumns}
                        dataSource={rules}
                        loading={rulesState.loading}
                        pagination={{ pageSize: 10, hideOnSinglePage: true, showSizeChanger: true}}
                        scroll={{ x: 1250 }}
                    />
                )}
            </Card>

            <Card title="事件流评估">
                <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                    <Paragraph type="secondary" style={{ marginBottom: 0 }}>
                        在下方编辑事件 JSON 数组（至少带 <Text code>eventId</Text> / <Text code>deviceId</Text> / <Text code>timestamp</Text> / <Text code>category</Text>），提交后由后端真实评估。
                    </Paragraph>
                    <TextArea
                        rows={10}
                        value={eventsText}
                        onChange={(e) => setEventsText(e.target.value)}
                        spellCheck={false}
                        style={{ fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', fontSize: 12 }}
                        placeholder="[{&quot;eventId&quot;:&quot;evt-1&quot;,&quot;deviceId&quot;:&quot;device-1&quot;,&quot;timestamp&quot;:1735689600000,&quot;category&quot;:&quot;LOGIN&quot;,&quot;action&quot;:&quot;LOGIN&quot;,&quot;outcome&quot;:&quot;FAILURE&quot;}]"
                    />
                    <Space wrap>
                        <Button
                            type="primary" icon={<PlayCircleOutlined />} loading={evalState.loading}
                            onClick={submitEvaluate} style={{ background: THEME, borderColor: THEME }}
                        >
                            运行检测
                        </Button>
                        <Button onClick={() => setEventsText(SAMPLE_EVENTS)}>恢复示例事件</Button>
                    </Space>

                    {evalState.error && (
                        <Alert
                            type="error" showIcon message="评估失败" description={evalState.error}
                            action={<Button size="small" loading={evalState.loading} onClick={retryEvaluate}>重试</Button>}
                        />
                    )}

                    {evalState.loading && (
                        <Space direction="vertical" style={{ width: '100%' }}>
                            <Skeleton active paragraph={{ rows: 3 }} />
                        </Space>
                    )}

                    {!evalState.loading && !evalState.error && evalState.data && (
                        <>
                            <Descriptions bordered size="small" column={{ xs: 1, sm: 2, md: 4 }}>
                                <Descriptions.Item label="评估事件数">{evalState.data.evaluatedEvents}</Descriptions.Item>
                                <Descriptions.Item label="原始告警 (detections)">{evalState.data.detectionCount}</Descriptions.Item>
                                <Descriptions.Item label="抑制后放行 (alerts)">{evalState.data.alertCount}</Descriptions.Item>
                                <Descriptions.Item label="被抑制">{evalState.data.suppressedCount}</Descriptions.Item>
                            </Descriptions>

                            <Row gutter={[16, 16]}>
                                <Col xs={12} md={6}><Statistic title="事件" value={evalState.data.evaluatedEvents} /></Col>
                                <Col xs={12} md={6}><Statistic title="原始告警" value={evalState.data.detectionCount} valueStyle={{ color: evalState.data.detectionCount > 0 ? '#cf1322' : undefined }} /></Col>
                                <Col xs={12} md={6}><Statistic title="放行告警" value={evalState.data.alertCount} /></Col>
                                <Col xs={12} md={6}><Statistic title="被抑制" value={evalState.data.suppressedCount} /></Col>
                            </Row>

                            {detections.length === 0 ? (
                                <Empty description="未命中任何检测规则（0 告警）" />
                            ) : (
                                <Table
                                    rowKey="detectionId"
                                    size="small"
                                    columns={detectionColumns}
                                    dataSource={detections}
                                    pagination={false}
                                    scroll={{ x: 1350 }}
                                />
                            )}
                        </>
                    )}

                    {!evalState.loading && !evalState.error && !evalState.data && (
                        <Empty description="尚未提交评估：编辑事件 JSON 后点击「运行检测」" />
                    )}
                </Space>
            </Card>
        </Space>
    )
}
