import { useCallback, useEffect, useRef, useState } from 'react'
import {
    Alert, Button, Card, Col, Descriptions, Empty, Input, Row, Skeleton, Space, Table,
    Tabs, Tag, Typography,
} from 'antd'
import { ApartmentOutlined, PlayCircleOutlined, ReloadOutlined } from '@ant-design/icons'

const { Title, Paragraph, Text } = Typography
const { TextArea } = Input

// ---------------------------------------------------------------- HTTP helpers

async function requestJson(url, { method = 'GET', body, signal } = {}) {
    const init = { method, signal, headers: {} }
    if (body !== undefined) {
        init.headers['Content-Type'] = 'application/json'
        init.body = typeof body === 'string' ? body : JSON.stringify(body)
    }
    const res = await fetch(url, init)
    const text = await res.text()
    let data = null
    if (text) {
        try { data = JSON.parse(text) } catch { data = null }
    }
    if (!res.ok) {
        const msg = (data && (data.error || data.message)) || (text ? text.slice(0, 300) : '') || `HTTP ${res.status}`
        throw new Error(msg)
    }
    if (data === null) throw new Error('响应不是合法 JSON')
    return data
}

/** GET hook：loading / error / data 三态；retry 通过 state 自增重新触发请求。 */
function useApi(path) {
    const [state, setState] = useState({ loading: true, error: null, data: null })
    const [tick, setTick] = useState(0)
    useEffect(() => {
        const controller = new AbortController()
        let alive = true
        setState({ loading: true, error: null, data: null })
        requestJson(path, { signal: controller.signal })
            .then((data) => { if (alive) setState({ loading: false, error: null, data }) })
            .catch((e) => {
                if (!alive || e?.name === 'AbortError') return
                setState({ loading: false, error: e?.message || String(e), data: null })
            })
        return () => { alive = false; controller.abort() }
    }, [path, tick])
    const retry = useCallback(() => setTick((v) => v + 1), [])
    return { ...state, retry }
}

/** POST hook：保留最后一次请求体供「重试」复用；过期响应按序号丢弃。 */
function usePost() {
    const [state, setState] = useState({ loading: false, error: null, data: null })
    const seqRef = useRef(0)
    const ctrlRef = useRef(null)
    const lastRef = useRef(null)

    useEffect(() => () => ctrlRef.current?.abort(), [])

    const execute = useCallback(async (url, body) => {
        lastRef.current = { url, body }
        const seq = ++seqRef.current
        ctrlRef.current?.abort()
        const controller = new AbortController()
        ctrlRef.current = controller
        setState({ loading: true, error: null, data: null })
        try {
            const data = await requestJson(url, { method: 'POST', body: body === undefined ? {} : body, signal: controller.signal })
            if (seq === seqRef.current) setState({ loading: false, error: null, data })
        } catch (e) {
            if (e?.name === 'AbortError') return
            if (seq === seqRef.current) setState({ loading: false, error: e?.message || String(e), data: null })
        }
    }, [])

    const run = useCallback((url, body) => execute(url, body), [execute])
    const retry = useCallback(() => {
        if (lastRef.current) execute(lastRef.current.url, lastRef.current.body)
    }, [execute])
    return { ...state, run, retry }
}

// ---------------------------------------------------------------- presentational helpers

const LEVEL_COLOR = { CRITICAL: 'red', HIGH: 'orange', MEDIUM: 'gold', LOW: 'green' }
const levelColor = (level) => LEVEL_COLOR[level] || 'default'

// ---------------------------------------------------------------- page

export default function WorkbenchPage() {
    const sampleState = useApi('/api/threatmodel/sample')
    const analyze = usePost()
    const [dfdText, setDfdText] = useState('')
    const [parseError, setParseError] = useState(null)

    useEffect(() => {
        if (sampleState.data) {
            setDfdText(JSON.stringify(sampleState.data, null, 2))
        }
    }, [sampleState.data])

    const loadSampleText = () => {
        if (sampleState.data) {
            setDfdText(JSON.stringify(sampleState.data, null, 2))
            setParseError(null)
        } else {
            sampleState.retry()
        }
    }

    const submitAnalysis = () => {
        let payload
        try {
            payload = JSON.parse(dfdText)
        } catch (e) {
            setParseError('DFD 不是合法 JSON：' + (e?.message || String(e)))
            return
        }
        if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
            setParseError('DFD 必须是 JSON 对象（含 name / elements / flows）')
            return
        }
        setParseError(null)
        analyze.run('/api/threatmodel/analyze', payload)
    }

    const result = analyze.data
    const sample = sampleState.data
    const sampleElements = sample?.elements || []
    const sampleFlows = sample?.flows || []

    const threatColumns = [
        { title: '威胁号', dataIndex: 'id', width: 90 },
        { title: 'STRIDE 类别', key: 'category', width: 110, render: (_, t) => <Tag>{t.categoryLabel}</Tag> },
        { title: '目标元素', dataIndex: 'targetElementId', width: 90 },
        { title: '数据流', dataIndex: 'flowId', width: 80, render: (v) => v || '—' },
        { title: '攻击向量', dataIndex: 'attackVector', width: 180 },
        { title: '描述', dataIndex: 'description', ellipsis: true },
        { title: '等级', key: 'level', width: 80, render: (_, t) => <Tag color={levelColor(t.level)}>{t.levelLabel}</Tag> },
        { title: 'DREAD', dataIndex: 'score', width: 80 },
        { title: '置信度', dataIndex: 'confidence', width: 80 },
        { title: '状态', key: 'candidate', width: 90, render: (_, t) => (t.candidate ? <Tag color="gold">候选·待复核</Tag> : <Tag color="green">已确认</Tag>) },
    ]

    const mitigationColumns = [
        { title: '措施号', dataIndex: 'id', width: 90 },
        { title: '覆盖威胁', key: 'threatIds', width: 180, render: (_, m) => m.threatIds.join(' , ') },
        { title: '具体做法', key: 'measures', ellipsis: true, render: (_, m) => m.measures.join('；') },
        { title: '类型', key: 'type', width: 90, render: (_, m) => `${m.typeLabel}` },
        { title: '责任方', dataIndex: 'owner', width: 100 },
        { title: '状态', key: 'status', width: 110, render: (_, m) => <Tag color={m.effective ? 'green' : 'gold'}>{m.statusLabel}</Tag> },
    ]

    return (
        <Space direction="vertical" size="large" style={{ width: '100%' }}>
            <Card>
                <Space align="start" size="middle">
                    <ApartmentOutlined style={{ fontSize: 32, color: '#1d4ed8' }} />
                    <div>
                        <Title level={3} style={{ margin: 0 }}>威胁建模台 · 建模工作台</Title>
                        <Paragraph type="secondary" style={{ marginBottom: 0 }}>
                            DFD JSON → <Text code>/api/threatmodel/analyze</Text> → STRIDE 候选威胁 / 覆盖矩阵 / 风险登记册（全部为实时计算结果）
                        </Paragraph>
                    </div>
                </Space>
            </Card>

            <Card
                title="内置示例 DFD"
                extra={(
                    <Space>
                        {sample && <Text type="secondary">模板库 {sample.templateCount} 条</Text>}
                        <Button size="small" icon={<ReloadOutlined />} onClick={sampleState.retry} loading={sampleState.loading}>刷新示例</Button>
                    </Space>
                )}
            >
                {sampleState.loading && <Skeleton active paragraph={{ rows: 2 }} />}
                {!sampleState.loading && sampleState.error && (
                    <Alert
                        type="error"
                        showIcon
                        message="示例 DFD 加载失败"
                        description={sampleState.error}
                        action={<Button size="small" onClick={sampleState.retry}>重试</Button>}
                    />
                )}
                {!sampleState.loading && !sampleState.error && sample && (
                    (sampleElements.length === 0 && sampleFlows.length === 0) ? (
                        <Empty description="后端未返回示例 DFD" />
                    ) : (
                        <Space direction="vertical" style={{ width: '100%' }} size="small">
                            <Descriptions column={{ xs: 1, sm: 2, md: 4 }} size="small" bordered>
                                <Descriptions.Item label="系统名">{sample.name}</Descriptions.Item>
                                <Descriptions.Item label="元素">{sampleElements.length}</Descriptions.Item>
                                <Descriptions.Item label="数据流">{sampleFlows.length}</Descriptions.Item>
                                <Descriptions.Item label="模板库">{sample.templateCount} 条</Descriptions.Item>
                            </Descriptions>
                            {sample.kindLabels && (
                                <Space wrap>
                                    {Object.entries(sample.kindLabels).map(([kind, label]) => (
                                        <Tag key={kind} color="#1d4ed8">{kind} · {label}</Tag>
                                    ))}
                                </Space>
                            )}
                        </Space>
                    )
                )}
            </Card>

            <Card
                title="DFD 输入（JSON）"
                extra={<Button size="small" onClick={loadSampleText} disabled={!sample}>载入示例</Button>}
            >
                <TextArea
                    value={dfdText}
                    onChange={(e) => setDfdText(e.target.value)}
                    rows={14}
                    spellCheck={false}
                    placeholder='{"name":"订单系统","elements":[...],"flows":[...]}'
                    style={{ fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', fontSize: 12 }}
                />
                <div style={{ marginTop: 12 }}>
                    <Button
                        type="primary"
                        icon={<PlayCircleOutlined />}
                        loading={analyze.loading}
                        onClick={submitAnalysis}
                        style={{ background: '#1d4ed8', borderColor: '#1d4ed8' }}
                    >
                        开始威胁建模
                    </Button>
                </div>
                {parseError && <Alert type="warning" showIcon message="输入格式错误" description={parseError} style={{ marginTop: 12 }} />}
            </Card>

            <Card title="建模结果（POST /api/threatmodel/analyze）">
                {analyze.error && (
                    <Alert
                        type="error"
                        showIcon
                        message="威胁建模失败"
                        description={analyze.error}
                        action={<Button size="small" onClick={analyze.retry}>重试</Button>}
                    />
                )}
                {analyze.loading && <Skeleton active paragraph={{ rows: 5 }} />}
                {!analyze.loading && !analyze.error && !result && (
                    <Empty description="提交 DFD JSON 后，在这里查看候选威胁、覆盖矩阵与报告" />
                )}
                {!analyze.loading && !analyze.error && result && (
                    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                        <Descriptions column={{ xs: 1, sm: 2, md: 3 }} size="small" bordered>
                            <Descriptions.Item label="系统名">{result.systemName}</Descriptions.Item>
                            <Descriptions.Item label="最高风险等级">
                                <Tag color={levelColor(result.topLevel)}>{result.topLevel} · {result.topLevelLabel}</Tag>
                            </Descriptions.Item>
                            <Descriptions.Item label="候选威胁数">{result.threatCount}（全部为候选，须人工复核）</Descriptions.Item>
                            <Descriptions.Item label="覆盖率（有措施）">{result.coverageRatio}%</Descriptions.Item>
                            <Descriptions.Item label="未覆盖威胁数">{result.uncoveredThreats.length}</Descriptions.Item>
                            <Descriptions.Item label="生成时间">{result.generatedAt}</Descriptions.Item>
                        </Descriptions>

                        <Space wrap>
                            {(result.byCategory || []).map((c) => (
                                <Tag key={c.category} color="#1d4ed8">{c.label} · {c.count}</Tag>
                            ))}
                            {(result.byLevel || []).map((l) => (
                                <Tag key={l.level} color={levelColor(l.level)}>{l.label} · {l.count}</Tag>
                            ))}
                        </Space>

                        <div>
                            <Text strong>未覆盖的威胁（待办）</Text>
                            <div style={{ marginTop: 6 }}>
                                {result.uncoveredThreats.length === 0
                                    ? <Alert type="success" showIcon message="全部威胁均已有已落实的措施" />
                                    : (
                                        <Space wrap>
                                            {result.uncoveredThreats.map((id) => <Tag key={id} color="red">{id}</Tag>)}
                                        </Space>
                                    )}
                            </div>
                        </div>

                        {result.threatCount === 0 ? (
                            <Empty description="本次 DFD 未推导出候选威胁（可能没有数据流）" />
                        ) : (
                            <Tabs
                                items={[
                                    {
                                        key: 'threats',
                                        label: `候选威胁清单（${result.threatCount}）`,
                                        children: (
                                            <Table
                                                rowKey="id"
                                                size="small"
                                                columns={threatColumns}
                                                dataSource={result.threats}
                                                pagination={{ pageSize: 8, showSizeChanger: false }}
                                                scroll={{ x: 1100 }}
                                            />
                                        ),
                                    },
                                    {
                                        key: 'mitigations',
                                        label: `缓解措施（${result.matrix?.mitigations?.length || 0}）`,
                                        children: (result.matrix?.mitigations?.length || 0) === 0
                                            ? <Empty description="本次分析未提供缓解措施（可在请求体加 mitigations 数组）" />
                                            : <Table rowKey="id" size="small" columns={mitigationColumns} dataSource={result.matrix.mitigations} pagination={false} scroll={{ x: 760 }} />,
                                    },
                                    {
                                        key: 'markdown',
                                        label: 'Markdown 报告',
                                        children: (
                                            <pre style={{
                                                whiteSpace: 'pre-wrap', wordBreak: 'break-word', margin: 0,
                                                background: '#f8fafc', padding: 12, borderRadius: 6,
                                                fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', fontSize: 12,
                                            }}>{result.markdown}</pre>
                                        ),
                                    },
                                    {
                                        key: 'csv',
                                        label: '控制矩阵 CSV',
                                        children: (
                                            <pre style={{
                                                whiteSpace: 'pre-wrap', wordBreak: 'break-word', margin: 0,
                                                background: '#f8fafc', padding: 12, borderRadius: 6,
                                                fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', fontSize: 12,
                                            }}>{result.matrixCsv}</pre>
                                        ),
                                    },
                                ]}
                            />
                        )}
                    </Space>
                )}
            </Card>
        </Space>
    )
}
