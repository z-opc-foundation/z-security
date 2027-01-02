import { useEffect, useRef, useState } from 'react'
import {
    Alert, Button, Card, Col, Empty, Row, Select, Skeleton, Space, Statistic, Table, Tabs, Tag, Typography,
} from 'antd'
import { PlayCircleOutlined, ReloadOutlined } from '@ant-design/icons'
import { requestJson } from '../api'

const { Paragraph, Text } = Typography

const COVERAGE_LABEL = { COVERED: '已覆盖', PARTIAL: '部分覆盖', UNCOVERED: '未覆盖' }
const COVERAGE_COLOR = { COVERED: 'green', PARTIAL: 'gold', UNCOVERED: 'red' }
const MODE_COLOR = { LOG_ONLY: 'default', ALERT: 'blue', BLOCK: 'orange', ISOLATE: 'purple' }
const MODE_LABEL = { LOG_ONLY: '仅留痕', ALERT: '告警', BLOCK: '阻断', ISOLATE: '隔离' }

function coverageTag(status) {
    return <Tag color={COVERAGE_COLOR[status] || 'default'}>{COVERAGE_LABEL[status] || status}</Tag>
}

function listTags(values, color) {
    if (!values || values.length === 0) return <Text type="secondary">—</Text>
    return (
        <Space size={[4, 4]} wrap>
            {values.map((v) => <Tag key={v} color={color}>{v}</Tag>)}
        </Space>
    )
}

/** 单个假设的紫队评估结果：汇总 + 覆盖评估 + 缺口待办 + 演练路径 + Markdown/CSV 报告。 */
function ReportPanel({ item }) {
    const report = item.report || {}
    const summary = report.summary || {}
    const assessments = report.assessments || []
    const backlogItems = report.backlog?.items || []
    const steps = report.attackPath?.steps || []

    const assessmentColumns = [
        { title: '技术', dataIndex: 'technique', key: 'technique', width: 90, fixed: 'left' },
        { title: '覆盖状态', dataIndex: 'status', key: 'status', width: 100, render: coverageTag },
        { title: '命中能力', dataIndex: 'capabilities', key: 'capabilities', render: (v) => listTags(v, 'blue') },
        { title: '已覆盖战术', dataIndex: 'matchedTactics', key: 'matchedTactics', render: (v) => listTags(v, 'green') },
        { title: '缺失战术', dataIndex: 'missingTactics', key: 'missingTactics', render: (v) => listTags(v, 'orange') },
        {
            title: '缺口说明', dataIndex: 'gaps', key: 'gaps',
            render: (v) => (v && v.length ? <ul style={{ margin: 0, paddingLeft: 18 }}>{v.map((g, i) => <li key={i}>{g}</li>)}</ul> : <Text type="secondary">—</Text>),
        },
    ]

    const backlogColumns = [
        { title: '待办号', dataIndex: 'id', key: 'id', width: 90 },
        { title: '技术', dataIndex: 'technique', key: 'technique', width: 80 },
        { title: '战术', dataIndex: 'tactic', key: 'tactic', width: 130 },
        { title: '覆盖', dataIndex: 'coverage', key: 'coverage', width: 100, render: coverageTag },
        { title: '优先级', dataIndex: 'priority', key: 'priority', width: 80, sorter: (a, b) => a.priority - b.priority },
        { title: '建议数据源', dataIndex: 'suggestedDataSource', key: 'suggestedDataSource', render: (v) => listTags(v, 'cyan') },
        { title: '建议规则骨架', dataIndex: 'suggestedRule', key: 'suggestedRule' },
        { title: '依据', dataIndex: 'rationale', key: 'rationale' },
    ]

    const stepColumns = [
        { title: '#', dataIndex: 'sequence', key: 'sequence', width: 50 },
        { title: '技术', dataIndex: 'technique', key: 'technique', width: 80 },
        { title: '战术', dataIndex: 'tactic', key: 'tactic', width: 130 },
        { title: '验证动作', dataIndex: 'objective', key: 'objective' },
        { title: '预期信号', dataIndex: 'expectedSignal', key: 'expectedSignal' },
        { title: '覆盖', dataIndex: 'coverage', key: 'coverage', width: 100, render: coverageTag },
        {
            title: '需审批', dataIndex: 'requiresApproval', key: 'requiresApproval', width: 80,
            render: (v) => (v ? <Tag color="red">需审批</Tag> : <Tag color="green">否</Tag>),
        },
    ]

    return (
        <Space direction="vertical" size="middle" style={{ width: '100%' }}>
            <Row gutter={[16, 16]}>
                <Col xs={12} md={4}><Card size="small"><Statistic title="技术总数" value={summary.totalTechniques ?? 0} /></Card></Col>
                <Col xs={12} md={5}><Card size="small"><Statistic title="已覆盖" value={summary.covered ?? 0} valueStyle={{ color: '#3f8600' }} /></Card></Col>
                <Col xs={12} md={5}><Card size="small"><Statistic title="部分覆盖" value={summary.partial ?? 0} valueStyle={{ color: '#d48806' }} /></Card></Col>
                <Col xs={12} md={5}><Card size="small"><Statistic title="未覆盖" value={summary.uncovered ?? 0} valueStyle={{ color: '#cf1322' }} /></Card></Col>
                <Col xs={12} md={5}>
                    <Card size="small">
                        <Statistic title="覆盖率" value={((summary.coverageRatio ?? 0) * 100).toFixed(1)} suffix="%" />
                    </Card>
                </Col>
            </Row>

            <Card size="small" title={`逐技术覆盖评估（${assessments.length}）`}>
                {assessments.length === 0
                    ? <Empty description="该假设没有可评估的技术" />
                    : <Table size="small" rowKey="technique" columns={assessmentColumns} dataSource={assessments} pagination={false} scroll={{ x: 900 }} />}
            </Card>

            <Card size="small" title={`检测工程待办 backlog（${backlogItems.length}）`}>
                {backlogItems.length === 0
                    ? <Empty description="无缺口，未生成检测工程待办" />
                    : <Table size="small" rowKey="id" columns={backlogColumns} dataSource={backlogItems} pagination={false} scroll={{ x: 1100 }} />}
            </Card>

            <Card size="small" title={`演练路径（${steps.length} 步 · 只推演不攻击）`}>
                {steps.length === 0
                    ? <Empty description="暂无演练步骤" />
                    : (
                        <>
                            <Alert type="info" showIcon style={{ marginBottom: 12 }}
                                   message="授权边界" description={report.attackPath?.boundary || '未提供'} />
                            <Table size="small" rowKey="sequence" columns={stepColumns} dataSource={steps} pagination={false} scroll={{ x: 1000 }} />
                        </>
                    )}
            </Card>

            <Card size="small" title="Markdown 报告（缺口优先）">
                <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: 0, fontSize: 12 }}>{item.markdown}</pre>
            </Card>

            {item.backlogCsv && (
                <Card size="small" title="检测工程待办 CSV（可直接贴进排期表）">
                    <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: 0, fontSize: 12 }}>{item.backlogCsv}</pre>
                </Card>
            )}
        </Space>
    )
}

/** 紫队覆盖度工作台：画像/假设/能力目录 + 按假设跑覆盖度评估。 */
export default function RedteamWorkbench() {
    const [data, setData] = useState(null)
    const [loading, setLoading] = useState(true)
    const [error, setError] = useState(null)
    const [retry, setRetry] = useState(0)
    const profileReq = useRef(0)

    const [hypothesisId, setHypothesisId] = useState(undefined)
    const [evalResult, setEvalResult] = useState(null)
    const [evalLoading, setEvalLoading] = useState(false)
    const [evalError, setEvalError] = useState(null)
    const evalReq = useRef(0)
    const evalController = useRef(null)

    useEffect(() => {
        const controller = new AbortController()
        const seq = ++profileReq.current
        setLoading(true)
        setError(null)
        requestJson('/api/redteam/profiles', { signal: controller.signal })
            .then((res) => {
                if (seq !== profileReq.current) return
                setData(res)
                setLoading(false)
            })
            .catch((e) => {
                if (controller.signal.aborted || seq !== profileReq.current) return
                setError(e?.message || String(e))
                setLoading(false)
            })
        return () => controller.abort()
    }, [retry])

    useEffect(() => () => evalController.current?.abort(), [])

    const runEvaluate = (id) => {
        const seq = ++evalReq.current
        evalController.current?.abort()
        const controller = new AbortController()
        evalController.current = controller
        setEvalLoading(true)
        setEvalError(null)
        const payload = id ? { hypothesisId: id } : {}
        requestJson('/api/redteam/evaluate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
            signal: controller.signal,
        })
            .then((res) => {
                if (seq !== evalReq.current) return
                setEvalResult(res)
                setEvalLoading(false)
            })
            .catch((e) => {
                if (controller.signal.aborted || seq !== evalReq.current) return
                setEvalError(e?.message || String(e))
                setEvalLoading(false)
            })
    }

    const profiles = data?.profiles || []
    const hypotheses = data?.hypotheses || []
    const techniques = data?.techniques || []
    const capabilities = data?.capabilities || []
    const summary = data?.summary || {}
    const catalogEmpty = !loading && !error && profiles.length === 0 && hypotheses.length === 0
        && techniques.length === 0 && capabilities.length === 0

    const profileColumns = [
        { title: '画像号', dataIndex: 'id', key: 'id', width: 170 },
        { title: '名称', dataIndex: 'name', key: 'name', width: 180 },
        { title: '动机', dataIndex: 'motivation', key: 'motivation', width: 120 },
        { title: '关注度', dataIndex: 'priority', key: 'priority', width: 80 },
        { title: '典型战术', dataIndex: 'typicalTactics', key: 'typicalTactics', render: (v) => listTags(v, 'purple') },
        { title: '典型技术', dataIndex: 'techniqueIds', key: 'techniqueIds', render: (v) => listTags(v, 'blue') },
        { title: '描述', dataIndex: 'description', key: 'description' },
    ]
    const hypothesisColumns = [
        { title: '假设号', dataIndex: 'id', key: 'id', width: 170 },
        { title: '名称', dataIndex: 'name', key: 'name', width: 200 },
        { title: '画像', dataIndex: 'profileId', key: 'profileId', width: 170 },
        { title: '关注度', dataIndex: 'priority', key: 'priority', width: 80 },
        { title: '技术', dataIndex: 'techniqueIds', key: 'techniqueIds', render: (v) => listTags(v, 'blue') },
        { title: '判定标准', dataIndex: 'validationCriteria', key: 'validationCriteria', render: (v) => (v && v.length ? <ul style={{ margin: 0, paddingLeft: 18 }}>{v.map((c, i) => <li key={i}>{c}</li>)}</ul> : <Text type="secondary">—</Text>) },
        { title: '期望信号', dataIndex: 'expectedSignals', key: 'expectedSignals', render: (v) => (v && v.length ? <ul style={{ margin: 0, paddingLeft: 18 }}>{v.map((c, i) => <li key={i}>{c}</li>)}</ul> : <Text type="secondary">—</Text>) },
    ]
    const capabilityColumns = [
        { title: '能力号', dataIndex: 'id', key: 'id', width: 140 },
        { title: '标题', dataIndex: 'title', key: 'title', width: 200 },
        { title: '技术', dataIndex: 'technique', key: 'technique', width: 90 },
        { title: '战术', dataIndex: 'tactics', key: 'tactics', render: (v) => listTags(v, 'purple') },
        {
            title: '检测模式', dataIndex: 'mode', key: 'mode', width: 100,
            render: (v) => <Tag color={MODE_COLOR[v] || 'default'}>{MODE_LABEL[v] || v}</Tag>,
        },
        { title: '数据源', dataIndex: 'dataSource', key: 'dataSource', width: 100 },
        { title: '备注', dataIndex: 'notes', key: 'notes' },
    ]
    const techniqueColumns = [
        { title: '技术号', dataIndex: 'id', key: 'id', width: 90 },
        { title: '名称', dataIndex: 'name', key: 'name' },
        { title: '战术', dataIndex: 'tactics', key: 'tactics', render: (v) => listTags(v, 'purple') },
        { title: '数据源', dataIndex: 'dataSources', key: 'dataSources', render: (v) => listTags(v, 'cyan') },
        { title: '关键路径', dataIndex: 'critical', key: 'critical', width: 90, render: (v) => (v ? <Tag color="red">是</Tag> : <Tag>否</Tag>) },
    ]

    const evalItems = (evalResult?.reports || []).map((item, idx) => {
        const id = item.report?.hypothesis?.id || `report-${idx}`
        return {
            key: id,
            label: `${id} · ${item.report?.hypothesis?.name || ''}`,
            children: <ReportPanel item={item} />,
        }
    })

    return (
        <Space direction="vertical" size="large" style={{ width: '100%' }}>
            <Card>
                <Space direction="vertical" size={4} style={{ width: '100%' }}>
                    <Typography.Title level={3} style={{ margin: 0 }}>紫队覆盖度工作台</Typography.Title>
                    <Paragraph type="secondary" style={{ margin: 0 }}>
                        威胁画像 × 我方检测能力 ⇒ 三档覆盖评估 + 检测工程 backlog（只推演不攻击）
                    </Paragraph>
                </Space>
            </Card>

            <Card title="目录与能力登记" extra={<Button icon={<ReloadOutlined />} onClick={() => setRetry((v) => v + 1)} loading={loading}>刷新</Button>}>
                {error && (
                    <Alert type="error" showIcon message="目录加载失败" description={error}
                           action={<Button size="small" onClick={() => setRetry((v) => v + 1)}>重试</Button>} />
                )}
                {loading && !data && <Skeleton active paragraph={{ rows: 6 }} />}
                {catalogEmpty && <Empty description="目录为空" />}
                {!loading && !error && data && !catalogEmpty && (
                    <>
                        <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
                            <Col xs={12} md={6}><Statistic title="威胁画像" value={summary.profiles ?? profiles.length} /></Col>
                            <Col xs={12} md={6}><Statistic title="威胁假设" value={summary.hypotheses ?? hypotheses.length} /></Col>
                            <Col xs={12} md={6}><Statistic title="ATT&CK 技术" value={summary.techniques ?? techniques.length} /></Col>
                            <Col xs={12} md={6}><Statistic title="检测能力登记" value={summary.capabilities ?? capabilities.length} /></Col>
                        </Row>
                        <Tabs
                            items={[
                                {
                                    key: 'profiles',
                                    label: `威胁画像 (${profiles.length})`,
                                    children: profiles.length === 0 ? <Empty description="暂无画像" />
                                        : <Table size="small" rowKey="id" columns={profileColumns} dataSource={profiles} pagination={false} scroll={{ x: 1100 }} />,
                                },
                                {
                                    key: 'hypotheses',
                                    label: `威胁假设 (${hypotheses.length})`,
                                    children: hypotheses.length === 0 ? <Empty description="暂无假设" />
                                        : <Table size="small" rowKey="id" columns={hypothesisColumns} dataSource={hypotheses} pagination={false} scroll={{ x: 1200 }} />,
                                },
                                {
                                    key: 'capabilities',
                                    label: `检测能力 (${capabilities.length})`,
                                    children: capabilities.length === 0 ? <Empty description="暂无检测能力登记" />
                                        : <Table size="small" rowKey="id" columns={capabilityColumns} dataSource={capabilities} pagination={false} scroll={{ x: 1000 }} />,
                                },
                                {
                                    key: 'techniques',
                                    label: `技术条目 (${techniques.length})`,
                                    children: techniques.length === 0 ? <Empty description="暂无技术条目" />
                                        : <Table size="small" rowKey="id" columns={techniqueColumns} dataSource={techniques} pagination={false} scroll={{ x: 900 }} />,
                                },
                            ]}
                        />
                    </>
                )}
            </Card>

            <Card title="覆盖度评估">
                <Space wrap style={{ marginBottom: 16 }}>
                    <Select
                        allowClear
                        style={{ width: 320 }}
                        placeholder="选择假设（留空 = 评估全部内置假设）"
                        value={hypothesisId}
                        onChange={(v) => setHypothesisId(v)}
                        options={hypotheses.map((h) => ({ value: h.id, label: `${h.id} · ${h.name}` }))}
                        disabled={hypotheses.length === 0}
                    />
                    <Button type="primary" icon={<PlayCircleOutlined />} loading={evalLoading}
                            onClick={() => runEvaluate(hypothesisId)}>
                        {hypothesisId ? '评估该假设' : '评估全部假设'}
                    </Button>
                </Space>

                {evalError && (
                    <Alert type="error" showIcon message="评估失败" description={evalError} style={{ marginBottom: 12 }}
                           action={<Button size="small" loading={evalLoading} onClick={() => runEvaluate(hypothesisId)}>重试</Button>} />
                )}
                {evalLoading && !evalResult && <Skeleton active paragraph={{ rows: 6 }} />}
                {!evalError && !evalLoading && !evalResult && (
                    <Empty description="尚未评估：选择假设后点击「评估」按钮" />
                )}
                {evalResult && evalItems.length === 0 && <Empty description="评估结果为空" />}
                {evalResult && evalItems.length > 0 && (
                    <Tabs items={evalItems} />
                )}
            </Card>
        </Space>
    )
}
