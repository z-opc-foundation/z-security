import { useCallback, useEffect, useRef, useState } from 'react'
import {
    Alert, Button, Card, Col, Descriptions, Empty, Row, Select, Skeleton, Space, Statistic,
    Table, Tag, Typography,
} from 'antd'
import { PlayCircleOutlined, ReloadOutlined, SafetyCertificateOutlined } from '@ant-design/icons'

const { Title, Paragraph, Text } = Typography

const RULE_OS_OPTIONS = [
    { value: '', label: '全部 OS' },
    { value: 'linux', label: 'linux' },
    { value: 'macos', label: 'macos' },
    { value: 'windows', label: 'windows' },
]
const EVAL_OS_OPTIONS = [
    { value: '', label: '本机（自动识别 OS）' },
    { value: 'linux', label: 'linux' },
    { value: 'macos', label: 'macos' },
    { value: 'windows', label: 'windows' },
]
const STATUS_COLORS = { PASS: 'green', FAIL: 'red', UNKNOWN: 'gold', NOT_APPLICABLE: 'default' }
const SEVERITY_COLORS = { HIGH: 'red', MEDIUM: 'orange', LOW: 'blue' }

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

/** 展开行：整条规则的检查目标 / 整改建议 / 依据条目。 */
function RuleDetail({ rule }) {
    return (
        <Descriptions column={1} size="small" bordered
                      styles={{label: {width: 120, whiteSpace: 'nowrap'}, content: {overflowWrap: 'anywhere'}}}>
            <Descriptions.Item label="检查目标"><Text code>{rule.target}</Text></Descriptions.Item>
            <Descriptions.Item label="判定式"><Text code>{rule.expect}</Text></Descriptions.Item>
            <Descriptions.Item label="整改建议">{rule.remediation}</Descriptions.Item>
            <Descriptions.Item label="依据">
                {(rule.references || []).length ? (rule.references || []).map((ref) => <Tag key={ref}>{ref}</Tag>) : '—'}
            </Descriptions.Item>
        </Descriptions>
    )
}

const RULE_COLUMNS = [
    { title: '规则号', dataIndex: 'id', key: 'id', width: 130, fixed: 'left' },
    { title: '标题', dataIndex: 'title', key: 'title', width: 260 },
    {
        title: 'OS', dataIndex: 'os', key: 'os', width: 90,
        render: (value) => <Tag>{value}</Tag>,
    },
    {
        title: '风险', dataIndex: 'severity', key: 'severity', width: 90,
        render: (value) => <Tag color={SEVERITY_COLORS[value] || 'default'}>{value}</Tag>,
    },
    { title: '分类', dataIndex: 'category', key: 'category', width: 120 },
    {
        title: '检查方式', dataIndex: 'kind', key: 'kind', width: 120,
        render: (value) => <Text code>{value}</Text>,
    },
    {
        title: '判定式', dataIndex: 'expect', key: 'expect', width: 180, ellipsis: true,
        render: (value) => <Text code>{value}</Text>,
    },
]

const FINDING_COLUMNS = [
    { title: '规则号', dataIndex: 'ruleId', key: 'ruleId', width: 130, fixed: 'left' },
    { title: '标题', dataIndex: 'title', key: 'title', width: 240 },
    {
        title: '风险', dataIndex: 'severity', key: 'severity', width: 90,
        render: (value) => <Tag color={SEVERITY_COLORS[value] || 'default'}>{value}</Tag>,
    },
    {
        title: '结论', dataIndex: 'status', key: 'status', width: 110,
        filters: ['PASS', 'FAIL', 'UNKNOWN', 'NOT_APPLICABLE'].map((v) => ({ text: v, value: v })),
        onFilter: (value, record) => record.status === value,
        render: (value) => <Tag color={STATUS_COLORS[value] || 'default'}>{value}</Tag>,
    },
    { title: '分类', dataIndex: 'category', key: 'category', width: 110 },
    {
        title: '实测值', dataIndex: 'actual', key: 'actual', width: 220, ellipsis: true,
        render: (value) => (value === null || value === undefined || value === ''
            ? <Text type="secondary">—</Text> : String(value)),
    },
    { title: '期望', dataIndex: 'expected', key: 'expected', width: 160, ellipsis: true },
    { title: '整改建议', dataIndex: 'remediation', key: 'remediation', width: 300, ellipsis: true },
]

/** 基线工作台：规则库浏览（GET /api/baseline/rules）+ 本机只读评估（POST /api/baseline/evaluate）。 */
export default function BaselineWorkbenchPage() {
    // ---- 规则库：loading / error / empty / normal 四态 ----
    const [ruleOs, setRuleOs] = useState('')
    const [rules, setRules] = useState(null)
    const [rulesLoading, setRulesLoading] = useState(true)
    const [rulesError, setRulesError] = useState(null)
    const [rulesRetry, setRulesRetry] = useState(0)
    const rulesRequest = useRef(0)

    useEffect(() => {
        const request = ++rulesRequest.current
        const controller = new AbortController()
        setRulesLoading(true)
        setRulesError(null)
        const url = ruleOs ? `/api/baseline/rules?os=${encodeURIComponent(ruleOs)}` : '/api/baseline/rules'
        fetchJson(url, {signal: controller.signal})
            .then((data) => {
                if (request !== rulesRequest.current) return
                const items = Array.isArray(data.items) ? data.items : []
                setRules(items)
                setRulesLoading(false)
            })
            .catch((err) => {
                if (err?.name === 'AbortError' || request !== rulesRequest.current) return
                setRulesError(err?.message || String(err))
                setRulesLoading(false)
            })
        return () => controller.abort()
    }, [ruleOs, rulesRetry])

    // ---- 评估：由用户触发的 POST，含 loading / error / empty / normal ----
    const [evalOs, setEvalOs] = useState('')
    const [evalResult, setEvalResult] = useState(null)
    const [evalLoading, setEvalLoading] = useState(false)
    const [evalError, setEvalError] = useState(null)
    const evalController = useRef(null)
    const evalRequest = useRef(0)

    const runEvaluate = useCallback(async (os) => {
        const request = ++evalRequest.current
        evalController.current?.abort()
        const controller = new AbortController()
        evalController.current = controller
        setEvalLoading(true)
        setEvalError(null)
        try {
            const data = await fetchJson('/api/baseline/evaluate', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify(os ? {os} : {}),
                signal: controller.signal,
            })
            if (request !== evalRequest.current) return
            setEvalResult(data)
            setEvalLoading(false)
        } catch (err) {
            if (err?.name === 'AbortError' || request !== evalRequest.current) return
            setEvalError(err?.message || String(err))
            setEvalLoading(false)
        }
    }, [])

    useEffect(() => () => evalController.current?.abort(), [])

    const findings = Array.isArray(evalResult?.findings) ? evalResult.findings : []
    const statusCounts = evalResult?.statusCounts || {}

    return (
        <Space direction="vertical" size="large" style={{width: '100%'}}>
            <Card>
                <Space direction="vertical" size={4}>
                    <Title level={3} style={{margin: 0}}>
                        <SafetyCertificateOutlined style={{color: '#0f766e', marginRight: 8}}/>
                        基线工作台
                    </Title>
                    <Paragraph type="secondary" style={{marginBottom: 0}}>
                        规则库来自 <Text code>BaselineEngine.rules()</Text>；评估走本机只读探针
                        （<Text code>LocalSystemProbe</Text>，只读命令与文件，不改系统）。
                    </Paragraph>
                </Space>
            </Card>

            {/* 评估区 */}
            <Card
                title="本机基线评估"
                extra={(
                    <Space wrap>
                        <Select value={evalOs} onChange={setEvalOs} options={EVAL_OS_OPTIONS} style={{width: 190}}/>
                        <Button type="primary" icon={<PlayCircleOutlined/>} loading={evalLoading}
                                onClick={() => runEvaluate(evalOs)}>
                            开始评估
                        </Button>
                    </Space>
                )}
            >
                {evalLoading && <Skeleton active paragraph={{rows: 4}}/>}

                {!evalLoading && evalError && (
                    <Alert
                        type="error" showIcon message="评估失败" description={evalError}
                        action={<Button size="small" icon={<ReloadOutlined/>}
                                        onClick={() => runEvaluate(evalOs)}>重试</Button>}
                    />
                )}

                {!evalLoading && !evalError && !evalResult && (
                    <Empty description="尚未评估：点击「开始评估」，用只读探针扫描本机并给出报告与 findings"/>
                )}

                {!evalLoading && !evalError && evalResult && (
                    <Space direction="vertical" size="middle" style={{width: '100%'}}>
                        <Row gutter={[16, 16]}>
                            <Col xs={24} sm={12} md={4}>
                                <Statistic title="目标 OS" value={evalResult.target || '—'}/>
                            </Col>
                            <Col xs={24} sm={12} md={4}>
                                <Statistic title="得分" value={evalResult.score} suffix="/ 100"/>
                            </Col>
                            <Col xs={24} sm={12} md={4}>
                                <Statistic title="等级" value={evalResult.grade || '—'}/>
                            </Col>
                            <Col xs={24} sm={12} md={4}>
                                <Statistic title="检查项" value={evalResult.total ?? 0}/>
                            </Col>
                            <Col xs={24} sm={12} md={4}>
                                <Statistic title="不通过" value={evalResult.failed ?? 0}
                                           valueStyle={{color: (evalResult.failed ?? 0) > 0 ? '#cf1322' : '#3f8600'}}/>
                            </Col>
                            <Col xs={24} sm={12} md={4}>
                                <Statistic title="未知" value={evalResult.unknown ?? 0}/>
                            </Col>
                        </Row>
                        <Space wrap>
                            {Object.entries(statusCounts).map(([status, count]) => (
                                <Tag key={status} color={STATUS_COLORS[status] || 'default'}>{status}: {count}</Tag>
                            ))}
                            {evalResult.highestFailedSeverity && (
                                <Tag color="volcano">最高不通过风险: {evalResult.highestFailedSeverity}</Tag>
                            )}
                        </Space>
                        {findings.length === 0 ? (
                            <Empty description="本次评估没有任何检查项（该 OS 族暂无规则或未产出结论）"/>
                        ) : (
                            <Table
                                rowKey="ruleId"
                                size="small"
                                columns={FINDING_COLUMNS}
                                dataSource={findings}
                                scroll={{x: 1320}}
                                pagination={{pageSize: 10, showSizeChanger: true, showTotal: (n) => `共 ${n} 项`}}
                                expandable={{
                                    expandedRowRender: (record) => (
                                        <Descriptions column={1} size="small" bordered
                                                      styles={{label: {width: 120, whiteSpace: 'nowrap'}, content: {overflowWrap: 'anywhere'}}}>
                                            <Descriptions.Item label="期望判定式"><Text code>{record.expected}</Text></Descriptions.Item>
                                            <Descriptions.Item label="实测值">{record.actual ?? '—'}</Descriptions.Item>
                                            <Descriptions.Item label="整改建议">{record.remediation}</Descriptions.Item>
                                            <Descriptions.Item label="依据">
                                                {(record.references || []).length
                                                    ? record.references.map((ref) => <Tag key={ref}>{ref}</Tag>) : '—'}
                                            </Descriptions.Item>
                                        </Descriptions>
                                    ),
                                }}
                            />
                        )}
                    </Space>
                )}
            </Card>

            {/* 规则库 */}
            <Card
                title="内置规则库"
                extra={(
                    <Space wrap>
                        <Select value={ruleOs} onChange={setRuleOs} options={RULE_OS_OPTIONS} style={{width: 130}}/>
                        <Button icon={<ReloadOutlined/>} onClick={() => setRulesRetry((v) => v + 1)} loading={rulesLoading}>
                            刷新
                        </Button>
                    </Space>
                )}
            >
                {rulesLoading && <Skeleton active paragraph={{rows: 6}}/>}

                {!rulesLoading && rulesError && (
                    <Alert
                        type="error" showIcon message="规则加载失败" description={rulesError}
                        action={<Button size="small" icon={<ReloadOutlined/>}
                                        onClick={() => setRulesRetry((v) => v + 1)}>重试</Button>}
                    />
                )}

                {!rulesLoading && !rulesError && rules && rules.length === 0 && (
                    <Empty description={ruleOs ? `OS=${ruleOs} 下没有规则` : '规则库为空'}/>
                )}

                {!rulesLoading && !rulesError && rules && rules.length > 0 && (
                    <Table
                        rowKey="id"
                        size="small"
                        columns={RULE_COLUMNS}
                        dataSource={rules}
                        scroll={{x: 1060}}
                        pagination={{pageSize: 10, showSizeChanger: true, showTotal: (n) => `共 ${n} 条规则`}}
                        expandable={{expandedRowRender: (rule) => <RuleDetail rule={rule}/>}}
                    />
                )}
            </Card>
        </Space>
    )
}
