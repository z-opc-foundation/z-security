import { useEffect, useRef, useState } from 'react'
import {
    Alert, Button, Card, Col, Collapse, Descriptions, Empty, Input, Row, Skeleton, Space, Statistic, Table, Tag, Typography,
} from 'antd'
import { KeyOutlined, ReloadOutlined, SafetyCertificateOutlined } from '@ant-design/icons'
import { requestJson } from '../api'

const { Paragraph, Text } = Typography
const { TextArea } = Input

const BRAND = '#9d174d'
const GATE_COLOR = { FAIL: 'red', REVIEW: 'gold', PASS: 'green' }
const GATE_LABEL = { FAIL: '不通过', REVIEW: '待人工复核', PASS: '通过' }
const SEVERITY_COLOR = { CRITICAL: 'red', HIGH: 'volcano', MEDIUM: 'gold', LOW: 'green' }
const SEVERITY_LABEL = { CRITICAL: '严重', HIGH: '高', MEDIUM: '中', LOW: '低' }
const CERTAINTY_COLOR = { CONFIRMED_PATTERN: 'red', SUSPECTED_ENTROPY: 'gold' }
const CERTAINTY_LABEL = { CONFIRMED_PATTERN: '结构命中', SUSPECTED_ENTROPY: '熵可疑' }

function severityTag(severity) {
    return <Tag color={SEVERITY_COLOR[severity] || 'default'}>{SEVERITY_LABEL[severity] || severity}</Tag>
}

function certaintyTag(certainty) {
    return <Tag color={CERTAINTY_COLOR[certainty] || 'default'}>{CERTAINTY_LABEL[certainty] || certainty}</Tag>
}

function isBlocking(f) {
    return f.certainty === 'CONFIRMED_PATTERN' && (f.severity === 'CRITICAL' || f.severity === 'HIGH')
}

export default function SecretWorkbench() {
    // ---- 规则库 / 内置样例概览 ----
    const [rules, setRules] = useState([])
    const [sample, setSample] = useState(null)
    const [overviewLoading, setOverviewLoading] = useState(true)
    const [overviewError, setOverviewError] = useState(null)
    const [overviewRetry, setOverviewRetry] = useState(0)
    const overviewReq = useRef(0)

    // ---- 扫描 ----
    const [result, setResult] = useState(null)
    const [scanLoading, setScanLoading] = useState(false)
    const [scanError, setScanError] = useState(null)
    const [customJson, setCustomJson] = useState('')
    const scanReq = useRef(0)
    const scanController = useRef(null)
    const lastPayload = useRef(null)

    useEffect(() => {
        const controller = new AbortController()
        const seq = ++overviewReq.current
        setOverviewLoading(true)
        setOverviewError(null)
        Promise.all([
            requestJson('/api/secret/rules', { signal: controller.signal }),
            requestJson('/api/secret/sample', { signal: controller.signal }),
        ])
            .then(([rulesRes, sampleRes]) => {
                if (seq !== overviewReq.current) return
                setRules(Array.isArray(rulesRes?.rules) ? rulesRes.rules : [])
                setSample(sampleRes)
                setOverviewLoading(false)
            })
            .catch((e) => {
                if (controller.signal.aborted || seq !== overviewReq.current) return
                setOverviewError(e?.message || String(e))
                setOverviewLoading(false)
            })
        return () => controller.abort()
    }, [overviewRetry])

    useEffect(() => () => scanController.current?.abort(), [])

    const runScan = (payload) => {
        const seq = ++scanReq.current
        scanController.current?.abort()
        const controller = new AbortController()
        scanController.current = controller
        lastPayload.current = payload
        setScanLoading(true)
        setScanError(null)
        const options = { method: 'POST', signal: controller.signal }
        if (payload != null) {
            options.headers = { 'Content-Type': 'application/json' }
            options.body = payload
        }
        requestJson('/api/secret/scan', options)
            .then((res) => {
                if (seq !== scanReq.current) return
                setResult(res)
                setScanLoading(false)
            })
            .catch((e) => {
                if (controller.signal.aborted || seq !== scanReq.current) return
                setScanError(e?.message || String(e))
                setScanLoading(false)
            })
    }

    const scanBuiltinSample = () => runScan(null)
    const scanCustom = () => runScan(customJson.trim())
    const retryScan = () => runScan(lastPayload.current)
    const resetCustom = () => setCustomJson('')

    const overviewEmpty = !overviewLoading && !overviewError && rules.length === 0 && (sample?.targets || []).length === 0

    const findings = result?.findings || []
    const ignored = result?.ignored || []
    const blocking = findings.filter(isBlocking)
    const review = findings.filter((f) => !isBlocking(f))
    const resultEmpty = result && findings.length === 0 && ignored.length === 0
    const bySeverity = result?.summary?.bySeverity || {}
    const entropySuspect = result?.summary?.byCertainty?.SUSPECTED_ENTROPY ?? 0

    const ruleColumns = [
        { title: '规则 ID', dataIndex: 'ruleId', key: 'ruleId', width: 200, render: (v) => <Text code>{v}</Text> },
        { title: '名称', dataIndex: 'name', key: 'name' },
        { title: '类别', dataIndex: 'kind', key: 'kind', width: 150 },
        { title: '级别', dataIndex: 'severity', key: 'severity', width: 80, render: severityTag },
        {
            title: '判定方式', dataIndex: 'certainty', key: 'certainty', width: 110,
            render: (v, r) => <Tag color={r.entropyRule ? 'gold' : 'red'}>{CERTAINTY_LABEL[v] || v}</Tag>,
        },
        {
            title: '结构 regex / 熵阈值', key: 'matcher',
            render: (_, r) => (r.entropyRule
                ? <Text type="secondary">熵 ≥ {r.entropyThreshold ?? 4.5} · 长度 ≥ {r.minLength ?? 32}</Text>
                : <Text code style={{ fontSize: 12, wordBreak: 'break-all' }}>{r.pattern}</Text>),
        },
        { title: '启用', dataIndex: 'enabled', key: 'enabled', width: 70, render: (v) => (v ? '是' : '否') },
    ]

    const blockingColumns = [
        { title: '路径', dataIndex: 'path', key: 'path', width: 170 },
        { title: '行:列', key: 'pos', width: 90, render: (_, r) => `${r.line}:${r.column}` },
        { title: '规则', dataIndex: 'ruleId', key: 'ruleId', width: 190, render: (v) => <Text code>{v}</Text> },
        { title: '类别', dataIndex: 'kind', key: 'kind', width: 150 },
        { title: '级别', dataIndex: 'severity', key: 'severity', width: 80, render: severityTag },
        {
            title: '确定性', dataIndex: 'certainty', key: 'certainty', width: 100,
            render: certaintyTag,
        },
        { title: '掩码值（masked）', dataIndex: 'maskedValue', key: 'maskedValue', width: 220, render: (v) => <Text code>{v}</Text> },
        { title: '指纹（SHA-256 前 12 位）', dataIndex: 'fingerprint', key: 'fingerprint', width: 160, render: (v) => <Text code>{v}</Text> },
        { title: '重复', dataIndex: 'duplicates', key: 'duplicates', width: 70 },
        {
            title: '上下文（已掩码）', dataIndex: 'contextMasked', key: 'contextMasked',
            render: (v) => <Text type="secondary" style={{ fontSize: 12, wordBreak: 'break-all' }}>{v}</Text>,
        },
    ]

    const reviewColumns = [
        { title: '路径', dataIndex: 'path', key: 'path', width: 170 },
        { title: '行:列', key: 'pos', width: 90, render: (_, r) => `${r.line}:${r.column}` },
        { title: '规则', dataIndex: 'ruleId', key: 'ruleId', width: 190, render: (v) => <Text code>{v}</Text> },
        { title: '类别', dataIndex: 'kind', key: 'kind', width: 150 },
        { title: '级别', dataIndex: 'severity', key: 'severity', width: 80, render: severityTag },
        { title: '确定性', dataIndex: 'certainty', key: 'certainty', width: 100, render: certaintyTag },
        { title: '掩码值（masked）', dataIndex: 'maskedValue', key: 'maskedValue', width: 220, render: (v) => <Text code>{v}</Text> },
        { title: '指纹', dataIndex: 'fingerprint', key: 'fingerprint', width: 150, render: (v) => <Text code>{v}</Text> },
        {
            title: '上下文（已掩码）', dataIndex: 'contextMasked', key: 'contextMasked',
            render: (v) => <Text type="secondary" style={{ fontSize: 12, wordBreak: 'break-all' }}>{v}</Text>,
        },
    ]

    const ignoredColumns = [
        { title: '路径', dataIndex: 'path', key: 'path', width: 180 },
        { title: '行', dataIndex: 'line', key: 'line', width: 70 },
        { title: '规则', dataIndex: 'ruleId', key: 'ruleId', width: 190, render: (v) => <Text code>{v}</Text> },
        { title: '级别', dataIndex: 'severity', key: 'severity', width: 80, render: severityTag },
        { title: '掩码值（masked）', dataIndex: 'maskedValue', key: 'maskedValue', width: 220, render: (v) => <Text code>{v}</Text> },
        { title: '指纹', dataIndex: 'fingerprint', key: 'fingerprint', width: 150, render: (v) => <Text code>{v}</Text> },
        { title: '忽略原因', dataIndex: 'ignoreReason', key: 'ignoreReason' },
    ]

    return (
        <Space direction="vertical" size="large" style={{ width: '100%' }}>
            <Card>
                <Space direction="vertical" size={4} style={{ width: '100%' }}>
                    <Typography.Title level={3} style={{ margin: 0 }}>凭据泄露检测工作台</Typography.Title>
                    <Paragraph type="secondary" style={{ margin: 0 }}>
                        规则库（结构命中 / 熵可疑）→ 内存扫描 → 掩码与指纹证据 → 准入闸（FAIL / REVIEW / PASS）
                    </Paragraph>
                    <Paragraph type="secondary" style={{ margin: 0, fontSize: 12 }}>
                        证据只给掩码值与指纹，永不回显凭据原文；所有命中「结构命中，未联网验证有效性」。
                    </Paragraph>
                </Space>
            </Card>

            <Card
                title={`规则库与内置样例${rules.length ? `（规则 ${rules.length} 条）` : ''}`}
                extra={<Button icon={<ReloadOutlined />} onClick={() => setOverviewRetry((v) => v + 1)} loading={overviewLoading}>刷新</Button>}
            >
                {overviewError && (
                    <Alert type="error" showIcon message="规则库 / 样例加载失败" description={overviewError}
                           action={<Button size="small" onClick={() => setOverviewRetry((v) => v + 1)}>重试</Button>} />
                )}
                {overviewLoading && !rules.length && !sample && <Skeleton active paragraph={{ rows: 5 }} />}
                {overviewEmpty && <Empty description="规则库与样例为空" />}
                {!overviewLoading && !overviewError && !overviewEmpty && (
                    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                        <Row gutter={[16, 16]}>
                            <Col xs={12} md={6}><Statistic title="检测规则" value={rules.length} valueStyle={{ color: BRAND }} /></Col>
                            <Col xs={12} md={6}>
                                <Statistic title="结构规则" value={rules.filter((r) => !r.entropyRule).length} />
                            </Col>
                            <Col xs={12} md={6}>
                                <Statistic title="熵规则" value={rules.filter((r) => r.entropyRule).length} />
                            </Col>
                            <Col xs={12} md={6}>
                                <Statistic title="内置扫描目标" value={sample?.count ?? (sample?.targets || []).length} />
                            </Col>
                        </Row>

                        <Descriptions title="内置样例目标（只列路径与来源类型，不下发 content）" column={1} bordered size="small">
                            <Descriptions.Item label="目标清单">
                                <Space size={[6, 6]} wrap>
                                    {(sample?.targets || []).map((t) => (
                                        <Tag key={t.path}>{t.path} · {t.sourceType}</Tag>
                                    ))}
                                </Space>
                            </Descriptions.Item>
                        </Descriptions>

                        <Collapse
                            items={[{
                                key: 'rules',
                                label: `规则清单（${rules.length} 条）`,
                                children: rules.length === 0
                                    ? <Empty description="规则库为空" />
                                    : <Table size="small" rowKey="ruleId" columns={ruleColumns} dataSource={rules}
                                             pagination={false} scroll={{ x: 1000 }} />,
                            }]}
                        />
                    </Space>
                )}
            </Card>

            <Card title="凭据扫描与准入闸">
                <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                    <Space wrap>
                        <Button type="primary" icon={<KeyOutlined />} loading={scanLoading}
                                onClick={scanBuiltinSample}>
                            扫描内置样例
                        </Button>
                        <Button icon={<SafetyCertificateOutlined />} loading={scanLoading}
                                disabled={!customJson.trim()} onClick={scanCustom}>
                            扫描自定义 JSON
                        </Button>
                        <Button disabled={!customJson || scanLoading} onClick={resetCustom}>
                            清空自定义 JSON
                        </Button>
                    </Space>

                    <TextArea
                        rows={8}
                        value={customJson}
                        onChange={(e) => setCustomJson(e.target.value)}
                        placeholder={'可选：粘贴自定义扫描 JSON，例如 {"targets":[{"path":"demo.env","content":"TOKEN=...","sourceType":"ENV"}]}（留空则直接扫描内置样例）'}
                        style={{ fontFamily: 'monospace', fontSize: 12 }}
                    />

                    {scanError && (
                        <Alert type="error" showIcon message="扫描失败" description={scanError}
                               action={<Button size="small" loading={scanLoading} onClick={retryScan}>重试</Button>} />
                    )}
                    {scanLoading && !result && <Skeleton active paragraph={{ rows: 6 }} />}
                    {!scanError && !scanLoading && !result && (
                        <Empty description="尚未扫描：点击「扫描内置样例」或粘贴自定义 JSON 后点击「扫描自定义 JSON」" />
                    )}

                    {result && (
                        <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                            <Card size="small">
                                <Space direction="vertical" size="small" style={{ width: '100%' }}>
                                    <Space align="center" wrap>
                                        <Text strong style={{ fontSize: 16 }}>准入结论：</Text>
                                        <Tag color={GATE_COLOR[result.gateVerdict] || 'default'}
                                             style={{ fontSize: 16, padding: '4px 12px' }}>
                                            {result.gateVerdict} · {result.gateLabel || GATE_LABEL[result.gateVerdict] || result.gateVerdict}
                                        </Tag>
                                        <Text type="secondary">{result.verifiedNotice || '结构命中，未联网验证有效性'}</Text>
                                    </Space>
                                    <Row gutter={[16, 12]}>
                                        <Col xs={12} md={6} lg={3}><Statistic title="文件" value={result.summary?.files ?? 0} /></Col>
                                        <Col xs={12} md={6} lg={3}><Statistic title="命中" value={result.summary?.findings ?? 0} /></Col>
                                        <Col xs={12} md={6} lg={3}>
                                            <Statistic title="临界" value={bySeverity.CRITICAL ?? 0} valueStyle={{ color: '#cf1322' }} />
                                        </Col>
                                        <Col xs={12} md={6} lg={3}>
                                            <Statistic title="高" value={bySeverity.HIGH ?? 0} valueStyle={{ color: '#d4380d' }} />
                                        </Col>
                                        <Col xs={12} md={6} lg={3}><Statistic title="中" value={bySeverity.MEDIUM ?? 0} /></Col>
                                        <Col xs={12} md={6} lg={3}><Statistic title="低" value={bySeverity.LOW ?? 0} /></Col>
                                        <Col xs={12} md={6} lg={3}><Statistic title="已忽略" value={result.summary?.ignored ?? 0} /></Col>
                                        <Col xs={12} md={6} lg={3}>
                                            <Statistic title="熵可疑" value={entropySuspect} valueStyle={{ color: '#d48806' }} />
                                        </Col>
                                    </Row>
                                </Space>
                            </Card>

                            {resultEmpty && <Empty description="未命中任何凭据（规则库未覆盖此内容）" />}

                            {!resultEmpty && (
                                <>
                                    <Card size="small" title={`一、阻断项（未忽略 · 结构命中 · CRITICAL/HIGH，共 ${blocking.length} 条）`}>
                                        {blocking.length === 0
                                            ? <Empty description="无阻断项" />
                                            : <Table size="small" rowKey="findingId" columns={blockingColumns}
                                                     dataSource={blocking} pagination={false} scroll={{ x: 1300 }} />}
                                    </Card>

                                    <Card size="small" title={`二、待人工复核（熵可疑与 MEDIUM 以下，共 ${review.length} 条）`}>
                                        {review.length === 0
                                            ? <Empty description="无待人工复核项" />
                                            : <Table size="small" rowKey="findingId" columns={reviewColumns}
                                                     dataSource={review} pagination={false} scroll={{ x: 1300 }} />}
                                    </Card>

                                    <Card size="small" title={`三、已忽略清单与原因（共 ${ignored.length} 条，命中白名单仍列出）`}>
                                        {ignored.length === 0
                                            ? <Empty description="无已忽略项" />
                                            : <Table size="small" rowKey="findingId" columns={ignoredColumns}
                                                     dataSource={ignored} pagination={false} scroll={{ x: 1200 }} />}
                                    </Card>
                                </>
                            )}
                        </Space>
                    )}
                </Space>
            </Card>
        </Space>
    )
}
