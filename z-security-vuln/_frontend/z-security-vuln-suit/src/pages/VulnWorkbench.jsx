import { useCallback, useEffect, useRef, useState } from 'react'
import {
    Alert, Button, Card, Col, Collapse, Descriptions, Empty, Row, Skeleton, Space, Statistic, Table, Tag, Typography,
} from 'antd'
import {
    CheckCircleOutlined, CloseCircleOutlined, ExclamationCircleOutlined, FieldTimeOutlined,
    ReloadOutlined, SafetyOutlined, SyncOutlined, WarningOutlined,
} from '@ant-design/icons'
import { requestJson } from '../api'

const { Paragraph, Text } = Typography

const BRAND = '#b45309'
const SEVERITY_COLOR = { CRITICAL: 'red', HIGH: 'volcano', MEDIUM: 'gold', LOW: 'green', UNKNOWN: 'default' }
const SEVERITY_LABEL = { CRITICAL: '严重', HIGH: '高', MEDIUM: '中', LOW: '低', UNKNOWN: '未定级' }
const STATUS_COLOR = {
    OPEN: 'red', TRIAGED: 'gold', IN_REMEDIATION: 'blue', FIXED: 'orange',
    VERIFIED: 'green', CLOSED: 'default', ACCEPTED_RISK: 'purple', FALSE_POSITIVE: 'default',
}
const STATUS_LABEL = {
    OPEN: '待处置', TRIAGED: '已分诊', IN_REMEDIATION: '整改中', FIXED: '已修复待复测',
    VERIFIED: '复测通过', CLOSED: '已关闭', ACCEPTED_RISK: '接受风险', FALSE_POSITIVE: '误报',
}

function fmtTime(iso) {
    if (!iso) return '—'
    const d = new Date(iso)
    return Number.isNaN(d.getTime()) ? iso : d.toLocaleString()
}

function severityTag(severity) {
    return <Tag color={SEVERITY_COLOR[severity] || 'default'}>{SEVERITY_LABEL[severity] || severity || '—'}</Tag>
}

function statusTag(status) {
    if (!status) return <Text type="secondary">—</Text>
    return <Tag color={STATUS_COLOR[status] || 'default'}>{STATUS_LABEL[status] || status}</Tag>
}

function cvssText(cvss) {
    return cvss === null || cvss === undefined ? '—' : String(cvss)
}

/** 逾期表、例外到期表共用的列（来自后端的 FindingView）。 */
function baseFindingColumns() {
    return [
        { title: 'finding', dataIndex: 'findingId', key: 'findingId', width: 90 },
        {
            title: '漏洞', key: 'vuln', width: 260,
            render: (_, r) => (
                <div>
                    <Text strong>{r.vulnId}</Text>
                    {r.title ? <div style={{ fontSize: 12, color: '#64748b' }}>{r.title}</div> : null}
                </div>
            ),
        },
        { title: '级别', dataIndex: 'severity', key: 'severity', width: 80, render: severityTag },
        { title: 'CVSS', dataIndex: 'cvss', key: 'cvss', width: 70, render: cvssText },
        {
            title: '资产', key: 'asset', width: 170,
            render: (_, r) => (
                <div>
                    <Text code>{r.assetId}</Text>
                    <div style={{ fontSize: 12, color: '#64748b' }}>{r.assetName}</div>
                </div>
            ),
        },
        { title: 'owner', dataIndex: 'owner', key: 'owner', width: 110 },
    ]
}

const overdueColumns = [
    ...baseFindingColumns(),
    { title: '到期 dueAt', dataIndex: 'dueAt', key: 'dueAt', width: 170, render: fmtTime },
    { title: '有效状态', dataIndex: 'effectiveStatus', key: 'effectiveStatus', width: 120, render: statusTag },
    {
        title: '备注', dataIndex: 'note', key: 'note',
        render: (v) => v || <Text type="secondary">—</Text>,
    },
]

const acceptanceExpiredColumns = [
    ...baseFindingColumns(),
    { title: 'acceptedUntil（已过）', dataIndex: 'acceptedUntil', key: 'acceptedUntil', width: 170, render: fmtTime },
    {
        title: '原接受理由', dataIndex: 'acceptedReason', key: 'acceptedReason',
        render: (v) => v || <Text type="secondary">—</Text>,
    },
    { title: '有效状态', dataIndex: 'effectiveStatus', key: 'effectiveStatus', width: 110, render: statusTag },
]

const highPriorityColumns = [
    { title: '#', key: 'rank', width: 50, render: (_, __, index) => index + 1 },
    { title: 'finding', dataIndex: 'findingId', key: 'findingId', width: 90 },
    {
        title: '漏洞', key: 'vuln', width: 240,
        render: (_, r) => (
            <div>
                <Text strong>{r.vulnId}</Text>
                {r.title ? <div style={{ fontSize: 12, color: '#64748b' }}>{r.title}</div> : null}
            </div>
        ),
    },
    { title: '级别', dataIndex: 'severity', key: 'severity', width: 80, render: severityTag },
    { title: 'CVSS', dataIndex: 'cvss', key: 'cvss', width: 70, render: cvssText },
    {
        title: '风险分', dataIndex: 'riskScore', key: 'riskScore', width: 80,
        render: (v) => <Text strong style={{ color: BRAND }}>{v}</Text>,
    },
    {
        title: '风险因子（排序用，不重派生级别）', dataIndex: 'riskFactors', key: 'riskFactors',
        render: (v) => (v && v.length
            ? <Space direction="vertical" size={2}>{v.map((f, i) => <span key={i} style={{ fontSize: 12 }}>{f}</span>)}</Space>
            : <Text type="secondary">—</Text>),
    },
    {
        title: '资产', key: 'asset', width: 160,
        render: (_, r) => (
            <div>
                <Text code>{r.assetId}</Text>
                <div style={{ fontSize: 12, color: '#64748b' }}>{r.owner}</div>
            </div>
        ),
    },
    {
        title: '高优先标记', key: 'flags', width: 170,
        render: (_, r) => (
            <Space size={[4, 4]} wrap>
                {r.kev ? <Tag color="red">KEV</Tag> : null}
                {r.exploitAvailable ? <Tag color="volcano">有利用</Tag> : null}
                {r.internetExposed ? <Tag color="orange">互联网暴露</Tag> : null}
                {r.criticality === 'HIGH' ? <Tag color="gold">资产关键</Tag> : null}
            </Space>
        ),
    },
    { title: '状态', dataIndex: 'effectiveStatus', key: 'effectiveStatus', width: 110, render: statusTag },
]

export default function VulnWorkbench() {
    const [sample, setSample] = useState(null)
    const [sampleLoading, setSampleLoading] = useState(true)
    const [sampleError, setSampleError] = useState(null)

    const [evaluation, setEvaluation] = useState(null)
    const [evalLoading, setEvalLoading] = useState(true)
    const [evalError, setEvalError] = useState(null)

    const [retry, setRetry] = useState(0)
    const seqRef = useRef(0)
    const evalController = useRef(null)

    /** 只跑评估（POST /api/vuln/evaluate，空体 ⇒ 用后端当前 findings）。 */
    const runEvaluate = useCallback(() => {
        const seq = ++seqRef.current
        const controller = new AbortController()
        evalController.current = controller
        setEvalLoading(true)
        setEvalError(null)
        requestJson('/api/vuln/evaluate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: '',
            signal: controller.signal,
        })
            .then((res) => {
                // AbortController + 请求序号：过期响应直接丢弃
                if (seq !== seqRef.current || controller.signal.aborted) return
                setEvaluation(res)
                setEvalLoading(false)
            })
            .catch((e) => {
                if (seq !== seqRef.current || controller.signal.aborted) return
                setEvalError(e?.message || String(e))
                setEvalLoading(false)
            })
    }, [])

    // 首次进入 / 重试：并行拉取 sample 与 evaluate（各自独立四态）
    useEffect(() => {
        const controller = new AbortController()
        const seq = ++seqRef.current
        evalController.current = controller
        setSampleLoading(true)
        setSampleError(null)
        setEvalLoading(true)
        setEvalError(null)
        Promise.allSettled([
            requestJson('/api/vuln/sample', { signal: controller.signal }),
            requestJson('/api/vuln/evaluate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: '',
                signal: controller.signal,
            }),
        ]).then(([sampleRes, evalRes]) => {
            if (seq !== seqRef.current || controller.signal.aborted) return
            if (sampleRes.status === 'fulfilled') {
                setSample(sampleRes.value)
            } else {
                setSampleError(sampleRes.reason?.message || String(sampleRes.reason))
            }
            if (evalRes.status === 'fulfilled') {
                setEvaluation(evalRes.value)
            } else {
                setEvalError(evalRes.reason?.message || String(evalRes.reason))
            }
            setSampleLoading(false)
            setEvalLoading(false)
        })
        return () => controller.abort()
    }, [retry])

    const summary = evaluation?.summary || null
    const overdue = evaluation?.overdue || []
    const acceptanceExpired = evaluation?.acceptanceExpired || []
    const highPriority = evaluation?.highPriority || []
    const pendingVerify = evaluation?.pendingVerify || []
    const unrated = evaluation?.unrated || []
    const byOwner = evaluation?.byOwner || {}
    const sla = evaluation?.sla || null

    const sampleVulns = sample?.vulns || []
    const sampleAssets = sample?.assets || []
    const sampleFindings = sample?.findings || []
    const sampleEmpty = !sampleLoading && !sampleError && sample
        && sampleVulns.length === 0 && sampleAssets.length === 0 && sampleFindings.length === 0
    const evalEmpty = !evalLoading && !evalError && evaluation && (summary?.total ?? 0) === 0

    const vulnColumns = [
        { title: '漏洞号', dataIndex: 'vulnId', key: 'vulnId', width: 180 },
        { title: 'CWE', dataIndex: 'cwe', key: 'cwe', width: 100, render: (v) => v || <Text type="secondary">—</Text> },
        { title: '标题', dataIndex: 'title', key: 'title' },
        { title: '级别（CVSS 派生）', dataIndex: 'severity', key: 'severity', width: 130, render: severityTag },
        { title: 'CVSS', dataIndex: 'cvss', key: 'cvss', width: 70, render: cvssText },
        { title: 'KEV', dataIndex: 'kev', key: 'kev', width: 70, render: (v) => (v ? <Tag color="red">是</Tag> : '否') },
        { title: '有利用', dataIndex: 'exploitAvailable', key: 'exploitAvailable', width: 80, render: (v) => (v ? <Tag color="volcano">是</Tag> : '否') },
        { title: '披露时间', dataIndex: 'publishedAt', key: 'publishedAt', width: 110 },
    ]

    const assetColumns = [
        { title: '资产标识', dataIndex: 'assetId', key: 'assetId', width: 130 },
        { title: '名称', dataIndex: 'name', key: 'name' },
        { title: 'owner', dataIndex: 'owner', key: 'owner', width: 120 },
        { title: '关键度', dataIndex: 'criticality', key: 'criticality', width: 90 },
        { title: '互联网暴露', dataIndex: 'internetExposed', key: 'internetExposed', width: 100, render: (v) => (v ? <Tag color="orange">是</Tag> : '否') },
        { title: '区域', dataIndex: 'zone', key: 'zone', width: 120, render: (v) => v || <Text type="secondary">—</Text> },
    ]

    const ownerColumns = [
        { title: 'owner', dataIndex: 'owner', key: 'owner' },
        { title: '总数', dataIndex: 'total', key: 'total', width: 70 },
        { title: '逾期', dataIndex: 'overdue', key: 'overdue', width: 70 },
        { title: '待复测', dataIndex: 'pendingVerify', key: 'pendingVerify', width: 80 },
        { title: '高优先', dataIndex: 'highPriority', key: 'highPriority', width: 80 },
        { title: '未定级', dataIndex: 'unrated', key: 'unrated', width: 80 },
    ]
    const ownerRows = Object.values(byOwner)

    const pendingVerifyColumns = [
        { title: 'finding', dataIndex: 'findingId', key: 'findingId', width: 90 },
        { title: '漏洞', dataIndex: 'vulnId', key: 'vulnId', width: 170 },
        { title: '级别', dataIndex: 'severity', key: 'severity', width: 80, render: severityTag },
        { title: '资产', dataIndex: 'assetId', key: 'assetId', width: 120 },
        { title: 'owner', dataIndex: 'owner', key: 'owner', width: 110 },
        { title: '到期 dueAt', dataIndex: 'dueAt', key: 'dueAt', width: 170, render: fmtTime },
        { title: '修复时间 remediatedAt', dataIndex: 'remediatedAt', key: 'remediatedAt', width: 170, render: fmtTime },
        { title: '是否逾期', dataIndex: 'overdue', key: 'overdue', width: 90, render: (v) => (v ? <Tag color="red">是</Tag> : '否') },
    ]

    const unratedColumns = [
        { title: 'finding', dataIndex: 'findingId', key: 'findingId', width: 90 },
        { title: '漏洞', dataIndex: 'vulnId', key: 'vulnId', width: 170 },
        { title: '资产', dataIndex: 'assetId', key: 'assetId', width: 120 },
        { title: 'owner', dataIndex: 'owner', key: 'owner', width: 110 },
        { title: '有效状态', dataIndex: 'effectiveStatus', key: 'effectiveStatus', width: 110, render: statusTag },
        { title: '备注', dataIndex: 'note', key: 'note', render: (v) => v || <Text type="secondary">—</Text> },
    ]

    return (
        <Space direction="vertical" size="large" style={{ width: '100%' }}>
            <Card>
                <Space direction="vertical" size={4} style={{ width: '100%' }}>
                    <Typography.Title level={3} style={{ margin: 0 }}>脆弱性工作台</Typography.Title>
                    <Paragraph type="secondary" style={{ margin: 0 }}>
                        资产 × 漏洞 × 处置闭环：逾期（最优先）→ 例外到期 → 待复测 → 高优先 → 未定级 → SLA 达成率。
                        级别只由 CVSS 派生（无 CVSS ⇒ UNKNOWN 不猜）；FIXED ≠ 关闭；例外到期自动失效。
                    </Paragraph>
                </Space>
            </Card>

            <Card
                title={<Space size={8}><SafetyOutlined style={{ color: BRAND }} />处置评估总览</Space>}
                extra={<Button icon={<ReloadOutlined />} onClick={() => setRetry((v) => v + 1)} loading={sampleLoading || evalLoading}>刷新</Button>}
            >
                {evalError && (
                    <Alert
                        type="error"
                        showIcon
                        message="评估加载失败"
                        description={evalError}
                        action={<Button size="small" onClick={() => setRetry((v) => v + 1)}>重试</Button>}
                    />
                )}
                {evalLoading && !evaluation && <Skeleton active paragraph={{ rows: 4 }} />}
                {evalEmpty && (
                    <Empty description="当前没有 finding：无逾期、无例外到期、无高优先" />
                )}
                {!evalLoading && !evalError && evaluation && !evalEmpty && (
                    <Row gutter={[16, 16]}>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="总数" value={summary?.total ?? 0} prefix={<SafetyOutlined />} />
                        </Col>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="逾期（最优先）" value={summary?.overdue ?? 0}
                                       valueStyle={{ color: (summary?.overdue ?? 0) > 0 ? '#cf1322' : '#3f8600' }}
                                       prefix={<ExclamationCircleOutlined />} />
                        </Col>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="例外到期" value={summary?.acceptanceExpired ?? 0}
                                       valueStyle={{ color: (summary?.acceptanceExpired ?? 0) > 0 ? '#d46b08' : '#3f8600' }}
                                       prefix={<CloseCircleOutlined />} />
                        </Col>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="待复测（FIXED）" value={summary?.pendingVerify ?? 0}
                                       valueStyle={{ color: BRAND }} prefix={<SyncOutlined />} />
                        </Col>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="高优先" value={summary?.highPriority ?? 0} prefix={<WarningOutlined />} />
                        </Col>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="未定级（不参与 SLA 分母）" value={summary?.unrated ?? 0}
                                       valueStyle={{ color: '#8c8c8c' }} />
                        </Col>
                        <Col xs={24} md={24} lg={8}>
                            <Statistic
                                title="SLA 达成率"
                                value={summary ? (summary.slaRate * 100).toFixed(2) : '0.00'}
                                suffix="%"
                                prefix={<FieldTimeOutlined />}
                                valueStyle={{ color: BRAND }}
                            />
                            {sla && (
                                <div style={{ fontSize: 12, color: '#64748b' }}>
                                    达成 {sla.achieved} / 分母 {sla.denominator}（{sla.basis}）
                                </div>
                            )}
                        </Col>
                    </Row>
                )}
            </Card>

            <Card
                title={<Space size={8}><ExclamationCircleOutlined style={{ color: '#cf1322' }} />一、逾期（最优先）</Space>}
                extra={<Tag color="red">{overdue.length} 条</Tag>}
            >
                {evalError && (
                    <Alert type="error" showIcon message="逾期清单加载失败" description={evalError}
                           action={<Button size="small" onClick={runEvaluate}>重试</Button>} />
                )}
                {evalLoading && !evaluation && <Skeleton active paragraph={{ rows: 3 }} />}
                {!evalLoading && !evalError && !evaluation && <Empty description="尚未评估" />}
                {!evalError && evaluation && overdue.length === 0 && (
                    <Empty description="无逾期项（当前时刻下已复测/已关闭/有效例外之外没有超过 dueAt 的 finding）" />
                )}
                {!evalError && overdue.length > 0 && (
                    <Table size="small" rowKey="findingId" columns={overdueColumns} dataSource={overdue}
                           pagination={false} scroll={{ x: 1180 }} />
                )}
            </Card>

            <Card
                title={<Space size={8}><CloseCircleOutlined style={{ color: '#d46b08' }} />二、例外到期（ACCEPTED_RISK 已过 acceptedUntil）</Space>}
                extra={<Tag color="orange">{acceptanceExpired.length} 条</Tag>}
            >
                <Paragraph type="secondary" style={{ marginTop: 0 }}>
                    过期例外自动失效，有效状态视为回到 OPEN（不静默续期）。
                </Paragraph>
                {evalError && (
                    <Alert type="error" showIcon message="例外到期清单加载失败" description={evalError}
                           action={<Button size="small" onClick={runEvaluate}>重试</Button>} />
                )}
                {evalLoading && !evaluation && <Skeleton active paragraph={{ rows: 3 }} />}
                {!evalLoading && !evalError && !evaluation && <Empty description="尚未评估" />}
                {!evalError && evaluation && acceptanceExpired.length === 0 && (
                    <Empty description="无到期的例外" />
                )}
                {!evalError && acceptanceExpired.length > 0 && (
                    <Table size="small" rowKey="findingId" columns={acceptanceExpiredColumns} dataSource={acceptanceExpired}
                           pagination={false} scroll={{ x: 1200 }} />
                )}
            </Card>

            <Card
                title={<Space size={8}><WarningOutlined style={{ color: BRAND }} />三、高优先（KEV / 有利用 / 互联网暴露 / 资产关键度高）</Space>}
                extra={<Tag color="volcano">{highPriority.length} 条</Tag>}
            >
                <Paragraph type="secondary" style={{ marginTop: 0 }}>
                    满足任一即纳入；按风险分降序（风险分仅用于排序，不重派生级别；分数与因子一起给出）。
                </Paragraph>
                {evalError && (
                    <Alert type="error" showIcon message="高优先清单加载失败" description={evalError}
                           action={<Button size="small" onClick={runEvaluate}>重试</Button>} />
                )}
                {evalLoading && !evaluation && <Skeleton active paragraph={{ rows: 3 }} />}
                {!evalLoading && !evalError && !evaluation && <Empty description="尚未评估" />}
                {!evalError && evaluation && highPriority.length === 0 && <Empty description="无高优先项" />}
                {!evalError && highPriority.length > 0 && (
                    <Table size="small" rowKey="findingId" columns={highPriorityColumns} dataSource={highPriority}
                           pagination={false} scroll={{ x: 1500 }} />
                )}
            </Card>

            <Card
                title="更多清单与报告"
                extra={<Button size="small" icon={<CheckCircleOutlined />} loading={evalLoading} onClick={runEvaluate}>重新评估</Button>}
            >
                <Collapse
                    items={[
                        {
                            key: 'pendingVerify',
                            label: `待复测（FIXED，不算关闭）· ${pendingVerify.length} 条`,
                            children: pendingVerify.length === 0
                                ? <Empty description="无待复测项" />
                                : <Table size="small" rowKey="findingId" columns={pendingVerifyColumns} dataSource={pendingVerify}
                                         pagination={false} scroll={{ x: 1050 }} />,
                        },
                        {
                            key: 'unrated',
                            label: `未定级（无 CVSS，不参与 SLA 分母）· ${unrated.length} 条`,
                            children: unrated.length === 0
                                ? <Empty description="无未定级项" />
                                : <Table size="small" rowKey="findingId" columns={unratedColumns} dataSource={unrated}
                                         pagination={false} scroll={{ x: 800 }} />,
                        },
                        {
                            key: 'owner',
                            label: `按 owner 汇总 · ${ownerRows.length} 个团队`,
                            children: ownerRows.length === 0
                                ? <Empty description="无 owner 数据" />
                                : <Table size="small" rowKey="owner" columns={ownerColumns} dataSource={ownerRows} pagination={false} />,
                        },
                        {
                            key: 'markdown',
                            label: 'Markdown 报告（逾期最优先）',
                            children: (evaluation?.reportMarkdown
                                ? <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: 0, fontSize: 12 }}>{evaluation.reportMarkdown}</pre>
                                : <Empty description="暂无报告" />),
                        },
                    ]}
                />
            </Card>

            <Card
                title="内置样例（漏洞目录 / 资产目录 / SLA 策略 / findings 视图）"
                extra={<Button size="small" icon={<ReloadOutlined />} loading={sampleLoading} onClick={() => setRetry((v) => v + 1)}>刷新样例</Button>}
            >
                {sampleError && (
                    <Alert
                        type="error"
                        showIcon
                        message="样例加载失败"
                        description={sampleError}
                        action={<Button size="small" onClick={() => setRetry((v) => v + 1)}>重试</Button>}
                    />
                )}
                {sampleLoading && !sample && <Skeleton active paragraph={{ rows: 5 }} />}
                {sampleEmpty && <Empty description="样例数据为空" />}
                {!sampleLoading && !sampleError && sample && !sampleEmpty && (
                    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                        <Paragraph type="secondary" style={{ margin: 0 }}>
                            评估时刻：{fmtTime(sample.evaluatedAt)} · 漏洞目录 {sampleVulns.length} 条 · 资产目录 {sampleAssets.length} 台 · findings {sampleFindings.length} 条
                        </Paragraph>
                        <Collapse
                            items={[
                                {
                                    key: 'vulns',
                                    label: `漏洞目录（${sampleVulns.length} 条，级别只由 CVSS 派生）`,
                                    children: sampleVulns.length === 0
                                        ? <Empty description="漏洞目录为空" />
                                        : <Table size="small" rowKey="vulnId" columns={vulnColumns} dataSource={sampleVulns}
                                                 pagination={false} scroll={{ x: 1000 }} />,
                                },
                                {
                                    key: 'assets',
                                    label: `资产目录（${sampleAssets.length} 台）`,
                                    children: sampleAssets.length === 0
                                        ? <Empty description="资产目录为空" />
                                        : <Table size="small" rowKey="assetId" columns={assetColumns} dataSource={sampleAssets}
                                                 pagination={false} scroll={{ x: 760 }} />,
                                },
                                {
                                    key: 'sla',
                                    label: 'SLA 策略（Severity × AssetCriticality → 自然日）',
                                    children: sample.slaPolicy ? (
                                        <Space direction="vertical" size="small" style={{ width: '100%' }}>
                                            <Descriptions column={{ xs: 1, md: 2 }} bordered size="small"
                                                          items={Object.entries(sample.slaPolicy.days || {}).map(([sev, row]) => ({
                                                              key: sev,
                                                              label: `${sev}（${SEVERITY_LABEL[sev] || sev}）`,
                                                              children: Object.entries(row).map(([crit, days]) => (
                                                                  <Tag key={crit} color="default">{crit}：{days} 天</Tag>
                                                              )),
                                                          }))} />
                                            <Alert type="info" showIcon message="缩短与例外口径"
                                                   description={sample.slaPolicy.shortenRule} />
                                        </Space>
                                    ) : <Empty description="SLA 策略为空" />,
                                },
                                {
                                    key: 'findings',
                                    label: `findings 视图（${sampleFindings.length} 条）`,
                                    children: sampleFindings.length === 0
                                        ? <Empty description="findings 为空" />
                                        : <Table size="small" rowKey="findingId" dataSource={sampleFindings}
                                                 pagination={false} scroll={{ x: 1300 }}
                                                 columns={[
                                                     { title: 'finding', dataIndex: 'findingId', key: 'findingId', width: 90 },
                                                     { title: '漏洞', dataIndex: 'vulnId', key: 'vulnId', width: 170 },
                                                     { title: '级别', dataIndex: 'severity', key: 'severity', width: 80, render: severityTag },
                                                     { title: '资产', dataIndex: 'assetId', key: 'assetId', width: 120 },
                                                     { title: 'owner', dataIndex: 'owner', key: 'owner', width: 110 },
                                                     { title: '状态', dataIndex: 'status', key: 'status', width: 120, render: statusTag },
                                                     { title: '有效状态', dataIndex: 'effectiveStatus', key: 'effectiveStatus', width: 120, render: statusTag },
                                                     { title: 'dueAt', dataIndex: 'dueAt', key: 'dueAt', width: 170, render: fmtTime },
                                                     { title: '逾期', dataIndex: 'overdue', key: 'overdue', width: 70, render: (v) => (v ? <Tag color="red">是</Tag> : '否') },
                                                     { title: '例外到期', dataIndex: 'acceptanceExpired', key: 'acceptanceExpired', width: 90, render: (v) => (v ? <Tag color="orange">是</Tag> : '否') },
                                                     { title: '高优先', dataIndex: 'highPriority', key: 'highPriority', width: 80, render: (v) => (v ? <Tag color="volcano">是</Tag> : '否') },
                                                 ]} />,
                                },
                            ]}
                        />
                    </Space>
                )}
            </Card>
        </Space>
    )
}
