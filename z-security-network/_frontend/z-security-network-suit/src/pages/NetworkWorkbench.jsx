import { useCallback, useEffect, useRef, useState } from 'react'
import {
    Alert, Button, Card, Col, Collapse, Descriptions, Empty, Input, Row, Skeleton, Space, Statistic, Table, Tag, Typography,
} from 'antd'
import {
    ExperimentOutlined, ReloadOutlined, SafetyCertificateOutlined, SearchOutlined,
} from '@ant-design/icons'
import { requestJson } from '../api'

const { Title, Paragraph, Text } = Typography

const SEVERITY_COLOR = {
    CRITICAL: 'red',
    HIGH: 'volcano',
    MEDIUM: 'gold',
    LOW: 'blue',
    INFO: 'default',
}

const ACTION_COLOR = {
    ALLOW: 'green',
    DENY: 'red',
    DROP: 'red',
    LOG: 'blue',
}

const wrapValue = { overflowWrap: 'anywhere', whiteSpace: 'normal', minWidth: 0 }

/** 网络安全策略审计工作台：样例规则表概览 + 审计（发现/暴露面/报告）+ 首条命中匹配。 */
export default function NetworkWorkbench() {
    const [sample, setSample] = useState(null)
    const [sampleLoading, setSampleLoading] = useState(true)
    const [sampleError, setSampleError] = useState(null)
    const [sampleRetry, setSampleRetry] = useState(0)
    const latestSampleRequest = useRef(0)

    const [report, setReport] = useState(null)
    const [auditLoading, setAuditLoading] = useState(false)
    const [auditError, setAuditError] = useState(null)

    const [matchForm, setMatchForm] = useState({ src: '203.0.113.9', dst: '10.10.0.5', protocol: 'TCP', port: '80' })
    const [matchResult, setMatchResult] = useState(null)
    const [matchLoading, setMatchLoading] = useState(false)
    const [matchError, setMatchError] = useState(null)
    const latestMatchRequest = useRef(0)

    useEffect(() => {
        let mounted = true
        const controller = new AbortController()
        const request = ++latestSampleRequest.current
        setSampleLoading(true)
        setSampleError(null)
        requestJson('/api/network/sample', { signal: controller.signal })
            .then((data) => {
                if (!mounted || request !== latestSampleRequest.current) return
                setSample(data)
                setSampleLoading(false)
            })
            .catch((e) => {
                if (!mounted || request !== latestSampleRequest.current) return
                if (e?.name === 'AbortError') return
                setSampleError(e?.message || String(e))
                setSampleLoading(false)
            })
        return () => {
            mounted = false
            controller.abort()
        }
    }, [sampleRetry])

    const runAudit = useCallback(async () => {
        const controller = new AbortController()
        setAuditLoading(true)
        setAuditError(null)
        try {
            const data = await requestJson('/api/network/audit', {
                method: 'POST',
                signal: controller.signal,
            })
            setReport(data)
        } catch (e) {
            if (e?.name !== 'AbortError') {
                setAuditError(e?.message || String(e))
            }
        } finally {
            setAuditLoading(false)
        }
    }, [])

    const runMatch = useCallback(async () => {
        const request = ++latestMatchRequest.current
        setMatchLoading(true)
        setMatchError(null)
        try {
            const data = await requestJson('/api/network/match', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(matchForm),
            })
            if (request === latestMatchRequest.current) setMatchResult(data)
        } catch (e) {
            if (request === latestMatchRequest.current) {
                setMatchResult(null)
                setMatchError(e?.message || String(e))
            }
        } finally {
            if (request === latestMatchRequest.current) setMatchLoading(false)
        }
    }, [matchForm])

    const rules = sample?.rules || []
    const zones = sample?.zones || []
    const forbidden = sample?.segmentation?.forbidden || []
    const requiredFlows = sample?.segmentation?.requiredFlows || []
    const sampleEmpty = !sampleLoading && !sampleError && rules.length === 0 && zones.length === 0

    const ruleColumns = [
        { title: '顺序', dataIndex: 'order', key: 'order', width: 64 },
        { title: '规则', dataIndex: 'ruleId', key: 'ruleId', width: 84 },
        { title: '名称', dataIndex: 'name', key: 'name' },
        {
            title: '区域', key: 'zones', width: 180,
            render: (_, r) => <Text code>{r.fromZone} → {r.toZone}</Text>,
        },
        {
            title: '源 → 目的', key: 'addr',
            render: (_, r) => <span style={wrapValue}><Text code>{r.src}</Text> → <Text code>{r.dst}</Text></span>,
        },
        { title: '协议', dataIndex: 'protocol', key: 'protocol', width: 80 },
        { title: '端口', dataIndex: 'ports', key: 'ports', width: 90 },
        {
            title: '动作', dataIndex: 'action', key: 'action', width: 90,
            render: (v) => <Tag color={ACTION_COLOR[v] || 'default'}>{v}</Tag>,
        },
        {
            title: '日志', dataIndex: 'log', key: 'log', width: 80,
            render: (v) => (v ? <Tag color="green">开</Tag> : <Tag color="orange">关</Tag>),
        },
        {
            title: '启用', dataIndex: 'enabled', key: 'enabled', width: 80,
            render: (v) => (v ? '是' : <Tag>停用</Tag>),
        },
    ]

    const zoneColumns = [
        { title: '区域', dataIndex: 'zoneId', key: 'zoneId' },
        { title: '名称', dataIndex: 'name', key: 'name' },
        { title: '信任度', dataIndex: 'trust', key: 'trust' },
        {
            title: '面向互联网', dataIndex: 'internetFacing', key: 'internetFacing',
            render: (v) => (v ? <Tag color="red">是</Tag> : <Tag>否</Tag>),
        },
    ]

    const findingColumns = [
        {
            title: '级别', dataIndex: 'severity', key: 'severity', width: 96,
            render: (v) => <Tag color={SEVERITY_COLOR[v] || 'default'}>{v}</Tag>,
        },
        { title: '类型', dataIndex: 'kind', key: 'kind', width: 190 },
        {
            title: '规则', dataIndex: 'ruleId', key: 'ruleId', width: 80,
            render: (v) => (v ? <Text code>{v}</Text> : <Text type="secondary">—</Text>),
        },
        { title: '依据', dataIndex: 'evidence', key: 'evidence', render: (v) => <span style={wrapValue}>{v}</span> },
        { title: '整改建议', dataIndex: 'remediation', key: 'remediation', render: (v) => <span style={wrapValue}>{v}</span> },
    ]

    const exposureColumns = [
        { title: '规则', dataIndex: 'ruleId', key: 'ruleId', width: 80, render: (v) => <Text code>{v}</Text> },
        {
            title: '路径', key: 'path', width: 180,
            render: (_, e) => <Text code>{e.fromZone} → {e.toZone}</Text>,
        },
        { title: '协议/端口', key: 'port', width: 140, render: (_, e) => <Text code>{e.protocol} {e.portLabel}</Text> },
        {
            title: '敏感度', dataIndex: 'sensitivity', key: 'sensitivity', width: 100,
            render: (v) => <Tag color={SEVERITY_COLOR[v] || 'default'}>{v}</Tag>,
        },
        {
            title: '结论性质', dataIndex: 'inferred', key: 'inferred', width: 140,
            render: (v) => (v ? <Tag color="purple">规则推断</Tag> : '实测'),
        },
    ]

    const forbiddenColumns = [
        { title: '禁止区域对', key: 'pair', render: (_, f) => <Text code>{f.from} → {f.to}</Text> },
        { title: '端口', key: 'ports', width: 100, render: (_, f) => <Text code>{f.ports || 'any'}</Text> },
        { title: '原因', dataIndex: 'reason', key: 'reason' },
    ]

    const requiredColumns = [
        { title: '必需通路', key: 'pair', render: (_, f) => <Text code>{f.from} → {f.to}</Text> },
        { title: '协议', dataIndex: 'protocol', key: 'protocol', width: 80 },
        { title: '端口', key: 'ports', width: 100, render: (_, f) => <Text code>{f.ports || 'any'}</Text> },
    ]

    return (
        <Space direction="vertical" size="large" style={{ width: '100%', minWidth: 0 }}>
            <Card>
                <Space align="start" size={16} wrap>
                    <SafetyCertificateOutlined style={{ fontSize: 32, color: '#0e7490' }} />
                    <div>
                        <Title level={3} style={{ margin: 0 }}>网络安全策略审计工作台</Title>
                        <Paragraph type="secondary" style={{ marginBottom: 0 }}>
                            首条命中即停 · 遮蔽/冗余按包含判定 · 缺省策略 UNKNOWN 不假设 deny · 暴露面为规则推断（非实测可达）
                        </Paragraph>
                    </div>
                </Space>
            </Card>

            <Card
                title="内置样例：区域与规则表"
                extra={<Button icon={<ReloadOutlined />} onClick={() => setSampleRetry((v) => v + 1)} loading={sampleLoading}>重新加载</Button>}
            >
                {sampleLoading && <Skeleton active paragraph={{ rows: 6 }} />}
                {sampleError && !sampleLoading && (
                    <Alert
                        type="error"
                        showIcon
                        message="样例加载失败"
                        description={sampleError}
                        action={<Button size="small" onClick={() => setSampleRetry((v) => v + 1)}>重试</Button>}
                    />
                )}
                {sampleEmpty && !sampleLoading && !sampleError && (
                    <Empty description="内置样例为空（无区域与规则）" />
                )}
                {!sampleLoading && !sampleError && !sampleEmpty && sample && (
                    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                        <Descriptions bordered size="small" column={{ xs: 1, sm: 2, md: 3 }}>
                            <Descriptions.Item label="区域数">{zones.length}</Descriptions.Item>
                            <Descriptions.Item label="规则数">{rules.length}</Descriptions.Item>
                            <Descriptions.Item label="缺省策略">
                                <Tag color={sample.defaultPolicy === 'UNKNOWN' ? 'orange' : sample.defaultPolicy === 'DECLARED_DENY' ? 'green' : 'red'}>
                                    {sample.defaultPolicy || 'UNKNOWN'}
                                </Tag>
                            </Descriptions.Item>
                        </Descriptions>

                        <Table
                            rowKey="zoneId"
                            size="small"
                            columns={zoneColumns}
                            dataSource={zones}
                            pagination={false}
                            scroll={{ x: 'max-content' }}
                            locale={{ emptyText: <Empty description="无区域定义" /> }}
                        />

                        <Table
                            rowKey={(r, i) => r.ruleId || `rule-${i}`}
                            size="small"
                            columns={ruleColumns}
                            dataSource={rules}
                            pagination={false}
                            scroll={{ x: 'max-content' }}
                            locale={{ emptyText: <Empty description="无规则" /> }}
                        />

                        <Row gutter={[16, 16]}>
                            <Col xs={24} lg={12}>
                                <Card size="small" title="分段禁用区域对（forbidden）">
                                    <Table
                                        rowKey={(f, i) => `${f.from}-${f.to}-${i}`}
                                        size="small"
                                        columns={forbiddenColumns}
                                        dataSource={forbidden}
                                        pagination={false}
                                        locale={{ emptyText: <Empty description="未声明禁用区域对" /> }}
                                    />
                                </Card>
                            </Col>
                            <Col xs={24} lg={12}>
                                <Card size="small" title="必需通路（requiredFlows）">
                                    <Table
                                        rowKey={(f, i) => `${f.from}-${f.to}-${i}`}
                                        size="small"
                                        columns={requiredColumns}
                                        dataSource={requiredFlows}
                                        pagination={false}
                                        locale={{ emptyText: <Empty description="未声明必需通路" /> }}
                                    />
                                </Card>
                            </Col>
                        </Row>
                    </Space>
                )}
            </Card>

            <Card
                title={<><ExperimentOutlined /> 策略审计</>}
                extra={<Button type="primary" icon={<ExperimentOutlined />} loading={auditLoading} onClick={runAudit}>开始审计</Button>}
            >
                {auditError && (
                    <Alert
                        type="error"
                        showIcon
                        style={{ marginBottom: 16 }}
                        message="审计失败"
                        description={auditError}
                        action={<Button size="small" onClick={runAudit}>重试</Button>}
                    />
                )}
                {!report && !auditLoading && !auditError && (
                    <Empty description="尚未审计：点击右上角「开始审计」对内置样例规则表执行审计" />
                )}
                {auditLoading && !report && <Skeleton active paragraph={{ rows: 6 }} />}
                {report && (
                    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                        <Row gutter={[12, 12]}>
                            {[
                                ['规则数', report.summary.rules],
                                ['发现总数', report.summary.totalFindings],
                                ['严重', report.summary.critical],
                                ['高', report.summary.high],
                                ['中', report.summary.medium],
                                ['提示', report.summary.info],
                                ['暴露服务', report.summary.exposedServices],
                                ['遮蔽规则', report.summary.shadowedRules],
                                ['冗余规则', report.summary.redundantRules],
                                ['分段违规', report.summary.segmentationViolations],
                            ].map(([label, value]) => (
                                <Col key={label} xs={12} sm={8} md={6} lg={4}>
                                    <Card size="small">
                                        <Statistic title={label} value={value} />
                                    </Card>
                                </Col>
                            ))}
                        </Row>

                        <Card size="small" title={`审计发现（${report.findings?.length || 0}）`}>
                            <Table
                                rowKey={(f, i) => `${f.kind}-${f.ruleId || 'global'}-${i}`}
                                size="small"
                                columns={findingColumns}
                                dataSource={report.findings || []}
                                pagination={false}
                                scroll={{ x: 'max-content' }}
                                locale={{ emptyText: <Empty description="没有审计发现" /> }}
                            />
                        </Card>

                        <Card size="small" title={`推断暴露面（${report.exposure?.length || 0}）`}>
                            <Table
                                rowKey={(e, i) => `${e.ruleId}-${e.portLabel}-${i}`}
                                size="small"
                                columns={exposureColumns}
                                dataSource={report.exposure || []}
                                pagination={false}
                                scroll={{ x: 'max-content' }}
                                locale={{ emptyText: <Empty description="没有推断暴露面" /> }}
                            />
                        </Card>

                        <Collapse
                            items={[
                                {
                                    key: 'markdown',
                                    label: 'Markdown 审计报告',
                                    children: (
                                        <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: 0 }}>
                                            {report.markdown}
                                        </pre>
                                    ),
                                },
                            ]}
                        />
                    </Space>
                )}
            </Card>

            <Card title={<><SearchOutlined /> 规则命中测试（首条命中即停）</>}>
                <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                    <Row gutter={[12, 12]}>
                        <Col xs={24} sm={12} md={6}>
                            <Input
                                addonBefore="源 IP"
                                value={matchForm.src}
                                onChange={(e) => setMatchForm((f) => ({ ...f, src: e.target.value }))}
                            />
                        </Col>
                        <Col xs={24} sm={12} md={6}>
                            <Input
                                addonBefore="目的 IP"
                                value={matchForm.dst}
                                onChange={(e) => setMatchForm((f) => ({ ...f, dst: e.target.value }))}
                            />
                        </Col>
                        <Col xs={12} sm={8} md={4}>
                            <Input
                                addonBefore="协议"
                                value={matchForm.protocol}
                                onChange={(e) => setMatchForm((f) => ({ ...f, protocol: e.target.value }))}
                            />
                        </Col>
                        <Col xs={12} sm={8} md={4}>
                            <Input
                                addonBefore="端口"
                                value={matchForm.port}
                                onChange={(e) => setMatchForm((f) => ({ ...f, port: e.target.value }))}
                            />
                        </Col>
                        <Col xs={24} md={4}>
                            <Button type="primary" icon={<SearchOutlined />} loading={matchLoading} onClick={runMatch} block>
                                测试匹配
                            </Button>
                        </Col>
                    </Row>

                    {matchError && (
                        <Alert type="error" showIcon message="匹配请求失败" description={matchError} />
                    )}
                    {matchResult && !matchError && (
                        <Descriptions bordered size="small" column={{ xs: 1, sm: 2 }}>
                            <Descriptions.Item label="输入"><Text code>{matchResult.input}</Text></Descriptions.Item>
                            <Descriptions.Item label="命中规则">
                                {matchResult.matchedRuleId ? <Text code>{matchResult.matchedRuleId}</Text> : <Tag>无规则命中</Tag>}
                            </Descriptions.Item>
                            <Descriptions.Item label="动作">
                                {matchResult.action ? <Tag color={ACTION_COLOR[matchResult.action] || 'default'}>{matchResult.action}</Tag> : <Tag color="orange">未知（UNKNOWN）</Tag>}
                            </Descriptions.Item>
                            <Descriptions.Item label="命中前 LOG 规则">
                                {(matchResult.logRuleIds || []).length ? matchResult.logRuleIds.join('、') : '无'}
                            </Descriptions.Item>
                            <Descriptions.Item label="缺省策略">{matchResult.defaultPolicy}</Descriptions.Item>
                            <Descriptions.Item label="说明">{matchResult.note}</Descriptions.Item>
                        </Descriptions>
                    )}
                    {!matchResult && !matchError && (
                        <Empty description="输入源/目的 IP、协议与端口，查看首条命中规则" />
                    )}
                </Space>
            </Card>
        </Space>
    )
}
