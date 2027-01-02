import { useEffect, useRef, useState } from 'react'
import {
    Alert, Button, Card, Col, Collapse, Descriptions, Empty, Input, Row, Skeleton, Space, Statistic, Table, Tag, Typography,
} from 'antd'
import { ReloadOutlined, SafetyCertificateOutlined } from '@ant-design/icons'
import { requestJson } from '../api'

const { Paragraph, Text } = Typography
const { TextArea } = Input

const DECISION_COLOR = { ALLOW: 'green', NEEDS_REVIEW: 'gold', REJECT: 'red' }
const DECISION_LABEL = { ALLOW: '放行', NEEDS_REVIEW: '待复核', REJECT: '拒绝' }
const SEVERITY_COLOR = { CRITICAL: 'red', HIGH: 'volcano', MEDIUM: 'gold', LOW: 'green', INFO: 'blue' }
const SEVERITY_LABEL = { CRITICAL: '严重', HIGH: '高', MEDIUM: '中', LOW: '低', INFO: '信息' }
const CONFIDENCE_COLOR = { EXACT: 'red', UNDETERMINED: 'gold', NOT_AFFECTED: 'green' }
const CONFIDENCE_LABEL = { EXACT: '精确命中', UNDETERMINED: '不确定', NOT_AFFECTED: '不受影响' }
const LICENSE_COLOR = { ALLOWED: 'green', DENIED: 'red', REVIEW_REQUIRED: 'gold', UNKNOWN: 'default' }
const LICENSE_LABEL = { ALLOWED: '许可', DENIED: '禁止', REVIEW_REQUIRED: '待复核', UNKNOWN: '未知' }

const ADMISSION_LABELS = {
    maxBlockingCvss: '阻断 CVSS 阈值',
    rejectOnDeniedLicense: '命中禁用许可证 ⇒ 拒绝',
    rejectOnUnknownLicense: '许可证认不出 / 未声明 ⇒ 拒绝',
    requireSignature: '要求签名验签通过',
    requireCompleteSbom: '要求 SBOM 完整性为完整',
    rejectOnUndeterminedMatch: '存在不确定版本匹配 ⇒ 拒绝',
}

function severityTag(severity) {
    return <Tag color={SEVERITY_COLOR[severity] || 'default'}>{SEVERITY_LABEL[severity] || severity}</Tag>
}

export default function SupplychainWorkbench() {
    const [sample, setSample] = useState(null)
    const [loading, setLoading] = useState(true)
    const [error, setError] = useState(null)
    const [retry, setRetry] = useState(0)
    const sampleReq = useRef(0)

    const [sbomText, setSbomText] = useState('')
    const [result, setResult] = useState(null)
    const [evalLoading, setEvalLoading] = useState(false)
    const [evalError, setEvalError] = useState(null)
    const evalReq = useRef(0)
    const evalController = useRef(null)

    useEffect(() => {
        const controller = new AbortController()
        const seq = ++sampleReq.current
        setLoading(true)
        setError(null)
        requestJson('/api/supplychain/sample', { signal: controller.signal })
            .then((res) => {
                if (seq !== sampleReq.current) return
                setSample(res)
                setSbomText(JSON.stringify(res.sbom, null, 2))
                setLoading(false)
            })
            .catch((e) => {
                if (controller.signal.aborted || seq !== sampleReq.current) return
                setError(e?.message || String(e))
                setLoading(false)
            })
        return () => controller.abort()
    }, [retry])

    useEffect(() => () => evalController.current?.abort(), [])

    const runEvaluate = () => {
        const seq = ++evalReq.current
        evalController.current?.abort()
        const controller = new AbortController()
        evalController.current = controller
        setEvalLoading(true)
        setEvalError(null)
        requestJson('/api/supplychain/evaluate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: sbomText,
            signal: controller.signal,
        })
            .then((res) => {
                if (seq !== evalReq.current) return
                setResult(res)
                setEvalLoading(false)
            })
            .catch((e) => {
                if (controller.signal.aborted || seq !== evalReq.current) return
                setEvalError(e?.message || String(e))
                setEvalLoading(false)
            })
    }

    const sampleEmpty = !loading && !error && sample
        && (sample.vulnerabilities || []).length === 0 && !sample.sbom

    const vulnDbColumns = [
        { title: '漏洞号', dataIndex: 'id', key: 'id', width: 160 },
        { title: '级别', dataIndex: 'severity', key: 'severity', width: 80, render: severityTag },
        { title: 'CVSS', dataIndex: 'cvssScore', key: 'cvssScore', width: 80 },
        {
            title: '受影响组件与区间', dataIndex: 'affected', key: 'affected',
            render: (v) => (v && v.length ? v.map((a, i) => (
                <div key={i}>
                    <Text code>{a.component}</Text>{' '}
                    {a.introduced ? `>= ${a.introduced}` : ''}
                    {a.fixed ? ` < ${a.fixed}` : (a.lastAffected ? ` <= ${a.lastAffected}` : '')}
                </div>
            )) : <Text type="secondary">—</Text>),
        },
        { title: '披露时间', dataIndex: 'publishedAt', key: 'publishedAt', width: 120 },
    ]

    const vulnColumns = [
        { title: '漏洞号', dataIndex: 'vulnerabilityId', key: 'vulnerabilityId', width: 160 },
        { title: '组件', dataIndex: 'component', key: 'component', width: 260 },
        { title: '级别', dataIndex: 'severity', key: 'severity', width: 80, render: severityTag },
        { title: 'CVSS', dataIndex: 'cvssScore', key: 'cvssScore', width: 80 },
        {
            title: '置信度', dataIndex: 'confidence', key: 'confidence', width: 110,
            render: (v) => <Tag color={CONFIDENCE_COLOR[v] || 'default'}>{CONFIDENCE_LABEL[v] || v}</Tag>,
        },
        { title: '修复版本', dataIndex: 'fixedVersion', key: 'fixedVersion', width: 110, render: (v) => v || <Text type="secondary">—</Text> },
        { title: '直接依赖', dataIndex: 'directDependency', key: 'directDependency', width: 90, render: (v) => (v ? '是' : '否') },
        { title: '深度', dataIndex: 'depth', key: 'depth', width: 70 },
    ]

    const licenseColumns = [
        { title: '组件', dataIndex: 'component', key: 'component', width: 280 },
        {
            title: '声明许可证', dataIndex: 'licenses', key: 'licenses',
            render: (v) => (v && v.length ? <Space size={[4, 4]} wrap>{v.map((l) => <Tag key={l}>{l}</Tag>)}</Space> : <Text type="secondary">未声明</Text>),
        },
        {
            title: '判定', dataIndex: 'verdict', key: 'verdict', width: 100,
            render: (v) => <Tag color={LICENSE_COLOR[v] || 'default'}>{LICENSE_LABEL[v] || v}</Tag>,
        },
        { title: '理由', dataIndex: 'reason', key: 'reason' },
    ]

    return (
        <Space direction="vertical" size="large" style={{ width: '100%' }}>
            <Card>
                <Space direction="vertical" size={4} style={{ width: '100%' }}>
                    <Typography.Title level={3} style={{ margin: 0 }}>供应链准入工作台</Typography.Title>
                    <Paragraph type="secondary" style={{ margin: 0 }}>
                        SBOM（CycloneDX JSON）→ 依赖漏洞匹配 → 许可证判定 → 制品验签 → 准入闸（拒绝 / 待复核 / 放行）
                    </Paragraph>
                </Space>
            </Card>

            <Card title="内置样例与策略概览"
                  extra={<Button icon={<ReloadOutlined />} onClick={() => setRetry((v) => v + 1)} loading={loading}>刷新</Button>}>
                {error && (
                    <Alert type="error" showIcon message="样例加载失败" description={error}
                           action={<Button size="small" onClick={() => setRetry((v) => v + 1)}>重试</Button>} />
                )}
                {loading && !sample && <Skeleton active paragraph={{ rows: 6 }} />}
                {sampleEmpty && <Empty description="样例数据为空" />}
                {!loading && !error && sample && !sampleEmpty && (
                    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                        <Row gutter={[16, 16]}>
                            <Col xs={12} md={6}><Statistic title="样例 SBOM 组件" value={sample.summary?.components ?? 0} /></Col>
                            <Col xs={12} md={6}><Statistic title="漏洞库条目" value={sample.summary?.vulnerabilities ?? 0} /></Col>
                            <Col xs={12} md={6}><Statistic title="许可许可证" value={sample.summary?.allowedLicenses ?? 0} valueStyle={{ color: '#3f8600' }} /></Col>
                            <Col xs={12} md={6}><Statistic title="禁用许可证" value={sample.summary?.deniedLicenses ?? 0} valueStyle={{ color: '#cf1322' }} /></Col>
                        </Row>

                        <Descriptions title="许可证策略" column={1} bordered size="small">
                            <Descriptions.Item label="白名单（allowed）">
                                <Space size={[4, 4]} wrap>{(sample.licensePolicy?.allowed || []).map((l) => <Tag key={l} color="green">{l}</Tag>)}</Space>
                            </Descriptions.Item>
                            <Descriptions.Item label="黑名单（denied）">
                                <Space size={[4, 4]} wrap>{(sample.licensePolicy?.denied || []).map((l) => <Tag key={l} color="red">{l}</Tag>)}</Space>
                            </Descriptions.Item>
                            <Descriptions.Item label="未声明 / 认不出时的结论">
                                <Tag color={LICENSE_COLOR[sample.licensePolicy?.unknownVerdict] || 'default'}>
                                    {LICENSE_LABEL[sample.licensePolicy?.unknownVerdict] || sample.licensePolicy?.unknownVerdict}
                                </Tag>
                            </Descriptions.Item>
                        </Descriptions>

                        <Descriptions title="准入策略（strict）" column={{ xs: 1, md: 2 }} bordered size="small">
                            {Object.entries(ADMISSION_LABELS).map(([key, label]) => (
                                <Descriptions.Item key={key} label={label}>
                                    {String(sample.admissionPolicy?.[key])}
                                </Descriptions.Item>
                            ))}
                        </Descriptions>

                        <Collapse
                            items={[{
                                key: 'vulndb',
                                label: `内置漏洞库（${(sample.vulnerabilities || []).length} 条）`,
                                children: (sample.vulnerabilities || []).length === 0
                                    ? <Empty description="漏洞库为空" />
                                    : <Table size="small" rowKey="id" columns={vulnDbColumns} dataSource={sample.vulnerabilities} pagination={false} scroll={{ x: 900 }} />,
                            }]}
                        />
                    </Space>
                )}
            </Card>

            <Card title="准入评估">
                <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                    <TextArea
                        rows={12}
                        value={sbomText}
                        onChange={(e) => setSbomText(e.target.value)}
                        placeholder="粘贴 CycloneDX SBOM JSON，或直接使用上方样例（已预填）"
                        style={{ fontFamily: 'monospace', fontSize: 12 }}
                    />
                    <Space wrap>
                        <Button type="primary" icon={<SafetyCertificateOutlined />} loading={evalLoading}
                                disabled={!sbomText.trim()} onClick={runEvaluate}>
                            评估准入
                        </Button>
                        <Button disabled={!sample || evalLoading} onClick={() => setSbomText(JSON.stringify(sample.sbom, null, 2))}>
                            重置为内置样例
                        </Button>
                    </Space>

                    {evalError && (
                        <Alert type="error" showIcon message="评估失败" description={evalError}
                               action={<Button size="small" loading={evalLoading} onClick={runEvaluate}>重试</Button>} />
                    )}
                    {evalLoading && !result && <Skeleton active paragraph={{ rows: 6 }} />}
                    {!evalError && !evalLoading && !result && (
                        <Empty description="尚未评估：编辑 SBOM 后点击「评估准入」" />
                    )}

                    {result && (
                        <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                            <Card size="small">
                                <Space align="center" wrap>
                                    <Text strong style={{ fontSize: 16 }}>准入结论：</Text>
                                    <Tag color={DECISION_COLOR[result.decision] || 'default'} style={{ fontSize: 16, padding: '4px 12px' }}>
                                        {result.decisionLabel || DECISION_LABEL[result.decision] || result.decision}
                                    </Tag>
                                    <Tag color={result.admitted ? 'green' : 'red'}>{result.admitted ? '已放行' : '未放行'}</Tag>
                                    <Text type="secondary">
                                        待处置漏洞 {result.actionableCount ?? 0} 条 · 阻断理由 {(result.blockingReasons || []).length} 条 · 待复核理由 {(result.reviewReasons || []).length} 条
                                    </Text>
                                </Space>
                            </Card>

                            {(result.blockingReasons || []).length > 0 && (
                                <Alert type="error" showIcon message="阻断理由"
                                       description={<ul style={{ margin: 0, paddingLeft: 18 }}>{result.blockingReasons.map((r, i) => <li key={i}>{r}</li>)}</ul>} />
                            )}
                            {(result.reviewReasons || []).length > 0 && (
                                <Alert type="warning" showIcon message="待复核理由"
                                       description={<ul style={{ margin: 0, paddingLeft: 18 }}>{result.reviewReasons.map((r, i) => <li key={i}>{r}</li>)}</ul>} />
                            )}

                            <Card size="small" title={`漏洞发现（待处置 ${result.actionableCount ?? 0} / 共 ${(result.vulnerabilities || []).length}）`}>
                                {(result.vulnerabilities || []).length === 0
                                    ? <Empty description="已列出清单里未命中漏洞（清单完整性声明见下方，未声明完整不代表没有漏洞）" />
                                    : <Table size="small" rowKey={(r) => `${r.vulnerabilityId}-${r.component}`}
                                             columns={vulnColumns} dataSource={result.vulnerabilities} pagination={false} scroll={{ x: 1200 }} />}
                            </Card>

                            <Card size="small" title={`许可证判定（${(result.licenseFindings || []).length}）`}>
                                {(result.licenseFindings || []).length === 0
                                    ? <Empty description="无组件需要许可证判定" />
                                    : <Table size="small" rowKey={(r) => `${r.component}-${r.verdict}`}
                                             columns={licenseColumns} dataSource={result.licenseFindings} pagination={false} scroll={{ x: 900 }} />}
                            </Card>

                            <Card size="small" title="制品核验与 SBOM 摘要">
                                <Descriptions column={{ xs: 1, md: 2 }} bordered size="small">
                                    <Descriptions.Item label="SBOM 主体">{result.sbom?.subject}</Descriptions.Item>
                                    <Descriptions.Item label="清单完整性">
                                        <Tag color={result.sbom?.completeness === 'COMPLETE' ? 'green' : 'gold'}>{result.sbom?.completeness}</Tag>
                                    </Descriptions.Item>
                                    <Descriptions.Item label="组件数">{result.sbom?.components}</Descriptions.Item>
                                    <Descriptions.Item label="直接 / 传递依赖">{result.sbom?.directDependencies} / {result.sbom?.transitiveDependencies}</Descriptions.Item>
                                    <Descriptions.Item label="生成工具">{result.sbom?.tool || '—'}</Descriptions.Item>
                                    <Descriptions.Item label="生成时间">{result.sbom?.generatedAt || '—'}</Descriptions.Item>
                                    <Descriptions.Item label="摘要核对">{result.verification?.digestStatus}</Descriptions.Item>
                                    <Descriptions.Item label="签名验签">{result.verification?.signatureStatus}</Descriptions.Item>
                                    <Descriptions.Item label="核验备注" span={2}>
                                        {(result.verification?.notes || []).length
                                            ? (result.verification.notes || []).join('；')
                                            : '—'}
                                    </Descriptions.Item>
                                </Descriptions>
                            </Card>

                            <Card size="small" title="Markdown 报告（阻断项优先）">
                                <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: 0, fontSize: 12 }}>{result.markdown}</pre>
                            </Card>
                        </Space>
                    )}
                </Space>
            </Card>
        </Space>
    )
}
