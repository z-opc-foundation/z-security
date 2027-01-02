import { useCallback, useEffect, useRef, useState } from 'react'
import {
    Alert, Button, Card, Col, Collapse, Empty, Row, Skeleton, Space, Statistic, Table, Tag, Typography,
} from 'antd'
import {
    CloudOutlined, ExclamationCircleOutlined, FieldTimeOutlined, ReloadOutlined, SafetyOutlined,
    WarningOutlined,
} from '@ant-design/icons'
import { requestJson } from '../api'

const { Paragraph, Text } = Typography

const BRAND = '#1d4ed8'
const SEVERITY_COLOR = { CRITICAL: 'red', HIGH: 'volcano', MEDIUM: 'gold', LOW: 'green', INFO: 'blue' }
const SEVERITY_LABEL = { CRITICAL: '严重', HIGH: '高', MEDIUM: '中', LOW: '低', INFO: '提示' }
const STATUS_COLOR = { PASS: 'green', FAIL: 'red', UNKNOWN: 'default' }
const STATUS_LABEL = { PASS: '通过', FAIL: '失败', UNKNOWN: '无法判定' }

/** 扁平化对象为标签（key=value），空对象返回 '—'。 */
function attrsText(obj) {
    if (!obj || typeof obj !== 'object') return '—'
    const entries = Object.entries(obj)
    if (!entries.length) return '—'
    return entries.map(([k, v]) => `${k}=${typeof v === 'object' && v !== null ? JSON.stringify(v) : v}`).join('；')
}

function severityTag(severity) {
    return <Tag color={SEVERITY_COLOR[severity] || 'default'}>{SEVERITY_LABEL[severity] || severity || '—'}</Tag>
}

function statusTag(status) {
    return <Tag color={STATUS_COLOR[status] || 'default'}>{STATUS_LABEL[status] || status || '—'}</Tag>
}

function boolTag(value) {
    if (value === null || value === undefined) return <Tag>未声明</Tag>
    return value ? <Tag color="red">是</Tag> : <Tag color="green">否</Tag>
}

export default function CloudWorkbench() {
    const [sample, setSample] = useState(null)
    const [sampleLoading, setSampleLoading] = useState(true)
    const [sampleError, setSampleError] = useState(null)

    const [audit, setAudit] = useState(null)
    const [auditLoading, setAuditLoading] = useState(true)
    const [auditError, setAuditError] = useState(null)

    const [retry, setRetry] = useState(0)
    const seqRef = useRef(0)
    const auditController = useRef(null)

    /** 只跑审计（POST /api/cloud/audit，空体 ⇒ 用后端内置样例）。 */
    const runAudit = useCallback(() => {
        const seq = ++seqRef.current
        const controller = new AbortController()
        auditController.current = controller
        setAuditLoading(true)
        setAuditError(null)
        requestJson('/api/cloud/audit', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: '',
            signal: controller.signal,
        })
            .then((res) => {
                if (seq !== seqRef.current || controller.signal.aborted) return
                setAudit(res)
                setAuditLoading(false)
            })
            .catch((e) => {
                if (seq !== seqRef.current || controller.signal.aborted) return
                setAuditError(e?.message || String(e))
                setAuditLoading(false)
            })
    }, [])

    useEffect(() => {
        const controller = new AbortController()
        const seq = ++seqRef.current
        auditController.current = controller
        setSampleLoading(true)
        setSampleError(null)
        setAuditLoading(true)
        setAuditError(null)
        Promise.allSettled([
            requestJson('/api/cloud/sample', { signal: controller.signal }),
            requestJson('/api/cloud/audit', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: '',
                signal: controller.signal,
            }),
        ]).then(([sampleRes, auditRes]) => {
            if (seq !== seqRef.current || controller.signal.aborted) return
            if (sampleRes.status === 'fulfilled') {
                setSample(sampleRes.value)
            } else {
                setSampleError(sampleRes.reason?.message || String(sampleRes.reason))
            }
            if (auditRes.status === 'fulfilled') {
                setAudit(auditRes.value)
            } else {
                setAuditError(auditRes.reason?.message || String(auditRes.reason))
            }
            setSampleLoading(false)
            setAuditLoading(false)
        })
        return () => controller.abort()
    }, [retry])

    const summary = audit?.summary || null
    const findings = audit?.findings || []
    const passed = audit?.passed || []
    const unknownItems = audit?.unknownItems || []
    const exposurePaths = audit?.exposurePaths || []
    const ciem = audit?.ciem || null
    const principals = ciem?.principals || []
    const unassessable = ciem?.unassessable || []
    const suggestedPolicies = ciem?.suggestedPolicies || []

    const sampleResources = sample?.snapshot?.resources || []
    const sampleUsage = sample?.usage?.usage || {}

    const findingColumns = [
        { title: 'checkId', dataIndex: 'checkId', key: 'checkId', width: 80 },
        {
            title: '类型', key: 'kind', width: 230,
            render: (_, r) => (
                <div>
                    <Text strong>{r.kind}</Text>
                    <div style={{ fontSize: 12, color: '#64748b' }}>inferred={String(r.inferred)}</div>
                </div>
            ),
        },
        { title: '级别', dataIndex: 'severity', key: 'severity', width: 80, render: severityTag },
        {
            title: '资源', key: 'resource', width: 180,
            render: (_, r) => (
                <div>
                    <Text code>{r.resourceId}</Text>
                    <div style={{ fontSize: 12, color: '#64748b' }}>{r.resourceType}</div>
                </div>
            ),
        },
        { title: '证据（快照推断）', dataIndex: 'evidence', key: 'evidence' },
        { title: '修复建议', dataIndex: 'remediation', key: 'remediation' },
    ]

    const unknownColumns = [
        { title: 'checkId', dataIndex: 'checkId', key: 'checkId', width: 80 },
        { title: '类型', dataIndex: 'kind', key: 'kind', width: 220 },
        {
            title: '资源', key: 'resource', width: 180,
            render: (_, r) => <><Text code>{r.resourceId}</Text> <span style={{ fontSize: 12, color: '#64748b' }}>{r.resourceType}</span></>,
        },
        { title: '证据（缺字段 ≠ 合规）', dataIndex: 'evidence', key: 'evidence', width: 280 },
        { title: '复核建议', dataIndex: 'remediation', key: 'remediation' },
    ]

    const pathColumns = [
        { title: '#', key: 'rank', width: 50, render: (_, __, index) => index + 1 },
        { title: '目标', dataIndex: 'targetResourceId', key: 'targetResourceId', width: 150 },
        { title: '级别', dataIndex: 'severity', key: 'severity', width: 80, render: severityTag },
        { title: '风险分', dataIndex: 'riskScore', key: 'riskScore', width: 80, render: (v) => <Text strong style={{ color: BRAND }}>{v}</Text> },
        { title: '路径类型', dataIndex: 'kind', key: 'kind', width: 200 },
        { title: '暴露端口', key: 'exposedPorts', width: 130, render: (_, r) => (r.exposedPorts || []).map((p) => <Tag key={p} color="blue">{p}</Tag>) },
        {
            title: '路径（inferred）', key: 'hops',
            render: (_, r) => <span style={{ fontSize: 12 }}>{(r.hops || []).join(' → ')}</span>,
        },
    ]

    const principalColumns = [
        { title: 'principal', dataIndex: 'principalId', key: 'principalId', width: 150 },
        { title: '类型', dataIndex: 'type', key: 'type', width: 110 },
        { title: 'MFA', dataIndex: 'mfaEnabled', key: 'mfaEnabled', width: 80, render: boolTag },
        { title: '密钥天数', dataIndex: 'accessKeyAgeDays', key: 'accessKeyAgeDays', width: 85, render: (v) => (v === null || v === undefined ? '—' : v) },
        {
            title: '授予动作', dataIndex: 'grantedActions', key: 'grantedActions',
            render: (v) => (v && v.length ? v.map((a) => <Tag key={a}>{a}</Tag>) : <Text type="secondary">—</Text>),
        },
        {
            title: '实际调用', dataIndex: 'usedActions', key: 'usedActions',
            render: (v) => (v === null || v === undefined
                ? <Tag color="default">无记录（不评估）</Tag>
                : v.map((a) => <Tag key={a} color="blue">{a}</Tag>)),
        },
        {
            title: '未使用 / 过宽', key: 'gaps', width: 220,
            render: (_, r) => (
                <Space direction="vertical" size={2}>
                    {(r.unusedGrants || []).map((a) => <Tag key={`u-${a}`} color="red">未用 {a}</Tag>)}
                    {(r.overBroadGrants || []).map((a) => <Tag key={`o-${a}`} color="volcano">{a}</Tag>)}
                </Space>
            ),
        },
    ]

    const suggestionColumns = [
        { title: 'principal', dataIndex: 'principalId', key: 'principalId', width: 150 },
        { title: '可评估', dataIndex: 'assessable', key: 'assessable', width: 80, render: (v) => (v ? <Tag color="green">是</Tag> : <Tag color="default">否</Tag>) },
        {
            title: '建议保留（最小权限）', dataIndex: 'suggestedActions', key: 'suggestedActions',
            render: (v) => (v && v.length ? v.map((a) => <Tag key={a} color="green">{a}</Tag>) : <Text type="secondary">—</Text>),
        },
        {
            title: '建议收敛 / 移除', dataIndex: 'dropActions', key: 'dropActions',
            render: (v) => (v && v.length ? v.map((a) => <Tag key={a} color="volcano">{a}</Tag>) : <Text type="secondary">—</Text>),
        },
        { title: '说明', dataIndex: 'note', key: 'note' },
    ]

    const resourceColumns = [
        { title: 'id', dataIndex: 'id', key: 'id', width: 170 },
        { title: 'type', dataIndex: 'type', key: 'type', width: 110 },
        { title: 'name', dataIndex: 'name', key: 'name', width: 160 },
        {
            title: 'attributes', key: 'attributes',
            render: (_, r) => <span style={{ fontSize: 12, color: '#475569' }}>{attrsText(r.attributes)}</span>,
        },
        {
            title: 'tags', key: 'tags',
            render: (_, r) => Object.entries(r.tags || {}).map(([k, v]) => <Tag key={k}>{k}={v}</Tag>),
        },
    ]

    const usageRows = Object.entries(sampleUsage).map(([principalId, actions]) => ({ principalId, actions }))
    const usageColumns = [
        { title: 'principal', dataIndex: 'principalId', key: 'principalId', width: 180 },
        { title: '实际调用动作', dataIndex: 'actions', key: 'actions', render: (v) => (v || []).map((a) => <Tag key={a} color="blue">{a}</Tag>) },
    ]

    const auditEmpty = !auditLoading && !auditError && audit && (summary?.checks ?? 0) === 0

    return (
        <Space direction="vertical" size="large" style={{ width: '100%' }}>
            <Card>
                <Space direction="vertical" size={4} style={{ width: '100%' }}>
                    <Typography.Title level={3} style={{ margin: 0 }}>云安全态势工作台</Typography.Title>
                    <Paragraph type="secondary" style={{ margin: 0 }}>
                        CSPM 配置态势 + CIEM 权限治理：只读快照推演（不连任何云 API、不主动探测、不回写），
                        所有结论标注 inferred（配置推断而非实测）。缺字段 ≠ 合规（UNKNOWN 不判 PASS、不入通过率分母）；
                        授予 ≠ 使用（无调用记录 ⇒ 不判未使用，记 unassessable）。
                    </Paragraph>
                </Space>
            </Card>

            <Card
                title={<Space size={8}><SafetyOutlined style={{ color: BRAND }} />审计总览</Space>}
                extra={<Button icon={<ReloadOutlined />} onClick={() => setRetry((v) => v + 1)} loading={sampleLoading || auditLoading}>刷新</Button>}
            >
                {auditError && (
                    <Alert
                        type="error"
                        showIcon
                        message="审计加载失败"
                        description={auditError}
                        action={<Button size="small" onClick={() => setRetry((v) => v + 1)}>重试</Button>}
                    />
                )}
                {auditLoading && !audit && <Skeleton active paragraph={{ rows: 4 }} />}
                {auditEmpty && <Empty description="当前没有审计条目" />}
                {!auditLoading && !auditError && audit && !auditEmpty && (
                    <Row gutter={[16, 16]}>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="资源" value={summary?.resources ?? 0} prefix={<CloudOutlined />} />
                        </Col>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="检查条数" value={summary?.checks ?? 0} />
                        </Col>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="FAIL 发现" value={summary?.totalFindings ?? 0}
                                       valueStyle={{ color: (summary?.totalFindings ?? 0) > 0 ? '#cf1322' : '#3f8600' }}
                                       prefix={<ExclamationCircleOutlined />} />
                        </Col>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="CRITICAL / HIGH" value={`${summary?.critical ?? 0} / ${summary?.high ?? 0}`}
                                       prefix={<WarningOutlined />} />
                        </Col>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="PASS / UNKNOWN" value={`${summary?.passed ?? 0} / ${summary?.unknown ?? 0}`} />
                        </Col>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="通过率（UNKNOWN 不入分母）"
                                       value={summary ? (summary.passRate * 100).toFixed(2) : '0.00'} suffix="%"
                                       prefix={<FieldTimeOutlined />} valueStyle={{ color: BRAND }} />
                        </Col>
                    </Row>
                )}
                {audit && !auditLoading && !auditError && summary && (
                    <Paragraph type="secondary" style={{ marginTop: 12, marginBottom: 0 }}>
                        下级合计：MEDIUM {summary.medium} · LOW {summary.low} · INFO {summary.info} ·
                        暴露路径 {summary.exposurePaths} · 分母 {summary.passRateDenominator}（PASS + FAIL）。
                        {summary.passRateBasis ? ` 口径：${summary.passRateBasis}。` : ''}
                    </Paragraph>
                )}
            </Card>

            <Card
                title={<Space size={8}><WarningOutlined style={{ color: '#cf1322' }} />一、FAIL 发现（按级别）</Space>}
                extra={<Tag color="red">{findings.length} 条</Tag>}
            >
                {auditError && <Alert type="error" showIcon message="发现清单加载失败" description={auditError}
                                      action={<Button size="small" onClick={runAudit}>重试</Button>} />}
                {auditLoading && !audit && <Skeleton active paragraph={{ rows: 3 }} />}
                {!auditLoading && !auditError && !audit && <Empty description="尚未审计" />}
                {!auditError && audit && findings.length === 0 && <Empty description="无 FAIL 发现" />}
                {!auditError && findings.length > 0 && (
                    <Table size="small" rowKey={(r) => `${r.checkId}-${r.resourceId}`} columns={findingColumns}
                           dataSource={findings} pagination={false} scroll={{ x: 1300 }} />
                )}
            </Card>

            <Card
                title={<Space size={8}><CloudOutlined style={{ color: BRAND }} />二、公网暴露 / 攻击路径（inferred）</Space>}
                extra={<Tag color="blue">{exposurePaths.length} 条</Tag>}
            >
                <Paragraph type="secondary" style={{ marginTop: 0 }}>
                    只基于快照中的安全组规则 + 资源挂载关系 + 高危角色推导「公网 → 管理端口 → 资源（→ 高危角色）」路径，不执行、不探测。
                </Paragraph>
                {auditError && <Alert type="error" showIcon message="暴露路径加载失败" description={auditError} />}
                {auditLoading && !audit && <Skeleton active paragraph={{ rows: 3 }} />}
                {!auditError && audit && exposurePaths.length === 0 && <Empty description="无暴露路径" />}
                {!auditError && exposurePaths.length > 0 && (
                    <Table size="small" rowKey={(r) => `${r.kind}-${r.targetResourceId}-${r.riskScore}`} columns={pathColumns}
                           dataSource={exposurePaths} pagination={false} scroll={{ x: 1200 }} />
                )}
            </Card>

            <Card
                title={<Space size={8}><ExclamationCircleOutlined style={{ color: '#8c8c8c' }} />三、UNKNOWN（缺字段/无法判定，不判合规、不入分母）</Space>}
                extra={<Tag>{unknownItems.length} 条</Tag>}
            >
                {auditError && <Alert type="error" showIcon message="UNKNOWN 清单加载失败" description={auditError} />}
                {auditLoading && !audit && <Skeleton active paragraph={{ rows: 3 }} />}
                {!auditError && audit && unknownItems.length === 0 && <Empty description="无 UNKNOWN 项" />}
                {!auditError && unknownItems.length > 0 && (
                    <Table size="small" rowKey={(r) => `${r.checkId}-${r.resourceId}`} columns={unknownColumns}
                           dataSource={unknownItems} pagination={false} scroll={{ x: 1200 }} />
                )}
            </Card>

            <Card
                title={<Space size={8}><SafetyOutlined style={{ color: BRAND }} />四、CIEM 权限治理（授予 ≠ 使用）</Space>}
                extra={<Space size={8}>
                    <Tag color="blue">{principals.length} 个主体</Tag>
                    <Tag color="default">不可评估 {unassessable.length}</Tag>
                </Space>}
            >
                <Paragraph type="secondary" style={{ marginTop: 0 }}>
                    按「授予权限 vs 实际调用」对比产出过度授权；未提供调用记录的主体记 unassessable（不把「没记录」当「没用」也不当「安全」）。
                </Paragraph>
                {auditError && <Alert type="error" showIcon message="CIEM 加载失败" description={auditError} />}
                {auditLoading && !audit && <Skeleton active paragraph={{ rows: 3 }} />}
                {!auditError && audit && principals.length === 0 && <Empty description="无 IAM 主体" />}
                {!auditError && principals.length > 0 && (
                    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                        <Table size="small" rowKey="principalId" columns={principalColumns} dataSource={principals}
                               pagination={false} scroll={{ x: 1350 }} />
                        {unassessable.length > 0 && (
                            <Alert type="warning" showIcon message="无法评估的主体（建议人工核对）"
                                   description={<ul style={{ margin: 0, paddingLeft: 18 }}>
                                       {unassessable.map((u) => (
                                           <li key={u.principalId}><Text code>{u.principalId}</Text>：{u.reason}</li>
                                       ))}
                                   </ul>} />
                        )}
                        <Collapse
                            items={[
                                {
                                    key: 'suggest',
                                    label: `最小权限剪裁建议（${suggestedPolicies.length} 个主体）`,
                                    children: suggestedPolicies.length === 0
                                        ? <Empty description="暂无建议" />
                                        : <Table size="small" rowKey="principalId" columns={suggestionColumns}
                                                 dataSource={suggestedPolicies} pagination={false} scroll={{ x: 1200 }} />,
                                },
                            ]}
                        />
                    </Space>
                )}
            </Card>

            <Card title="更多视图">
                <Collapse
                    items={[
                        {
                            key: 'passed',
                            label: `PASS（${passed.length} 条）`,
                            children: passed.length === 0
                                ? <Empty description="无 PASS 项" />
                                : <Table size="small" rowKey={(r) => `${r.checkId}-${r.resourceId}`}
                                         columns={[
                                             { title: 'checkId', dataIndex: 'checkId', key: 'checkId', width: 80 },
                                             { title: '类型', dataIndex: 'kind', key: 'kind', width: 220 },
                                             { title: '状态', dataIndex: 'status', key: 'status', width: 80, render: statusTag },
                                             { title: '资源', dataIndex: 'resourceId', key: 'resourceId', width: 160 },
                                             { title: '证据', dataIndex: 'evidence', key: 'evidence' },
                                         ]}
                                         dataSource={passed} pagination={false} scroll={{ x: 1000 }} />,
                        },
                        {
                            key: 'markdown',
                            label: 'Markdown 报告',
                            children: (audit?.markdown
                                ? <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: 0, fontSize: 12 }}>{audit.markdown}</pre>
                                : <Empty description="暂无报告" />),
                        },
                    ]}
                />
            </Card>

            <Card
                title="内置样例（快照 / 调用记录）"
                extra={<Button size="small" icon={<ReloadOutlined />} loading={sampleLoading} onClick={() => setRetry((v) => v + 1)}>刷新样例</Button>}
            >
                {sampleError && (
                    <Alert type="error" showIcon message="样例加载失败" description={sampleError}
                           action={<Button size="small" onClick={() => setRetry((v) => v + 1)}>重试</Button>} />
                )}
                {sampleLoading && !sample && <Skeleton active paragraph={{ rows: 5 }} />}
                {!sampleLoading && !sampleError && sample && sampleResources.length === 0 && (
                    <Empty description="样例数据为空" />
                )}
                {!sampleLoading && !sampleError && sample && sampleResources.length > 0 && (
                    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                        <Paragraph type="secondary" style={{ margin: 0 }}>
                            快照 provider={sample.snapshot?.provider} · 资源 {sampleResources.length} 个 ·
                            调用记录 {usageRows.length} 个 principal（全部虚构，不连任何云 API）
                        </Paragraph>
                        <Collapse
                            items={[
                                {
                                    key: 'resources',
                                    label: `资源快照（${sampleResources.length} 个）`,
                                    children: <Table size="small" rowKey="id" columns={resourceColumns}
                                                     dataSource={sampleResources} pagination={false} scroll={{ x: 1100 }} />,
                                },
                                {
                                    key: 'usage',
                                    label: `调用记录（${usageRows.length} 个 principal）`,
                                    children: usageRows.length === 0
                                        ? <Empty description="无调用记录" />
                                        : <Table size="small" rowKey="principalId" columns={usageColumns}
                                                 dataSource={usageRows} pagination={false} />,
                                },
                            ]}
                        />
                    </Space>
                )}
            </Card>
        </Space>
    )
}
