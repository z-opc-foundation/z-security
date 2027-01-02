import { useCallback, useEffect, useRef, useState } from 'react'
import {
    Alert, Button, Card, Col, Collapse, Empty, Row, Select, Skeleton, Space, Statistic, Table, Tag, Typography,
} from 'antd'
import {
    AuditOutlined, CheckCircleOutlined, CloseCircleOutlined, ExclamationCircleOutlined, FileTextOutlined,
    ReloadOutlined, SafetyCertificateOutlined, WarningOutlined,
} from '@ant-design/icons'
import { requestJson } from '../api'

const { Paragraph, Text } = Typography

const BRAND = '#6d28d9'
const STATUS_COLOR = { COMPLIANT: 'green', PARTIAL: 'gold', NON_COMPLIANT: 'red', NOT_ASSESSED: 'default' }
const STATUS_LABEL = { COMPLIANT: '合规', PARTIAL: '部分合规', NON_COMPLIANT: '不合规', NOT_ASSESSED: '未评估' }
const SEVERITY_COLOR = { CRITICAL: 'red', HIGH: 'volcano', MEDIUM: 'gold', LOW: 'green', INFO: 'default' }
const SEVERITY_LABEL = { CRITICAL: '严重', HIGH: '高', MEDIUM: '中', LOW: '低', INFO: '提示' }
const FRAMEWORK_OPTIONS = [
    { value: 'DJCP_2_0', label: '等保 2.0（DJCP_2_0）' },
    { value: 'ISO_27001', label: 'ISO 27001（ISO_27001）' },
]
const LEVEL_OPTIONS = [
    { value: 2, label: 'LEVEL_2（二级）' },
    { value: 3, label: 'LEVEL_3（三级，默认）' },
    { value: 4, label: 'LEVEL_4（四级）' },
]

function statusTag(status) {
    if (!status) return <Text type="secondary">—</Text>
    return <Tag color={STATUS_COLOR[status] || 'default'}>{STATUS_LABEL[status] || status}</Tag>
}

function severityTag(severity) {
    if (!severity) return <Text type="secondary">—</Text>
    return <Tag color={SEVERITY_COLOR[severity] || 'default'}>{SEVERITY_LABEL[severity] || severity}</Tag>
}

/** 合规治理工作台：控制项库（两框架）→ 选框架/等级评估 → 四态统计 → 缺口（不合规/部分/未评估分列）→ 报告。 */
export default function ComplianceWorkbench() {
    const [framework, setFramework] = useState('DJCP_2_0')
    const [targetLevel, setTargetLevel] = useState(3)

    const [sample, setSample] = useState(null)
    const [sampleLoading, setSampleLoading] = useState(true)
    const [sampleError, setSampleError] = useState(null)

    const [assessment, setAssessment] = useState(null)
    const [assessLoading, setAssessLoading] = useState(true)
    const [assessError, setAssessError] = useState(null)
    const [retry, setRetry] = useState(0)
    const seqRef = useRef(0)
    const assessController = useRef(null)

    /** 发起评估（POST /api/compliance/assess，带 framework + targetLevel）。 */
    const runAssess = useCallback((fw, lvl, signal) => {
        const seq = ++seqRef.current
        const controller = new AbortController()
        assessController.current = controller
        setAssessLoading(true)
        setAssessError(null)
        const effectiveBody = fw === 'ISO_27001'
            ? { framework: fw, targetLevel: 0 }
            : { framework: fw, targetLevel: lvl }
        requestJson('/api/compliance/assess', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(effectiveBody),
            signal,
        })
            .then((res) => {
                if (seq !== seqRef.current || controller.signal.aborted) return
                setAssessment(res)
                setAssessLoading(false)
            })
            .catch((e) => {
                if (seq !== seqRef.current || controller.signal.aborted) return
                setAssessError(e?.message || String(e))
                setAssessLoading(false)
            })
    }, [])

    // 首次进入 / 刷新：拉 sample + 评估当前框架/等级（各自独立四态）
    useEffect(() => {
        const controller = new AbortController()
        const seq = ++seqRef.current
        setSampleLoading(true)
        setSampleError(null)
        setAssessLoading(true)
        setAssessError(null)
        const effectiveBody = framework === 'ISO_27001'
            ? { framework, targetLevel: 0 }
            : { framework, targetLevel }
        Promise.allSettled([
            requestJson('/api/compliance/sample', { signal: controller.signal }),
            requestJson('/api/compliance/assess', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(effectiveBody),
                signal: controller.signal,
            }),
        ]).then(([sampleRes, assessRes]) => {
            if (seq !== seqRef.current || controller.signal.aborted) return
            if (sampleRes.status === 'fulfilled') setSample(sampleRes.value)
            else setSampleError(sampleRes.reason?.message || String(sampleRes.reason))
            if (assessRes.status === 'fulfilled') {
                setAssessment(assessRes.value)
                setAssessLoading(false)
            } else setAssessError(assessRes.reason?.message || String(assessRes.reason))
            if (assessRes.status !== 'fulfilled') setAssessLoading(false)
            setSampleLoading(false)
        })
        return () => controller.abort()
    }, [retry, framework, targetLevel])

    const summary = assessment?.summary || null
    const assessments = assessment?.assessments || []
    const gaps = assessment?.gaps || []
    const nonCompliant = assessments.filter((a) => a.status === 'NON_COMPLIANT')
    const partial = assessments.filter((a) => a.status === 'PARTIAL')
    const notAssessed = assessments.filter((a) => a.status === 'NOT_ASSESSED')
    const compliant = assessments.filter((a) => a.status === 'COMPLIANT')

    const sampleControls = sample?.controls || []
    const sampleFindings = sample?.findings || []
    const counts = sample?.counts || {}
    const sampleEmpty = !sampleLoading && !sampleError && sample && sampleControls.length === 0
    const assessEmpty = !assessLoading && !assessError && assessment && (summary?.applicableControls ?? 0) === 0

    const controlColumns = [
        { title: '控制项编号', dataIndex: 'controlId', key: 'controlId', width: 150 },
        { title: '框架', dataIndex: 'frameworkLabel', key: 'frameworkLabel', width: 110 },
        { title: '标题', dataIndex: 'title', key: 'title', width: 200 },
        { title: '分类', dataIndex: 'category', key: 'category', width: 130 },
        { title: '适用等级', dataIndex: 'minLevel', key: 'minLevel', width: 90, render: (v) => (v === 0 ? '通用' : `LEVEL_${v}+`) },
        { title: '缺口严重度', dataIndex: 'severity', key: 'severity', width: 110, render: severityTag },
        { title: '映射 kind', dataIndex: 'mapsTo', key: 'mapsTo', render: (v) => (v && v.length ? v.map((k) => <Tag key={k}>{k}</Tag>) : <Text type="secondary">—</Text>) },
    ]

    const findingColumns = [
        { title: '证据编号', dataIndex: 'evidenceId', key: 'evidenceId', width: 110 },
        { title: '来源仓', dataIndex: 'sourceRepo', key: 'sourceRepo', width: 180 },
        { title: 'kind', dataIndex: 'kind', key: 'kind', width: 200 },
        { title: '严重度', dataIndex: 'severity', key: 'severity', width: 90, render: severityTag },
        { title: '结果', dataIndex: 'passed', key: 'passed', width: 80, render: (v) => (v ? <Tag color="green">通过</Tag> : <Tag color="red">失败</Tag>) },
        { title: '观察值', dataIndex: 'observedValue', key: 'observedValue' },
        { title: '对象', dataIndex: 'resourceId', key: 'resourceId', width: 140, render: (v) => v || <Text type="secondary">—</Text> },
    ]

    const assessmentColumns = [
        { title: '控制项', dataIndex: 'controlId', key: 'controlId', width: 150 },
        { title: '标题', dataIndex: 'title', key: 'title', width: 190 },
        { title: '分类', dataIndex: 'category', key: 'category', width: 120 },
        { title: '状态', dataIndex: 'status', key: 'status', width: 110, render: statusTag },
        { title: '严重度', dataIndex: 'severity', key: 'severity', width: 90, render: severityTag },
        { title: '通过/失败', key: 'counts', width: 100, render: (_, r) => `${r.passedCount} / ${r.failedCount}` },
        {
            title: '证据引用（sourceRepo:evidenceId）', key: 'evidenceRefs',
            render: (_, r) => (r.evidenceRefs && r.evidenceRefs.length
                ? <Space size={[4, 4]} wrap>{r.evidenceRefs.map((ref) => <Tag key={ref}>{ref}</Tag>)}</Space>
                : <Text type="secondary">—（无匹配证据 ⇒ 未评估）</Text>),
        },
    ]

    const gapColumns = [
        { title: '控制项', dataIndex: 'controlId', key: 'controlId', width: 150 },
        { title: '标题', dataIndex: 'title', key: 'title', width: 180 },
        { title: '状态', dataIndex: 'status', key: 'status', width: 110, render: statusTag },
        { title: '严重度', dataIndex: 'severity', key: 'severity', width: 90, render: severityTag },
        { title: '缺口说明', dataIndex: 'gap', key: 'gap' },
        {
            title: '整改建议', dataIndex: 'recommendation', key: 'recommendation',
            render: (v) => v || <Text type="secondary">—</Text>,
        },
    ]

    return (
        <Space direction="vertical" size="large" style={{ width: '100%' }}>
            <Card>
                <Space direction="vertical" size={4} style={{ width: '100%' }}>
                    <Typography.Title level={3} style={{ margin: 0 }}>合规治理工作台</Typography.Title>
                    <Paragraph type="secondary" style={{ margin: 0 }}>
                        等保 2.0 / ISO 27001 控制项库 → 按等级过滤 → 跨仓 finding 证据映射 → 四态评估（合规 / 部分合规 / 不合规 / 未评估）→ 差距分析 → 报告。
                        <b> 未提供证据 ⇒ NOT_ASSESSED，绝不默认合规</b>；passRate 分母只算已评估项。
                    </Paragraph>
                </Space>
            </Card>

            <Card
                title={<Space size={8}><AuditOutlined style={{ color: BRAND }} />评估条件与总览</Space>}
                extra={<Button icon={<ReloadOutlined />} onClick={() => setRetry((v) => v + 1)} loading={sampleLoading || assessLoading}>刷新</Button>}
            >
                <Space wrap style={{ marginBottom: 16 }}>
                    <Space>
                        <Text strong>框架</Text>
                        <Select value={framework} style={{ width: 230 }} options={FRAMEWORK_OPTIONS}
                                onChange={(v) => setFramework(v)} />
                    </Space>
                    <Space>
                        <Text strong>目标等级</Text>
                        <Select value={framework === 'ISO_27001' ? 0 : targetLevel} style={{ width: 210 }}
                                disabled={framework === 'ISO_27001'}
                                options={framework === 'ISO_27001' ? [{ value: 0, label: '不区分等级' }] : LEVEL_OPTIONS}
                                onChange={(v) => setTargetLevel(v)} />
                    </Space>
                    <Button type="primary" style={{ background: BRAND }} loading={assessLoading}
                            onClick={() => runAssess(framework, targetLevel)}>重新评估</Button>
                </Space>

                {assessError && (
                    <Alert type="error" showIcon message="评估加载失败" description={assessError}
                           action={<Button size="small" onClick={() => runAssess(framework, targetLevel)}>重试</Button>} />
                )}
                {assessLoading && !assessment && <Skeleton active paragraph={{ rows: 4 }} />}
                {assessEmpty && <Empty description="当前条件下没有适用控制项" />}
                {!assessLoading && !assessError && assessment && !assessEmpty && (
                    <Row gutter={[16, 16]}>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="适用控制项" value={summary?.applicableControls ?? 0}
                                       prefix={<AuditOutlined />} />
                        </Col>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="合规 COMPLIANT" value={summary?.compliant ?? 0}
                                       valueStyle={{ color: '#3f8600' }} prefix={<CheckCircleOutlined />} />
                        </Col>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="部分合规 PARTIAL" value={summary?.partial ?? 0}
                                       valueStyle={{ color: '#d46b08' }} prefix={<WarningOutlined />} />
                        </Col>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="不合规 NON_COMPLIANT" value={summary?.nonCompliant ?? 0}
                                       valueStyle={{ color: '#cf1322' }} prefix={<CloseCircleOutlined />} />
                        </Col>
                        <Col xs={12} md={8} lg={4}>
                            <Statistic title="未评估（不进分母）" value={summary?.notAssessed ?? 0}
                                       valueStyle={{ color: '#8c8c8c' }} prefix={<ExclamationCircleOutlined />} />
                        </Col>
                        <Col xs={24} md={24} lg={8}>
                            <Statistic title="通过率 passRate（已评估口径）"
                                       value={summary ? (summary.passRate * 100).toFixed(2) : '0.00'} suffix="%"
                                       prefix={<SafetyCertificateOutlined />} valueStyle={{ color: BRAND }} />
                            {summary && (
                                <div style={{ fontSize: 12, color: '#64748b' }}>
                                    分母 {summary.assessed} = 合规 {summary.compliant} + 部分 {summary.partial} + 不合规 {summary.nonCompliant}；未评估 {summary.notAssessed} 单列
                                </div>
                            )}
                        </Col>
                    </Row>
                )}
            </Card>

            <Card title={<Space size={8}><CloseCircleOutlined style={{ color: '#cf1322' }} />一、不合规（NON_COMPLIANT）</Space>}
                  extra={<Tag color="red">{nonCompliant.length} 项</Tag>}>
                {nonCompliant.length === 0
                    ? <Empty description="无不合规项" />
                    : <Table size="small" rowKey="controlId" columns={assessmentColumns} dataSource={nonCompliant} pagination={false} scroll={{ x: 1000 }} />}
            </Card>

            <Card title={<Space size={8}><WarningOutlined style={{ color: '#d46b08' }} />二、部分合规（PARTIAL：通过 + 失败并存）</Space>}
                  extra={<Tag color="gold">{partial.length} 项</Tag>}>
                {partial.length === 0
                    ? <Empty description="无部分合规项" />
                    : <Table size="small" rowKey="controlId" columns={assessmentColumns} dataSource={partial} pagination={false} scroll={{ x: 1000 }} />}
            </Card>

            <Card title={<Space size={8}><ExclamationCircleOutlined style={{ color: '#8c8c8c' }} />三、未评估（NOT_ASSESSED：未提供证据，不当通过）</Space>}
                  extra={<Tag>{notAssessed.length} 项</Tag>}>
                <Paragraph type="secondary" style={{ marginTop: 0 }}>
                    匹配不到任何 finding 证据的控制项保持未评估：既不算合规、也不算不合规，单列且不计入 passRate 分母。
                </Paragraph>
                {notAssessed.length === 0
                    ? <Empty description="无未评估项" />
                    : <Table size="small" rowKey="controlId" columns={assessmentColumns} dataSource={notAssessed} pagination={false} scroll={{ x: 1000 }} />}
            </Card>

            <Card title={<Space size={8}><FileTextOutlined style={{ color: BRAND }} />四、差距清单与报告</Space>}
                  extra={<Tag color="volcano">缺口 {gaps.length} 项</Tag>}>
                <Collapse
                    items={[
                        {
                            key: 'gaps',
                            label: `差距清单（PARTIAL + NON_COMPLIANT + NOT_ASSESSED）· ${gaps.length} 项`,
                            children: gaps.length === 0
                                ? <Empty description="无缺口" />
                                : <Table size="small" rowKey="controlId" columns={gapColumns} dataSource={gaps} pagination={false} scroll={{ x: 1100 }} />,
                        },
                        {
                            key: 'compliant',
                            label: `合规控制项（COMPLIANT）· ${compliant.length} 项`,
                            children: compliant.length === 0
                                ? <Empty description="无合规项" />
                                : <Table size="small" rowKey="controlId" columns={assessmentColumns} dataSource={compliant} pagination={false} scroll={{ x: 1000 }} />,
                        },
                        {
                            key: 'all',
                            label: `全部适用控制项明细 · ${assessments.length} 项`,
                            children: assessments.length === 0
                                ? <Empty description="暂无评估结果" />
                                : <Table size="small" rowKey="controlId" columns={assessmentColumns} dataSource={assessments} pagination={false} scroll={{ x: 1000 }} />,
                        },
                        {
                            key: 'markdown',
                            label: 'Markdown 报告（缺口分列 + 未评估声明）',
                            children: assessment?.markdown
                                ? <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', margin: 0, fontSize: 12 }}>{assessment.markdown}</pre>
                                : <Empty description="暂无报告" />,
                        },
                    ]}
                />
            </Card>

            <Card title="内置控制项库与跨仓证据样例"
                  extra={<Button size="small" icon={<ReloadOutlined />} loading={sampleLoading} onClick={() => setRetry((v) => v + 1)}>刷新样例</Button>}>
                {sampleError && (
                    <Alert type="error" showIcon message="样例加载失败" description={sampleError}
                           action={<Button size="small" onClick={() => setRetry((v) => v + 1)}>重试</Button>} />
                )}
                {sampleLoading && !sample && <Skeleton active paragraph={{ rows: 5 }} />}
                {sampleEmpty && <Empty description="样例数据为空" />}
                {!sampleLoading && !sampleError && sample && !sampleEmpty && (
                    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                        <Paragraph type="secondary" style={{ margin: 0 }}>
                            控制项库 {counts.controls ?? 0} 项（等保 2.0 {counts.djcpControls ?? 0} 项 / ISO 27001 {counts.isoControls ?? 0} 项）·
                            证据样例 {counts.findings ?? 0} 条 · 来源仓 {counts.sourceRepos ?? 0} 个：
                            {(counts.repos || []).map((r) => <Tag key={r} style={{ marginLeft: 4 }}>{r}</Tag>)}
                        </Paragraph>
                        <Collapse
                            items={[
                                {
                                    key: 'controls',
                                    label: `控制项库（${sampleControls.length} 项，等保 / ISO 两框架）`,
                                    children: sampleControls.length === 0
                                        ? <Empty description="控制项库为空" />
                                        : <Table size="small" rowKey="controlId" columns={controlColumns} dataSource={sampleControls} pagination={{ pageSize: 10, showSizeChanger: true}} scroll={{ x: 1100 }} />,
                                },
                                {
                                    key: 'findings',
                                    label: `跨仓证据样例（${sampleFindings.length} 条，含 sourceRepo + evidenceId 可追溯）`,
                                    children: sampleFindings.length === 0
                                        ? <Empty description="证据样例为空" />
                                        : <Table size="small" rowKey="evidenceId" columns={findingColumns} dataSource={sampleFindings} pagination={{ pageSize: 10, showSizeChanger: true}} scroll={{ x: 1200 }} />,
                                },
                            ]}
                        />
                    </Space>
                )}
            </Card>
        </Space>
    )
}
