import { useEffect, useRef, useState } from 'react'
import {
    Alert, Button, Card, Checkbox, Col, Descriptions, Empty, Input, Row, Skeleton, Space, Table, Tag, Typography,
} from 'antd'
import { ExperimentOutlined, FileSearchOutlined, HistoryOutlined, ReloadOutlined } from '@ant-design/icons'

const { Title, Paragraph, Text } = Typography
const { TextArea } = Input

/** 读响应体里的错误信息（后端统一返回 {error: "..."}）。 */
async function readError(response) {
    try {
        const data = await response.json()
        return data?.error || data?.message || `HTTP ${response.status}`
    } catch {
        return `HTTP ${response.status}`
    }
}

function formatSize(bytes) {
    if (!bytes || bytes <= 0) return '—'
    if (bytes < 1024) return `${bytes} B`
    return `${(bytes / 1024).toFixed(1)} KB`
}

/**
 * 取证工作台 —— 全部数据来自 /api/forensics/**（只读采集 + 取证包自校验 + 时间线）。
 *
 * 四态：loading（Skeleton）/ error（Alert + 重试）/ empty（Empty）/ normal（Table/Descriptions）。
 * 采集路径由后端限制在临时目录内（overview 返回白名单根）；本页不伪造任何数据。
 */
export default function ForensicsWorkbenchPage() {
    const [overviewRetry, setOverviewRetry] = useState(0)
    const [overview, setOverview] = useState({ loading: true, error: null, data: null })

    const [caseId, setCaseId] = useState('case-web')
    const [deviceId, setDeviceId] = useState('localhost')
    const [pathsText, setPathsText] = useState('')
    const [processSnapshot, setProcessSnapshot] = useState(true)
    const [networkSnapshot, setNetworkSnapshot] = useState(false)

    const collectAbort = useRef(null)
    const [collect, setCollect] = useState({ loading: false, error: null, data: null })
    const timelineAbort = useRef(null)
    const [timeline, setTimeline] = useState({ loading: false, error: null, data: null })

    useEffect(() => {
        const controller = new AbortController()
        let active = true
        setOverview((state) => ({ ...state, loading: true, error: null }))
        fetch('/api/forensics/overview', { signal: controller.signal })
            .then(async (response) => {
                if (!response.ok) throw new Error(await readError(response))
                return response.json()
            })
            .then((data) => {
                if (active) setOverview({ loading: false, error: null, data })
            })
            .catch((error) => {
                if (active && error.name !== 'AbortError') {
                    setOverview({ loading: false, error: error.message || String(error), data: null })
                }
            })
        return () => {
            active = false
            controller.abort()
        }
    }, [overviewRetry])

    const handleCollect = async () => {
        collectAbort.current?.abort()
        const controller = new AbortController()
        collectAbort.current = controller
        const paths = pathsText.split(/\r?\n/).map((line) => line.trim()).filter(Boolean)
        setCollect({ loading: true, error: null, data: null })
        setTimeline({ loading: false, error: null, data: null })
        try {
            const response = await fetch('/api/forensics/collect', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                signal: controller.signal,
                body: JSON.stringify({
                    caseId: caseId.trim() || 'case-web',
                    deviceId: deviceId.trim() || 'localhost',
                    paths,
                    processSnapshot,
                    networkSnapshot,
                    writePackage: true,
                }),
            })
            if (!response.ok) throw new Error(await readError(response))
            const data = await response.json()
            setCollect({ loading: false, error: null, data })
        } catch (error) {
            if (error.name !== 'AbortError') {
                setCollect({ loading: false, error: error.message || String(error), data: null })
            }
        }
    }

    const buildTimeline = async (evidences) => {
        timelineAbort.current?.abort()
        const controller = new AbortController()
        timelineAbort.current = controller
        setTimeline({ loading: true, error: null, data: null })
        try {
            const response = await fetch('/api/forensics/timeline', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                signal: controller.signal,
                body: JSON.stringify({ entries: [], evidences }),
            })
            if (!response.ok) throw new Error(await readError(response))
            const data = await response.json()
            setTimeline({ loading: false, error: null, data })
        } catch (error) {
            if (error.name !== 'AbortError') {
                setTimeline({ loading: false, error: error.message || String(error), data: null })
            }
        }
    }

    const evidenceColumns = [
        { title: '证据号', dataIndex: 'evidenceId', key: 'evidenceId', width: 220, ellipsis: true },
        {
            title: '类型', dataIndex: 'typeLabel', key: 'typeLabel', width: 110,
            render: (value) => <Tag color="geekblue">{value}</Tag>,
        },
        { title: '名称', dataIndex: 'name', key: 'name', ellipsis: true },
        {
            title: 'SHA-256', dataIndex: 'sha256', key: 'sha256', width: 190,
            render: (value) => value
                ? <Text code copyable={{ text: value }}>{value.slice(0, 12)}…</Text>
                : <Text type="secondary">无摘要</Text>,
        },
        { title: '大小', dataIndex: 'sizeBytes', key: 'sizeBytes', width: 90, render: (value) => formatSize(value) },
        {
            title: '可核验', dataIndex: 'verifiable', key: 'verifiable', width: 90,
            render: (value) => (value ? <Tag color="green">是</Tag> : <Tag>否</Tag>),
        },
        {
            title: '采集时间', dataIndex: 'collectedAt', key: 'collectedAt', width: 190,
            render: (value) => (value ? new Date(value).toLocaleString() : '—'),
        },
        {
            title: '属性', dataIndex: 'attributes', key: 'attributes', ellipsis: true,
            render: (value) => Object.entries(value || {}).map(([key, item]) => `${key}=${item}`).join(' '),
        },
    ]

    const timelineColumns = [
        {
            title: '时间', dataIndex: 'timestamp', key: 'timestamp', width: 190,
            render: (value) => (value ? new Date(value).toLocaleString() : '—'),
        },
        { title: '类别', dataIndex: 'category', key: 'category', width: 110, render: (value) => <Tag>{value}</Tag> },
        { title: '标题', dataIndex: 'title', key: 'title', ellipsis: true },
        { title: '详情', dataIndex: 'detail', key: 'detail', ellipsis: true },
        {
            title: '来源', dataIndex: 'source', key: 'source', width: 200, ellipsis: true,
            render: (value) => (value ? <Text code>{value}</Text> : '—'),
        },
    ]

    const evidences = collect.data?.evidences || []
    const pkg = collect.data?.package

    return (
        <Space direction="vertical" size="large" style={{ width: '100%' }}>
            <Card
                title={<><FileSearchOutlined /> 能力概览</>}
                extra={<Button size="small" icon={<ReloadOutlined />} loading={overview.loading}
                               onClick={() => setOverviewRetry((value) => value + 1)}>刷新</Button>}
            >
                {overview.loading && !overview.data ? (
                    <Skeleton active paragraph={{ rows: 3 }} />
                ) : overview.error ? (
                    <Alert type="error" showIcon message="概览获取失败" description={overview.error}
                           action={<Button size="small" onClick={() => setOverviewRetry((value) => value + 1)}>重试</Button>} />
                ) : overview.data ? (
                    <Descriptions column={1} size="small" bordered
                                  styles={{ label: { width: 130 }, content: { overflowWrap: 'anywhere' } }}>
                        <Descriptions.Item label="证据类型">
                            <Space wrap>
                                {overview.data.evidenceTypes.map((type) => (
                                    <Tag key={type.name}>{type.label}（{type.name}）</Tag>
                                ))}
                            </Space>
                        </Descriptions.Item>
                        <Descriptions.Item label="命令执行器">
                            <Tag color={overview.data.runner?.available ? 'green' : 'red'}>
                                {overview.data.runner?.type} · {overview.data.runner?.available ? '可用' : '不可用'}
                            </Tag>
                        </Descriptions.Item>
                        <Descriptions.Item label="临时目录根">
                            <Text code copyable>{overview.data.tempRoot}</Text>
                        </Descriptions.Item>
                        <Descriptions.Item label="取证包结构">
                            <Space wrap>{overview.data.packageLayout.map((item) => <Tag key={item}>{item}</Tag>)}</Space>
                        </Descriptions.Item>
                        <Descriptions.Item label="采集范围">
                            <Space wrap>{overview.data.collectScopes.map((item) => <Tag key={item}>{item}</Tag>)}</Space>
                        </Descriptions.Item>
                    </Descriptions>
                ) : (
                    <Empty description="概览为空" />
                )}
            </Card>

            <Card title={<><ExperimentOutlined /> 采集证据（只读）</>}>
                <Paragraph type="secondary" style={{ marginTop: -4 }}>
                    文件 / 目录路径必须位于临时目录内（留空则只做进程快照）；不改动、不删除任何文件。
                </Paragraph>
                <Row gutter={[12, 12]}>
                    <Col xs={24} md={6}>
                        <Input value={caseId} onChange={(event) => setCaseId(event.target.value)}
                               addonBefore="案件号" placeholder="case-web" />
                    </Col>
                    <Col xs={24} md={6}>
                        <Input value={deviceId} onChange={(event) => setDeviceId(event.target.value)}
                               addonBefore="设备号" placeholder="localhost" />
                    </Col>
                    <Col xs={24} md={12}>
                        <Space wrap>
                            <Checkbox checked={processSnapshot} onChange={(event) => setProcessSnapshot(event.target.checked)}>
                                进程快照
                            </Checkbox>
                            <Checkbox checked={networkSnapshot} onChange={(event) => setNetworkSnapshot(event.target.checked)}>
                                网络快照（只读 lsof）
                            </Checkbox>
                        </Space>
                    </Col>
                    <Col xs={24}>
                        <TextArea value={pathsText} onChange={(event) => setPathsText(event.target.value)} rows={3}
                                  placeholder={`每行一个路径，必须位于临时目录内，例如：\n${overview.data?.tempRoot || '/tmp'}/sample.txt`} />
                    </Col>
                    <Col xs={24}>
                        <Button type="primary" icon={<ExperimentOutlined />} loading={collect.loading}
                                onClick={handleCollect}>开始采集</Button>
                    </Col>
                </Row>

                {collect.loading && <Skeleton active style={{ marginTop: 16 }} />}
                {collect.error && (
                    <Alert style={{ marginTop: 16 }} type="error" showIcon message="采集失败" description={collect.error}
                           action={<Button size="small" onClick={handleCollect}>重试</Button>} />
                )}
                {collect.data && (
                    <div style={{ marginTop: 16 }}>
                        <Descriptions column={2} size="small" bordered
                                      styles={{ label: { width: 100 }, content: { overflowWrap: 'anywhere' } }}>
                            <Descriptions.Item label="案件号">{collect.data.caseId}</Descriptions.Item>
                            <Descriptions.Item label="设备号">{collect.data.deviceId}</Descriptions.Item>
                            <Descriptions.Item label="采集时间">
                                {new Date(collect.data.createdAt).toLocaleString()}
                            </Descriptions.Item>
                            <Descriptions.Item label="证据条数">{collect.data.manifestSize}</Descriptions.Item>
                        </Descriptions>
                        <Table style={{ marginTop: 12 }} size="small" rowKey="evidenceId"
                               columns={evidenceColumns} dataSource={evidences}
                               scroll={{ x: 'max-content' }}
                               locale={{ emptyText: <Empty description="本次采集没有证据（检查路径与快照开关）" /> }}
                               pagination={false} />
                        {pkg && (
                            <Card size="small" type="inner" title="取证包（core ForensicsPackageWriter 写出 + verify 自校验）"
                                  style={{ marginTop: 12 }}>
                                <Descriptions column={1} size="small"
                                              styles={{ label: { width: 130 }, content: { overflowWrap: 'anywhere' } }}>
                                    <Descriptions.Item label="目录"><Text code copyable>{pkg.directory}</Text></Descriptions.Item>
                                    <Descriptions.Item label="收录范围">{pkg.scope}</Descriptions.Item>
                                    <Descriptions.Item label="收录证据">
                                        <Space wrap>{pkg.includedEvidenceIds.length
                                            ? pkg.includedEvidenceIds.map((id) => <Tag key={id} color="green">{id}</Tag>)
                                            : <Text type="secondary">无（无可核验文件证据）</Text>}</Space>
                                    </Descriptions.Item>
                                    <Descriptions.Item label="未收录">
                                        <Space wrap>{pkg.excludedEvidenceIds.length
                                            ? pkg.excludedEvidenceIds.map((id) => <Tag key={id}>{id}</Tag>)
                                            : <Text type="secondary">无</Text>}</Space>
                                    </Descriptions.Item>
                                    <Descriptions.Item label="校验结果">
                                        <Alert type={pkg.verification.passed ? 'success' : 'error'} showIcon
                                               message={pkg.verification.passed ? '取证包自校验通过（sha256sum 兼容）' : '取证包自校验失败'}
                                               description={pkg.verification.failures.length
                                                   ? <>{pkg.verification.failures.map((failure) => <div key={failure}>{failure}</div>)}</>
                                                   : null} />
                                    </Descriptions.Item>
                                </Descriptions>
                            </Card>
                        )}
                    </div>
                )}
            </Card>

            <Card title={<><HistoryOutlined /> 时间线</>}
                  extra={<Button size="small" type="primary" ghost loading={timeline.loading}
                                 onClick={() => buildTimeline(evidences)}>用最近一次采集的证据构建</Button>}>
                {!collect.data && (
                    <Paragraph type="secondary" style={{ marginTop: -4 }}>
                        先完成一次采集（或直接构建：空时间线也来自后端真实响应）。
                    </Paragraph>
                )}
                {timeline.loading && <Skeleton active />}
                {timeline.error && (
                    <Alert type="error" showIcon message="时间线构建失败" description={timeline.error}
                           action={<Button size="small" onClick={() => buildTimeline(evidences)}>重试</Button>} />
                )}
                {timeline.data && (
                    <>
                        <Descriptions column={1} size="small">
                            <Descriptions.Item label="条目数">{timeline.data.count}</Descriptions.Item>
                        </Descriptions>
                        <Table size="small" rowKey={(row) => `${row.timestamp}|${row.source}|${row.title}`}
                               columns={timelineColumns} dataSource={timeline.data.timeline || []}
                               scroll={{ x: 'max-content' }} pagination={false}
                               locale={{ emptyText: <Empty description="时间线为空：没有事件条目可并入" /> }} />
                    </>
                )}
                {!timeline.loading && !timeline.error && !timeline.data && (
                    <Empty description="尚未构建时间线" />
                )}
            </Card>
        </Space>
    )
}
