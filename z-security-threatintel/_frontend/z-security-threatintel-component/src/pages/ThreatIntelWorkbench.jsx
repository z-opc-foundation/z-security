import { useEffect, useRef, useState } from 'react'
import {
    Alert, Button, Card, Descriptions, Empty, Input, Skeleton, Space, Table, Tag, Tooltip, Typography,
} from 'antd'
import { CloudUploadOutlined, DatabaseOutlined, GlobalOutlined, ReloadOutlined, SearchOutlined } from '@ant-design/icons'

const { Paragraph, Text } = Typography
const { TextArea } = Input

/** 读 2xx 响应 JSON；非 2xx 抛带 body 的错误（后端统一返回 {error: "..."}）。 */
async function postJson(url, bodyText) {
    const response = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: bodyText,
    })
    let data = null
    try {
        data = await response.json()
    } catch {
        data = null
    }
    if (!response.ok) {
        const error = new Error(data?.error || data?.message || `HTTP ${response.status}`)
        error.payload = data
        throw error
    }
    return data
}

const severityColors = { CRITICAL: 'red', HIGH: 'volcano', MEDIUM: 'gold', LOW: 'blue', INFO: 'default' }

/**
 * 情报工作台 —— 全部数据来自 /api/threatintel/**（IOC 库 / 导入校验 / ATT&CK 目录 / 事件比对）。
 *
 * 四态：loading（Skeleton）/ error（Alert + 重试）/ empty（Empty）/ normal（Table/Descriptions）。
 * 指标库是后端内存实现（重启即空），本页不伪造任何数据。
 */
export default function ThreatIntelWorkbenchPage() {
    const [iocsRetry, setIocsRetry] = useState(0)
    const [iocs, setIocs] = useState({ loading: true, error: null, data: null })
    const [techniquesRetry, setTechniquesRetry] = useState(0)
    const [techniques, setTechniques] = useState({ loading: true, error: null, data: null })

    const [importText, setImportText] = useState('')
    const [importResult, setImportResult] = useState({ loading: false, error: null, data: null })
    const [eventsText, setEventsText] = useState('')
    const [matchResult, setMatchResult] = useState({ loading: false, error: null, data: null })
    const [sampleError, setSampleError] = useState(null)
    const sampleAbort = useRef(null)

    useEffect(() => {
        const controller = new AbortController()
        let active = true
        setIocs((state) => ({ ...state, loading: true, error: null }))
        fetch('/api/threatintel/iocs', { signal: controller.signal })
            .then(async (response) => {
                if (!response.ok) throw new Error((await response.json().catch(() => null))?.error || `HTTP ${response.status}`)
                return response.json()
            })
            .then((data) => {
                if (active) setIocs({ loading: false, error: null, data })
            })
            .catch((error) => {
                if (active && error.name !== 'AbortError') {
                    setIocs({ loading: false, error: error.message || String(error), data: null })
                }
            })
        return () => {
            active = false
            controller.abort()
        }
    }, [iocsRetry])

    useEffect(() => {
        const controller = new AbortController()
        let active = true
        setTechniques((state) => ({ ...state, loading: true, error: null }))
        fetch('/api/threatintel/techniques', { signal: controller.signal })
            .then(async (response) => {
                if (!response.ok) throw new Error((await response.json().catch(() => null))?.error || `HTTP ${response.status}`)
                return response.json()
            })
            .then((data) => {
                if (active) setTechniques({ loading: false, error: null, data })
            })
            .catch((error) => {
                if (active && error.name !== 'AbortError') {
                    setTechniques({ loading: false, error: error.message || String(error), data: null })
                }
            })
        return () => {
            active = false
            controller.abort()
        }
    }, [techniquesRetry])

    const loadSample = async () => {
        sampleAbort.current?.abort()
        const controller = new AbortController()
        sampleAbort.current = controller
        setSampleError(null)
        try {
            const response = await fetch('/api/threatintel/sample', { signal: controller.signal })
            if (!response.ok) throw new Error(`HTTP ${response.status}`)
            const data = await response.json()
            setImportText(JSON.stringify(data.iocs || [], null, 2))
            setEventsText(JSON.stringify(data.events || [], null, 2))
            setImportResult({ loading: false, error: null, data: null })
            setMatchResult({ loading: false, error: null, data: null })
        } catch (error) {
            if (error.name !== 'AbortError') setSampleError(error.message || String(error))
        }
    }

    const handleImport = async () => {
        setImportResult({ loading: true, error: null, data: null })
        try {
            const data = await postJson('/api/threatintel/iocs', importText)
            setImportResult({ loading: false, error: null, data })
            setIocsRetry((value) => value + 1)
        } catch (error) {
            setImportResult({ loading: false, error: error.message || String(error), data: error.payload || null })
        }
    }

    const handleMatch = async () => {
        setMatchResult({ loading: true, error: null, data: null })
        try {
            const data = await postJson('/api/threatintel/match', eventsText)
            setMatchResult({ loading: false, error: null, data })
        } catch (error) {
            setMatchResult({ loading: false, error: error.message || String(error), data: error.payload || null })
        }
    }

    const iocColumns = [
        { title: '指标号', dataIndex: 'id', key: 'id', width: 150, ellipsis: true },
        { title: '类型', dataIndex: 'typeLabel', key: 'typeLabel', width: 130, render: (value) => <Tag>{value}</Tag> },
        {
            title: '值', dataIndex: 'value', key: 'value', ellipsis: true,
            render: (value) => <Text code copyable={{ text: value }}>{value}</Text>,
        },
        {
            title: '严重级别', dataIndex: 'severity', key: 'severity', width: 100,
            render: (value) => <Tag color={severityColors[value] || 'default'}>{value}</Tag>,
        },
        { title: '可信度', dataIndex: 'confidence', key: 'confidence', width: 80 },
        { title: '标签', dataIndex: 'tags', key: 'tags', render: (value) => <Space wrap size={4}>{(value || []).map((tag) => <Tag key={tag}>{tag}</Tag>)}</Space> },
        { title: '来源', dataIndex: 'source', key: 'source', width: 130, ellipsis: true },
    ]

    const techniqueColumns = [
        {
            title: '技术号', dataIndex: 'id', key: 'id', width: 100,
            render: (value) => <Text code copyable={{ text: value }}>{value}</Text>,
        },
        { title: '名称', dataIndex: 'name', key: 'name', width: 260, ellipsis: true },
        {
            title: '战术', dataIndex: 'tactics', key: 'tactics',
            render: (value) => <Space wrap size={4}>{(value || []).map((tag) => <Tag color="purple" key={tag}>{tag}</Tag>)}</Space>,
        },
        {
            title: '取数来源', dataIndex: 'dataSources', key: 'dataSources',
            render: (value) => <Space wrap size={4}>{(value || []).map((tag) => <Tag color="geekblue" key={tag}>{tag}</Tag>)}</Space>,
        },
        {
            title: '说明', dataIndex: 'description', key: 'description', ellipsis: true,
            render: (value) => <Tooltip title={value}><span>{value}</span></Tooltip>,
        },
    ]

    const matchColumns = [
        {
            title: '指标号', dataIndex: 'iocId', key: 'iocId', width: 160, ellipsis: true,
            render: (value) => <Text code>{value}</Text>,
        },
        { title: '类型', dataIndex: 'type', key: 'type', width: 120, render: (value) => <Tag>{value}</Tag> },
        {
            title: '指标值', dataIndex: 'iocValue', key: 'iocValue', ellipsis: true,
            render: (value) => <Text code copyable={{ text: value }}>{value}</Text>,
        },
        { title: '命中值', dataIndex: 'matchedValue', key: 'matchedValue', ellipsis: true },
        { title: '事件号', dataIndex: 'eventId', key: 'eventId', width: 150, ellipsis: true },
        { title: '可信度', dataIndex: 'confidence', key: 'confidence', width: 80 },
    ]

    const importPayload = importResult.data
    const matchPayload = matchResult.data

    return (
        <Space direction="vertical" size="large" style={{ width: '100%' }}>
            <Card
                title={<><DatabaseOutlined /> 指标库（{iocs.data?.count ?? 0} 条）</>}
                extra={<Button size="small" icon={<ReloadOutlined />} loading={iocs.loading}
                               onClick={() => setIocsRetry((value) => value + 1)}>刷新</Button>}
            >
                {iocs.loading && !iocs.data ? (
                    <Skeleton active paragraph={{ rows: 3 }} />
                ) : iocs.error ? (
                    <Alert type="error" showIcon message="指标库获取失败" description={iocs.error}
                           action={<Button size="small" onClick={() => setIocsRetry((value) => value + 1)}>重试</Button>} />
                ) : (iocs.data?.iocs?.length ? (
                    <Table size="small" rowKey="id" columns={iocColumns} dataSource={iocs.data.iocs}
                           scroll={{ x: 'max-content' }} pagination={false} />
                ) : (
                    <Empty description="指标库为空（内存库重启即空）：先在下方导入指标" />
                ))}
            </Card>

            <Card title={<><CloudUploadOutlined /> 导入指标（逐类型校验，坏指标带理由被拒）</>}
                  extra={<Space>
                      <Button size="small" icon={<ReloadOutlined />} onClick={loadSample}>载入示例</Button>
                      <Button size="small" type="primary" icon={<CloudUploadOutlined />} loading={importResult.loading}
                              disabled={!importText.trim()} onClick={handleImport}>导入</Button>
                  </Space>}>
                <Paragraph type="secondary" style={{ marginTop: -4 }}>
                    JSON 数组：id / type（IP、DOMAIN、HASH_SHA256、URL、CVE、EMAIL）/ value，可选 severity、confidence、tags、source。
                </Paragraph>
                {sampleError && <Alert style={{ marginBottom: 12 }} type="error" showIcon message="示例载入失败" description={sampleError} />}
                <TextArea value={importText} onChange={(event) => setImportText(event.target.value)} rows={8}
                          placeholder={'[{"id":"ioc-001","type":"IP","value":"203.0.113.0/24","severity":"HIGH","confidence":85}]'} />
                {importResult.loading && <Skeleton active style={{ marginTop: 12 }} />}
                {importResult.error && (
                    <Alert style={{ marginTop: 12 }} type="error" showIcon message="导入失败" description={importResult.error}
                           action={<Button size="small" onClick={handleImport}>重试</Button>} />
                )}
                {importPayload?.rejected?.length > 0 && (
                    <Alert style={{ marginTop: 12 }} type={importResult.error ? 'warning' : 'info'} showIcon
                           message={`被拒 ${importPayload.rejected.length} 条（不静默丢弃）`}
                           description={<>{importPayload.rejected.map((item) => <div key={item}>{item}</div>)}</>} />
                )}
                {importPayload && !importResult.error && (
                    <Alert style={{ marginTop: 12 }} type="success" showIcon
                           message={`导入完成：新增 ${importPayload.acceptedCount} 条，被拒 ${importPayload.rejectedCount} 条，库内共 ${importPayload.librarySize} 条`} />
                )}
            </Card>

            <Card
                title={<><GlobalOutlined /> ATT&CK 技术目录（{techniques.data?.count ?? 0} 条）</>}
                extra={<Button size="small" icon={<ReloadOutlined />} loading={techniques.loading}
                               onClick={() => setTechniquesRetry((value) => value + 1)}>刷新</Button>}
            >
                {techniques.loading && !techniques.data ? (
                    <Skeleton active paragraph={{ rows: 4 }} />
                ) : techniques.error ? (
                    <Alert type="error" showIcon message="技术目录获取失败" description={techniques.error}
                           action={<Button size="small" onClick={() => setTechniquesRetry((value) => value + 1)}>重试</Button>} />
                ) : (techniques.data?.techniques?.length ? (
                    <Table size="small" rowKey="id" columns={techniqueColumns} dataSource={techniques.data.techniques}
                           scroll={{ x: 'max-content' }} pagination={false} />
                ) : (
                    <Empty description="技术目录为空" />
                ))}
            </Card>

            <Card title={<><SearchOutlined /> 事件比对（只报事实命中）</>}
                  extra={<Space>
                      <Button size="small" icon={<ReloadOutlined />} onClick={loadSample}>载入示例</Button>
                      <Button size="small" type="primary" icon={<SearchOutlined />} loading={matchResult.loading}
                              disabled={!eventsText.trim()} onClick={handleMatch}>比对</Button>
                  </Space>}>
                <Paragraph type="secondary" style={{ marginTop: -4 }}>
                    事件 JSON 数组：eventId / timestamp（epoch millis 或 ISO-8601）/ category / object / subject / attributes；比对 IP（含 CIDR）、域名（含子域）、摘要、URL、CVE、邮箱。
                </Paragraph>
                <TextArea value={eventsText} onChange={(event) => setEventsText(event.target.value)} rows={8}
                          placeholder={'[{"eventId":"evt-1","deviceId":"host-01","timestamp":1767225600000,"category":"NETWORK","action":"connect","object":"203.0.113.7"}]'} />
                {matchResult.loading && <Skeleton active style={{ marginTop: 12 }} />}
                {matchResult.error && (
                    <Alert style={{ marginTop: 12 }} type="error" showIcon message="比对失败" description={matchResult.error}
                           action={<Button size="small" onClick={handleMatch}>重试</Button>} />
                )}
                {matchPayload && (
                    <div style={{ marginTop: 12 }}>
                        <Descriptions column={3} size="small" bordered>
                            <Descriptions.Item label="事件数">{matchPayload.eventCount}</Descriptions.Item>
                            <Descriptions.Item label="库内指标">{matchPayload.librarySize}</Descriptions.Item>
                            <Descriptions.Item label="命中数">{matchPayload.count}</Descriptions.Item>
                        </Descriptions>
                        {(matchPayload.matches || []).length ? (
                            <Table style={{ marginTop: 12 }} size="small"
                                   rowKey={(row) => `${row.eventId}|${row.iocId}|${row.matchedValue}`}
                                   columns={matchColumns} dataSource={matchPayload.matches}
                                   scroll={{ x: 'max-content' }} pagination={false} />
                        ) : (
                            <Empty style={{ marginTop: 12 }} description="本次比对无命中（事实命中才上报；库为空时请先导入指标）" />
                        )}
                    </div>
                )}
            </Card>
        </Space>
    )
}
