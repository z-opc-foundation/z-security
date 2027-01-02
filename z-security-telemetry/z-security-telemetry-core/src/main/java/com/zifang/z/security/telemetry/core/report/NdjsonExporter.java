package com.zifang.z.security.telemetry.core.report;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.telemetry.core.domain.EndpointEvent;
import com.zifang.z.security.telemetry.core.domain.TelemetryBatch;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * NDJSON 导出 —— 一行一条事件。
 *
 * <p>为什么是 NDJSON 而不是一个大 JSON 数组：
 * <ul>
 *   <li>检测引擎可以**流式**消费，不必等整批落地；</li>
 *   <li>中途断了已写的行仍然有效（JSON 数组断了一处整份报废）；</li>
 *   <li>直接落文件即可给 grep/jq/日志采集器用。</li>
 * </ul>
 */
public final class NdjsonExporter {

    private final ObjectMapper mapper = new ObjectMapper();

    /**
     * 导出为 NDJSON 文本。
     *
     * @param batch 采集批次
     * @return NDJSON 文本（每行一条事件）
     */
    public String export(TelemetryBatch batch) {
        StringBuilder out = new StringBuilder();
        for (EndpointEvent event : batch.events()) {
            out.append(writeLine(event)).append('\n');
        }
        return out.toString();
    }

    /**
     * 导出为事件行列表（便于写文件或塞进队列）。
     *
     * @param batch 采集批次
     * @return 逐行文本列表
     */
    public List<String> exportLines(TelemetryBatch batch) {
        List<String> lines = new ArrayList<>();
        for (EndpointEvent event : batch.events()) {
            lines.add(writeLine(event));
        }
        return lines;
    }

    private String writeLine(EndpointEvent event) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("eventId", event.eventId());
        row.put("deviceId", event.deviceId());
        row.put("timestamp", event.timestamp().toString());
        row.put("category", event.category().name());
        row.put("action", event.action());
        row.put("subject", event.subject());
        row.put("object", event.object());
        row.put("outcome", event.outcome());
        row.put("source", event.source());
        row.put("attributes", event.attributes());
        try {
            return mapper.writeValueAsString(row);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("事件序列化失败: " + event.eventId(), e);
        }
    }
}
