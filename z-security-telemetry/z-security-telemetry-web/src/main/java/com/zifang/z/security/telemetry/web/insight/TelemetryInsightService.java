package com.zifang.z.security.telemetry.web.insight;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.etl.core.operator.SinkOperators;
import com.zifang.z.etl.core.pipeline.PipelineParser;
import com.zifang.z.etl.core.runtime.HeapStateBackend;
import com.zifang.z.etl.core.runtime.Operator;
import com.zifang.z.etl.core.runtime.PipelineExecutor;
import com.zifang.z.etl.core.spi.MapDataSourceProvider;
import com.zifang.z.security.telemetry.core.domain.EndpointEvent;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 终端遥测事件的数据计算（数据计算交给 z-etl，本类只做终端口径的输入归一与结果整形）。
 *
 * <p>z-etl 管道：{@code inline.source → aggregate(keyBy=[category, source]) → collect.sink}
 * ⇒ 产出「类别 × 采集源」的事件数与失败数。
 * {@code aggregate} 是键控滚动累计（每条输入发一次）⇒ 同一键取最后一行才是最终值。
 *
 * @author zifang
 */
@Service
public class TelemetryInsightService {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /**
     * 按「事件类别 × 采集源」汇总遥测事件。
     *
     * @param events 事件列表
     * @return 汇总行（category, source, events, failures）
     */
    public List<Map<String, Object>> summarize(List<EndpointEvent> events) {
        List<Map<String, Object>> rows = normalize(events);
        if (rows.isEmpty()) {
            return new ArrayList<>();
        }
        try {
            Map<String, Operator> captured = new LinkedHashMap<>();
            new PipelineExecutor(new MapDataSourceProvider(), new HeapStateBackend())
                    .execute(PipelineParser.parse(buildPipeline(MAPPER.writeValueAsString(rows))), captured);
            SinkOperators.CollectSink sink = (SinkOperators.CollectSink) captured.get("out");
            Map<String, Map<String, Object>> lastByKey = new LinkedHashMap<>();
            for (Map<String, Object> row : sink.rows()) {
                lastByKey.put(row.get("category") + "|" + row.get("source"), row);
            }
            List<Map<String, Object>> summary = new ArrayList<>();
            for (Map<String, Object> row : lastByKey.values()) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("category", String.valueOf(row.get("category")));
                item.put("source", String.valueOf(row.get("source")));
                item.put("events", toLong(row.get("events")));
                item.put("failures", toLong(row.get("failures")));
                summary.add(item);
            }
            summary.sort(Comparator.<Map<String, Object>, String>comparing(m -> String.valueOf(m.get("category")))
                    .thenComparing(m -> String.valueOf(m.get("source"))));
            return summary;
        } catch (Exception e) {
            throw new IllegalStateException("终端遥测数据计算失败：" + e.getMessage(), e);
        }
    }

    /**
     * 汇总视图（总数 / 失败数 / 类别分布 / 来源分布 / 明细行）。
     *
     * @param events 事件列表
     * @return 视图
     */
    public Map<String, Object> overview(List<EndpointEvent> events) {
        List<Map<String, Object>> rows = summarize(events);
        long total = 0;
        long failures = 0;
        Map<String, Long> byCategory = new LinkedHashMap<>();
        Map<String, Long> bySource = new LinkedHashMap<>();
        for (Map<String, Object> row : rows) {
            long count = toLong(row.get("events"));
            total += count;
            failures += toLong(row.get("failures"));
            byCategory.merge(String.valueOf(row.get("category")), count, Long::sum);
            bySource.merge(String.valueOf(row.get("source")), count, Long::sum);
        }
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("events", total);
        view.put("failures", failures);
        view.put("byCategory", byCategory);
        view.put("bySource", bySource);
        view.put("rows", rows);
        return view;
    }

    private static List<Map<String, Object>> normalize(List<EndpointEvent> events) {
        List<Map<String, Object>> rows = new ArrayList<>();
        if (events == null) {
            return rows;
        }
        for (EndpointEvent event : events) {
            if (event == null) {
                continue;
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("category", event.category().name());
            row.put("source", event.source() == null || event.source().isBlank() ? "unknown" : event.source());
            row.put("failed", "FAILURE".equalsIgnoreCase(event.outcome()) ? 1 : 0);
            rows.add(row);
        }
        return rows;
    }

    private static String buildPipeline(String json) {
        return "name: telemetry-event-summary\n"
                + "nodes:\n"
                + "  - id: src\n"
                + "    type: inline.source\n"
                + "    config:\n"
                + "      rows: " + json + "\n"
                + "  - id: agg\n"
                + "    type: aggregate\n"
                + "    config:\n"
                + "      keyBy: [category, source]\n"
                + "      aggregates:\n"
                + "        - {fn: COUNT, column: \"*\", alias: events}\n"
                + "        - {fn: SUM, column: failed, alias: failures}\n"
                + "  - id: out\n"
                + "    type: collect.sink\n"
                + "edges:\n"
                + "  - {from: src, to: agg}\n"
                + "  - {from: agg, to: out}\n";
    }

    private static long toLong(Object value) {
        if (value instanceof Number) {
            return ((Number) value).longValue();
        }
        if (value == null) {
            return 0L;
        }
        try {
            return Long.parseLong(String.valueOf(value).trim());
        } catch (NumberFormatException e) {
            return 0L;
        }
    }
}
