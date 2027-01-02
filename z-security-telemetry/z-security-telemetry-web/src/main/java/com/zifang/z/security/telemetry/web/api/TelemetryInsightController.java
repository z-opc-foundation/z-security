package com.zifang.z.security.telemetry.web.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.telemetry.core.domain.EndpointEvent;
import com.zifang.z.security.telemetry.core.domain.EventCategory;
import com.zifang.z.security.telemetry.web.insight.TelemetryInsightService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import com.zifang.util.core.lang.StringUtil;

/**
 * 遥测数据计算端点（z-etl 联动面）。
 *
 * <p>请求体 {@code {"events":[{"category":"PROCESS","source":"process","outcome":"SUCCESS"}]}}
 * （可直接回传 {@code /api/telemetry/collect} 返回的 {@code events} 数组）
 * ⇒ 返回按「事件类别 × 采集源」汇总的事件数与失败数。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/telemetry/insights")
public class TelemetryInsightController {

    private final TelemetryInsightService insightService;
    private final ObjectMapper mapper = new ObjectMapper();

    public TelemetryInsightController(TelemetryInsightService insightService) {
        this.insightService = insightService;
    }

    @PostMapping("/summary")
    public ResponseEntity<Map<String, Object>> summary(@RequestBody(required = false) JsonNode body) {
        if (body == null || !body.isObject()) {
            return badRequest("请求体必须是 JSON 对象，含 events 数组");
        }
        JsonNode eventsNode = body.get("events");
        if (eventsNode == null || !eventsNode.isArray()) {
            return badRequest("events 必须是数组");
        }
        List<EndpointEvent> events = new ArrayList<>();
        int index = 0;
        for (JsonNode item : eventsNode) {
            if (!item.isObject()) {
                return badRequest("events[" + index + "] 必须是对象");
            }
            try {
                events.add(toEvent(item));
            } catch (IllegalArgumentException e) {
                return badRequest("events[" + index + "]：" + e.getMessage());
            }
            index++;
        }
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("ok", true);
        view.putAll(insightService.overview(events));
        return ResponseEntity.ok(view);
    }

    private static EndpointEvent toEvent(JsonNode item) {
        String categoryText = text(item, "category");
        if (categoryText == null || categoryText.isBlank()) {
            throw new IllegalArgumentException("category 不能为空");
        }
        EventCategory category;
        try {
            category = EventCategory.valueOf(categoryText.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("category 不认识：" + categoryText);
        }
        String timestampText = text(item, "timestamp");
        Instant timestamp;
        if (timestampText == null || timestampText.isBlank()) {
            timestamp = Instant.now();
        } else {
            try {
                timestamp = Instant.parse(timestampText.trim());
            } catch (RuntimeException e) {
                throw new IllegalArgumentException("timestamp 不是 ISO-8601：" + timestampText);
            }
        }
        String action = text(item, "action");
        String deviceId = text(item, "deviceId");
        String outcome = text(item, "outcome");
        return EndpointEvent.of(text(item, "eventId") == null ? "" : text(item, "eventId"),
                deviceId == null || deviceId.isBlank() ? "insight" : deviceId,
                timestamp,
                category,
                action == null || action.isBlank() ? "UNKNOWN" : action,
                nullToEmpty(text(item, "subject")),
                nullToEmpty(text(item, "object")),
                outcome == null || outcome.isBlank() ? "UNKNOWN" : outcome,
                Map.of(),
                text(item, "source"));
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() ? null : value.asText();
    }

    private static String nullToEmpty(String value) {
        return StringUtil.nullToEmpty(value);
    }

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", false);
        body.put("error", message);
        return ResponseEntity.badRequest().body(body);
    }
}
