package com.zifang.z.security.detect.web.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.detect.core.domain.Condition;
import com.zifang.z.security.detect.core.domain.Detection;
import com.zifang.z.security.detect.core.domain.DetectionRule;
import com.zifang.z.security.detect.core.domain.EndpointEvent;
import com.zifang.z.security.detect.core.domain.EventCategory;
import com.zifang.z.security.detect.core.engine.AlertSuppressor;
import com.zifang.z.security.detect.core.engine.DetectionEngine;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 端点检测管控面端点。
 *
 * <p><b>路由前缀</b>：{@code /api/detect/**}。
 *
 * <p>只读调用引擎：规则列表来自已装配的 {@link DetectionEngine}，评估端点把事件 JSON 数组
 * 交给 {@link DetectionEngine#detect(List)} 得到原始告警，再交给 {@link AlertSuppressor}
 * 得到「抑制窗口内放行」的告警；本控制器不写任何存储、不做任何本机操作。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/detect")
public class DetectApiController {

    private final DetectionEngine engine;
    private final AlertSuppressor suppressor;
    private final ObjectMapper objectMapper;

    public DetectApiController(DetectionEngine engine, AlertSuppressor suppressor, ObjectMapper objectMapper) {
        this.engine = engine;
        this.suppressor = suppressor;
        this.objectMapper = objectMapper;
    }

    /** 健康检查。 */
    @GetMapping("/health")
    public Map<String, Object> health() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "UP");
        body.put("module", "z-security-detect");
        return body;
    }

    /** 已装载的检测规则列表。 */
    @GetMapping("/rules")
    public Map<String, Object> rules() {
        List<Map<String, Object>> views = new ArrayList<>();
        for (DetectionRule rule : engine.rules()) {
            views.add(toRuleView(rule));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", true);
        body.put("module", "z-security-detect");
        body.put("count", views.size());
        body.put("rules", views);
        return body;
    }

    /**
     * 对一批事件做检测。
     *
     * <p>请求体为事件 JSON 数组；每条事件必须是对象，至少带 eventId / deviceId / timestamp / category。
     *
     * @param body 事件 JSON 数组原文
     * @return 原始告警（detections）与经抑制后的放行告警（alerts）
     */
    @PostMapping("/evaluate")
    public ResponseEntity<Map<String, Object>> evaluate(@RequestBody(required = false) String body) {
        if (body == null || body.isBlank()) {
            return badRequest("请求体不能为空，需为事件 JSON 数组");
        }
        JsonNode root;
        try {
            root = objectMapper.readTree(body);
        } catch (JsonProcessingException e) {
            return badRequest("事件 JSON 解析失败: " + e.getOriginalMessage());
        }
        if (root == null || !root.isArray()) {
            return badRequest("请求体必须是事件 JSON 数组");
        }
        List<EndpointEvent> events = new ArrayList<>();
        for (int i = 0; i < root.size(); i++) {
            try {
                events.add(parseEvent(root.get(i)));
            } catch (IllegalArgumentException e) {
                return badRequest("第 " + i + " 条事件非法: " + e.getMessage());
            }
        }
        List<Detection> detections = engine.detect(events);
        List<Detection> alerts = suppressor.suppress(detections);

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("module", "z-security-detect");
        result.put("evaluatedEvents", events.size());
        result.put("detectionCount", detections.size());
        result.put("alertCount", alerts.size());
        result.put("suppressedCount", detections.size() - alerts.size());
        result.put("detections", detections);
        result.put("alerts", alerts);
        return ResponseEntity.ok(result);
    }

    private static Map<String, Object> toRuleView(DetectionRule rule) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("id", rule.id());
        view.put("title", rule.title());
        view.put("severity", rule.severity().name());
        view.put("technique", rule.technique());
        view.put("tactics", rule.tactics());
        view.put("dataSource", rule.dataSource().name());
        List<Map<String, Object>> conditions = new ArrayList<>();
        for (Condition condition : rule.conditions()) {
            Map<String, Object> c = new LinkedHashMap<>();
            c.put("field", condition.field());
            c.put("operator", condition.operator().name());
            c.put("value", condition.value());
            conditions.add(c);
        }
        view.put("conditions", conditions);
        view.put("windowSeconds", rule.windowSeconds());
        view.put("threshold", rule.threshold());
        view.put("recommendation", rule.recommendation());
        view.put("references", rule.references());
        return view;
    }

    private static EndpointEvent parseEvent(JsonNode node) {
        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException("事件必须是 JSON 对象");
        }
        String eventId = requiredText(node, "eventId");
        String deviceId = requiredText(node, "deviceId");
        JsonNode timestampNode = node.get("timestamp");
        if (timestampNode == null || !timestampNode.isNumber()) {
            throw new IllegalArgumentException("timestamp 必须为数字（epoch millis）");
        }
        long timestamp = timestampNode.asLong();
        if (timestamp <= 0) {
            throw new IllegalArgumentException("timestamp 必须大于 0");
        }
        String rawCategory = requiredText(node, "category").toUpperCase(Locale.ROOT);
        EventCategory category;
        try {
            category = EventCategory.valueOf(rawCategory);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("category 非法: " + rawCategory);
        }
        Map<String, String> attributes = new LinkedHashMap<>();
        JsonNode attrs = node.get("attributes");
        if (attrs != null && !attrs.isNull()) {
            if (!attrs.isObject()) {
                throw new IllegalArgumentException("attributes 必须是 JSON 对象");
            }
            Iterator<Map.Entry<String, JsonNode>> fields = attrs.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> entry = fields.next();
                JsonNode value = entry.getValue();
                attributes.put(entry.getKey(), value == null || value.isNull() ? "" : value.asText());
            }
        }
        return new EndpointEvent(
                eventId,
                deviceId,
                timestamp,
                category,
                optionalText(node, "action"),
                optionalText(node, "subject"),
                optionalText(node, "object"),
                optionalText(node, "outcome"),
                attributes);
    }

    private static String requiredText(JsonNode node, String field) {
        String value = optionalText(node, field);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("缺少必填字段: " + field);
        }
        return value.trim();
    }

    private static String optionalText(JsonNode node, String field) {
        JsonNode value = node.get(field);
        // 缺失字段归一为 ""（不传 null）：核心 Detection 的证据摘要有 Map.copyOf，null 值会触发 NPE
        if (value == null || value.isNull() || value.isContainerNode()) {
            return "";
        }
        return value.asText();
    }

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> error = new LinkedHashMap<>();
        error.put("ok", false);
        error.put("error", message);
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(error);
    }
}
