package com.zifang.z.security.telemetry.web.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.telemetry.core.domain.DeviceContext;
import com.zifang.z.security.telemetry.core.domain.EndpointEvent;
import com.zifang.z.security.telemetry.core.domain.TelemetryBatch;
import com.zifang.z.security.telemetry.core.engine.EventDeduplicator;
import com.zifang.z.security.telemetry.core.engine.TelemetryCollector;
import com.zifang.z.security.telemetry.core.spi.TelemetrySource;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 遥测管控面端点（前缀 {@code /api/telemetry}）。
 *
 * <p>只读采集：{@code /sources} 列出自动装配的探测源；{@code /collect} 用
 * {@link TelemetryCollector} 真实采集一回合（本机只读命令 / 只读文件），返回批次事件。
 * 错误输入一律 400 + 错误体，不抛 500 堆栈。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/telemetry")
public class TelemetryApiController {

    private final TelemetryCollector collector;
    private final EventDeduplicator deduplicator;
    private final ObjectMapper mapper = new ObjectMapper();

    public TelemetryApiController(TelemetryCollector collector, EventDeduplicator deduplicator) {
        this.collector = collector;
        this.deduplicator = deduplicator;
    }

    /** 健康检查。 */
    @GetMapping("/health")
    public Map<String, Object> health() {
        return Map.of("status", "UP", "module", "z-security-telemetry");
    }

    /** 已装配的遥测源列表。 */
    @GetMapping("/sources")
    public Map<String, Object> sources() {
        List<Map<String, Object>> items = new ArrayList<>();
        for (TelemetrySource source : collector.sources()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("name", source.name());
            item.put("type", source.getClass().getSimpleName());
            items.add(item);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", true);
        body.put("count", items.size());
        body.put("items", items);
        return body;
    }

    /**
     * 采集一回合。
     *
     * <p>请求体可省略（空体 ⇒ 以本机主机名构造设备上下文）；也可传
     * {@code {"deviceId":"web-01","hostname":"web-01","os":"linux","reset":false}}：
     * <ul>
     *   <li>{@code deviceId} 给了空串 ⇒ 400（设备 id 不能为空）；</li>
     *   <li>{@code reset=true} ⇒ 采集前清空去重器已见事实表（跨轮去重状态，便于重新观察全量快照）。</li>
     * </ul>
     */
    @PostMapping("/collect")
    public ResponseEntity<Map<String, Object>> collect(@RequestBody(required = false) String rawBody) {
        String deviceId = null;
        String hostname = null;
        String os = null;
        boolean reset = false;
        boolean deviceIdProvided = false;
        if (rawBody != null && !rawBody.isBlank()) {
            try {
                JsonNode node = mapper.readTree(rawBody);
                if (node == null || !node.isObject()) {
                    return badRequest("请求体必须是 JSON 对象，如 {\"deviceId\":\"web-01\"}");
                }
                if (node.has("deviceId")) {
                    JsonNode idNode = node.get("deviceId");
                    if (!idNode.isTextual()) {
                        return badRequest("字段 deviceId 必须是字符串");
                    }
                    deviceIdProvided = true;
                    deviceId = idNode.asText();
                }
                hostname = textField(node, "hostname");
                os = textField(node, "os");
                JsonNode resetNode = node.get("reset");
                if (resetNode != null && !resetNode.isNull()) {
                    if (!resetNode.isBoolean()) {
                        return badRequest("字段 reset 必须是布尔值");
                    }
                    reset = resetNode.asBoolean();
                }
            } catch (JsonProcessingException e) {
                return badRequest("请求体不是合法 JSON: " + e.getOriginalMessage());
            }
        }

        DeviceContext device;
        try {
            if (deviceIdProvided) {
                device = new DeviceContext(deviceId, hostname, os);
            } else if (hostname != null && !hostname.isBlank()) {
                device = new DeviceContext(hostname.trim(), hostname.trim(), os);
            } else {
                device = DeviceContext.ofHostname(defaultHostname());
            }
        } catch (IllegalArgumentException e) {
            return badRequest(e.getMessage());
        }

        if (reset) {
            deduplicator.reset();
        }
        TelemetryBatch batch = collector.collect(device);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", true);
        body.put("deviceId", batch.deviceId());
        body.put("collectedAt", batch.collectedAt().toString());
        body.put("count", batch.size());
        body.put("events", batch.events().stream().map(this::eventToMap).toList());
        return ResponseEntity.ok(body);
    }

    private static String textField(JsonNode node, String field) {
        JsonNode value = node.get(field);
        if (value == null || value.isNull()) {
            return null;
        }
        return value.asText();
    }

    private Map<String, Object> eventToMap(EndpointEvent event) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("eventId", event.eventId());
        item.put("deviceId", event.deviceId());
        item.put("timestamp", event.timestamp().toString());
        item.put("category", event.category().name());
        item.put("categoryLabel", event.category().label());
        item.put("action", event.action());
        item.put("subject", event.subject());
        item.put("object", event.object());
        item.put("outcome", event.outcome());
        item.put("source", event.source());
        item.put("attributes", event.attributes());
        return item;
    }

    private static String defaultHostname() {
        String env = System.getenv("HOSTNAME");
        if (env != null && !env.isBlank()) {
            return env.trim();
        }
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            return "localhost";
        }
    }

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", false);
        body.put("error", message);
        return ResponseEntity.badRequest().body(body);
    }
}
