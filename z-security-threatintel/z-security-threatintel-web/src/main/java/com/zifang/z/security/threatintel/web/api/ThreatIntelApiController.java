package com.zifang.z.security.threatintel.web.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.threatintel.core.domain.AttackTechnique;
import com.zifang.z.security.threatintel.core.domain.EndpointEvent;
import com.zifang.z.security.threatintel.core.domain.Ioc;
import com.zifang.z.security.threatintel.core.domain.IocMatch;
import com.zifang.z.security.threatintel.core.domain.IocType;
import com.zifang.z.security.threatintel.core.engine.AttackCatalog;
import com.zifang.z.security.threatintel.core.engine.IocImporter;
import com.zifang.z.security.threatintel.core.engine.IocLibrary;
import com.zifang.z.security.threatintel.core.engine.MatchEngine;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 威胁情报管控面 —— 指标库 / 导入校验 / ATT&amp;CK 目录 / 事件比对（全部真实调用 core 引擎）。
 *
 * <p>只读比对，不定性不处置；指标库是 starter 装配的内存实现（重启即空，无持久化）。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/threatintel")
public class ThreatIntelApiController {

    private final IocLibrary library;
    private final IocImporter importer;
    private final MatchEngine matcher;
    private final AttackCatalog catalog;
    private final ObjectMapper mapper = new ObjectMapper();

    public ThreatIntelApiController(IocLibrary library,
                                    IocImporter importer,
                                    MatchEngine matcher,
                                    AttackCatalog catalog) {
        this.library = library;
        this.importer = importer;
        this.matcher = matcher;
        this.catalog = catalog;
    }

    @GetMapping("/health")
    public Map<String, Object> health() {
        return Map.of("status", "UP", "module", "z-security-threatintel");
    }

    /** 指标库全量列表。 */
    @GetMapping("/iocs")
    public Map<String, Object> iocs() {
        List<Ioc> all = library.all();
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("count", all.size());
        root.put("iocs", all.stream().map(this::toIocMap).toList());
        return root;
    }

    /** 导入指标（JSON 数组，逐类型校验；被拒条目带理由，不静默丢弃）。 */
    @PostMapping("/iocs")
    public ResponseEntity<Map<String, Object>> importIocs(@RequestBody(required = false) String body) {
        if (body == null || body.isBlank()) {
            throw new IllegalArgumentException("请求体不能为空：需要指标 JSON 数组");
        }
        JsonNode node;
        try {
            node = mapper.readTree(body);
        } catch (IOException e) {
            throw new IllegalArgumentException("指标 JSON 解析失败: " + e.getMessage());
        }
        if (node == null || !node.isArray()) {
            throw new IllegalArgumentException("指标文件顶层必须是数组");
        }
        IocImporter.ImportResult result = importer.importJson(new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)));
        for (Ioc ioc : result.accepted()) {
            library.add(ioc);
        }
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("acceptedCount", result.accepted().size());
        root.put("rejectedCount", result.rejected().size());
        root.put("accepted", result.accepted().stream().map(this::toIocMap).toList());
        root.put("rejected", result.rejected());
        root.put("librarySize", library.size());
        if (result.accepted().isEmpty()) {
            root.put("error", "没有可导入的有效指标");
            return ResponseEntity.badRequest().body(root);
        }
        return ResponseEntity.ok(root);
    }

    /** ATT&amp;CK 技术目录（内置 12 条）。 */
    @GetMapping("/techniques")
    public Map<String, Object> techniques() {
        List<AttackTechnique> all = catalog.all();
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("count", all.size());
        root.put("techniques", all.stream().map(ThreatIntelApiController::toTechniqueMap).toList());
        return root;
    }

    /** 事件 JSON 数组 → 指标匹配命中（只报事实命中）。 */
    @PostMapping("/match")
    public ResponseEntity<Map<String, Object>> match(@RequestBody(required = false) String body) {
        if (body == null || body.isBlank()) {
            throw new IllegalArgumentException("请求体不能为空：需要事件 JSON 数组");
        }
        JsonNode node;
        try {
            node = mapper.readTree(body);
        } catch (IOException e) {
            throw new IllegalArgumentException("事件 JSON 解析失败: " + e.getMessage());
        }
        if (node == null || !node.isArray()) {
            throw new IllegalArgumentException("事件顶层必须是数组");
        }
        List<EndpointEvent> events = new ArrayList<>();
        int index = 0;
        for (JsonNode item : node) {
            index++;
            if (!item.isObject()) {
                throw new IllegalArgumentException("第 " + index + " 条事件必须是对象");
            }
            events.add(toEvent(item, index));
        }
        List<IocMatch> matches = matcher.match(events);
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("eventCount", events.size());
        root.put("librarySize", library.size());
        root.put("count", matches.size());
        root.put("matches", matches.stream().map(ThreatIntelApiController::toMatchMap).toList());
        return ResponseEntity.ok(root);
    }

    /** 内置示例（指标 + 事件），供管控台一键填入。 */
    @GetMapping("/sample")
    public Map<String, Object> sample() {
        List<Map<String, Object>> iocs = List.of(
                iocSample("ioc-001", "IP", "203.0.113.0/24", "HIGH", 85, List.of("c2", "sample")),
                iocSample("ioc-002", "DOMAIN", "evil.example.com", "HIGH", 90, List.of("c2", "sample")),
                iocSample("ioc-003", "HASH_SHA256",
                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                        "MEDIUM", 70, List.of("malware", "sample")));
        List<Map<String, Object>> events = List.of(
                eventSample("evt-1", "host-01", 1767225600000L, "NETWORK", "connect",
                        "/usr/bin/curl", "203.0.113.7", Map.of("dstPort", "443")),
                eventSample("evt-2", "host-01", 1767225605000L, "NETWORK", "dns",
                        "/usr/bin/curl", "cdn.evil.example.com", Map.of("qtype", "A")),
                eventSample("evt-3", "host-01", 1767225610000L, "PROCESS", "exec",
                        "/bin/sh", "/tmp/benign.sh", Map.of("parentPid", "1")));
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("iocs", iocs);
        root.put("events", events);
        return root;
    }

    private static Map<String, Object> iocSample(String id, String type, String value, String severity,
                                                 int confidence, List<String> tags) {
        Map<String, Object> ioc = new LinkedHashMap<>();
        ioc.put("id", id);
        ioc.put("type", type);
        ioc.put("value", value);
        ioc.put("severity", severity);
        ioc.put("confidence", confidence);
        ioc.put("tags", tags);
        ioc.put("source", "builtin-sample");
        return ioc;
    }

    private static Map<String, Object> eventSample(String eventId, String deviceId, long timestamp, String category,
                                                   String action, String subject, String object, Map<String, String> attributes) {
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("eventId", eventId);
        event.put("deviceId", deviceId);
        event.put("timestamp", timestamp);
        event.put("category", category);
        event.put("action", action);
        event.put("subject", subject);
        event.put("object", object);
        event.put("attributes", attributes);
        return event;
    }

    private EndpointEvent toEvent(JsonNode item, int index) {
        String eventId = requiredText(item, "eventId", index);
        long timestamp = parseTimestamp(item.get("timestamp"), index);
        Map<String, String> attributes = new LinkedHashMap<>();
        JsonNode attr = item.path("attributes");
        if (!attr.isMissingNode() && !attr.isNull()) {
            if (!attr.isObject()) {
                throw new IllegalArgumentException("第 " + index + " 条事件的 attributes 必须是对象");
            }
            Map<String, String> parsed = mapper.convertValue(attr, new com.fasterxml.jackson.core.type.TypeReference<Map<String, String>>() {
            });
            if (parsed != null) {
                attributes.putAll(parsed);
            }
        }
        return new EndpointEvent(
                eventId,
                text(item, "deviceId", "unknown"),
                timestamp,
                text(item, "category", ""),
                text(item, "action", ""),
                text(item, "subject", ""),
                text(item, "object", ""),
                attributes);
    }

    private static long parseTimestamp(JsonNode value, int index) {
        if (value == null || value.isNull()) {
            throw new IllegalArgumentException("第 " + index + " 条事件缺少 timestamp");
        }
        if (value.isNumber()) {
            return value.asLong();
        }
        String raw = value.asText("").trim();
        if (raw.isEmpty()) {
            throw new IllegalArgumentException("第 " + index + " 条事件 timestamp 为空");
        }
        try {
            return Long.parseLong(raw);
        } catch (NumberFormatException ignored) {
            // 非毫秒数 ⇒ 按 ISO-8601 解析
        }
        try {
            return Instant.parse(raw).toEpochMilli();
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("第 " + index + " 条事件 timestamp 非法: " + raw);
        }
    }

    private Map<String, Object> toIocMap(Ioc ioc) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("id", ioc.id());
        item.put("type", ioc.type().name());
        item.put("typeLabel", ioc.type().label());
        item.put("value", ioc.value());
        item.put("severity", ioc.severity().name());
        item.put("confidence", ioc.confidence());
        item.put("firstSeen", ioc.firstSeen().toString());
        item.put("lastSeen", ioc.lastSeen().toString());
        item.put("tags", ioc.tags());
        item.put("source", ioc.source());
        item.put("references", ioc.references());
        return item;
    }

    private static Map<String, Object> toTechniqueMap(AttackTechnique technique) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("id", technique.id());
        item.put("name", technique.name());
        item.put("tactics", technique.tactics());
        item.put("platforms", technique.platforms());
        item.put("dataSources", technique.dataSources());
        item.put("description", technique.description());
        item.put("references", technique.references());
        return item;
    }

    private static Map<String, Object> toMatchMap(IocMatch match) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("iocId", match.iocId());
        item.put("type", match.type().name());
        item.put("iocValue", match.iocValue());
        item.put("matchedValue", match.matchedValue());
        item.put("eventId", match.eventId());
        item.put("confidence", match.confidence());
        item.put("detectedAt", match.detectedAt().toString());
        return item;
    }

    private static String requiredText(JsonNode node, String field, int index) {
        JsonNode value = node.get(field);
        if (value == null || !value.isTextual() || value.asText().isBlank()) {
            throw new IllegalArgumentException("第 " + index + " 条事件缺少字段 " + field);
        }
        return value.asText().trim();
    }

    private static String text(JsonNode node, String field, String fallback) {
        JsonNode value = node.get(field);
        if (value == null || value.isNull()) {
            return fallback;
        }
        String text = value.asText();
        return text == null || text.isBlank() ? fallback : text;
    }
}
