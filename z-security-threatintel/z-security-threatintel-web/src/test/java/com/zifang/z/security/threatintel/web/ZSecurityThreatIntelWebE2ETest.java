package com.zifang.z.security.threatintel.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 威胁情报管控面验收（真起 Spring 上下文，引擎 bean 来自 starter 自动装配）。
 *
 * @author zifang
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ZSecurityThreatIntelWebE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("健康检查：200 + status UP + module")
    void health() throws Exception {
        ResponseEntity<String> response = rest.getForEntity("/api/threatintel/health", String.class);

        assertEquals(200, response.getStatusCode().value());
        JsonNode node = MAPPER.readTree(response.getBody());
        assertEquals("UP", node.get("status").asText());
        assertEquals("z-security-threatintel", node.get("module").asText());
    }

    @Test
    @DisplayName("ATT&CK 技术目录：内置 12 条且含 T1059")
    void techniques() throws Exception {
        ResponseEntity<String> response = rest.getForEntity("/api/threatintel/techniques", String.class);

        assertEquals(200, response.getStatusCode().value());
        JsonNode node = MAPPER.readTree(response.getBody());
        assertEquals(12, node.get("count").asInt());
        boolean hasT1059 = false;
        for (JsonNode technique : node.get("techniques")) {
            if ("T1059".equals(technique.get("id").asText())) {
                hasT1059 = true;
                assertTrue(technique.get("tactics").isArray() && technique.get("tactics").size() > 0);
            }
        }
        assertTrue(hasT1059, "目录应含 T1059");
    }

    @Test
    @DisplayName("导入指标：有效入库 / 坏指标带理由被拒 → 列表可见 → 事件比对命中 CIDR 与子域")
    void importListAndMatch() throws Exception {
        String importBody = MAPPER.writeValueAsString(List.of(
                Map.of("id", "ioc-e2e-ip", "type", "IP", "value", "203.0.113.0/24",
                        "severity", "HIGH", "confidence", 85, "tags", List.of("c2"), "source", "e2e"),
                Map.of("id", "ioc-e2e-domain", "type", "DOMAIN", "value", "evil.example.com",
                        "severity", "HIGH", "confidence", 90, "source", "e2e"),
                Map.of("id", "ioc-e2e-bad", "type", "IP", "value", "999.1.1.1")));
        ResponseEntity<String> imported = post("/api/threatintel/iocs", importBody);
        assertEquals(200, imported.getStatusCode().value(), imported.getBody());
        JsonNode importResult = MAPPER.readTree(imported.getBody());
        assertEquals(2, importResult.get("acceptedCount").asInt());
        assertEquals(1, importResult.get("rejectedCount").asInt());
        assertTrue(importResult.get("rejected").get(0).asText().contains("第 3 条被拒"),
                "被拒条目必须带序号与理由：" + importResult.get("rejected"));

        ResponseEntity<String> list = rest.getForEntity("/api/threatintel/iocs", String.class);
        assertEquals(200, list.getStatusCode().value());
        JsonNode iocs = MAPPER.readTree(list.getBody());
        assertTrue(iocs.get("count").asInt() >= 2);
        boolean hasIp = false;
        for (JsonNode ioc : iocs.get("iocs")) {
            if ("ioc-e2e-ip".equals(ioc.get("id").asText())) {
                hasIp = true;
                assertEquals(85, ioc.get("confidence").asInt());
            }
        }
        assertTrue(hasIp, "刚导入的指标应出现在列表里");

        List<Map<String, Object>> events = List.of(
                Map.of("eventId", "evt-e2e-1", "deviceId", "host-e2e", "timestamp", 1767225600000L,
                        "category", "NETWORK", "action", "connect", "subject", "/usr/bin/curl",
                        "object", "203.0.113.7", "attributes", Map.of("dstPort", "443")),
                Map.of("eventId", "evt-e2e-2", "deviceId", "host-e2e", "timestamp", "2026-01-01T00:00:05Z",
                        "category", "NETWORK", "action", "dns", "subject", "/usr/bin/curl",
                        "object", "cdn.evil.example.com", "attributes", Map.of()),
                Map.of("eventId", "evt-e2e-3", "deviceId", "host-e2e", "timestamp", 1767225610000L,
                        "category", "PROCESS", "action", "exec", "subject", "/bin/sh",
                        "object", "/tmp/benign.sh", "attributes", Map.of()));
        ResponseEntity<String> matched = post("/api/threatintel/match", MAPPER.writeValueAsString(events));
        assertEquals(200, matched.getStatusCode().value(), matched.getBody());
        JsonNode matchResult = MAPPER.readTree(matched.getBody());
        assertEquals(3, matchResult.get("eventCount").asInt());
        assertEquals(2, matchResult.get("count").asInt(), "CIDR 与子域各命中一次：" + matchResult.get("matches"));
        List<String> matchedIds = new java.util.ArrayList<>();
        for (JsonNode match : matchResult.get("matches")) {
            matchedIds.add(match.get("iocId").asText());
            assertFalse(match.get("matchedValue").asText().isBlank());
        }
        assertTrue(matchedIds.contains("ioc-e2e-ip"));
        assertTrue(matchedIds.contains("ioc-e2e-domain"));
    }

    @Test
    @DisplayName("示例数据：返回内置指标与事件样例")
    void sample() throws Exception {
        ResponseEntity<String> response = rest.getForEntity("/api/threatintel/sample", String.class);

        assertEquals(200, response.getStatusCode().value());
        JsonNode node = MAPPER.readTree(response.getBody());
        assertEquals(3, node.get("iocs").size());
        assertEquals(3, node.get("events").size());
    }

    @Test
    @DisplayName("错误路径：非法事件 JSON / 非数组指标 / 全无效指标 → 400 + error 体")
    void badRequests() throws Exception {
        ResponseEntity<String> badJson = post("/api/threatintel/match", "{not-json");
        assertEquals(400, badJson.getStatusCode().value());
        assertTrue(MAPPER.readTree(badJson.getBody()).get("error").asText().contains("JSON"));

        ResponseEntity<String> notArray = post("/api/threatintel/iocs", "{\"id\":\"x\"}");
        assertEquals(400, notArray.getStatusCode().value());
        assertTrue(MAPPER.readTree(notArray.getBody()).get("error").asText().contains("数组"));

        String allBad = MAPPER.writeValueAsString(List.of(Map.of("id", "ioc-bad", "type", "IP", "value", "not-an-ip")));
        ResponseEntity<String> allRejected = post("/api/threatintel/iocs", allBad);
        assertEquals(400, allRejected.getStatusCode().value());
        JsonNode allRejectedNode = MAPPER.readTree(allRejected.getBody());
        assertFalse(allRejectedNode.get("error").asText().isBlank());
        assertTrue(allRejectedNode.get("rejectedCount").asInt() == 1);

        String missingId = MAPPER.writeValueAsString(List.of(Map.of("timestamp", 1767225600000L, "object", "x")));
        ResponseEntity<String> badEvent = post("/api/threatintel/match", missingId);
        assertEquals(400, badEvent.getStatusCode().value());
        assertTrue(MAPPER.readTree(badEvent.getBody()).get("error").asText().contains("eventId"));
    }

    private ResponseEntity<String> post(String path, String body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange(path, HttpMethod.POST, new HttpEntity<>(body, headers), String.class);
    }
}
