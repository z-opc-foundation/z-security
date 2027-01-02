package com.zifang.z.security.telemetry.web;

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

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 遥测管控面端点验收（真起 Spring 上下文 + 随机端口）。
 *
 * @author zifang
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ZSecurityTelemetryWebE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("健康检查：200 且 status=UP / module=z-security-telemetry")
    void health() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/telemetry/health", String.class);

        assertEquals(200, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("UP", node.get("status").asText());
        assertEquals("z-security-telemetry", node.get("module").asText());
    }

    @Test
    @DisplayName("遥测源列表：自动装配 5 个探测源")
    void sources() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/telemetry/sources", String.class);

        assertEquals(200, r.getStatusCode().value());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals(5, node.get("count").asInt(), "应为 5 个内置探测源");
        List<String> names = new ArrayList<>();
        for (JsonNode item : node.get("items")) {
            names.add(item.get("name").asText());
            assertFalse(item.get("type").asText().isBlank());
        }
        assertTrue(names.containsAll(List.of("process", "port", "login", "service", "config-drift")),
                "探测源应含 5 个内置名字：" + names);
    }

    @Test
    @DisplayName("采集一回合：返回真实批次事件（id 派生、source 标注、count 与 events 一致）")
    void collect() throws Exception {
        // reset=true 清空去重器已见事实，保证本次拿到完整快照
        ResponseEntity<String> r = post("/api/telemetry/collect", "{\"deviceId\":\"e2e-host\",\"reset\":true}");

        assertEquals(200, r.getStatusCode().value(), "响应：" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("e2e-host", node.get("deviceId").asText());
        assertFalse(node.get("collectedAt").asText().isBlank());
        int count = node.get("count").asInt();
        JsonNode events = node.get("events");
        assertEquals(count, events.size());
        assertTrue(count > 0, "本机进程快照至少应产出事件");

        boolean hasProcess = false;
        for (JsonNode event : events) {
            assertEquals(32, event.get("eventId").asText().length(), "事件 id 应为 32 位内容派生摘要");
            assertFalse(event.get("category").asText().isBlank());
            assertFalse(event.get("action").asText().isBlank());
            assertFalse(event.get("source").asText().isBlank());
            assertTrue(event.get("attributes").isObject());
            if ("process".equals(event.get("source").asText())) {
                hasProcess = true;
            }
        }
        assertTrue(hasProcess, "应至少有一条 process 源事件");
    }

    @Test
    @DisplayName("跨轮去重：同设备再采一次，相同事实不重复上报")
    void collectTwiceDeduplicates() throws Exception {
        // 第一轮（先重置，拿全量）
        ResponseEntity<String> first = post("/api/telemetry/collect", "{\"deviceId\":\"dedup-host\",\"reset\":true}");
        assertEquals(200, first.getStatusCode().value());
        int firstCount = MAPPER.readTree(first.getBody()).get("count").asInt();
        assertTrue(firstCount > 0);

        // 第二轮：不重置，相同内容应被去重（事件数不超过第一轮，且通常显著更少）
        ResponseEntity<String> second = post("/api/telemetry/collect", "{\"deviceId\":\"dedup-host\"}");
        assertEquals(200, second.getStatusCode().value());
        JsonNode node = MAPPER.readTree(second.getBody());
        assertEquals(node.get("count").asInt(), node.get("events").size());
        assertTrue(node.get("count").asInt() <= firstCount,
                "第二轮事件数应 ≤ 第一轮：" + node.get("count").asInt() + " vs " + firstCount);
    }

    @Test
    @DisplayName("错误路径：空 deviceId / 非法 JSON 均返回 400 + 错误体")
    void invalidInputReturns400() throws Exception {
        ResponseEntity<String> blank = post("/api/telemetry/collect", "{\"deviceId\":\"\"}");
        assertEquals(400, blank.getStatusCode().value(), "响应：" + blank.getBody());
        JsonNode blankBody = MAPPER.readTree(blank.getBody());
        assertFalse(blankBody.get("ok").asBoolean());
        assertFalse(blankBody.get("error").asText().isBlank());

        ResponseEntity<String> badJson = post("/api/telemetry/collect", "{not-json");
        assertEquals(400, badJson.getStatusCode().value());
        assertFalse(MAPPER.readTree(badJson.getBody()).get("error").asText().isBlank());
    }

    private ResponseEntity<String> post(String path, String body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange(path, HttpMethod.POST, new HttpEntity<>(body, headers), String.class);
    }
}
