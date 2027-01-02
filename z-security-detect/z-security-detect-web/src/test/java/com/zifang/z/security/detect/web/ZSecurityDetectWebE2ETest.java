package com.zifang.z.security.detect.web;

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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 端点检测管控面验收（真起 Spring 上下文，走真实 HTTP）。
 *
 * @author zifang
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ZSecurityDetectWebE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("健康检查：/api/detect/health 返回 UP 与模块名")
    void healthEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/detect/health", String.class);

        assertEquals(200, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("UP", node.get("status").asText());
        assertEquals("z-security-detect", node.get("module").asText());
    }

    @Test
    @DisplayName("actuator health 可路由（suit 服务状态页依赖）")
    void actuatorHealth() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/actuator/health", String.class);

        assertEquals(200, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("UP", node.get("status").asText());
    }

    @Test
    @DisplayName("规则列表：返回内置 6 条规则且字段完整")
    void rulesEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/detect/rules", String.class);

        assertEquals(200, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        assertEquals(6, node.get("count").asInt());
        JsonNode rules = node.get("rules");
        assertEquals(6, rules.size());
        boolean foundAuthRule = false;
        for (JsonNode rule : rules) {
            assertFalse(rule.get("id").asText().isBlank(), "规则号不应为空");
            assertFalse(rule.get("title").asText().isBlank(), "规则标题不应为空");
            assertTrue(rule.get("conditions").size() >= 1, "每条规则至少一个条件：" + rule.get("id").asText());
            assertTrue(rule.get("windowSeconds").asInt() > 0);
            assertTrue(rule.get("threshold").asInt() > 0);
            if ("DET-AUTH-001".equals(rule.get("id").asText())) {
                foundAuthRule = true;
                assertEquals("LOGIN", rule.get("dataSource").asText());
                assertEquals("HIGH", rule.get("severity").asText());
                assertEquals(2, rule.get("conditions").size());
            }
        }
        assertTrue(foundAuthRule, "内置规则应含 DET-AUTH-001");
    }

    @Test
    @DisplayName("评估：5 次窗口内失败登录 ⇒ 命中 DET-AUTH-001 并带证据链")
    void evaluateHitsAuthRule() throws Exception {
        long base = 1_735_689_600_000L;
        StringBuilder events = new StringBuilder("[");
        for (int i = 0; i < 5; i++) {
            if (i > 0) {
                events.append(',');
            }
            events.append("{\"eventId\":\"evt-").append(i)
                    .append("\",\"deviceId\":\"dev-auth-e2e\",\"timestamp\":").append(base + i * 10_000L)
                    .append(",\"category\":\"LOGIN\",\"action\":\"LOGIN\",\"subject\":\"alice\",\"object\":\"sshd\"")
                    .append(",\"outcome\":\"FAILURE\",\"attributes\":{\"srcIp\":\"203.0.113.9\"}}");
        }
        events.append(']');

        ResponseEntity<String> r = post("/api/detect/evaluate", events.toString());

        assertEquals(200, r.getStatusCode().value(), "状态码：" + r.getStatusCode() + " body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        assertEquals(5, node.get("evaluatedEvents").asInt());
        assertTrue(node.get("detectionCount").asInt() >= 1);
        assertEquals(node.get("detectionCount").asInt(), node.get("alertCount").asInt(), "首次评估不应被抑制");
        assertEquals(0, node.get("suppressedCount").asInt());

        JsonNode detections = node.get("detections");
        JsonNode auth = null;
        for (JsonNode d : detections) {
            if ("DET-AUTH-001".equals(d.get("ruleId").asText())) {
                auth = d;
                break;
            }
        }
        assertTrue(auth != null, "应命中 DET-AUTH-001");
        assertEquals("dev-auth-e2e", auth.get("deviceId").asText());
        assertEquals("HIGH", auth.get("severity").asText());
        assertEquals("T1110", auth.get("technique").asText());
        assertEquals(5, auth.get("matchedEventIds").size());
        assertEquals("5", auth.get("evidence").get("matchedCount").asText());
        assertTrue(auth.get("recommendation").asText().length() > 0);
    }

    @Test
    @DisplayName("评估：缺省可选字段的事件不报 500（如 NETWORK 事件未带 object）⇒ 正常命中 DET-NET-002")
    void evaluateEventWithoutOptionalFields() throws Exception {
        String events = "[{\"eventId\":\"net-1\",\"deviceId\":\"dev-opt-e2e\",\"timestamp\":1735689600000,"
                + "\"category\":\"NETWORK\",\"action\":\"LISTEN\",\"attributes\":{\"port\":\"445\"}}]";

        ResponseEntity<String> r = post("/api/detect/evaluate", events);

        assertEquals(200, r.getStatusCode().value(), "状态码：" + r.getStatusCode() + " body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        JsonNode net = null;
        for (JsonNode d : node.get("detections")) {
            if ("DET-NET-002".equals(d.get("ruleId").asText())) {
                net = d;
            }
        }
        assertTrue(net != null, "应命中 DET-NET-002");
        assertEquals("dev-opt-e2e", net.get("deviceId").asText());
        assertEquals("", net.get("evidence").get("object").asText());
    }

    @Test
    @DisplayName("评估：良性事件 ⇒ 0 告警（空结果）")
    void evaluateBenignEvents() throws Exception {
        String events = "[{\"eventId\":\"e-1\",\"deviceId\":\"dev-benign-e2e\",\"timestamp\":1735689600000,"
                + "\"category\":\"PROCESS\",\"action\":\"EXEC\",\"object\":\"/usr/bin/ls\",\"outcome\":\"SUCCESS\"}]";

        ResponseEntity<String> r = post("/api/detect/evaluate", events);

        assertEquals(200, r.getStatusCode().value(), "状态码：" + r.getStatusCode() + " body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals(0, node.get("detectionCount").asInt());
        assertEquals(0, node.get("alerts").size());
        assertEquals(0, node.get("detections").size());
    }

    @Test
    @DisplayName("评估错误路径：非法 JSON / 非数组 / 缺字段 / 非法类别 ⇒ 400 + 错误体")
    void evaluateBadInput() throws Exception {
        ResponseEntity<String> badJson = post("/api/detect/evaluate", "[{not-json");
        assertEquals(400, badJson.getStatusCode().value());
        JsonNode err1 = MAPPER.readTree(badJson.getBody());
        assertFalse(err1.get("ok").asBoolean());
        assertTrue(err1.get("error").asText().contains("解析失败"));

        ResponseEntity<String> notArray = post("/api/detect/evaluate", "{\"events\":[]}");
        assertEquals(400, notArray.getStatusCode().value());
        assertTrue(MAPPER.readTree(notArray.getBody()).get("error").asText().contains("数组"));

        ResponseEntity<String> missingField = post("/api/detect/evaluate",
                "[{\"deviceId\":\"d\",\"timestamp\":1735689600000,\"category\":\"PROCESS\"}]");
        assertEquals(400, missingField.getStatusCode().value());
        assertTrue(MAPPER.readTree(missingField.getBody()).get("error").asText().contains("eventId"));

        ResponseEntity<String> badCategory = post("/api/detect/evaluate",
                "[{\"eventId\":\"e\",\"deviceId\":\"d\",\"timestamp\":1735689600000,\"category\":\"NOPE\"}]");
        assertEquals(400, badCategory.getStatusCode().value());
        assertTrue(MAPPER.readTree(badCategory.getBody()).get("error").asText().contains("category"));
    }

    private ResponseEntity<String> post(String path, String body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange(path, HttpMethod.POST, new HttpEntity<>(body, headers), String.class);
    }
}
