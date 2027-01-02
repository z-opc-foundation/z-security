package com.zifang.z.security.network.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 网络安全策略审计管控面端点验收（真起 Spring 上下文 + 随机端口）。
 *
 * @author zifang
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ZSecurityNetworkWebE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("health：200 且返回模块名")
    void healthEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/network/health", String.class);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("UP", node.get("status").asText());
        assertEquals("z-security-network", node.get("module").asText());
    }

    @Test
    @DisplayName("sample：返回 5 区域 / 12 规则 / UNKNOWN 缺省 / 分段策略")
    void sampleEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/network/sample", String.class);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        assertEquals(5, node.get("zones").size());
        assertEquals(12, node.get("rules").size());
        assertEquals("UNKNOWN", node.get("defaultPolicy").asText());
        assertEquals(3, node.get("segmentation").get("forbidden").size());
        assertEquals(4, node.get("segmentation").get("requiredFlows").size());
        assertEquals("R-01", node.get("rules").get(0).get("ruleId").asText());
    }

    @Test
    @DisplayName("audit（空体）：内置样例 13 条发现（4/4/4/0/1），暴露面 6 条且均为推断")
    void auditSample() throws Exception {
        ResponseEntity<String> r = postJson("/api/network/audit", null);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + "，body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        JsonNode summary = node.get("summary");
        assertEquals(12, summary.get("rules").asInt());
        assertEquals(13, summary.get("totalFindings").asInt());
        assertEquals(4, summary.get("critical").asInt());
        assertEquals(4, summary.get("high").asInt());
        assertEquals(4, summary.get("medium").asInt());
        assertEquals(1, summary.get("info").asInt());
        assertEquals(6, summary.get("exposedServices").asInt());
        assertEquals(1, summary.get("shadowedRules").asInt());
        assertEquals(1, summary.get("redundantRules").asInt());
        assertEquals(2, summary.get("segmentationViolations").asInt());

        assertEquals(13, node.get("findings").size());
        assertEquals(6, node.get("exposure").size());
        for (JsonNode entry : node.get("exposure")) {
            assertTrue(entry.get("inferred").asBoolean(), "暴露面必须标记 inferred=true");
        }
        String markdown = node.get("markdown").asText();
        assertTrue(markdown.contains("R-12"));
        assertTrue(markdown.contains("分段违规"));
    }

    @Test
    @DisplayName("audit（自定义请求体）：声明 default-deny 且无问题规则 ⇒ 0 条发现")
    void auditCustomBody() throws Exception {
        String body = "{\"defaultPolicy\":\"DECLARED_DENY\",\"rules\":["
                + "{\"ruleId\":\"OK-1\",\"fromZone\":\"internet\",\"toZone\":\"dmz\",\"src\":\"any\","
                + "\"dst\":\"10.10.0.0/24\",\"protocol\":\"TCP\",\"ports\":\"443\",\"action\":\"ALLOW\",\"log\":true}]"
                + ",\"segmentation\":{\"forbidden\":[],\"requiredFlows\":[]}}";

        ResponseEntity<String> r = postJson("/api/network/audit", body);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + "，body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals(0, node.get("summary").get("totalFindings").asInt());
        assertEquals(1, node.get("summary").get("exposedServices").asInt());
        assertEquals("INFO", node.get("exposure").get(0).get("sensitivity").asText());
    }

    @Test
    @DisplayName("audit：非法 CIDR / 非法 JSON 返回 400 且带原因")
    void auditRejectsInvalidInput() throws Exception {
        String badCidr = "{\"defaultPolicy\":\"DECLARED_DENY\",\"rules\":["
                + "{\"fromZone\":\"internet\",\"toZone\":\"dmz\",\"src\":\"10.0.0.0/33\",\"action\":\"ALLOW\"}]}";
        ResponseEntity<String> r1 = postJson("/api/network/audit", badCidr);
        assertEquals(400, r1.getStatusCode().value());
        JsonNode n1 = MAPPER.readTree(r1.getBody());
        assertFalse(n1.get("ok").asBoolean());
        assertFalse(n1.get("error").asText().isBlank());

        ResponseEntity<String> r2 = postJson("/api/network/audit", "{not-json");
        assertEquals(400, r2.getStatusCode().value());
        assertTrue(MAPPER.readTree(r2.getBody()).get("error").asText().contains("JSON"));
    }

    @Test
    @DisplayName("match：首条命中 / 被遮蔽规则永不命中 / UNKNOWN 兜底不给动作结论")
    void matchEndpoint() throws Exception {
        ResponseEntity<String> hit = postJson("/api/network/match",
                "{\"src\":\"203.0.113.9\",\"dst\":\"10.10.0.5\",\"protocol\":\"TCP\",\"port\":80}");
        assertTrue(hit.getStatusCode().is2xxSuccessful(), "body=" + hit.getBody());
        JsonNode hitNode = MAPPER.readTree(hit.getBody());
        assertEquals("R-01", hitNode.get("matchedRuleId").asText());
        assertEquals("ALLOW", hitNode.get("action").asText());

        ResponseEntity<String> shadowed = postJson("/api/network/match",
                "{\"src\":\"10.99.0.5\",\"dst\":\"10.10.0.5\",\"protocol\":\"TCP\",\"port\":80}");
        assertEquals("R-01", MAPPER.readTree(shadowed.getBody()).get("matchedRuleId").asText());

        ResponseEntity<String> anyProto = postJson("/api/network/match",
                "{\"src\":\"203.0.113.9\",\"dst\":\"10.20.0.5\",\"protocol\":\"UDP\",\"port\":53}");
        assertTrue(anyProto.getStatusCode().is2xxSuccessful());
        JsonNode anyProtoNode = MAPPER.readTree(anyProto.getBody());
        assertEquals("R-12", anyProtoNode.get("matchedRuleId").asText(), "兜底全放行规则吞掉任意协议流量");
        assertEquals("UNKNOWN", anyProtoNode.get("defaultPolicy").asText());

        ResponseEntity<String> badPort = postJson("/api/network/match",
                "{\"src\":\"203.0.113.9\",\"dst\":\"10.10.0.5\",\"port\":70000}");
        assertEquals(400, badPort.getStatusCode().value());
    }

    private ResponseEntity<String> postJson(String path, String body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<String> entity = new HttpEntity<>(body, headers);
        return rest.postForEntity(path, entity, String.class);
    }
}
