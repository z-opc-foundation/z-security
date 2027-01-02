package com.zifang.z.security.vuln.web;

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
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 脆弱性管理管控面端点验收（真起 Spring 上下文 + 随机端口）。
 *
 * @author zifang
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ZSecurityVulnWebE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("health：200 且返回模块名")
    void healthEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/vuln/health", String.class);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("UP", node.get("status").asText());
        assertEquals("z-security-vuln", node.get("module").asText());
    }

    @Test
    @DisplayName("sample：内置漏洞目录 6 条 + 资产目录 5 台 + SLA 策略 + findings 视图 8 条")
    void sampleEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/vuln/sample", String.class);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals(6, node.get("vulns").size(), "内置漏洞目录应 6 条");
        assertEquals(5, node.get("assets").size(), "内置资产目录应 5 台");
        assertTrue(node.get("slaPolicy").get("days").get("CRITICAL").get("HIGH").asInt() == 7);
        assertTrue(node.get("slaPolicy").get("shortenRule").asText().contains("减半"));
        assertEquals(8, node.get("findings").size(), "内置样例 findings 应 8 条");
        JsonNode f001 = node.get("findings").get(0);
        assertEquals("F-001", f001.get("findingId").asText());
        assertEquals("CRITICAL", f001.get("severity").asText(), "级别只由 CVSS(10.0) 派生");
        assertEquals(18.0, f001.get("riskScore").asDouble(), 1e-9, "10 + KEV 3 + exploit 2 + 暴露 1.5 + HIGH 1.5");
        assertTrue(f001.get("overdue").asBoolean());
    }

    @Test
    @DisplayName("evaluate：空体 ⇒ 用内置样例 findings，overdue>0 且 acceptanceExpired>0")
    void evaluateEmptyBodyUsesSampleFindings() throws Exception {
        ResponseEntity<String> r = postEvaluate(null);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + "，body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        JsonNode summary = node.get("summary");
        assertEquals(8, summary.get("total").asInt());
        assertTrue(summary.get("overdue").asInt() > 0, "应有逾期：" + summary);
        assertTrue(summary.get("acceptanceExpired").asInt() > 0, "应有例外到期：" + summary);
        assertEquals(1, summary.get("pendingVerify").asInt(), "FIXED 待复测应单列 1 条");
        assertEquals(1, summary.get("unrated").asInt(), "未定级应 1 条");
        assertTrue(node.get("overdue").isArray() && node.get("overdue").size() == summary.get("overdue").asInt());
        assertTrue(node.get("highPriority").isArray() && node.get("highPriority").size() > 0);
        assertTrue(node.get("acceptanceExpired").isArray() && node.get("acceptanceExpired").size() > 0);
        assertTrue(node.get("byOwner").isObject() && node.get("byOwner").size() >= 3);
        assertEquals(1, node.get("sla").get("achieved").asInt());
        assertEquals(7, node.get("sla").get("denominator").asInt(), "UNKNOWN 不进分母：分母应为 7");
        assertTrue(node.get("reportMarkdown").asText().contains("逾期"));
        assertTrue(node.get("reportMarkdown").asText().contains("F-004"));
    }

    @Test
    @DisplayName("evaluate：{findings:[...]} 自定义 findings（含合法例外）")
    void evaluateCustomFindings() throws Exception {
        String body = "{\"findings\":[{\"findingId\":\"T-1\",\"vulnId\":\"CVE-2021-44228\",\"assetId\":\"public-web\","
                + "\"status\":\"ACCEPTED_RISK\",\"detectedAt\":\"2026-01-01T00:00:00Z\",\"dueAt\":\"2026-01-08T00:00:00Z\","
                + "\"acceptedUntil\":\"2099-01-01T00:00:00Z\",\"acceptedReason\":\"测试例外\"}]}";
        ResponseEntity<String> r = postEvaluate(body);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + "，body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals(1, node.get("summary").get("total").asInt());
        assertEquals(0, node.get("summary").get("overdue").asInt(), "未到期例外不算逾期");
        assertEquals(0, node.get("summary").get("acceptanceExpired").asInt());
    }

    @Test
    @DisplayName("错误路径：非法 JSON ⇒ 400 + 错误体")
    void malformedJsonIsBadRequest() throws Exception {
        ResponseEntity<String> r = postEvaluate("{not-json");

        assertEquals(400, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("error").asText().contains("JSON 解析失败"), "错误体：" + r.getBody());
        assertEquals("z-security-vuln", node.get("module").asText());
    }

    @Test
    @DisplayName("错误路径：未知资产 id ⇒ 400 + 错误体")
    void unknownAssetIsBadRequest() throws Exception {
        String body = "{\"findings\":[{\"findingId\":\"T-9\",\"vulnId\":\"CVE-2021-44228\",\"assetId\":\"ghost-asset\","
                + "\"status\":\"OPEN\",\"detectedAt\":\"2026-01-01T00:00:00Z\"}]}";
        ResponseEntity<String> r = postEvaluate(body);

        assertEquals(400, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("error").asText().contains("资产不存在"), "错误体：" + r.getBody());
    }

    @Test
    @DisplayName("错误路径：FIXED 直接 → CLOSED ⇒ 400，并带回引擎拒绝原因")
    void illegalTransitionIsBadRequest() throws Exception {
        ResponseEntity<String> r = postTransition("{\"findingId\":\"F-002\",\"to\":\"CLOSED\"}");

        assertEquals(400, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        String error = node.get("error").asText();
        assertTrue(error.contains("非法状态迁移"), "错误体：" + r.getBody());
        assertTrue(error.contains("FIXED"), "应说明 FIXED≠关闭：" + error);
        assertTrue(error.contains("VERIFIED"), "应提示先 VERIFIED：" + error);
    }

    @Test
    @DisplayName("transition：合法迁移 OPEN → TRIAGED 返回 200 + finding 视图")
    void legalTransitionReturnsFinding() throws Exception {
        ResponseEntity<String> r = postTransition("{\"findingId\":\"F-001\",\"to\":\"TRIAGED\",\"note\":\"已分诊\"}");

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + "，body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        assertEquals("TRIAGED", node.get("finding").get("status").asText());
        assertEquals("已分诊", node.get("finding").get("note").asText());
    }

    private ResponseEntity<String> postEvaluate(String body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange("/api/vuln/evaluate", HttpMethod.POST, new HttpEntity<>(body, headers), String.class);
    }

    private ResponseEntity<String> postTransition(String body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange("/api/vuln/transition", HttpMethod.POST, new HttpEntity<>(body, headers), String.class);
    }
}
