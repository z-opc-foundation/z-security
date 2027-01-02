package com.zifang.z.security.redteam.web;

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
 * 紫队管控面端点验收（真起 Spring 上下文 + 随机端口）。
 *
 * @author zifang
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ZSecurityRedteamWebE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("health：200 且返回模块名")
    void healthEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/redteam/health", String.class);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("UP", node.get("status").asText());
        assertEquals("z-security-redteam", node.get("module").asText());
    }

    @Test
    @DisplayName("profiles：返回内置画像 / 假设 / 技术 / 能力目录")
    void profilesEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/redteam/profiles", String.class);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("profiles").isArray());
        assertTrue(node.get("profiles").size() >= 4, "内置画像应 >= 4");
        assertTrue(node.get("hypotheses").size() >= 4, "内置假设应 >= 4");
        assertTrue(node.get("techniques").size() >= 20, "内置技术应 >= 20");
        assertTrue(node.get("capabilities").size() >= 10, "内置能力应 >= 10");
        assertEquals(node.get("profiles").size(), node.get("summary").get("profiles").asInt());
        assertEquals("PROF-RANSOMWARE", node.get("profiles").get(0).get("id").asText());
        assertFalse(node.get("hypotheses").get(0).get("validationCriteria").isEmpty());
    }

    @Test
    @DisplayName("evaluate：按假设号评估 → 真实覆盖评估 + 缺口 + 待办")
    void evaluateSingleHypothesis() throws Exception {
        ResponseEntity<String> r = postEvaluate("{\"hypothesisId\":\"HYP-RANSOM-001\"}");

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals(1, node.get("count").asInt());
        JsonNode item = node.get("reports").get(0);
        JsonNode report = item.get("report");

        assertEquals("HYP-RANSOM-001", report.get("hypothesis").get("id").asText());
        JsonNode assessments = report.get("assessments");
        assertTrue(assessments.isArray() && assessments.size() > 0);
        JsonNode summary = report.get("summary");
        assertEquals(assessments.size(), summary.get("totalTechniques").asInt());
        assertEquals(summary.get("totalTechniques").asInt(),
                summary.get("covered").asInt() + summary.get("partial").asInt() + summary.get("uncovered").asInt());

        // 内置台账里 T1003 无任何能力 ⇒ 未覆盖；缺口要变成 backlog 待办
        boolean uncoveredT1003 = false;
        for (JsonNode a : assessments) {
            if ("T1003".equals(a.get("technique").asText()) && "UNCOVERED".equals(a.get("status").asText())) {
                uncoveredT1003 = true;
            }
        }
        assertTrue(uncoveredT1003, "T1003 应为 UNCOVERED");
        assertTrue(report.get("backlog").get("items").size() > 0, "存在缺口就应有检测工程待办");
        assertTrue(report.get("attackPath").get("steps").size() > 0);
        assertFalse(report.get("attackPath").get("boundary").asText().isBlank());

        String markdown = item.get("markdown").asText();
        assertTrue(markdown.contains("HYP-RANSOM-001"), "Markdown 报告应带假设号");
        assertTrue(item.get("backlogCsv").asText().contains("BLG-"), "待办 CSV 应带待办号");
    }

    @Test
    @DisplayName("evaluate：空请求体 → 评估全部内置假设")
    void evaluateAllHypotheses() throws Exception {
        ResponseEntity<String> r = postEvaluate("");

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("count").asInt() >= 4, "应评估全部内置假设");
        assertEquals(node.get("count").asInt(), node.get("reports").size());
    }

    @Test
    @DisplayName("错误路径：未知假设号 → 400 + 错误体")
    void unknownHypothesisIsBadRequest() throws Exception {
        ResponseEntity<String> r = postEvaluate("{\"hypothesisId\":\"HYP-NOPE-999\"}");

        assertEquals(400, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("error").asText().contains("假设不存在"), "错误体：" + r.getBody());
    }

    @Test
    @DisplayName("错误路径：非法 JSON → 400 + 错误体")
    void malformedJsonIsBadRequest() throws Exception {
        ResponseEntity<String> r = postEvaluate("{not-json");

        assertEquals(400, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertFalse(node.get("error").asText().isBlank());
    }

    private ResponseEntity<String> postEvaluate(String body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange("/api/redteam/evaluate", HttpMethod.POST,
                new HttpEntity<>(body, headers), String.class);
    }
}
