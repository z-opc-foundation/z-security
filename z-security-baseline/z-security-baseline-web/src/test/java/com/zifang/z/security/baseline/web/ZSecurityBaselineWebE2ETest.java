package com.zifang.z.security.baseline.web;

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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 基线管控面端点验收（真起 Spring 上下文 + 随机端口）。
 *
 * @author zifang
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ZSecurityBaselineWebE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("健康检查：200 且 status=UP / module=z-security-baseline")
    void health() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/baseline/health", String.class);

        assertEquals(200, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("UP", node.get("status").asText());
        assertEquals("z-security-baseline", node.get("module").asText());
    }

    @Test
    @DisplayName("规则列表：返回内置规则（含 id/title/severity/remediation/references）")
    void rules() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/baseline/rules", String.class);

        assertEquals(200, r.getStatusCode().value());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("count").asInt() > 0, "内置规则不应为空");
        JsonNode items = node.get("items");
        assertEquals(node.get("count").asInt(), items.size());
        JsonNode first = items.get(0);
        assertFalse(first.get("id").asText().isBlank());
        assertFalse(first.get("title").asText().isBlank());
        assertFalse(first.get("severity").asText().isBlank());
        assertFalse(first.get("remediation").asText().isBlank());
        assertTrue(first.get("references").isArray());
        // 装载的全部规则应覆盖三个 OS 族
        assertTrue(node.get("count").asInt() >= 30, "三 OS 内置规则应 ≥ 30 条");
    }

    @Test
    @DisplayName("按 OS 过滤规则：os=linux 只返回 linux 规则")
    void rulesFilteredByOs() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/baseline/rules?os=linux", String.class);

        assertEquals(200, r.getStatusCode().value());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("count").asInt() > 0);
        for (JsonNode item : node.get("items")) {
            assertEquals("linux", item.get("os").asText());
        }
    }

    @Test
    @DisplayName("评估本机：返回真实报告（score/grade/findings 均来自引擎）")
    void evaluateCurrentHost() throws Exception {
        ResponseEntity<String> r = post("/api/baseline/evaluate", "");

        assertEquals(200, r.getStatusCode().value(), "响应：" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertFalse(node.get("target").asText().isBlank());
        int score = node.get("score").asInt();
        assertTrue(score >= 0 && score <= 100, "score 应在 0..100：" + score);
        assertFalse(node.get("grade").asText().isBlank());
        int total = node.get("total").asInt();
        JsonNode findings = node.get("findings");
        assertEquals(total, findings.size());
        assertTrue(total > 0, "本机应至少跑出若干检查项");
        JsonNode finding = findings.get(0);
        assertFalse(finding.get("ruleId").asText().isBlank());
        assertFalse(finding.get("status").asText().isBlank());
        // 三项计数之和应等于总数
        JsonNode counts = node.get("statusCounts");
        assertNotNull(counts);
        int sum = counts.get("PASS").asInt() + counts.get("FAIL").asInt()
                + counts.get("UNKNOWN").asInt() + counts.get("NOT_APPLICABLE").asInt();
        assertEquals(total, sum);
    }

    @Test
    @DisplayName("评估指定 OS：os=linux 只跑 linux 规则")
    void evaluateLinux() throws Exception {
        ResponseEntity<String> r = post("/api/baseline/evaluate", "{\"os\":\"linux\"}");

        assertEquals(200, r.getStatusCode().value(), "响应：" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("linux", node.get("target").asText());
        for (JsonNode finding : node.get("findings")) {
            assertEquals("linux", finding.get("os").asText());
        }
    }

    @Test
    @DisplayName("错误路径：未知 OS 族 / 非法 JSON 均返回 400 + 错误体")
    void invalidInputReturns400() throws Exception {
        ResponseEntity<String> badOs = rest.getForEntity("/api/baseline/rules?os=plan9", String.class);
        assertEquals(400, badOs.getStatusCode().value());
        JsonNode badOsBody = MAPPER.readTree(badOs.getBody());
        assertFalse(badOsBody.get("ok").asBoolean());
        assertFalse(badOsBody.get("error").asText().isBlank());

        ResponseEntity<String> badEval = post("/api/baseline/evaluate", "{\"os\":\"solaris\"}");
        assertEquals(400, badEval.getStatusCode().value());
        JsonNode badEvalBody = MAPPER.readTree(badEval.getBody());
        assertFalse(badEvalBody.get("error").asText().isBlank());

        ResponseEntity<String> badJson = post("/api/baseline/evaluate", "{not-json");
        assertEquals(400, badJson.getStatusCode().value());
        assertFalse(MAPPER.readTree(badJson.getBody()).get("error").asText().isBlank());
    }

    private ResponseEntity<String> post(String path, String body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange(path, HttpMethod.POST, new HttpEntity<>(body, headers), String.class);
    }
}
