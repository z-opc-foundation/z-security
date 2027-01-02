package com.zifang.z.security.supplychain.web;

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
 * 供应链准入管控面端点验收（真起 Spring 上下文 + 随机端口）。
 *
 * @author zifang
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ZSecuritySupplychainWebE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("health：200 且返回模块名")
    void healthEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/supplychain/health", String.class);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("UP", node.get("status").asText());
        assertEquals("z-security-supplychain", node.get("module").asText());
    }

    @Test
    @DisplayName("sample：返回内置样例 SBOM + 漏洞库 + 许可证/准入策略")
    void sampleEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/supplychain/sample", String.class);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("CycloneDX", node.get("sbom").get("bomFormat").asText());
        assertEquals(8, node.get("sbom").get("components").size());
        assertTrue(node.get("vulnerabilities").size() >= 6, "内置漏洞库应 >= 6");
        assertTrue(node.get("licensePolicy").get("allowed").size() > 0);
        assertTrue(node.get("licensePolicy").get("denied").toString().contains("GPL-3.0"));
        assertEquals(7.0, node.get("admissionPolicy").get("maxBlockingCvss").asDouble(), 1e-9);
        assertEquals(8, node.get("summary").get("components").asInt());
    }

    @Test
    @DisplayName("evaluate：样例 SBOM → 严格策略拒绝（CVE-2021-44228 / GPL-3.0 / 未签名）")
    void evaluateSampleSbom() throws Exception {
        String sample = rest.getForEntity("/api/supplychain/sample", String.class).getBody();
        String sbomJson = MAPPER.readTree(sample).get("sbom").toString();

        ResponseEntity<String> r = postEvaluate(sbomJson);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + "，body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("REJECT", node.get("decision").asText());
        assertEquals("拒绝", node.get("decisionLabel").asText());
        assertFalse(node.get("admitted").asBoolean());
        String blocking = node.get("blockingReasons").toString();
        assertTrue(blocking.contains("CVE-2021-44228"), "应报 log4j 漏洞：" + blocking);
        assertTrue(blocking.contains("GPL-3.0"), "应报禁用许可证：" + blocking);
        assertTrue(blocking.contains("未签名"), "应报未签名：" + blocking);

        JsonNode vulnerabilities = node.get("vulnerabilities");
        assertTrue(vulnerabilities.isArray() && vulnerabilities.size() > 0);
        boolean log4jFinding = false;
        for (JsonNode v : vulnerabilities) {
            if ("CVE-2021-44228".equals(v.get("vulnerabilityId").asText())) {
                log4jFinding = true;
                assertEquals(10.0, v.get("cvssScore").asDouble(), 1e-9);
                assertEquals("EXACT", v.get("confidence").asText());
            }
        }
        assertTrue(log4jFinding, "应命中 log4j-core CVE-2021-44228");
        assertTrue(node.get("licenseFindings").size() > 0);
        assertEquals("UNSIGNED", node.get("verification").get("signatureStatus").asText());
        assertEquals(8, node.get("sbom").get("components").asInt());
        assertTrue(node.get("markdown").asText().contains("CVE-2021-44228"));
    }

    @Test
    @DisplayName("错误路径：非法 JSON → 400 + 错误体")
    void malformedSbomIsBadRequest() throws Exception {
        ResponseEntity<String> r = postEvaluate("{not-json");

        assertEquals(400, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("error").asText().contains("SBOM JSON 解析失败"), "错误体：" + r.getBody());
    }

    @Test
    @DisplayName("错误路径：顶层不是对象 → 400 + 错误体")
    void nonObjectSbomIsBadRequest() throws Exception {
        ResponseEntity<String> r = postEvaluate("[1,2,3]");

        assertEquals(400, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("error").asText().contains("顶层必须是对象"), "错误体：" + r.getBody());
    }

    private ResponseEntity<String> postEvaluate(String body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange("/api/supplychain/evaluate", HttpMethod.POST,
                new HttpEntity<>(body, headers), String.class);
    }
}
