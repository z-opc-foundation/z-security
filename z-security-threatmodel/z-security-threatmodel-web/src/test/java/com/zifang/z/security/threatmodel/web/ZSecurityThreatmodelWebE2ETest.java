package com.zifang.z.security.threatmodel.web;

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
 * 威胁建模管控面验收（**真起 Spring 上下文**，随机端口）。
 *
 * @author zifang
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ZSecurityThreatmodelWebE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("健康检查：200 且带 status/module")
    void healthEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/threatmodel/health", String.class);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("UP", node.get("status").asText());
        assertEquals("z-security-threatmodel", node.get("module").asText());
    }

    @Test
    @DisplayName("内置示例 DFD：元素 / 流 / 模板数齐全")
    void sampleEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/threatmodel/sample", String.class);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("订单系统", node.get("name").asText());
        assertEquals(3, node.get("elements").size());
        assertEquals(2, node.get("flows").size());
        assertTrue(node.get("templateCount").asInt() >= 10, "模板条数应不少于 10：" + node.get("templateCount"));
        assertEquals("EXTERNAL_ENTITY", node.get("elements").get(0).get("kind").asText());
    }

    @Test
    @DisplayName("威胁建模：示例 DFD ⇒ 候选威胁 + 覆盖矩阵 + 缺口优先报告")
    void analyzeSample() throws Exception {
        ResponseEntity<String> sampleResp = rest.getForEntity("/api/threatmodel/sample", String.class);
        String sampleJson = sampleResp.getBody();

        ResponseEntity<String> r = post("/api/threatmodel/analyze", sampleJson);
        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + " body=" + r.getBody());

        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("订单系统", node.get("systemName").asText());
        int threatCount = node.get("threatCount").asInt();
        assertTrue(threatCount >= 3, "候选威胁数应不少于 3：" + threatCount);
        assertEquals(threatCount, node.get("threats").size());
        assertTrue(node.get("candidateCount").asInt() >= 1);
        assertFalse(node.get("topLevelLabel").asText().isBlank());
        assertEquals(0, node.get("coverageRatio").asInt());
        assertEquals(threatCount, node.get("uncoveredThreats").size());
        assertEquals(0, node.get("matrix").get("coverageRatio").asInt());

        JsonNode first = node.get("threats").get(0);
        assertTrue(first.get("id").asText().startsWith("TH-"));
        assertFalse(first.get("attackVector").asText().isBlank());
        assertFalse(first.get("description").asText().isBlank());
        assertFalse(first.get("categoryLabel").asText().isBlank());
        assertTrue(first.get("candidate").asBoolean());
        assertTrue(first.get("dread").get("score").asDouble() >= 1.0);
        assertFalse(first.get("dread").get("levelLabel").asText().isBlank());

        assertTrue(node.get("byCategory").size() >= 1);
        assertTrue(node.get("byLevel").size() >= 1);

        String markdown = node.get("markdown").asText();
        assertTrue(markdown.contains("未覆盖的威胁"), "报告必须先讲缺口");
        assertTrue(markdown.contains("候选威胁清单"));
        assertTrue(node.get("matrixCsv").asText().startsWith("威胁号,类别"));
    }

    @Test
    @DisplayName("威胁建模：带已落实措施 ⇒ 覆盖率上升、缺口减少")
    void analyzeWithMitigations() throws Exception {
        String body = "{"
                + "\"name\":\"订单系统\","
                + "\"elements\":["
                + "{\"id\":\"E1\",\"name\":\"用户端\",\"kind\":\"EXTERNAL_ENTITY\",\"trusted\":false,\"owner\":\"外部\"},"
                + "{\"id\":\"P1\",\"name\":\"订单服务\",\"kind\":\"PROCESS\",\"trusted\":true,\"owner\":\"后端组\"}"
                + "],"
                + "\"flows\":[{\"id\":\"F1\",\"from\":\"E1\",\"to\":\"P1\",\"data\":\"下单请求\",\"protocol\":\"HTTPS\",\"crossesBoundary\":true,\"encrypted\":false}],"
                + "\"mitigations\":[{\"id\":\"M1\",\"threatIds\":[\"TH-001\",\"TH-002\"],\"measures\":[\"全链路 TLS + 入口校验\"],\"type\":\"PREVENT\",\"owner\":\"后端组\",\"status\":\"IMPLEMENTED\"}]"
                + "}";

        ResponseEntity<String> r = post("/api/threatmodel/analyze", body);
        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + " body=" + r.getBody());

        JsonNode node = MAPPER.readTree(r.getBody());
        int threatCount = node.get("threatCount").asInt();
        assertTrue(threatCount >= 3);
        assertTrue(node.get("coverageRatio").asInt() > 0, "有措施覆盖时覆盖率应大于 0");
        assertEquals(threatCount - 2, node.get("uncoveredThreats").size());
        assertEquals(1, node.get("matrix").get("mitigations").size());
        JsonNode mitigation = node.get("matrix").get("mitigations").get(0);
        assertEquals("M1", mitigation.get("id").asText());
        assertEquals("IMPLEMENTED", mitigation.get("status").asText());
        assertTrue(mitigation.get("effective").asBoolean());
    }

    @Test
    @DisplayName("错误路径：元素缺名 / 非法 kind / 非法 JSON / 非法 mitigations ⇒ 400 + 错误体")
    void invalidInputsReturn400() throws Exception {
        ResponseEntity<String> missingName = post("/api/threatmodel/analyze",
                "{\"name\":\"坏系统\",\"elements\":[{\"id\":\"E1\",\"name\":\"\",\"kind\":\"PROCESS\"}],\"flows\":[]}");
        assertEquals(400, missingName.getStatusCode().value());
        assertTrue(MAPPER.readTree(missingName.getBody()).get("error").asText().contains("元素名不能为空"),
                "错误体：" + missingName.getBody());

        ResponseEntity<String> badKind = post("/api/threatmodel/analyze",
                "{\"name\":\"坏系统\",\"elements\":[{\"id\":\"E1\",\"name\":\"服务\",\"kind\":\"NOPE\"}],\"flows\":[]}");
        assertEquals(400, badKind.getStatusCode().value());
        assertTrue(MAPPER.readTree(badKind.getBody()).has("error"));

        ResponseEntity<String> malformed = post("/api/threatmodel/analyze", "{not-json");
        assertEquals(400, malformed.getStatusCode().value());
        assertTrue(MAPPER.readTree(malformed.getBody()).has("error"));

        ResponseEntity<String> noElements = post("/api/threatmodel/analyze", "{\"name\":\"空系统\",\"elements\":[],\"flows\":[]}");
        assertEquals(400, noElements.getStatusCode().value());
        assertTrue(MAPPER.readTree(noElements.getBody()).get("error").asText().contains("elements"));

        ResponseEntity<String> badMitigation = post("/api/threatmodel/analyze",
                "{\"name\":\"坏系统\",\"elements\":[{\"id\":\"E1\",\"name\":\"服务\",\"kind\":\"PROCESS\"}],\"flows\":[],"
                        + "\"mitigations\":[{\"id\":\"M1\",\"threatIds\":[\"TH-001\"],\"measures\":[\"x\"],\"type\":\"NOPE\",\"status\":\"PLANNED\"}]}");
        assertEquals(400, badMitigation.getStatusCode().value());
        assertTrue(MAPPER.readTree(badMitigation.getBody()).get("error").asText().contains("mitigations"));
    }

    private ResponseEntity<String> post(String path, String json) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange(path, HttpMethod.POST, new HttpEntity<>(json, headers), String.class);
    }
}
