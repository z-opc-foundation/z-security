package com.zifang.z.security.compliance.web;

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
 * 安全合规管控面端点验收（真起 Spring 上下文 + 随机端口）。
 *
 * @author zifang
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ZSecurityComplianceWebE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("health：200 且返回模块名")
    void healthEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/compliance/health", String.class);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("UP", node.get("status").asText());
        assertEquals("z-security-compliance", node.get("module").asText());
    }

    @Test
    @DisplayName("sample：两框架控制项计数（等保 16 / ISO 13）+ 证据样例 19 条 + 多仓来源")
    void sampleEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/compliance/sample", String.class);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        JsonNode counts = node.get("counts");
        assertEquals(16, counts.get("djcpControls").asInt(), "等保 2.0 控制项应 16 项");
        assertEquals(13, counts.get("isoControls").asInt(), "ISO 27001 控制项应 13 项");
        assertEquals(29, counts.get("controls").asInt());
        assertEquals(19, counts.get("findings").asInt());
        assertTrue(counts.get("sourceRepos").asInt() >= 4, "证据需来自至少 4 个安全仓");
        assertEquals(2, node.get("frameworks").size(), "内置两套框架");
        assertEquals(29, node.get("controls").size());
        // 含真实控制编号
        boolean hasDjcp = false;
        for (JsonNode c : node.get("controls")) {
            if ("DJCP-8.1.3.2".equals(c.get("controlId").asText())) {
                hasDjcp = true;
            }
        }
        assertTrue(hasDjcp, "应含等保 2.0 控制编号 8.1.3.2");
    }

    @Test
    @DisplayName("assess：空体 ⇒ 用内置证据按默认等保 LEVEL_3 评估，四态数固定")
    void assessEmptyBodyUsesBuiltinSample() throws Exception {
        ResponseEntity<String> r = postAssess(null);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + "，body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        assertEquals("DJCP_2_0", node.get("framework").asText());
        assertEquals(3, node.get("targetLevel").asInt(), "默认 LEVEL_3");
        JsonNode summary = node.get("summary");
        assertEquals(16, summary.get("totalControls").asInt());
        assertEquals(15, summary.get("applicableControls").asInt());
        assertEquals(6, summary.get("compliant").asInt());
        assertEquals(4, summary.get("partial").asInt());
        assertEquals(3, summary.get("nonCompliant").asInt());
        assertEquals(2, summary.get("notAssessed").asInt(), "未提供证据不默认合规");
        assertEquals(13, summary.get("assessed").asInt());
        assertEquals(9, summary.get("gapCount").asInt());
        assertEquals(6.0 / 13.0, summary.get("passRate").asDouble(), 1e-3);
        assertEquals(15, node.get("assessments").size());
        assertEquals(9, node.get("gaps").size());
        assertTrue(node.get("markdown").asText().contains("未评估（NOT_ASSESSED，未提供证据，不当通过）"));
        assertTrue(node.get("markdown").asText().contains("DJCP-8.1.3.2"));
    }

    @Test
    @DisplayName("assess：自定义体 ISO_27001 ⇒ 13 项，四态 5/1/3/4")
    void assessCustomIsoBody() throws Exception {
        ResponseEntity<String> r = postAssess("{\"framework\":\"ISO_27001\",\"targetLevel\":0}");

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + "，body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        assertEquals("ISO_27001", node.get("framework").asText());
        assertEquals(0, node.get("targetLevel").asInt());
        JsonNode summary = node.get("summary");
        assertEquals(13, summary.get("applicableControls").asInt());
        assertEquals(5, summary.get("compliant").asInt());
        assertEquals(1, summary.get("partial").asInt());
        assertEquals(3, summary.get("nonCompliant").asInt());
        assertEquals(4, summary.get("notAssessed").asInt());
        assertEquals(9, summary.get("assessed").asInt());
        assertEquals(5.0 / 9.0, summary.get("passRate").asDouble(), 1e-3);
    }

    @Test
    @DisplayName("assess：自定义 controls + findings（单控制项 全通过 ⇒ COMPLIANT）")
    void assessCustomControlsAndFindings() throws Exception {
        String body = "{\"framework\":\"DJCP_2_0\",\"targetLevel\":3,"
                + "\"controls\":[{\"controlId\":\"T-1\",\"framework\":\"DJCP_2_0\",\"title\":\"自定义\","
                + "\"requirement\":\"要求\",\"category\":\"分类\",\"minLevel\":3,\"severity\":\"HIGH\","
                + "\"mapsTo\":[\"custom_kind\"]}],"
                + "\"findings\":[{\"evidenceId\":\"E-T-1\",\"sourceRepo\":\"z-security-baseline\","
                + "\"kind\":\"custom_kind\",\"severity\":\"LOW\",\"passed\":true,\"observedValue\":\"ok\"}]}";
        ResponseEntity<String> r = postAssess(body);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + "，body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        JsonNode summary = node.get("summary");
        assertEquals(1, summary.get("applicableControls").asInt());
        assertEquals(1, summary.get("compliant").asInt());
        assertEquals(1.0, summary.get("passRate").asDouble(), 1e-9);
        JsonNode assessment = node.get("assessments").get(0);
        assertEquals("COMPLIANT", assessment.get("status").asText());
        assertEquals("z-security-baseline:E-T-1", assessment.get("evidenceRefs").get(0).asText());
    }

    @Test
    @DisplayName("controls：按框架查询控制项库")
    void controlsEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/compliance/controls?framework=ISO_27001", String.class);

        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("ISO_27001", node.get("framework").asText());
        assertEquals(13, node.get("count").asInt());
        assertEquals(13, node.get("controls").size());
    }

    @Test
    @DisplayName("错误路径：未知框架 ⇒ 400 + error")
    void unknownFrameworkIsBadRequest() throws Exception {
        ResponseEntity<String> r = postAssess("{\"framework\":\"SOC2\"}");

        assertEquals(400, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertFalse(node.get("ok").asBoolean());
        assertTrue(node.get("error").asText().contains("未知合规框架"), "错误体：" + r.getBody());
    }

    @Test
    @DisplayName("错误路径：非法 JSON ⇒ 400 + error")
    void malformedJsonIsBadRequest() throws Exception {
        ResponseEntity<String> r = postAssess("{not-json");

        assertEquals(400, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertFalse(node.get("ok").asBoolean());
        assertTrue(node.get("error").asText().contains("JSON 解析失败"), "错误体：" + r.getBody());
    }

    @Test
    @DisplayName("错误路径：非法 targetLevel / 重复控制项 id ⇒ 400 + error")
    void illegalFieldsAreBadRequest() throws Exception {
        ResponseEntity<String> r = postAssess("{\"framework\":\"DJCP_2_0\",\"targetLevel\":9}");
        assertEquals(400, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        assertTrue(MAPPER.readTree(r.getBody()).get("error").asText().contains("targetLevel"));

        String dup = "{\"controls\":[{\"controlId\":\"D-1\",\"framework\":\"DJCP_2_0\",\"title\":\"t\","
                + "\"requirement\":\"r\",\"category\":\"c\",\"severity\":\"HIGH\",\"mapsTo\":[\"k\"]},"
                + "{\"controlId\":\"D-1\",\"framework\":\"DJCP_2_0\",\"title\":\"t\","
                + "\"requirement\":\"r\",\"category\":\"c\",\"severity\":\"HIGH\",\"mapsTo\":[\"k\"]}]}";
        ResponseEntity<String> r2 = postAssess(dup);
        assertEquals(400, r2.getStatusCode().value(), "状态码：" + r2.getStatusCode());
        assertTrue(MAPPER.readTree(r2.getBody()).get("error").asText().contains("重复"), "错误体：" + r2.getBody());
    }

    private ResponseEntity<String> postAssess(String body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange("/api/compliance/assess", HttpMethod.POST, new HttpEntity<>(body, headers), String.class);
    }
}
