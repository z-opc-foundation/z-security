package com.zifang.z.security.cloud.web;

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
 * 云安全态势管控面端点验收（真起 Spring 上下文 + 随机端口）。
 *
 * @author zifang
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ZSecurityCloudWebE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("health：200 且返回模块名")
    void healthEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/cloud/health", String.class);
        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("UP", node.get("status").asText());
        assertEquals("z-security-cloud", node.get("module").asText());
    }

    @Test
    @DisplayName("sample：内置快照 16 个资源 + 调用记录 4 个 principal")
    void sampleEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/cloud/sample", String.class);
        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        assertEquals(16, node.get("snapshot").get("resources").size());
        assertEquals(4, node.get("usage").get("usage").size());
        assertEquals(16, node.get("counts").get("resources").asInt());
        assertEquals(4, node.get("counts").get("usagePrincipals").asInt());
        assertEquals(7, node.get("counts").get("usageActions").asInt());
    }

    @Test
    @DisplayName("audit 空体：内置样例 75 条检查 / 21 FAIL / 45 PASS / 9 UNKNOWN / 3 暴露路径")
    void auditEmptyBodyUsesSample() throws Exception {
        ResponseEntity<String> r = post("/api/cloud/audit", null);
        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + "，body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        JsonNode summary = node.get("summary");
        assertEquals(16, summary.get("resources").asInt());
        assertEquals(75, summary.get("checks").asInt());
        assertEquals(21, summary.get("totalFindings").asInt());
        assertEquals(7, summary.get("critical").asInt());
        assertEquals(8, summary.get("high").asInt());
        assertEquals(3, summary.get("medium").asInt());
        assertEquals(2, summary.get("low").asInt());
        assertEquals(1, summary.get("info").asInt());
        assertEquals(45, summary.get("passed").asInt());
        assertEquals(9, summary.get("unknown").asInt());
        assertEquals(66, summary.get("passRateDenominator").asInt());
        assertEquals(3, summary.get("exposurePaths").asInt());

        assertEquals(21, node.get("findings").size());
        assertEquals(75, node.get("checks").size());
        assertEquals(9, node.get("unknownItems").size());
        assertEquals(3, node.get("exposurePaths").size());
        assertTrue(node.get("exposurePaths").get(0).get("inferred").asBoolean());
        assertEquals("ec2-bastion", node.get("exposurePaths").get(0).get("targetResourceId").asText());
        assertEquals("privilege-escalation", node.get("exposurePaths").get(0).get("kind").asText());
        assertEquals(1, node.get("ciem").get("unassessableCount").asInt());
        assertTrue(node.get("markdown").asText().contains("云安全态势审计报告（inferred）"));
    }

    @Test
    @DisplayName("audit 自定义体：含 PASS / FAIL / UNKNOWN 三态与暴露路径")
    void auditCustomSnapshot() throws Exception {
        String body = "{\"snapshot\":{\"provider\":\"AWS\",\"resources\":["
                + "{\"id\":\"u-1\",\"type\":\"IAM\",\"attributes\":{\"principalType\":\"ROOT\",\"mfaEnabled\":false,\"accessKeyAgeDays\":10},"
                + "\"tags\":{\"owner\":\"t\"}},"
                + "{\"id\":\"b-ok\",\"type\":\"STORAGE\",\"attributes\":{\"publicAcl\":false,\"publicAccessBlock\":true,"
                + "\"encryption\":true,\"logEnabled\":true},\"tags\":{\"owner\":\"t\"}},"
                + "{\"id\":\"p-unk\",\"type\":\"POD\",\"attributes\":{\"image\":\"repo/app:1.0\"},\"tags\":{\"owner\":\"t\"}}"
                + "]}}";
        ResponseEntity<String> r = post("/api/cloud/audit", body);
        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + "，body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        JsonNode summary = node.get("summary");
        assertEquals(3, summary.get("resources").asInt());
        assertTrue(summary.get("totalFindings").asInt() > 0, "根账号无 MFA ⇒ 至少 1 条 FAIL");
        assertTrue(summary.get("passed").asInt() > 0, "合规桶 ⇒ PASS");
        assertTrue(summary.get("unknown").asInt() > 0, "缺字段 Pod ⇒ UNKNOWN");
        boolean hasUnknown = false;
        for (JsonNode e : node.get("unknownItems")) {
            if ("p-unk".equals(e.get("resourceId").asText())) {
                hasUnknown = true;
            }
        }
        assertTrue(hasUnknown, "unknownItems 应含 p-unk");
        assertEquals(node.get("passed").size() + node.get("findings").size(),
                summary.get("passRateDenominator").asInt(), "分母 = PASS + FAIL，不含 UNKNOWN");
    }

    @Test
    @DisplayName("ciem/analyze 空体：内置样例 6 个 IAM 主体，1 个不可评估")
    void ciemAnalyzeSample() throws Exception {
        ResponseEntity<String> r = post("/api/cloud/ciem/analyze", null);
        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + "，body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        assertEquals(6, node.get("ciem").get("principals").size());
        assertEquals(1, node.get("ciem").get("unassessableCount").asInt());
        assertTrue(node.get("ciem").get("suggestedPolicies").size() >= 4);
    }

    @Test
    @DisplayName("ciem/analyze 自定义：无调用记录 ⇒ unassessable；有记录 ⇒ 未使用权限 FAIL")
    void ciemAnalyzeCustom() throws Exception {
        String body = "{\"principals\":["
                + "{\"id\":\"p-a\",\"type\":\"IAM\",\"attributes\":{\"principalType\":\"USER\",\"mfaEnabled\":true,"
                + "\"accessKeyAgeDays\":5,\"policies\":[{\"name\":\"p\",\"actions\":[\"s3:GetObject\",\"s3:PutObject\"],"
                + "\"resources\":[\"arn:aws:s3:::b/*\"]}]},\"tags\":{\"owner\":\"t\"}},"
                + "{\"id\":\"p-b\",\"type\":\"IAM\",\"attributes\":{\"principalType\":\"USER\",\"mfaEnabled\":true,"
                + "\"accessKeyAgeDays\":5,\"policies\":[{\"name\":\"p\",\"actions\":[\"s3:GetObject\"],"
                + "\"resources\":[\"arn:aws:s3:::b/*\"]}]},\"tags\":{\"owner\":\"t\"}}"
                + "],\"usage\":{\"p-a\":[\"s3:GetObject\"]}}";
        ResponseEntity<String> r = post("/api/cloud/ciem/analyze", body);
        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + "，body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals(2, node.get("ciem").get("principals").size());
        assertEquals(1, node.get("ciem").get("unassessableCount").asInt(), "p-b 无记录 ⇒ unassessable");
        assertEquals("p-b", node.get("ciem").get("unassessable").get(0).get("principalId").asText());
        boolean unusedFail = false;
        for (JsonNode e : node.get("entries")) {
            if ("p-a".equals(e.get("resourceId").asText()) && "UNUSED_PERMISSION".equals(e.get("kind").asText())
                    && "FAIL".equals(e.get("status").asText())) {
                unusedFail = true;
            }
        }
        assertTrue(unusedFail, "p-a 的 s3:PutObject 未使用 ⇒ FAIL");
    }

    @Test
    @DisplayName("错误路径：非法 JSON ⇒ 400 + {ok:false,error}")
    void malformedJsonIsBadRequest() throws Exception {
        ResponseEntity<String> r = post("/api/cloud/audit", "{not-json");
        assertEquals(400, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("error").asText().contains("JSON 解析失败"), "错误体：" + r.getBody());
        assertEquals(false, node.get("ok").asBoolean());
        assertEquals("z-security-cloud", node.get("module").asText());
        assertEquals(400, node.get("status").asInt());
    }

    @Test
    @DisplayName("错误路径：非法 CIDR ⇒ 400 + 错误体")
    void invalidCidrIsBadRequest() throws Exception {
        String body = "{\"snapshot\":{\"resources\":[{\"id\":\"sg-x\",\"type\":\"NETWORK\",\"attributes\":{"
                + "\"kind\":\"SECURITY_GROUP\",\"ingress\":[{\"protocol\":\"tcp\",\"portFrom\":22,\"portTo\":22,"
                + "\"cidr\":\"0.0.0.0/99\"}]},\"tags\":{\"owner\":\"t\"}}]}}";
        ResponseEntity<String> r = post("/api/cloud/audit", body);
        assertEquals(400, r.getStatusCode().value(), "状态码：" + r.getStatusCode() + "，body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("error").asText().contains("CIDR"), "错误体：" + r.getBody());
    }

    @Test
    @DisplayName("错误路径：坏资源（缺 type / 重复 id）⇒ 400 + 错误体")
    void badResourceIsBadRequest() throws Exception {
        String noType = "{\"snapshot\":{\"resources\":[{\"id\":\"x-1\"}]}}";
        ResponseEntity<String> r1 = post("/api/cloud/audit", noType);
        assertEquals(400, r1.getStatusCode().value(), "缺 type 应 400，body=" + r1.getBody());
        assertTrue(MAPPER.readTree(r1.getBody()).get("error").asText().contains("type"));

        String dupId = "{\"snapshot\":{\"resources\":[{\"id\":\"dup\",\"type\":\"COMPUTE\"},"
                + "{\"id\":\"dup\",\"type\":\"STORAGE\"}]}}";
        ResponseEntity<String> r2 = post("/api/cloud/audit", dupId);
        assertEquals(400, r2.getStatusCode().value(), "重复 id 应 400，body=" + r2.getBody());
        assertTrue(MAPPER.readTree(r2.getBody()).get("error").asText().contains("重复"));
    }

    @Test
    @DisplayName("错误路径：缺 snapshot 对象 ⇒ 400")
    void missingSnapshotIsBadRequest() throws Exception {
        ResponseEntity<String> r = post("/api/cloud/audit", "{\"foo\":1}");
        assertEquals(400, r.getStatusCode().value());
        assertTrue(MAPPER.readTree(r.getBody()).get("error").asText().contains("snapshot"));
    }

    private ResponseEntity<String> post(String url, String body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange(url, HttpMethod.POST, new HttpEntity<>(body, headers), String.class);
    }
}
