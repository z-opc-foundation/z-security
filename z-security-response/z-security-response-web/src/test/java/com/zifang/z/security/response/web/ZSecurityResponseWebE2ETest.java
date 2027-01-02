package com.zifang.z.security.response.web;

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

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 响应处置管控面验收（真起 Spring 上下文，走真实 HTTP）。
 *
 * @author zifang
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ZSecurityResponseWebE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("健康检查：/api/response/health 返回 UP 与模块名")
    void healthEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/response/health", String.class);

        assertEquals(200, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("UP", node.get("status").asText());
        assertEquals("z-security-response", node.get("module").asText());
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
    @DisplayName("剧本列表：内置 3 个剧本，步骤字段完整")
    void playbooksEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/response/playbooks", String.class);

        assertEquals(200, r.getStatusCode().value(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        assertEquals("read-only", node.get("mode").asText());
        assertEquals(3, node.get("count").asInt());
        JsonNode ransomware = null;
        for (JsonNode pb : node.get("playbooks")) {
            if ("PB-RANSOMWARE-001".equals(pb.get("id").asText())) {
                ransomware = pb;
            }
        }
        assertTrue(ransomware != null, "应含内置剧本 PB-RANSOMWARE-001");
        assertEquals(4, ransomware.get("steps").size());
        JsonNode step1 = ransomware.get("steps").get(0);
        assertEquals("COLLECT_EVIDENCE", step1.get("type").asText());
        assertEquals("/tmp/suspect.bin", step1.get("target").asText());
        assertFalse(step1.get("requireApproval").asBoolean());
        JsonNode step3 = ransomware.get("steps").get(2);
        assertEquals("BLOCK_ADDRESS", step3.get("type").asText());
        assertTrue(step3.get("requireApproval").asBoolean());
        assertTrue(step3.get("privileged").asBoolean());
    }

    @Test
    @DisplayName("执行剧本：需审批步骤挂起 PENDING_APPROVAL，破坏性动作只读模式判 NOT_SUPPORTED")
    void executePlaybookReadOnly() throws Exception {
        ResponseEntity<String> r = post("/api/response/execute", "{\"playbookId\":\"PB-RANSOMWARE-001\"}");

        assertEquals(200, r.getStatusCode().value(), "状态码：" + r.getStatusCode() + " body=" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        assertEquals("read-only", node.get("mode").asText());
        assertEquals("PB-RANSOMWARE-001", node.get("playbookId").asText());
        assertEquals(4, node.get("stepCount").asInt());

        JsonNode results = node.get("results");
        assertEquals(4, results.size());
        assertEquals("NOT_SUPPORTED", results.get(0).get("status").asText());
        assertEquals("NOT_SUPPORTED", results.get(1).get("status").asText());
        assertEquals("PENDING_APPROVAL", results.get(2).get("status").asText());
        assertEquals("PENDING_APPROVAL", results.get(3).get("status").asText());
        assertTrue(results.get(1).get("message").asText().contains("只读模式"));
        assertEquals(2, node.get("summary").get("PENDING_APPROVAL").asInt());
        assertEquals(2, node.get("summary").get("NOT_SUPPORTED").asInt());
        assertEquals(0, node.get("summary").get("SUCCESS").asInt());
    }

    @Test
    @DisplayName("执行自定义动作：临时文件采集证据真实算 SHA-256；KILL_PROCESS 只读模式不执行")
    void executeCustomSteps() throws Exception {
        Path temp = Files.createTempFile("z-response-e2e-", ".bin");
        try {
            byte[] content = "evidence-content-for-e2e".getBytes(StandardCharsets.UTF_8);
            Files.write(temp, content);
            String expectedSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));

            String body = "{\"steps\":["
                    + "{\"id\":\"s1\",\"type\":\"COLLECT_EVIDENCE\",\"target\":" + MAPPER.writeValueAsString(temp.toString()) + "},"
                    + "{\"id\":\"s2\",\"type\":\"KILL_PROCESS\",\"target\":\"1\"},"
                    + "{\"id\":\"s3\",\"type\":\"BLOCK_ADDRESS\",\"target\":\"203.0.113.66\",\"requireApproval\":true}"
                    + "]}";
            ResponseEntity<String> r = post("/api/response/execute", body);

            assertEquals(200, r.getStatusCode().value(), "状态码：" + r.getStatusCode() + " body=" + r.getBody());
            JsonNode node = MAPPER.readTree(r.getBody());
            assertEquals("CUSTOM", node.get("playbookId").asText());
            JsonNode results = node.get("results");
            assertEquals(3, results.size());

            assertEquals("SUCCESS", results.get(0).get("status").asText(), "临时文件证据采集应成功");
            assertEquals("sha256=" + expectedSha, results.get(0).get("message").asText());

            assertEquals("NOT_SUPPORTED", results.get(1).get("status").asText(), "kill 在管控面只读模式下不得执行");
            assertTrue(results.get(1).get("message").asText().contains("只读模式"));

            assertEquals("PENDING_APPROVAL", results.get(2).get("status").asText());
            assertEquals(1, node.get("summary").get("SUCCESS").asInt());
            assertEquals(1, node.get("summary").get("NOT_SUPPORTED").asInt());
            assertEquals(1, node.get("summary").get("PENDING_APPROVAL").asInt());
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    @Test
    @DisplayName("执行错误路径：未知剧本 / 非法 JSON / 非法动作类型 / 缺参 ⇒ 400 + 错误体")
    void executeBadInput() throws Exception {
        ResponseEntity<String> unknown = post("/api/response/execute", "{\"playbookId\":\"PB-NOPE-999\"}");
        assertEquals(400, unknown.getStatusCode().value());
        JsonNode err1 = MAPPER.readTree(unknown.getBody());
        assertFalse(err1.get("ok").asBoolean());
        assertTrue(err1.get("error").asText().contains("未知剧本"));

        ResponseEntity<String> badJson = post("/api/response/execute", "{not-json");
        assertEquals(400, badJson.getStatusCode().value());
        assertTrue(MAPPER.readTree(badJson.getBody()).get("error").asText().contains("解析失败"));

        ResponseEntity<String> badType = post("/api/response/execute",
                "{\"steps\":[{\"id\":\"s1\",\"type\":\"NUKE\",\"target\":\"x\"}]}");
        assertEquals(400, badType.getStatusCode().value());
        assertTrue(MAPPER.readTree(badType.getBody()).get("error").asText().contains("动作类型非法"));

        ResponseEntity<String> missingTarget = post("/api/response/execute",
                "{\"steps\":[{\"id\":\"s1\",\"type\":\"COLLECT_EVIDENCE\"}]}");
        assertEquals(400, missingTarget.getStatusCode().value());
        assertTrue(MAPPER.readTree(missingTarget.getBody()).get("error").asText().contains("target"));

        ResponseEntity<String> emptyBody = post("/api/response/execute", "{}");
        assertEquals(400, emptyBody.getStatusCode().value());
        assertTrue(MAPPER.readTree(emptyBody.getBody()).get("error").asText().contains("playbookId"));
    }

    private ResponseEntity<String> post(String path, String body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange(path, HttpMethod.POST, new HttpEntity<>(body, headers), String.class);
    }
}
