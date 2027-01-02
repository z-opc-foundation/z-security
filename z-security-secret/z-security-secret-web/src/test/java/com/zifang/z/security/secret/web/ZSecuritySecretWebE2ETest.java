package com.zifang.z.security.secret.web;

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

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 凭据泄露检测管控面端点验收（真起 Spring 上下文 + 随机端口）。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ZSecuritySecretWebE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final List<String> SAMPLE_RAW_VALUES = List.of(
            "ghp_aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4",
            "AKIA" + "IOSFODNN7EXAMPLE",
            "DemoPassw0rd!",
            "k9Qm2Xr7Tz4Lp8Vw3Ns6Jh1Bc5Yd" + "0Fg2Ae4Ui7On",
            "${DB_PASSWORD}",
            "user:example@");

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("health：200 且返回模块名")
    void healthEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/secret/health", String.class);
        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("UP", node.get("status").asText());
        assertEquals("z-security-secret", node.get("module").asText());
    }

    @Test
    @DisplayName("rules：≥ 12 条，含 id/name/kind/severity/enabled/entropyRule")
    void rulesEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/secret/rules", String.class);
        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        JsonNode rules = node.get("rules");
        assertNotNull(rules);
        assertTrue(rules.size() >= 12, "规则应 ≥ 12 条，实际 " + rules.size());
        assertEquals(rules.size(), node.get("count").asInt());
        boolean entropyRuleFound = false;
        for (JsonNode rule : rules) {
            assertTrue(rule.hasNonNull("ruleId"));
            assertTrue(rule.hasNonNull("name"));
            assertTrue(rule.hasNonNull("kind"));
            assertTrue(rule.hasNonNull("severity"));
            assertTrue(rule.has("enabled"));
            assertTrue(rule.has("entropyRule"));
            if (rule.get("entropyRule").asBoolean()) {
                entropyRuleFound = true;
                assertEquals("generic-high-entropy", rule.get("ruleId").asText());
                assertEquals("MEDIUM", rule.get("severity").asText());
            } else {
                assertFalse(rule.get("pattern").isNull(), "结构规则应有 regex: " + rule.get("ruleId"));
            }
        }
        assertTrue(entropyRuleFound, "应包含通用高熵规则");
    }

    @Test
    @DisplayName("sample：≥ 7 个目标，只有 path/sourceType，不给 content 原文")
    void sampleEndpoint() throws Exception {
        ResponseEntity<String> r = rest.getForEntity("/api/secret/sample", String.class);
        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        JsonNode node = MAPPER.readTree(r.getBody());
        JsonNode targets = node.get("targets");
        assertNotNull(targets);
        assertTrue(targets.size() >= 7, "内置样例应 ≥ 7 个，实际 " + targets.size());
        assertEquals(targets.size(), node.get("count").asInt());
        for (JsonNode t : targets) {
            assertTrue(t.hasNonNull("path"));
            assertTrue(t.hasNonNull("sourceType"));
            assertFalse(t.has("content"), "sample 接口不得返回 content 原文");
            assertFalse(t.has("value"));
        }
        String body = r.getBody();
        for (String raw : SAMPLE_RAW_VALUES) {
            assertFalse(body.contains(raw), "sample 接口泄漏原文: " + raw);
        }
    }

    @Test
    @DisplayName("scan 空体（内置样例）：gateVerdict=FAIL、CRITICAL 命中、掩码不含原文、ignored 含占位符夹具与 docs")
    void scanEmptyBodyUsesBuiltinSample() throws Exception {
        ResponseEntity<String> r = postScan(null);
        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + " body=" + r.getBody());
        String body = r.getBody();
        JsonNode node = MAPPER.readTree(body);

        assertTrue(node.get("ok").asBoolean());
        assertEquals("FAIL", node.get("gateVerdict").asText());
        assertEquals("结构命中，未联网验证有效性", node.get("verifiedNotice").asText());

        JsonNode summary = node.get("summary");
        assertTrue(summary.get("files").asInt() >= 7);
        assertTrue(summary.get("findings").asInt() >= summary.get("activeFindings").asInt());
        assertTrue(summary.get("ignored").asInt() >= 2);
        assertTrue(summary.get("bySeverity").get("CRITICAL").asInt() >= 1);
        assertTrue(summary.get("byCertainty").get("SUSPECTED_ENTROPY").asInt() >= 1);

        JsonNode findings = node.get("findings");
        assertTrue(findings.isArray() && findings.size() > 0);
        boolean criticalFound = false;
        for (JsonNode f : findings) {
            assertFalse(f.get("verified").asBoolean(), "所有 finding 必须 verified=false");
            assertEquals("结构命中，未联网验证有效性", f.get("note").asText());
            assertFalse(f.get("ignored").asBoolean());
            assertEquals(12, f.get("fingerprint").asText().length());
            assertTrue(f.get("maskedValue").asText().contains("*"), "maskedValue 必须是掩码");
            if ("CRITICAL".equals(f.get("severity").asText())) {
                criticalFound = true;
            }
        }
        assertTrue(criticalFound, "应存在 CRITICAL 命中");
        assertTrue(findings.toString().contains("github-pat"));
        assertTrue(findings.toString().contains("pem-private-key"));
        assertTrue(findings.toString().contains("jdbc-url-with-password"));

        JsonNode ignored = node.get("ignored");
        assertTrue(ignored.isArray() && ignored.size() >= 2);
        boolean fixtureIgnored = false;
        boolean docsIgnored = false;
        for (JsonNode f : ignored) {
            assertTrue(f.get("ignored").asBoolean());
            assertNotNull(f.get("ignoreReason").asText());
            assertFalse(f.get("ignoreReason").isNull());
            if ("src/test/Fixture.java".equals(f.get("path").asText())) {
                fixtureIgnored = true;
            }
            if ("docs/README.md".equals(f.get("path").asText())) {
                docsIgnored = true;
            }
        }
        assertTrue(fixtureIgnored, "已忽略清单应含占位符夹具 src/test/Fixture.java");
        assertTrue(docsIgnored, "已忽略清单应含 docs/README.md 占位符");

        // 硬约束：响应体不得包含任何样例凭据原文
        for (String raw : SAMPLE_RAW_VALUES) {
            assertFalse(body.contains(raw), "scan 响应泄漏了原文: " + raw);
        }
    }

    @Test
    @DisplayName("scan 自定义目标：结构命中 + 掩码 + 不回显原文；ruleIds 过滤生效")
    void scanCustomTargets() throws Exception {
        String fakeStripe = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"; // Stripe 公开文档级假值
        String payload = "{\"targets\":[{\"path\":\"payments.properties\","
                + "\"content\":\"STRIPE_KEY=" + fakeStripe + "\\nOTHER=plain\\n\","
                + "\"sourceType\":\"CONFIG\"}]}";
        ResponseEntity<String> r = postScan(payload);
        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode() + " body=" + r.getBody());
        String body = r.getBody();
        JsonNode node = MAPPER.readTree(body);
        assertEquals("FAIL", node.get("gateVerdict").asText());
        assertEquals(1, node.get("findings").size());
        JsonNode f = node.get("findings").get(0);
        assertEquals("stripe-live-key", f.get("ruleId").asText());
        assertEquals("CRITICAL", f.get("severity").asText());
        assertEquals("CONFIRMED_PATTERN", f.get("certainty").asText());
        assertEquals("sk_l" + "*".repeat(24) + "p7dc", f.get("maskedValue").asText());
        assertFalse(body.contains(fakeStripe), "响应不得回显自定义凭据原文");
        assertEquals(1, node.get("targetCount").asInt());

        // ruleIds 过滤：只跑 github-pat ⇒ 不再命中 stripe
        String filtered = "{\"targets\":[{\"path\":\"payments.properties\",\"content\":\"K=" + fakeStripe + "\"}],"
                + "\"ruleIds\":[\"github-pat\"]}";
        JsonNode filteredNode = MAPPER.readTree(postScan(filtered).getBody());
        assertEquals(0, filteredNode.get("findings").size());
        assertEquals("PASS", filteredNode.get("gateVerdict").asText());
        assertEquals(1, filteredNode.get("ruleCount").asInt());

        // 空 targets 数组 ⇒ PASS
        JsonNode emptyNode = MAPPER.readTree(postScan("{\"targets\":[]}").getBody());
        assertEquals("PASS", emptyNode.get("gateVerdict").asText());
        assertEquals(0, emptyNode.get("findings").size());
    }

    @Test
    @DisplayName("错误路径：非法 JSON / 未知规则 / 缺字段 / 非法 sourceType ⇒ 400 + error 且不回显请求体")
    void badRequests() throws Exception {
        String secretInBadBody = "ghp_aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4";
        ResponseEntity<String> malformed = postScan("{\"targets\":[{\"path\":\"a.txt\",\"content\":\"" + secretInBadBody + "\"}");
        assertEquals(400, malformed.getStatusCode().value());
        JsonNode node = MAPPER.readTree(malformed.getBody());
        assertTrue(node.get("error").asText().contains("合法 JSON"), "错误体：" + malformed.getBody());
        assertFalse(malformed.getBody().contains(secretInBadBody), "错误体不得回显请求体里的凭据原文");

        ResponseEntity<String> unknownRule = postScan("{\"targets\":[],\"ruleIds\":[\"no-such-rule\"]}");
        assertEquals(400, unknownRule.getStatusCode().value());
        assertTrue(MAPPER.readTree(unknownRule.getBody()).get("error").asText().contains("未知规则"));

        ResponseEntity<String> missingTargets = postScan("{}");
        assertEquals(400, missingTargets.getStatusCode().value());
        assertTrue(MAPPER.readTree(missingTargets.getBody()).get("error").asText().contains("targets"));

        ResponseEntity<String> missingContent = postScan("{\"targets\":[{\"path\":\"a.txt\"}]}");
        assertEquals(400, missingContent.getStatusCode().value());
        assertTrue(MAPPER.readTree(missingContent.getBody()).get("error").asText().contains("content"));

        ResponseEntity<String> badSourceType = postScan(
                "{\"targets\":[{\"path\":\"a.txt\",\"content\":\"x\",\"sourceType\":\"NOPE\"}]}");
        assertEquals(400, badSourceType.getStatusCode().value());
        assertTrue(MAPPER.readTree(badSourceType.getBody()).get("error").asText().contains("sourceType"));

        ResponseEntity<String> nonObject = postScan("[1,2,3]");
        assertEquals(400, nonObject.getStatusCode().value());
        assertTrue(MAPPER.readTree(nonObject.getBody()).get("error").asText().contains("顶层必须是 JSON 对象"));
    }

    @Test
    @DisplayName("mask：返回掩码与指纹，不回显原文；短值全 *；非法请求 400")
    void maskEndpoint() throws Exception {
        String raw = "ghp_aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4";
        ResponseEntity<String> r = postJson("/api/secret/mask", "{\"value\":\"" + raw + "\"}");
        assertTrue(r.getStatusCode().is2xxSuccessful(), "状态码：" + r.getStatusCode());
        assertFalse(r.getBody().contains(raw), "mask 响应不得回显原文");
        JsonNode node = MAPPER.readTree(r.getBody());
        assertEquals("ghp_" + "*".repeat(32) + "3wX4", node.get("masked").asText());
        assertEquals(12, node.get("fingerprint").asText().length());
        assertFalse(node.has("value"));

        JsonNode shortNode = MAPPER.readTree(postJson("/api/secret/mask", "{\"value\":\"abc\"}").getBody());
        assertEquals("***", shortNode.get("masked").asText());

        ResponseEntity<String> bad = postJson("/api/secret/mask", "{\"value\":123}");
        assertEquals(400, bad.getStatusCode().value());
        assertTrue(MAPPER.readTree(bad.getBody()).get("error").asText().contains("value"));

        ResponseEntity<String> malformed = postJson("/api/secret/mask", "{not-json");
        assertEquals(400, malformed.getStatusCode().value());
        JsonNode errNode = MAPPER.readTree(malformed.getBody());
        assertTrue(errNode.get("error").asText().contains("合法 JSON"));
        assertEquals("z-security-secret", errNode.get("module").asText());
    }

    private ResponseEntity<String> postScan(String body) {
        return postJson("/api/secret/scan", body);
    }

    private ResponseEntity<String> postJson(String url, String body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange(url, HttpMethod.POST, new HttpEntity<>(body, headers), String.class);
    }
}
