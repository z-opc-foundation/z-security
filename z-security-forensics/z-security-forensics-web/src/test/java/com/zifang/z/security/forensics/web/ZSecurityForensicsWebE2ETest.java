package com.zifang.z.security.forensics.web;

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
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 终端取证管控面验收（真起 Spring 上下文，引擎 bean 来自 starter 自动装配）。
 *
 * @author zifang
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ZSecurityForensicsWebE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("健康检查：200 + status UP + module")
    void health() throws Exception {
        ResponseEntity<String> response = rest.getForEntity("/api/forensics/health", String.class);

        assertEquals(200, response.getStatusCode().value());
        JsonNode node = MAPPER.readTree(response.getBody());
        assertEquals("UP", node.get("status").asText());
        assertEquals("z-security-forensics", node.get("module").asText());
    }

    @Test
    @DisplayName("概览：证据类型枚举 + 执行器可用 + 临时目录白名单根")
    void overview() throws Exception {
        ResponseEntity<String> response = rest.getForEntity("/api/forensics/overview", String.class);

        assertEquals(200, response.getStatusCode().value());
        JsonNode node = MAPPER.readTree(response.getBody());
        assertTrue(node.get("evidenceTypes").isArray());
        assertTrue(node.get("evidenceTypes").size() >= 6, "应有 6 种证据类型");
        assertTrue(node.get("readOnly").asBoolean());
        assertTrue(node.get("runner").get("available").asBoolean(), "只读探针 echo 应可用");
        assertFalse(node.get("tempRoot").asText().isBlank());
    }

    @Test
    @DisplayName("采集：临时目录文件 + 进程快照 → 证据带摘要、取证包自校验通过；时间线按时间升序")
    void collectAndTimeline() throws Exception {
        Path file = Files.createTempFile("forensics-e2e-", ".txt");
        try {
            Files.writeString(file, "evidence-payload", StandardCharsets.UTF_8);

            Map<String, Object> request = new LinkedHashMap<>();
            request.put("caseId", "case-e2e");
            request.put("deviceId", "host-e2e");
            request.put("paths", List.of(file.toString()));
            request.put("processSnapshot", true);
            request.put("networkSnapshot", false);
            request.put("writePackage", true);

            ResponseEntity<String> collected = post("/api/forensics/collect", MAPPER.writeValueAsString(request));
            assertEquals(200, collected.getStatusCode().value(), collected.getBody());
            JsonNode result = MAPPER.readTree(collected.getBody());
            assertEquals("case-e2e", result.get("caseId").asText());

            JsonNode evidences = result.get("evidences");
            assertEquals(2, evidences.size(), "文件 + 进程快照各一份证据");
            JsonNode fileEvidence = evidences.get(0);
            assertEquals("FILE", fileEvidence.get("type").asText());
            assertEquals(64, fileEvidence.get("sha256").asText().length(), "文件证据应带 SHA-256");
            assertTrue(fileEvidence.get("verifiable").asBoolean());
            JsonNode processEvidence = evidences.get(1);
            assertEquals("PROCESS", processEvidence.get("type").asText());
            assertTrue(processEvidence.get("verifiable").asBoolean());

            JsonNode pkg = result.get("package");
            assertTrue(pkg.get("verification").get("passed").asBoolean(), "取证包自校验应通过：" + pkg);
            assertTrue(pkg.get("files").size() >= 3, "manifest + checksums + 证据副本");
            assertEquals(1, pkg.get("includedEvidenceIds").size(), "取证包只收可核验的文件类证据");
            assertEquals(1, pkg.get("excludedEvidenceIds").size(), "快照类证据不进取证包（无副本无法自校验）");

            // 用采集结果 + 自定义条目构建时间线
            Map<String, Object> timelineRequest = new LinkedHashMap<>();
            List<Map<String, Object>> entries = new ArrayList<>();
            entries.add(entry("2026-01-01T10:00:05Z", "EVENT", "后发生的事件", "detail-b", "evt-2"));
            entries.add(entry("2026-01-01T10:00:01Z", "LOG", "先发生的事件", "detail-a", "evt-1"));
            timelineRequest.put("entries", entries);
            timelineRequest.put("evidences", MAPPER.convertValue(evidences, List.class));

            ResponseEntity<String> timeline = post("/api/forensics/timeline", MAPPER.writeValueAsString(timelineRequest));
            assertEquals(200, timeline.getStatusCode().value(), timeline.getBody());
            JsonNode timelineNode = MAPPER.readTree(timeline.getBody());
            assertEquals(4, timelineNode.get("count").asInt(), "2 条事件 + 2 条证据");
            JsonNode items = timelineNode.get("timeline");
            String previous = "";
            for (JsonNode item : items) {
                String timestamp = item.get("timestamp").asText();
                assertTrue(previous.compareTo(timestamp) <= 0, "时间线必须按时间升序");
                previous = timestamp;
            }
            assertEquals("evt-1", items.get(0).get("source").asText(), "最早的事件排在第一条");
        } finally {
            Files.deleteIfExists(file);
        }
    }

    @Test
    @DisplayName("错误路径：临时目录外路径 / 非法时间 / 非法 JSON → 400 + error 体")
    void badRequests() throws Exception {
        // 1) 采集路径在临时目录之外 → 400
        Map<String, Object> outside = Map.of("paths", List.of("/etc/passwd"));
        ResponseEntity<String> rejected = post("/api/forensics/collect", MAPPER.writeValueAsString(outside));
        assertEquals(400, rejected.getStatusCode().value());
        JsonNode rejectedNode = MAPPER.readTree(rejected.getBody());
        assertTrue(rejectedNode.get("error").asText().contains("临时目录"), rejected.getBody());

        // 2) 时间线非法时间 → 400
        Map<String, Object> badTime = Map.of("entries", List.of(entry("not-a-time", "LOG", "t", "d", "s")));
        ResponseEntity<String> badTimeline = post("/api/forensics/timeline", MAPPER.writeValueAsString(badTime));
        assertEquals(400, badTimeline.getStatusCode().value());
        assertFalse(MAPPER.readTree(badTimeline.getBody()).get("error").asText().isBlank());

        // 3) 非法 JSON → 400
        ResponseEntity<String> malformed = post("/api/forensics/timeline", "{not-json");
        assertEquals(400, malformed.getStatusCode().value());
        assertTrue(MAPPER.readTree(malformed.getBody()).get("error").asText().contains("JSON"));
    }

    private static Map<String, Object> entry(String timestamp, String category, String title, String detail, String source) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("timestamp", timestamp);
        entry.put("category", category);
        entry.put("title", title);
        entry.put("detail", detail);
        entry.put("source", source);
        return entry;
    }

    private ResponseEntity<String> post(String path, String body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange(path, HttpMethod.POST, new HttpEntity<>(body, headers), String.class);
    }
}
