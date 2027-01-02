package com.zifang.z.security.telemetry.web;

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
 * 遥测数据计算端点验收（z-etl 联动，真起 Spring 上下文）。
 *
 * @author zifang
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class TelemetryInsightApiE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired
    private TestRestTemplate rest;

    @Test
    @DisplayName("事件按类别×来源汇总：200 + ok + 计数正确")
    void summary() throws Exception {
        String body = "{\"events\":["
                + "{\"category\":\"PROCESS\",\"source\":\"process\",\"outcome\":\"SUCCESS\",\"action\":\"EXEC\"},"
                + "{\"category\":\"PROCESS\",\"source\":\"process\",\"outcome\":\"SUCCESS\",\"action\":\"EXEC\"},"
                + "{\"category\":\"LOGIN\",\"source\":\"login\",\"outcome\":\"FAILURE\",\"action\":\"LOGIN\"}"
                + "]}";
        ResponseEntity<String> r = post(body);

        assertEquals(200, r.getStatusCode().value(), "响应：" + r.getBody());
        JsonNode node = MAPPER.readTree(r.getBody());
        assertTrue(node.get("ok").asBoolean());
        assertEquals(3, node.get("events").asInt());
        assertEquals(1, node.get("failures").asInt());
        assertEquals(2, node.get("rows").size());
        assertEquals("LOGIN", node.get("rows").get(0).get("category").asText());
        assertEquals(1, node.get("rows").get(0).get("failures").asInt());
        assertEquals("PROCESS", node.get("rows").get(1).get("category").asText());
        assertEquals(2, node.get("rows").get(1).get("events").asInt());
    }

    @Test
    @DisplayName("错误路径：events 不是数组 / category 不认识 ⇒ 400")
    void errorPaths() throws Exception {
        ResponseEntity<String> notArray = post("{\"events\":\"oops\"}");
        assertEquals(400, notArray.getStatusCode().value());
        assertTrue(MAPPER.readTree(notArray.getBody()).get("error").asText().contains("events"));

        ResponseEntity<String> badCategory = post("{\"events\":[{\"category\":\"NOPE\",\"source\":\"s\"}]}");
        assertEquals(400, badCategory.getStatusCode().value());
        assertTrue(MAPPER.readTree(badCategory.getBody()).get("error").asText().contains("category"));
    }

    private ResponseEntity<String> post(String json) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        return rest.exchange("/api/telemetry/insights/summary", HttpMethod.POST,
                new HttpEntity<>(json, headers), String.class);
    }
}
