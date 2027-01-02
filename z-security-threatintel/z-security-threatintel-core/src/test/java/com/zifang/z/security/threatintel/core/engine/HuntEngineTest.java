package com.zifang.z.security.threatintel.core.engine;

import com.zifang.z.security.threatintel.core.domain.EndpointEvent;
import com.zifang.z.security.threatintel.core.domain.HuntFinding;
import com.zifang.z.security.threatintel.core.domain.HuntQuery;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HuntEngineTest {

    private static final long NOW = 1_700_000_000_000L;

    private static EndpointEvent event(String id, long ts, String category, String action, String object,
                                      Map<String, String> attributes) {
        return new EndpointEvent(id, "dev-1", ts, category, action, "dev-1", object, attributes);
    }

    @Test
    void matchesWithinWindowAndCategory() {
        List<EndpointEvent> events = List.of(
                event("e1", NOW - 60_000L, "NETWORK", "connect", "203.0.113.7", Map.of()),
                event("e2", NOW - 120_000L, "NETWORK", "connect", "198.51.100.1", Map.of()),
                event("e3", NOW - 60_000L, "PROCESS", "exec", "203.0.113.7", Map.of()));

        HuntFinding finding = new HuntEngine().hunt(events, new HuntQuery(
                "h1", "最近 5 分钟访问过可疑 IP", "NETWORK", "object",
                HuntQuery.Operator.EQUALS, "203.0.113.7", 5));

        assertEquals(1, finding.count());
        assertEquals(List.of("e1"), finding.eventIds());
        assertEquals(5, finding.windowMinutes());
    }

    @Test
    void eventsOutOfWindowAreExcluded() {
        List<EndpointEvent> events = List.of(
                event("e1", NOW - 60_000L, "NETWORK", "connect", "203.0.113.7", Map.of()),
                event("e2", NOW - 60 * 60_000L, "NETWORK", "connect", "203.0.113.7", Map.of()));

        HuntFinding finding = new HuntEngine().hunt(events, new HuntQuery(
                "h2", "最近 5 分钟", "NETWORK", "object", HuntQuery.Operator.EQUALS, "203.0.113.7", 5));

        assertEquals(1, finding.count());
        assertTrue(finding.eventIds().contains("e1"));
        assertTrue(finding.eventIds().stream().noneMatch("e2"::equals));
    }

    @Test
    void containsOperatorAndAttributeField() {
        List<EndpointEvent> events = List.of(
                event("e1", NOW - 60_000L, "NETWORK", "connect", "curl", Map.of("url", "https://evil.example.com/a")));

        HuntFinding finding = new HuntEngine().hunt(events, new HuntQuery(
                "h3", "含 evil 的 URL", null, "attributes.url",
                HuntQuery.Operator.CONTAINS, "evil", 10));

        assertEquals(1, finding.count());
    }

    @Test
    void noMatchReturnsEmptyFinding() {
        List<EndpointEvent> events = List.of(
                event("e1", NOW - 60_000L, "NETWORK", "connect", "8.8.8.8", Map.of()));

        HuntFinding finding = new HuntEngine().hunt(events, new HuntQuery(
                "h4", "找不到就诚实说没有", "NETWORK", "object", HuntQuery.Operator.EQUALS, "203.0.113.7", 10));

        assertEquals(0, finding.count());
        assertTrue(finding.eventIds().isEmpty());
        assertEquals("本次查询无发现", finding.detail());
    }
}
