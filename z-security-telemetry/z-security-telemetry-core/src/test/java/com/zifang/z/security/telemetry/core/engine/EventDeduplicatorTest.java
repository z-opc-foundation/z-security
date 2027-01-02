package com.zifang.z.security.telemetry.core.engine;

import com.zifang.z.security.telemetry.core.domain.EndpointEvent;
import com.zifang.z.security.telemetry.core.domain.EventCategory;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EventDeduplicatorTest {

    private static EndpointEvent event(String action, String object, Map<String, String> attributes) {
        return new EndpointEvent("", "dev-1", Instant.ofEpochMilli(1700000000000L), EventCategory.CONFIG,
                action, "config", object, "SUCCESS", attributes, "config-drift");
    }

    @Test
    void sameFactTwiceIsDeduplicated() {
        EventDeduplicator deduplicator = new EventDeduplicator();

        List<EndpointEvent> first = deduplicator.deduplicate(List.of(event("HASH", "/etc/passwd", Map.of("sha256", "aa"))));
        List<EndpointEvent> second = deduplicator.deduplicate(List.of(event("HASH", "/etc/passwd", Map.of("sha256", "aa"))));

        assertEquals(1, first.size());
        assertTrue(second.isEmpty(), "同一事实不应重复上报");
    }

    @Test
    void changedAttributesAreReportedAsChange() {
        EventDeduplicator deduplicator = new EventDeduplicator();

        deduplicator.deduplicate(List.of(event("HASH", "/etc/passwd", Map.of("sha256", "aa"))));
        List<EndpointEvent> changed = deduplicator.deduplicate(List.of(event("HASH", "/etc/passwd", Map.of("sha256", "bb"))));

        assertEquals(1, changed.size());
        assertEquals("CHANGE", changed.get(0).action());
        assertEquals("bb", changed.get(0).attributes().get("sha256"));
    }

    @Test
    void eventIdIsDerivedAndStable() {
        EventDeduplicator deduplicator = new EventDeduplicator();

        List<EndpointEvent> events = deduplicator.deduplicate(List.of(event("HASH", "/etc/passwd", Map.of("sha256", "aa"))));

        String id = events.get(0).eventId();
        assertTrue(id != null && id.length() == 32, "事件 id 应为 32 位派生标识: " + id);
    }

    @Test
    void differentFactsGetDifferentIds() {
        EventDeduplicator deduplicator = new EventDeduplicator();

        List<EndpointEvent> events = deduplicator.deduplicate(List.of(
                event("HASH", "/etc/passwd", Map.of("sha256", "aa")),
                event("HASH", "/etc/group", Map.of("sha256", "aa"))));

        assertEquals(2, events.size());
        assertNotEquals(events.get(0).eventId(), events.get(1).eventId());
    }

    @Test
    void attributeOrderDoesNotChangeId() {
        EndpointEvent left = new EndpointEvent("", "dev-1", Instant.ofEpochMilli(1L), EventCategory.CONFIG,
                "HASH", "config", "/etc/passwd", "SUCCESS", Map.of("a", "1", "b", "2"), "config-drift");
        EndpointEvent right = new EndpointEvent("", "dev-1", Instant.ofEpochMilli(1L), EventCategory.CONFIG,
                "HASH", "config", "/etc/passwd", "SUCCESS", Map.of("b", "2", "a", "1"), "config-drift");

        assertEquals(EventIdFactory.idOf(left), EventIdFactory.idOf(right));
    }
}
