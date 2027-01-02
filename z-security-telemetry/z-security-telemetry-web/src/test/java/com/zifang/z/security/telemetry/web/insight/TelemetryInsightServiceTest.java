package com.zifang.z.security.telemetry.web.insight;

import com.zifang.z.security.telemetry.core.domain.EndpointEvent;
import com.zifang.z.security.telemetry.core.domain.EventCategory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 终端遥测数据计算（z-etl 聚合管道）验收。
 *
 * @author zifang
 */
class TelemetryInsightServiceTest {

    private final TelemetryInsightService service = new TelemetryInsightService();
    private static final Instant T0 = Instant.parse("2026-12-15T00:00:00Z");

    private static EndpointEvent event(EventCategory category, String source, String outcome) {
        return EndpointEvent.of("", "dev-1", T0, category, "ACTION", "subject", "object",
                outcome, Map.of(), source);
    }

    @Test
    @DisplayName("按类别 × 采集源汇总：事件数 / 失败数由 z-etl 管道算出")
    void summarizeByCategoryAndSource() {
        List<EndpointEvent> events = new ArrayList<>();
        events.add(event(EventCategory.PROCESS, "process", "SUCCESS"));
        events.add(event(EventCategory.PROCESS, "process", "SUCCESS"));
        events.add(event(EventCategory.PROCESS, "config-drift", "FAILURE"));
        events.add(event(EventCategory.LOGIN, "login", "SUCCESS"));

        List<Map<String, Object>> rows = service.summarize(events);

        assertEquals(3, rows.size(), "三个 类别×来源 分组：" + rows);
        assertEquals("LOGIN", rows.get(0).get("category"));
        assertEquals("login", rows.get(0).get("source"));
        assertEquals(1L, rows.get(0).get("events"));
        assertEquals(0L, rows.get(0).get("failures"));

        assertEquals("PROCESS", rows.get(1).get("category"));
        assertEquals("config-drift", rows.get(1).get("source"));
        assertEquals(1L, rows.get(1).get("events"));
        assertEquals(1L, rows.get(1).get("failures"));

        assertEquals("PROCESS", rows.get(2).get("category"));
        assertEquals("process", rows.get(2).get("source"));
        assertEquals(2L, rows.get(2).get("events"));
        assertEquals(0L, rows.get(2).get("failures"));
    }

    @Test
    @DisplayName("overview：总数 / 失败数 / 类别分布 / 来源分布")
    void overview() {
        List<EndpointEvent> events = new ArrayList<>();
        events.add(event(EventCategory.PROCESS, "process", "SUCCESS"));
        events.add(event(EventCategory.PROCESS, "config-drift", "FAILURE"));
        events.add(event(EventCategory.LOGIN, "login", "SUCCESS"));

        Map<String, Object> view = service.overview(events);

        assertEquals(3L, view.get("events"));
        assertEquals(1L, view.get("failures"));
        @SuppressWarnings("unchecked")
        Map<String, Long> byCategory = (Map<String, Long>) view.get("byCategory");
        assertEquals(2L, byCategory.get("PROCESS"));
        assertEquals(1L, byCategory.get("LOGIN"));
        @SuppressWarnings("unchecked")
        Map<String, Long> bySource = (Map<String, Long>) view.get("bySource");
        assertEquals(1L, bySource.get("process"));
        assertEquals(1L, bySource.get("login"));
        assertEquals(1L, bySource.get("config-drift"));
        assertEquals(3, ((List<?>) view.get("rows")).size());
    }

    @Test
    @DisplayName("空事件 ⇒ 空汇总，不炸")
    void emptyEvents() {
        assertTrue(service.summarize(new ArrayList<>()).isEmpty());
        assertEquals(0L, service.overview(null).get("events"));
    }

    @Test
    @DisplayName("采集源缺失 ⇒ 归 unknown")
    void missingSource() {
        List<EndpointEvent> events = new ArrayList<>();
        events.add(event(EventCategory.SYSTEM, null, "SUCCESS"));
        List<Map<String, Object>> rows = service.summarize(events);
        assertEquals(1, rows.size());
        assertEquals("unknown", rows.get(0).get("source"));
    }
}
