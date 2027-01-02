package com.zifang.z.security.detect.core.engine;

import com.zifang.z.security.detect.core.domain.Detection;
import com.zifang.z.security.detect.core.domain.DetectionRule;
import com.zifang.z.security.detect.core.domain.EndpointEvent;
import com.zifang.z.security.detect.core.domain.EventCategory;
import com.zifang.z.security.detect.core.domain.Severity;
import com.zifang.z.security.detect.core.rule.RuleLoader;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DetectionEngineTest {

    private static DetectionRule rule(int threshold, int windowSeconds) {
        return new DetectionRule("DET-TEST-001", "测试规则", Severity.HIGH, "T1049", List.of("Discovery"),
                EventCategory.NETWORK,
                List.of(com.zifang.z.security.detect.core.domain.Condition.equals("action", "LISTEN")),
                windowSeconds, threshold, "处置建议", List.of("测试依据"));
    }

    private static EndpointEvent listen(long timestamp) {
        return new EndpointEvent("e-" + timestamp, "dev-1", timestamp, EventCategory.NETWORK, "LISTEN",
                "nginx", "*:8080", "SUCCESS", Map.of("port", "8080"));
    }

    @Test
    void thresholdInsideWindowProducesOneDetection() {
        DetectionEngine engine = new DetectionEngine(List.of(rule(3, 300)));

        List<EndpointEvent> events = new ArrayList<>();
        events.add(listen(1_000L));
        events.add(listen(2_000L));
        events.add(listen(3_000L));

        List<Detection> detections = engine.detect(events);

        assertEquals(1, detections.size());
        assertEquals(3, detections.get(0).matchedEventIds().size());
        assertEquals("dev-1", detections.get(0).deviceId());
        assertEquals("T1049", detections.get(0).technique());
    }

    @Test
    void belowThresholdProducesNoDetection() {
        DetectionEngine engine = new DetectionEngine(List.of(rule(5, 300)));

        List<Detection> detections = engine.detect(List.of(listen(1_000L), listen(2_000L)));

        assertTrue(detections.isEmpty());
    }

    @Test
    void eventsOutsideWindowDoNotAccumulate() {
        // 5 秒窗口，事件相隔 9 秒 ⇒ 每个窗口内只有 1 条，够不到阈值 3。
        DetectionEngine engine = new DetectionEngine(List.of(rule(3, 5)));

        List<Detection> detections = engine.detect(List.of(
                listen(1_000L), listen(10_000L), listen(20_000L)));

        assertTrue(detections.isEmpty(), "窗口外的事件不应累计");
    }

    @Test
    void onlyDeclaredDataSourceIsConsidered() {
        DetectionEngine engine = new DetectionEngine(List.of(rule(1, 300)));
        EndpointEvent login = new EndpointEvent("e-2", "dev-1", 1_000L, EventCategory.LOGIN, "LISTEN",
                "root", "tty", "SUCCESS", Map.of());

        assertTrue(engine.detect(List.of(login)).isEmpty());
    }

    @Test
    void builtinRulesLoadAndAreQualified() {
        List<DetectionRule> rules = RuleLoader.loadBuiltin();

        assertTrue(rules.size() >= 5, "内置规则条数不足: " + rules.size());
        for (DetectionRule rule : rules) {
            assertTrue(rule.recommendation() != null && !rule.recommendation().isBlank(), "缺处置建议: " + rule.id());
            assertTrue(!rule.references().isEmpty(), "缺依据: " + rule.id());
            assertTrue(rule.id().matches("^DET-[A-Z0-9]+-\\d{3}$"), "规则 id 不规范: " + rule.id());
        }
    }
}
