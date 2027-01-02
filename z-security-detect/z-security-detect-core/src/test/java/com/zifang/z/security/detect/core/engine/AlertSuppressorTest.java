package com.zifang.z.security.detect.core.engine;

import com.zifang.z.security.detect.core.domain.Detection;
import com.zifang.z.security.detect.core.domain.Severity;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class AlertSuppressorTest {

    private static Detection detection(String ruleId, String deviceId, long epochMilli) {
        return new Detection(ruleId + "@" + deviceId, ruleId, "标题", deviceId, Severity.HIGH, "T1049",
                List.of(), List.of("e-1"), Map.of(), Instant.ofEpochMilli(epochMilli), "建议", List.of());
    }

    @Test
    void sameRuleSameDeviceInsideWindowIsSuppressed() {
        AlertSuppressor suppressor = new AlertSuppressor(900L);

        List<Detection> kept = suppressor.suppress(List.of(
                detection("DET-A", "dev-1", 1_000L),
                detection("DET-A", "dev-1", 2_000L)));

        assertEquals(1, kept.size());
    }

    @Test
    void differentDeviceIsNotSuppressed() {
        AlertSuppressor suppressor = new AlertSuppressor(900L);

        List<Detection> kept = suppressor.suppress(List.of(
                detection("DET-A", "dev-1", 1_000L),
                detection("DET-A", "dev-2", 1_100L)));

        assertEquals(2, kept.size());
    }

    @Test
    void differentRuleIsNotSuppressed() {
        AlertSuppressor suppressor = new AlertSuppressor(900L);

        List<Detection> kept = suppressor.suppress(List.of(
                detection("DET-A", "dev-1", 1_000L),
                detection("DET-B", "dev-1", 1_100L)));

        assertEquals(2, kept.size());
    }

    @Test
    void afterWindowEndsNewAlertIsAllowed() {
        AlertSuppressor suppressor = new AlertSuppressor(900L);

        suppressor.suppress(List.of(detection("DET-A", "dev-1", 1_000L)));
        List<Detection> kept = suppressor.suppress(List.of(detection("DET-A", "dev-1", 1_000L + 901_000L)));

        assertEquals(1, kept.size());
    }
}
