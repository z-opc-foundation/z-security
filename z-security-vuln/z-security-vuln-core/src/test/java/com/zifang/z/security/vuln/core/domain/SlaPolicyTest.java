package com.zifang.z.security.vuln.core.domain;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SlaPolicyTest {

    private final SlaPolicy policy = SlaPolicy.builtin();

    @Test
    void builtinTableMapsSeverityTimesCriticality() {
        assertEquals(7, policy.slaDays(Severity.CRITICAL, AssetCriticality.HIGH, false, false));
        assertEquals(15, policy.slaDays(Severity.CRITICAL, AssetCriticality.MEDIUM, false, false));
        assertEquals(30, policy.slaDays(Severity.CRITICAL, AssetCriticality.LOW, false, false));
        assertEquals(15, policy.slaDays(Severity.HIGH, AssetCriticality.HIGH, false, false));
        assertEquals(30, policy.slaDays(Severity.HIGH, AssetCriticality.MEDIUM, false, false));
        assertEquals(45, policy.slaDays(Severity.HIGH, AssetCriticality.LOW, false, false));
        assertEquals(30, policy.slaDays(Severity.MEDIUM, AssetCriticality.HIGH, false, false));
        assertEquals(45, policy.slaDays(Severity.MEDIUM, AssetCriticality.MEDIUM, false, false));
        assertEquals(60, policy.slaDays(Severity.MEDIUM, AssetCriticality.LOW, false, false));
        assertEquals(60, policy.slaDays(Severity.LOW, AssetCriticality.HIGH, false, false));
        assertEquals(90, policy.slaDays(Severity.LOW, AssetCriticality.MEDIUM, false, false));
        assertEquals(120, policy.slaDays(Severity.LOW, AssetCriticality.LOW, false, false));
    }

    @Test
    void kevOrExploitHalvesRoundedUp() {
        // 7 / 2 = 3.5 ⇒ 向上取整 4
        assertEquals(4, policy.slaDays(Severity.CRITICAL, AssetCriticality.HIGH, true, false));
        assertEquals(4, policy.slaDays(Severity.CRITICAL, AssetCriticality.HIGH, false, true));
        // 两项同时命中只减一次（不叠乘）
        assertEquals(4, policy.slaDays(Severity.CRITICAL, AssetCriticality.HIGH, true, true));
        // 30 / 2 = 15
        assertEquals(15, policy.slaDays(Severity.HIGH, AssetCriticality.MEDIUM, true, false));
        // 45 / 2 = 22.5 ⇒ 23
        assertEquals(23, policy.slaDays(Severity.HIGH, AssetCriticality.LOW, false, true));
        // 120 / 2 = 60
        assertEquals(60, policy.slaDays(Severity.LOW, AssetCriticality.LOW, true, true));
    }

    @Test
    void unknownSeverityGetsNoSla() {
        assertNull(policy.slaDays(Severity.UNKNOWN, AssetCriticality.HIGH, true, true));
        assertNull(policy.dueAt(Instant.parse("2026-11-01T00:00:00Z"), Severity.UNKNOWN,
                AssetCriticality.HIGH, true, true));
        // 无 CVSS 不猜：即使 KEV/exploit 也不能「顺手定个高」出来
    }

    @Test
    void dueAtUsesNaturalDays() {
        Instant at = Instant.parse("2026-11-01T08:00:00Z");
        Instant due = policy.dueAt(at, Severity.CRITICAL, AssetCriticality.HIGH, true, true);
        assertNotNull(due);
        assertEquals(4, ChronoUnit.DAYS.between(at, due));

        Instant low = policy.dueAt(at, Severity.LOW, AssetCriticality.LOW, false, false);
        assertEquals(120, ChronoUnit.DAYS.between(at, low));
    }

    @Test
    void tableAndRuleAreExposed() {
        assertTrue(policy.table().containsKey("CRITICAL"));
        assertEquals(7, policy.table().get("CRITICAL").get("HIGH"));
        assertTrue(policy.table().get("CRITICAL").containsKey("MEDIUM"));
        assertEquals(30, policy.table().get("CRITICAL").get("LOW"));
        assertTrue(policy.shortenRule().contains("减半"));
        assertTrue(policy.shortenRule().contains("不自动给 SLA"));
    }
}
