package com.zifang.z.security.redteam.core.domain;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DomainModelTest {

    @Test
    void detectionModeKnowsWhatCountsAsAlerting() {
        assertFalse(DetectionMode.LOG_ONLY.alerting());
        assertTrue(DetectionMode.ALERT.alerting());
        assertTrue(DetectionMode.BLOCK.alerting());
        assertTrue(DetectionMode.ISOLATE.alerting());
    }

    @Test
    void detectionModeRankOrdersStrength() {
        assertTrue(DetectionMode.BLOCK.rank() > DetectionMode.ALERT.rank());
        assertTrue(DetectionMode.ALERT.rank() > DetectionMode.LOG_ONLY.rank());
    }

    @Test
    void coverageStatusTreatsPartialAsGap() {
        assertTrue(CoverageStatus.COVERED.isCovered());
        assertFalse(CoverageStatus.PARTIAL.isCovered());
        assertFalse(CoverageStatus.UNCOVERED.isCovered());
    }

    @Test
    void hypothesisRequiresTechniques() {
        assertThrows(IllegalArgumentException.class, () -> new ThreatHypothesis(
                "H1", "名", "P1", "描述", List.of(), List.of(), List.of(), 5));
    }

    @Test
    void profilePriorityMustBeInRange() {
        assertThrows(IllegalArgumentException.class, () -> new ThreatProfile(
                "P1", "名", "描述", "动机", List.of(), List.of(), 0));
        assertThrows(IllegalArgumentException.class, () -> new ThreatProfile(
                "P1", "名", "描述", "动机", List.of(), List.of(), 11));
    }

    @Test
    void capabilityRequiresTechniqueBinding() {
        assertThrows(IllegalArgumentException.class, () -> new DetectionCapability(
                "C1", "标题", " ", List.of(), DetectionMode.ALERT, "PROCESS", null));
    }

    @Test
    void tacticResolvesByEnglishName() {
        assertEquals(Tactic.EXECUTION, Tactic.fromName("Execution"));
        assertEquals(Tactic.EXECUTION, Tactic.fromName("execution"));
        assertEquals(null, Tactic.fromName("NotATactic"));
        assertEquals(null, Tactic.fromName(null));
    }

    @Test
    void assessmentWithoutStatusIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> new CoverageAssessment(
                "T1059", null, List.of(), List.of(), List.of(), List.of()));
    }

    @Test
    void attackPathRequiresBoundary() {
        assertThrows(IllegalArgumentException.class, () -> new AttackPath("H1", List.of(), " "));
    }
}
