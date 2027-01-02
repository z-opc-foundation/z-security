package com.zifang.z.security.redteam.core.engine;

import com.zifang.z.security.redteam.core.domain.CoverageAssessment;
import com.zifang.z.security.redteam.core.domain.CoverageStatus;
import com.zifang.z.security.redteam.core.domain.DetectionCapability;
import com.zifang.z.security.redteam.core.domain.DetectionMode;
import com.zifang.z.security.redteam.core.domain.ThreatHypothesis;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CoverageAnalyzerTest {

    private final ThreatProfileCatalog catalog = ThreatProfileCatalog.builtin();
    private final CoverageAnalyzer analyzer = new CoverageAnalyzer(catalog);

    private static DetectionCapability cap(String id, String technique, List<String> tactics, DetectionMode mode) {
        return new DetectionCapability(id, "能力 " + id, technique, tactics, mode, "PROCESS", null);
    }

    private static ThreatHypothesis hypothesis(String... techniques) {
        return new ThreatHypothesis("H-T", "测试假设", "PROF-RANSOMWARE", "描述",
                List.of(techniques), List.of("信号"), List.of("判定标准"), 5);
    }

    @Test
    void techniqueWithoutCapabilityIsUncovered() {
        List<CoverageAssessment> result = analyzer.assess(hypothesis("T1003"), List.of());
        assertEquals(1, result.size());
        assertEquals(CoverageStatus.UNCOVERED, result.get(0).status());
        assertTrue(result.get(0).hasGap());
        assertFalse(result.get(0).gaps().isEmpty());
    }

    @Test
    void logOnlyCapabilityIsPartialNotCovered() {
        // 只留痕不告警 —— 算部分覆盖，不算已覆盖。
        List<CoverageAssessment> result = analyzer.assess(
                hypothesis("T1059"),
                List.of(cap("C1", "T1059", List.of("Execution"), DetectionMode.LOG_ONLY)));
        assertEquals(CoverageStatus.PARTIAL, result.get(0).status());
        assertTrue(result.get(0).gaps().get(0).contains("留痕"));
    }

    @Test
    void alertingCapabilityWithFullTacticsIsCovered() {
        List<CoverageAssessment> result = analyzer.assess(
                hypothesis("T1059"),
                List.of(cap("C1", "T1059", List.of("Execution"), DetectionMode.ALERT)));
        assertEquals(CoverageStatus.COVERED, result.get(0).status());
        assertFalse(result.get(0).hasGap());
    }

    @Test
    void missingTacticDowngradesToPartial() {
        // T1543 涉及 Persistence + Privilege Escalation，能力只盯 Persistence。
        List<CoverageAssessment> result = analyzer.assess(
                hypothesis("T1543"),
                List.of(cap("C1", "T1543", List.of("Persistence"), DetectionMode.ALERT)));
        assertEquals(CoverageStatus.PARTIAL, result.get(0).status());
        assertTrue(result.get(0).missingTactics().contains("Privilege Escalation"));
    }

    @Test
    void capabilityWithoutTacticsCoversWholeTechnique() {
        // 登记口径宽松时不能反过来判成缺口。
        List<CoverageAssessment> result = analyzer.assess(
                hypothesis("T1543"),
                List.of(cap("C1", "T1543", List.of(), DetectionMode.ALERT)));
        assertEquals(CoverageStatus.COVERED, result.get(0).status());
        assertTrue(result.get(0).missingTactics().isEmpty());
    }

    @Test
    void multipleCapabilitiesMerge() {
        List<CoverageAssessment> result = analyzer.assess(
                hypothesis("T1543"),
                List.of(cap("C1", "T1543", List.of("Persistence"), DetectionMode.LOG_ONLY),
                        cap("C2", "T1543", List.of("Persistence", "Privilege Escalation"), DetectionMode.ALERT)));
        assertEquals(CoverageStatus.COVERED, result.get(0).status());
        assertEquals(List.of("C1", "C2"), result.get(0).capabilities());
    }

    @Test
    void everyHypothesisTechniqueGetsAnAssessment() {
        ThreatHypothesis h = catalog.hypothesis("HYP-RANSOM-001").orElseThrow();
        List<CoverageAssessment> result = analyzer.assess(h, List.of());
        assertEquals(h.techniqueIds().size(), result.size());
        assertTrue(result.stream().allMatch(CoverageAssessment::hasGap));
    }
}
