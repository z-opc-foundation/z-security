package com.zifang.z.security.threatmodel.core.engine;

import com.zifang.z.security.threatmodel.core.domain.DreadScore;
import com.zifang.z.security.threatmodel.core.domain.Mitigation;
import com.zifang.z.security.threatmodel.core.domain.MitigationStatus;
import com.zifang.z.security.threatmodel.core.domain.MitigationType;
import com.zifang.z.security.threatmodel.core.domain.RiskLevel;
import com.zifang.z.security.threatmodel.core.domain.SecurityControlMatrix;
import com.zifang.z.security.threatmodel.core.domain.Threat;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CoverageAnalyzerTest {

    private final CoverageAnalyzer analyzer = new CoverageAnalyzer();

    private static Threat threat(String id, int score) {
        return new Threat(id, com.zifang.z.security.threatmodel.core.domain.StrideCategory.SPOOFING,
                "P1", "F1", "向量", "描述",
                new DreadScore(score, score, score, score, score), 50, true);
    }

    private static Mitigation mitigation(String id, String threatId, MitigationStatus status) {
        return new Mitigation(id, List.of(threatId), List.of("做法"), MitigationType.PREVENT, "owner", status);
    }

    @Test
    void threatsWithoutMitigationAreUncovered() {
        List<Threat> threats = List.of(threat("TH-001", 8), threat("TH-002", 5));
        SecurityControlMatrix matrix = analyzer.build(threats, List.of(mitigation("M1", "TH-001", MitigationStatus.IMPLEMENTED)));
        assertEquals(List.of("TH-002"), matrix.uncoveredThreats());
        assertEquals(50, matrix.coverageRatio());
    }

    @Test
    void plannedMitigationCountsAsOwnedButNotEffective() {
        List<Threat> threats = List.of(threat("TH-001", 8));
        SecurityControlMatrix matrix = analyzer.build(threats, List.of(mitigation("M1", "TH-001", MitigationStatus.PLANNED)));
        assertTrue(matrix.uncoveredThreats().isEmpty(), "有措施（哪怕未落实）也算有归属");
        assertFalse(matrix.effectivelyCovered("TH-001"), "未落实的措施不算真正覆盖");
        assertEquals(List.of("TH-001"), analyzer.effectivelyUncovered(matrix));
    }

    @Test
    void criticalGapsAreSortedBySeverity() {
        List<Threat> threats = List.of(threat("TH-LOW", 2), threat("TH-HIGH", 9), threat("TH-MID", 5));
        SecurityControlMatrix matrix = analyzer.build(threats, List.of());
        List<Threat> gaps = analyzer.criticalGaps(matrix);
        assertEquals("TH-HIGH", gaps.get(0).id());
        assertEquals(3, gaps.size());
    }

    @Test
    void emptyThreatListGivesFullCoverage() {
        SecurityControlMatrix matrix = analyzer.build(List.of(), List.of());
        assertEquals(100, matrix.coverageRatio());
    }

    @Test
    void dreadScoreMustBeInRange() {
        assertThrows(IllegalArgumentException.class, () -> new DreadScore(11, 5, 5, 5, 5));
        assertThrows(IllegalArgumentException.class, () -> new DreadScore(0, 5, 5, 5, 5));
    }

    @Test
    void riskLevelMapping() {
        assertEquals(RiskLevel.CRITICAL, RiskLevel.fromScore(8));
        assertEquals(RiskLevel.HIGH, RiskLevel.fromScore(5));
        assertEquals(RiskLevel.MEDIUM, RiskLevel.fromScore(3));
    }

    @Test
    void mitigationMustReferenceAtLeastOneThreat() {
        assertThrows(IllegalArgumentException.class,
                () -> new Mitigation("M0", List.of(), List.of("x"), MitigationType.PREVENT, "o", MitigationStatus.PLANNED));
    }
}
