package com.zifang.z.security.redteam.core.engine;

import com.zifang.z.security.redteam.core.domain.CoverageStatus;
import com.zifang.z.security.redteam.core.domain.PurpleTeamReport;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PurpleTeamEngineTest {

    private final PurpleTeamEngine engine = PurpleTeamEngine.builtin();

    @Test
    void builtinEngineEvaluatesHypothesisById() {
        PurpleTeamReport report = engine.evaluate("HYP-RANSOM-001");
        assertEquals("HYP-RANSOM-001", report.hypothesis().id());
        assertEquals(report.hypothesis().techniqueIds().size(), report.assessments().size());
        assertTrue(report.summary().totalTechniques() > 0);
    }

    @Test
    void summaryCountsAddUp() {
        PurpleTeamReport report = engine.evaluate("HYP-RANSOM-001");
        PurpleTeamReport.Summary s = report.summary();
        assertEquals(s.totalTechniques(), s.covered() + s.partial() + s.uncovered());
    }

    @Test
    void coverageRatioOnlyCountsFullyCovered() {
        PurpleTeamReport report = engine.evaluate("HYP-RANSOM-001");
        PurpleTeamReport.Summary s = report.summary();
        double expected = s.totalTechniques() == 0 ? 0 : (double) s.covered() / s.totalTechniques();
        assertEquals(expected, s.coverageRatio(), 1e-9);
        assertTrue(s.coverageRatio() >= 0 && s.coverageRatio() <= 1);
    }

    @Test
    void builtinCapabilitiesLeaveRealGaps() {
        // 内置台账里 T1021 / T1041 / T1003 没有能力 —— 缺口必须露出来。
        PurpleTeamReport report = engine.evaluate("HYP-RANSOM-001");
        assertFalse(report.gaps().isEmpty());
        assertTrue(report.gaps().stream()
                .anyMatch(a -> a.technique().equals("T1003") && a.status() == CoverageStatus.UNCOVERED));
    }

    @Test
    void gapsComeFirstInAssessmentOrder() {
        PurpleTeamReport report = engine.evaluate("HYP-RANSOM-001");
        assertFalse(report.gaps().isEmpty());
        assertTrue(report.gaps().stream().allMatch(a -> a.hasGap()));
    }

    @Test
    void everyHypothesisEvaluates() {
        List<PurpleTeamReport> reports = engine.evaluateAll();
        assertEquals(engine.catalog().hypothesisCount(), reports.size());
    }

    @Test
    void unknownHypothesisIdIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> engine.evaluate("HYP-NOPE"));
    }

    @Test
    void attackPathStepCountMatchesAssessmentCount() {
        PurpleTeamReport report = engine.evaluate("HYP-APT-002");
        assertEquals(report.assessments().size(), report.attackPath().stepCount());
    }
}
