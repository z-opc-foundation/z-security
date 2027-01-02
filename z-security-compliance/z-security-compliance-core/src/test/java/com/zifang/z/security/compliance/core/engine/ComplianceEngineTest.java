package com.zifang.z.security.compliance.core.engine;

import com.zifang.z.security.compliance.core.domain.AssessmentStatus;
import com.zifang.z.security.compliance.core.domain.ComplianceFramework;
import com.zifang.z.security.compliance.core.domain.ComplianceReport;
import com.zifang.z.security.compliance.core.domain.ControlAssessment;
import com.zifang.z.security.compliance.core.domain.ControlItem;
import com.zifang.z.security.compliance.core.domain.EvidenceSeverity;
import com.zifang.z.security.compliance.core.domain.FindingEvidence;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 评估引擎验收：四态判定 / 等级过滤 / passRate 分母口径 / 多框架 / 缺口与严重度 / 可追溯 / 非法输入。
 */
class ComplianceEngineTest {

    private final ComplianceEngine engine = new ComplianceEngine();

    private static ControlItem control(String id, ComplianceFramework fw, int minLevel, String category, String... kinds) {
        return new ControlItem(id, fw, "标题-" + id, "要求-" + id, category, minLevel, EvidenceSeverity.HIGH,
                List.of(kinds), "指引-" + id);
    }

    private static FindingEvidence ev(String id, String kind, boolean passed, EvidenceSeverity sev) {
        return new FindingEvidence(id, "z-security-baseline", kind, sev, passed, "观察值-" + id, "res-" + id, null);
    }

    private static ControlAssessment find(ComplianceReport report, String controlId) {
        return report.assessments().stream()
                .filter(a -> a.controlId().equals(controlId)).findFirst().orElseThrow();
    }

    @Test
    void fourStatesDecision() {
        List<ControlItem> controls = List.of(
                control("C-COMPLIANT", ComplianceFramework.DJCP_2_0, 3, "甲", "k_pass"),
                control("C-NON", ComplianceFramework.DJCP_2_0, 3, "甲", "k_fail"),
                control("C-PARTIAL", ComplianceFramework.DJCP_2_0, 3, "甲", "k_pass", "k_fail"),
                control("C-NONE", ComplianceFramework.DJCP_2_0, 3, "甲", "k_missing"));
        List<FindingEvidence> evidence = List.of(
                ev("E-1", "k_pass", true, EvidenceSeverity.LOW),
                ev("E-2", "k_fail", false, EvidenceSeverity.HIGH));
        ComplianceReport report = engine.assess(controls, evidence, ComplianceFramework.DJCP_2_0, 3);

        assertEquals(AssessmentStatus.COMPLIANT, find(report, "C-COMPLIANT").status());
        assertEquals(AssessmentStatus.NON_COMPLIANT, find(report, "C-NON").status());
        assertEquals(AssessmentStatus.PARTIAL, find(report, "C-PARTIAL").status());
        assertEquals(AssessmentStatus.NOT_ASSESSED, find(report, "C-NONE").status());
        assertEquals(1, report.compliant());
        assertEquals(1, report.partial());
        assertEquals(1, report.nonCompliant());
        assertEquals(1, report.notAssessed());
    }

    @Test
    void noEvidenceMeansNotAssessedNeverCompliant() {
        List<ControlItem> controls = List.of(control("C-1", ComplianceFramework.DJCP_2_0, 3, "甲", "k_a"));
        ComplianceReport report = engine.assess(controls, List.of(), ComplianceFramework.DJCP_2_0, 3);

        assertEquals(AssessmentStatus.NOT_ASSESSED, find(report, "C-1").status());
        assertEquals(0, report.compliant(), "无证据绝不能算合规");
        assertEquals(0, report.nonCompliant(), "无证据也不能算不合规");
        assertEquals(1, report.notAssessed());
        assertEquals(0, report.assessed());
        assertEquals(0.0, report.passRate(), 1e-9, "分母为 0 ⇒ passRate 0");
        assertEquals(1, report.notAssessedAssessments().size());
        assertTrue(find(report, "C-1").gap().contains("未提供证据"));
    }

    @Test
    void partialBoundaryPassedPlusFailedIsPartial() {
        List<ControlItem> controls = List.of(control("C-1", ComplianceFramework.DJCP_2_0, 3, "甲", "k_a"));
        List<FindingEvidence> two = List.of(
                ev("E-1", "k_a", true, EvidenceSeverity.LOW),
                ev("E-2", "k_a", false, EvidenceSeverity.HIGH));
        assertEquals(AssessmentStatus.PARTIAL,
                engine.assess(controls, two, ComplianceFramework.DJCP_2_0, 3).assessments().get(0).status());

        // 去掉通过证据 ⇒ NON_COMPLIANT
        List<FindingEvidence> onlyFailed = List.of(ev("E-2", "k_a", false, EvidenceSeverity.HIGH));
        assertEquals(AssessmentStatus.NON_COMPLIANT,
                engine.assess(controls, onlyFailed, ComplianceFramework.DJCP_2_0, 3).assessments().get(0).status());

        // 仅通过证据 ⇒ COMPLIANT
        List<FindingEvidence> onlyPassed = List.of(ev("E-1", "k_a", true, EvidenceSeverity.LOW));
        assertEquals(AssessmentStatus.COMPLIANT,
                engine.assess(controls, onlyPassed, ComplianceFramework.DJCP_2_0, 3).assessments().get(0).status());
    }

    @Test
    void levelFilterExcludesInapplicableControlsAndDefaultsToLevel3() {
        List<ControlItem> controls = List.of(
                control("C-L2", ComplianceFramework.DJCP_2_0, 2, "甲", "k_a"),
                control("C-L3", ComplianceFramework.DJCP_2_0, 3, "甲", "k_a"),
                control("C-L4", ComplianceFramework.DJCP_2_0, 4, "甲", "k_a"),
                control("C-ANY", ComplianceFramework.DJCP_2_0, 0, "甲", "k_a"));
        List<FindingEvidence> evidence = List.of(ev("E-1", "k_a", true, EvidenceSeverity.LOW));

        // 默认等级（等保 LEVEL_3）
        ComplianceReport def = engine.assess(controls, evidence, ComplianceFramework.DJCP_2_0);
        assertEquals(3, def.targetLevel());
        assertEquals(3, def.applicableControls(), "L2 + L3 + ANY 纳入，L4 不适用");
        assertFalse(def.assessments().stream().anyMatch(a -> a.controlId().equals("C-L4")));

        // LEVEL_2 ⇒ 只有 L2 + ANY
        ComplianceReport l2 = engine.assess(controls, evidence, ComplianceFramework.DJCP_2_0, 2);
        assertEquals(2, l2.applicableControls());
        assertEquals(4, l2.totalControls(), "不适用项不计入，但库内总数照实给出");

        // LEVEL_4 ⇒ 全量 4 项
        ComplianceReport l4 = engine.assess(controls, evidence, ComplianceFramework.DJCP_2_0, 4);
        assertEquals(4, l4.applicableControls());
    }

    @Test
    void passRateDenominatorOnlyCountsAssessed() {
        List<ControlItem> controls = List.of(
                control("C-1", ComplianceFramework.DJCP_2_0, 3, "甲", "k_pass"),
                control("C-2", ComplianceFramework.DJCP_2_0, 3, "甲", "k_fail"),
                control("C-3", ComplianceFramework.DJCP_2_0, 3, "甲", "k_pass", "k_fail"),
                control("C-4", ComplianceFramework.DJCP_2_0, 3, "甲", "k_missing"),
                control("C-5", ComplianceFramework.DJCP_2_0, 3, "甲", "k_missing2"));
        List<FindingEvidence> evidence = List.of(
                ev("E-1", "k_pass", true, EvidenceSeverity.LOW),
                ev("E-2", "k_fail", false, EvidenceSeverity.HIGH));
        ComplianceReport report = engine.assess(controls, evidence, ComplianceFramework.DJCP_2_0, 3);

        assertEquals(3, report.assessed(), "分母 = compliant + partial + nonCompliant");
        assertEquals(2, report.notAssessed(), "未评估单列、不进分母");
        assertEquals(1.0 / 3.0, report.passRate(), 1e-4, "1 / 3（不是 1 / 5）");
        assertTrue(report.rateBasis().contains("未评估"));
        assertTrue(report.rateBasis().contains("不计入分母"));
    }

    @Test
    void multipleFrameworksAreIsolated() {
        List<ControlItem> controls = List.of(
                control("D-1", ComplianceFramework.DJCP_2_0, 3, "甲", "k_a"),
                control("I-1", ComplianceFramework.ISO_27001, 0, "乙", "k_a"));
        List<FindingEvidence> evidence = List.of(ev("E-1", "k_a", true, EvidenceSeverity.LOW));

        ComplianceReport djcp = engine.assess(controls, evidence, ComplianceFramework.DJCP_2_0, 3);
        assertEquals(1, djcp.totalControls());
        assertEquals("D-1", djcp.assessments().get(0).controlId());

        ComplianceReport iso = engine.assess(controls, evidence, ComplianceFramework.ISO_27001);
        assertEquals(0, iso.targetLevel(), "ISO 不区分等级");
        assertEquals(1, iso.totalControls());
        assertEquals("I-1", iso.assessments().get(0).controlId());
        assertEquals(AssessmentStatus.COMPLIANT, iso.assessments().get(0).status());
    }

    @Test
    void gapsSeparatedAndSeverityDerivationTakesMax() {
        List<ControlItem> controls = List.of(
                control("C-OK", ComplianceFramework.DJCP_2_0, 3, "甲", "k_pass"),
                control("C-FAIL", ComplianceFramework.DJCP_2_0, 3, "甲", "k_fail"),
                control("C-GONE", ComplianceFramework.DJCP_2_0, 3, "甲", "k_missing"),
                control("C-PART", ComplianceFramework.DJCP_2_0, 3, "甲", "k_pass", "k_fail"));
        List<FindingEvidence> evidence = List.of(
                ev("E-1", "k_pass", true, EvidenceSeverity.LOW),
                ev("E-2", "k_fail", false, EvidenceSeverity.CRITICAL));
        ComplianceReport report = engine.assess(controls, evidence, ComplianceFramework.DJCP_2_0, 3);

        assertEquals(3, report.gapCount(), "缺口 = PARTIAL + NON_COMPLIANT + NOT_ASSESSED（不含 COMPLIANT）");
        assertTrue(report.gaps().stream().noneMatch(g -> g.controlId().equals("C-OK")));
        assertEquals(3, report.nonCompliantAssessments().size() + report.partialAssessments().size() + report.notAssessedAssessments().size());
        assertEquals(1, report.notAssessedAssessments().size());

        // 严重度派生：max(控制项声明 HIGH, 失败证据 CRITICAL) = CRITICAL（只升不降）
        assertEquals(EvidenceSeverity.CRITICAL, find(report, "C-FAIL").severity());
        assertEquals(EvidenceSeverity.CRITICAL, find(report, "C-PART").severity());
        // 未评估无失败证据 ⇒ 控制项声明值
        assertEquals(EvidenceSeverity.HIGH, find(report, "C-GONE").severity());
        assertEquals(2, report.bySeverity().get("CRITICAL"), "C-FAIL 与 C-PART 两个缺口都取到 CRITICAL");
    }

    @Test
    void conclusionsAreTraceableToSourceRepoAndEvidenceId() {
        List<ControlItem> controls = List.of(control("C-1", ComplianceFramework.DJCP_2_0, 3, "甲", "k_a"));
        List<FindingEvidence> evidence = List.of(
                new FindingEvidence("E-1", "z-security-network", "k_a", EvidenceSeverity.HIGH, false, "v1", "r1", null),
                new FindingEvidence("E-2", "z-security-secret", "k_a", EvidenceSeverity.MEDIUM, true, "v2", "r2", null));
        ComplianceReport report = engine.assess(controls, evidence, ComplianceFramework.DJCP_2_0, 3);
        ControlAssessment a = find(report, "C-1");

        assertEquals(List.of("z-security-network:E-1", "z-security-secret:E-2"), a.evidenceRefs());
        assertEquals(List.of("z-security-network:E-1"), a.failedRefs());
        assertEquals(1, a.passedCount());
        assertEquals(1, a.failedCount());
        assertEquals(2, a.matchedEvidence().size());
    }

    @Test
    void rejectsIllegalInputs() {
        List<ControlItem> controls = List.of(control("C-1", ComplianceFramework.DJCP_2_0, 3, "甲", "k_a"));
        assertThrows(IllegalArgumentException.class, () -> engine.assess(controls, List.of(), null, 3));
        assertThrows(IllegalArgumentException.class, () -> engine.assess(null, List.of(), ComplianceFramework.DJCP_2_0, 3));
        assertThrows(IllegalArgumentException.class, () -> engine.assess(controls, List.of(), ComplianceFramework.DJCP_2_0, 9));

        // 控制项编号重复 ⇒ 拒绝
        List<ControlItem> dup = List.of(
                control("C-1", ComplianceFramework.DJCP_2_0, 3, "甲", "k_a"),
                control("C-1", ComplianceFramework.DJCP_2_0, 3, "甲", "k_a"));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> engine.assess(dup, List.of(), ComplianceFramework.DJCP_2_0, 3));
        assertTrue(e.getMessage().contains("控制项编号重复"));
    }

    @Test
    void byCategorySummaryCounts() {
        List<ControlItem> controls = List.of(
                control("C-1", ComplianceFramework.DJCP_2_0, 3, "网络", "k_pass"),
                control("C-2", ComplianceFramework.DJCP_2_0, 3, "网络", "k_fail"),
                control("C-3", ComplianceFramework.DJCP_2_0, 3, "主机", "k_none"));
        List<FindingEvidence> evidence = List.of(
                ev("E-1", "k_pass", true, EvidenceSeverity.LOW),
                ev("E-2", "k_fail", false, EvidenceSeverity.HIGH));
        ComplianceReport report = engine.assess(controls, evidence, ComplianceFramework.DJCP_2_0, 3);

        ComplianceReport.CategorySummary net = report.byCategory().get("网络");
        assertEquals(2, net.total());
        assertEquals(1, net.compliant());
        assertEquals(1, net.nonCompliant());
        ComplianceReport.CategorySummary host = report.byCategory().get("主机");
        assertEquals(1, host.notAssessed());
        assertEquals(0, host.assessed());
        assertTrue(report.summaryView().containsKey("rateBasis"));
    }
}
