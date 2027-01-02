package com.zifang.z.security.compliance.core.domain;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 领域枚举与模型校验口径验收。
 */
class ComplianceDomainTest {

    @Test
    void frameworkParseAndDefaults() {
        assertEquals(ComplianceFramework.DJCP_2_0, ComplianceFramework.parse("DJCP_2_0"));
        assertEquals(ComplianceFramework.ISO_27001, ComplianceFramework.parse("iso_27001"));
        assertEquals(ComplianceFramework.DJCP_2_0, ComplianceFramework.parse("等保2.0"));
        assertEquals(3, ComplianceFramework.DJCP_2_0.defaultLevel(), "等保默认 LEVEL_3");
        assertEquals(0, ComplianceFramework.ISO_27001.defaultLevel());

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> ComplianceFramework.parse("GDPR"));
        assertTrue(e.getMessage().contains("未知合规框架"), e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> ComplianceFramework.parse(" "));
    }

    @Test
    void severityWeightOrderingAndMax() {
        assertEquals(4, EvidenceSeverity.CRITICAL.weight());
        assertEquals(0, EvidenceSeverity.INFO.weight());
        assertTrue(EvidenceSeverity.CRITICAL.weight() > EvidenceSeverity.HIGH.weight());
        assertEquals(EvidenceSeverity.CRITICAL, EvidenceSeverity.max(EvidenceSeverity.HIGH, EvidenceSeverity.CRITICAL));
        assertEquals(EvidenceSeverity.HIGH, EvidenceSeverity.max(EvidenceSeverity.HIGH, EvidenceSeverity.LOW));
        assertEquals("高", EvidenceSeverity.HIGH.label());
        assertThrows(IllegalArgumentException.class, () -> EvidenceSeverity.parse("BLOCKER"));
    }

    @Test
    void assessmentStatusSemantics() {
        assertTrue(AssessmentStatus.COMPLIANT.assessed());
        assertTrue(AssessmentStatus.PARTIAL.assessed());
        assertTrue(AssessmentStatus.NON_COMPLIANT.assessed());
        assertFalse(AssessmentStatus.NOT_ASSESSED.assessed(), "未评估不计入 passRate 分母");
        assertTrue(AssessmentStatus.NOT_ASSESSED.gap(), "未评估是缺口");
        assertFalse(AssessmentStatus.COMPLIANT.gap());
        assertEquals("未评估", AssessmentStatus.NOT_ASSESSED.label());
    }

    @Test
    void controlItemValidationAndApplicability() {
        ControlItem c = new ControlItem("X-1", ComplianceFramework.DJCP_2_0, "标题", "要求", "分类", 3,
                EvidenceSeverity.HIGH, List.of("k"), null);
        assertTrue(c.appliesTo(3));
        assertTrue(c.appliesTo(4));
        assertFalse(c.appliesTo(2));
        assertTrue(new ControlItem("X-2", ComplianceFramework.ISO_27001, "标题", "要求", "分类", 0,
                EvidenceSeverity.LOW, List.of(), null).appliesTo(2), "minLevel=0 全等级通用");

        assertThrows(IllegalArgumentException.class, () -> new ControlItem("", ComplianceFramework.DJCP_2_0,
                "t", "r", "c", 3, EvidenceSeverity.HIGH, List.of(), null));
        assertThrows(IllegalArgumentException.class, () -> new ControlItem("X-1", ComplianceFramework.DJCP_2_0,
                "t", "r", "c", 9, EvidenceSeverity.HIGH, List.of(), null));
        assertThrows(IllegalArgumentException.class, () -> new ControlItem("X-1", ComplianceFramework.DJCP_2_0,
                "t", "r", "c", 3, EvidenceSeverity.HIGH, List.of(" "), null));
    }

    @Test
    void findingEvidenceValidationAndReference() {
        FindingEvidence e = new FindingEvidence("E-1", "z-security-secret", "secret_management",
                EvidenceSeverity.HIGH, false, "明文 AK", "ci-pipeline", null);
        assertEquals("z-security-secret:E-1", e.reference());
        assertTrue(e.failed());
        assertFalse(e.passed());

        assertThrows(IllegalArgumentException.class, () -> new FindingEvidence("E-1", " ", "k",
                EvidenceSeverity.LOW, true, "v", null, null), "sourceRepo 必填（可追溯）");
        assertThrows(IllegalArgumentException.class, () -> new FindingEvidence("", "repo", "k",
                EvidenceSeverity.LOW, true, "v", null, null));
        assertThrows(IllegalArgumentException.class, () -> new FindingEvidence("E-1", "repo", "k",
                null, true, "v", null, null));
    }
}
