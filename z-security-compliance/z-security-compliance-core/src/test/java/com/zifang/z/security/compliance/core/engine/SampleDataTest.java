package com.zifang.z.security.compliance.core.engine;

import com.zifang.z.security.compliance.core.domain.AssessmentStatus;
import com.zifang.z.security.compliance.core.domain.ComplianceFramework;
import com.zifang.z.security.compliance.core.domain.ComplianceReport;
import com.zifang.z.security.compliance.core.domain.ComplianceSample;
import com.zifang.z.security.compliance.core.domain.ControlAssessment;
import com.zifang.z.security.compliance.core.domain.ControlItem;
import com.zifang.z.security.compliance.core.domain.EvidenceSeverity;
import com.zifang.z.security.compliance.core.domain.FindingEvidence;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 内置样例验收：控制项库两框架（等保 ≥12 项 / ISO ≥10 项）、多仓证据来源、四态固定期望。
 */
class SampleDataTest {

    private final ComplianceEngine engine = new ComplianceEngine();

    private static ControlAssessment find(ComplianceReport report, String controlId) {
        return report.assessments().stream()
                .filter(a -> a.controlId().equals(controlId)).findFirst().orElseThrow();
    }

    @Test
    void builtinControlsHaveTwoFrameworksWithRealControlNumbers() {
        ComplianceSample sample = ComplianceSampleLoader.builtinSample();
        List<ControlItem> djcp = sample.controlsOf(ComplianceFramework.DJCP_2_0);
        List<ControlItem> iso = sample.controlsOf(ComplianceFramework.ISO_27001);

        assertEquals(16, djcp.size(), "等保 2.0 控制项应 16 项（≥12）");
        assertEquals(13, iso.size(), "ISO 27001 控制项应 13 项（≥10）");
        assertTrue(djcp.size() >= 12);
        assertTrue(iso.size() >= 10);

        // 等保控制项带真实控制编号（8.1.x.x）
        assertTrue(djcp.stream().allMatch(c -> c.controlId().startsWith("DJCP-8.1.")));
        assertTrue(djcp.stream().anyMatch(c -> c.controlId().equals("DJCP-8.1.3.2")));
        assertTrue(djcp.stream().anyMatch(c -> c.controlId().equals("DJCP-8.1.4.8")));
        // ISO 带 Annex A 编号
        assertTrue(iso.stream().allMatch(c -> c.controlId().startsWith("ISO-A.")));
        assertTrue(iso.stream().anyMatch(c -> c.controlId().equals("ISO-A.9.4.1")));
        // 等保带等级差异：L4 项（可信验证）与 L2 项（物理访问 / 培训）
        assertTrue(djcp.stream().anyMatch(c -> c.minLevel() == 4));
        assertTrue(djcp.stream().anyMatch(c -> c.minLevel() == 2));
        // ISO 不区分等级
        assertTrue(iso.stream().allMatch(c -> c.minLevel() == 0));
    }

    @Test
    void builtinFindingsComeFromAtLeastFourSecurityRepos() {
        ComplianceSample sample = ComplianceSampleLoader.builtinSample();
        List<String> repos = sample.sourceRepos();
        assertTrue(repos.size() >= 4, "证据需来自至少 4 个安全仓，实际: " + repos);
        assertTrue(repos.contains("z-security-baseline"));
        assertTrue(repos.contains("z-security-network"));
        assertTrue(repos.contains("z-security-secret"));
        assertTrue(repos.contains("z-security-vuln"));
        assertTrue(repos.contains("z-security-cloud"));
        assertTrue(repos.contains("z-security-supplychain"));
        assertEquals(19, sample.findings().size());
        // 每个证据都带 sourceRepo + evidenceId，可追溯
        for (FindingEvidence e : sample.findings()) {
            assertNotNull(e.sourceRepo());
            assertNotNull(e.evidenceId());
            assertTrue(e.reference().contains(":"));
        }
    }

    @Test
    void djcpLevel3FixedExpectations() {
        ComplianceSample sample = ComplianceSampleLoader.builtinSample();
        ComplianceReport report = engine.assess(sample.controls(), sample.findings(), ComplianceFramework.DJCP_2_0);

        assertEquals(ComplianceFramework.DJCP_2_0, report.framework());
        assertEquals(3, report.targetLevel(), "默认 LEVEL_3");
        assertEquals(16, report.totalControls());
        assertEquals(15, report.applicableControls(), "L4 的 DJCP-8.1.3.6 不适用，其余 15 项纳入");
        assertEquals(6, report.compliant());
        assertEquals(4, report.partial());
        assertEquals(3, report.nonCompliant());
        assertEquals(2, report.notAssessed(), "未提供证据不默认合规：至少 2 项未评估");
        assertEquals(13, report.assessed());
        assertEquals(6.0 / 13.0, report.passRate(), 1e-3);
        assertEquals(9, report.gapCount());

        // 四态逐项核对
        assertEquals(AssessmentStatus.COMPLIANT, find(report, "DJCP-8.1.1.2").status());
        assertEquals(AssessmentStatus.COMPLIANT, find(report, "DJCP-8.1.3.3").status());
        assertEquals(AssessmentStatus.COMPLIANT, find(report, "DJCP-8.1.4.9").status());
        assertEquals(AssessmentStatus.PARTIAL, find(report, "DJCP-8.1.2.1").status());
        assertEquals(AssessmentStatus.NON_COMPLIANT, find(report, "DJCP-8.1.3.2").status());
        assertEquals(AssessmentStatus.NON_COMPLIANT, find(report, "DJCP-8.1.4.1").status());
        assertEquals(AssessmentStatus.NON_COMPLIANT, find(report, "DJCP-8.1.4.4").status());
        assertEquals(AssessmentStatus.NOT_ASSESSED, find(report, "DJCP-8.1.4.11").status());
        assertEquals(AssessmentStatus.NOT_ASSESSED, find(report, "DJCP-8.1.8.3").status());
        assertTrue(report.notAssessedAssessments().stream().noneMatch(a -> a.status() == AssessmentStatus.COMPLIANT));

        // 缺口严重度派生（唯一真源）
        assertEquals(EvidenceSeverity.CRITICAL, find(report, "DJCP-8.1.4.4").severity(), "max(HIGH, 失败证据 CRITICAL)");
        assertEquals(EvidenceSeverity.HIGH, find(report, "DJCP-8.1.3.2").severity());
        assertEquals(EvidenceSeverity.MEDIUM, find(report, "DJCP-8.1.4.11").severity(), "未评估 ⇒ 控制项声明值");
        assertEquals(EvidenceSeverity.LOW, find(report, "DJCP-8.1.8.3").severity());

        // 证据可追溯：DJCP-8.1.3.2 的失败证据来自 z-security-network
        assertEquals(List.of("z-security-network:E-NET-003"), find(report, "DJCP-8.1.3.2").failedRefs());
    }

    @Test
    void djcpLevel4IncludesTrustedVerificationAsNotAssessed() {
        ComplianceSample sample = ComplianceSampleLoader.builtinSample();
        ComplianceReport report = engine.assess(sample.controls(), sample.findings(), ComplianceFramework.DJCP_2_0, 4);

        assertEquals(16, report.applicableControls());
        assertEquals(3, report.notAssessed(), "L4 新增 DJCP-8.1.3.6（无证据）");
        assertEquals(AssessmentStatus.NOT_ASSESSED, find(report, "DJCP-8.1.3.6").status());
        assertEquals(6, report.compliant());
    }

    @Test
    void djcpLevel2OnlyIncludesLevel2Controls() {
        ComplianceSample sample = ComplianceSampleLoader.builtinSample();
        ComplianceReport report = engine.assess(sample.controls(), sample.findings(), ComplianceFramework.DJCP_2_0, 2);

        assertEquals(2, report.applicableControls(), "L2 仅 DJCP-8.1.1.2 与 DJCP-8.1.8.3");
        assertEquals(1, report.compliant());
        assertEquals(1, report.notAssessed());
        assertEquals(1.0, report.passRate(), 1e-9, "1 / 1：未评估不进分母");
    }

    @Test
    void iso27001FixedExpectations() {
        ComplianceSample sample = ComplianceSampleLoader.builtinSample();
        ComplianceReport report = engine.assess(sample.controls(), sample.findings(), ComplianceFramework.ISO_27001);

        assertEquals(0, report.targetLevel());
        assertEquals(13, report.totalControls());
        assertEquals(13, report.applicableControls());
        assertEquals(5, report.compliant());
        assertEquals(1, report.partial());
        assertEquals(3, report.nonCompliant());
        assertEquals(4, report.notAssessed());
        assertEquals(9, report.assessed());
        assertEquals(5.0 / 9.0, report.passRate(), 1e-3);

        assertEquals(AssessmentStatus.COMPLIANT, find(report, "ISO-A.8.1.1").status());
        assertEquals(AssessmentStatus.COMPLIANT, find(report, "ISO-A.12.1.1").status());
        assertEquals(AssessmentStatus.NON_COMPLIANT, find(report, "ISO-A.9.1.1").status());
        assertEquals(AssessmentStatus.NON_COMPLIANT, find(report, "ISO-A.12.6.1").status());
        assertEquals(AssessmentStatus.PARTIAL, find(report, "ISO-A.13.1.1").status());
        assertEquals(AssessmentStatus.NOT_ASSESSED, find(report, "ISO-A.5.1.1").status());
        assertEquals(AssessmentStatus.NOT_ASSESSED, find(report, "ISO-A.16.1.1").status());
    }
}
