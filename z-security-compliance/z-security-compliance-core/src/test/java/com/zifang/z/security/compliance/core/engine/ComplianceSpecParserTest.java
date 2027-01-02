package com.zifang.z.security.compliance.core.engine;

import com.zifang.z.security.compliance.core.domain.ComplianceFramework;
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
 * 规格解析器验收：YAML 解析 + 非法输入全部抛 IllegalArgumentException（不静默跳过）。
 */
class ComplianceSpecParserTest {

    private static final String VALID_CONTROL = """
            controls:
              - controlId: X-1
                framework: DJCP_2_0
                title: 标题
                requirement: 要求
                category: 分类
                minLevel: 3
                severity: HIGH
                mapsTo: [kind_a, kind_b]
                guidance: 指引
            """;

    private static final String VALID_FINDING = """
            findings:
              - evidenceId: E-1
                sourceRepo: z-security-baseline
                kind: kind_a
                severity: MEDIUM
                passed: true
                observedValue: ok
                resourceId: host-1
                note: n
            """;

    @Test
    void parsesControlYaml() {
        List<ControlItem> controls = ComplianceSpecParser.controlsFromYamlString(VALID_CONTROL);
        assertEquals(1, controls.size());
        ControlItem c = controls.get(0);
        assertEquals("X-1", c.controlId());
        assertEquals(ComplianceFramework.DJCP_2_0, c.framework());
        assertEquals(3, c.minLevel());
        assertEquals(EvidenceSeverity.HIGH, c.severity());
        assertEquals(List.of("kind_a", "kind_b"), c.mapsTo());
        assertEquals("指引", c.guidance());
    }

    @Test
    void parsesFindingsYaml() {
        List<FindingEvidence> evs = ComplianceSpecParser.findingsFromYamlString(VALID_FINDING);
        assertEquals(1, evs.size());
        FindingEvidence e = evs.get(0);
        assertEquals("E-1", e.evidenceId());
        assertEquals("z-security-baseline", e.sourceRepo());
        assertEquals("kind_a", e.kind());
        assertEquals(EvidenceSeverity.MEDIUM, e.severity());
        assertTrue(e.passed());
        assertFalse(e.failed());
        assertEquals("z-security-baseline:E-1", e.reference());
    }

    @Test
    void rejectsMalformedYaml() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ComplianceSpecParser.controlsFromYamlString("controls:\n  - [unclosed\n"));
        assertTrue(e.getMessage().contains("非法 YAML"), e.getMessage());
    }

    @Test
    void rejectsUnknownFramework() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ComplianceSpecParser.controlsFromYamlString(VALID_CONTROL.replace("DJCP_2_0", "SOC2")));
        assertTrue(e.getMessage().contains("未知合规框架"), e.getMessage());
    }

    @Test
    void rejectsMissingRequiredControlField() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ComplianceSpecParser.controlsFromYamlString(VALID_CONTROL.replace("title: 标题", "")));
        assertTrue(e.getMessage().contains("title"), e.getMessage());

        IllegalArgumentException e2 = assertThrows(IllegalArgumentException.class,
                () -> ComplianceSpecParser.controlsFromYamlString(
                        "controls:\n  - controlId: X-1\n    framework: DJCP_2_0\n    title: t\n    requirement: r\n"
                                + "    category: c\n    severity: HIGH\n"));
        assertTrue(e2.getMessage().contains("mapsTo"), e2.getMessage());
    }

    @Test
    void rejectsDuplicateControlId() {
        String yaml = VALID_CONTROL + "  - controlId: X-1\n    framework: ISO_27001\n    title: 重复\n"
                + "    requirement: 要求\n    category: 分类\n    severity: LOW\n    mapsTo: []\n";
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ComplianceSpecParser.controlsFromYamlString(yaml));
        assertTrue(e.getMessage().contains("控制项编号重复"), e.getMessage());
    }

    @Test
    void rejectsInvalidSeverityAndMinLevel() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ComplianceSpecParser.controlsFromYamlString(VALID_CONTROL.replace("HIGH", "SEVERE")));
        assertTrue(e.getMessage().contains("非法严重级别"), e.getMessage());

        IllegalArgumentException e2 = assertThrows(IllegalArgumentException.class,
                () -> ComplianceSpecParser.controlsFromYamlString(VALID_CONTROL.replace("minLevel: 3", "minLevel: 9")));
        assertTrue(e2.getMessage().contains("minLevel"), e2.getMessage());
    }

    @Test
    void rejectsFindingsWithoutExplicitPassed() {
        String yaml = "findings:\n  - evidenceId: E-1\n    sourceRepo: z-security-baseline\n"
                + "    kind: kind_a\n    severity: LOW\n";
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ComplianceSpecParser.findingsFromYamlString(yaml));
        assertTrue(e.getMessage().contains("passed"), e.getMessage());

        String yaml2 = yaml + "    passed: maybe\n";
        IllegalArgumentException e2 = assertThrows(IllegalArgumentException.class,
                () -> ComplianceSpecParser.findingsFromYamlString(yaml2));
        assertTrue(e2.getMessage().contains("true/false"), e2.getMessage());
    }

    @Test
    void rejectsMissingSourceRepoAndDuplicateEvidenceId() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ComplianceSpecParser.findingsFromYamlString(VALID_FINDING.replace("sourceRepo: z-security-baseline", "")));
        assertTrue(e.getMessage().contains("sourceRepo"), e.getMessage());

        String dup = VALID_FINDING + "  - evidenceId: E-1\n    sourceRepo: z-security-network\n"
                + "    kind: kind_b\n    severity: LOW\n    passed: false\n";
        IllegalArgumentException e2 = assertThrows(IllegalArgumentException.class,
                () -> ComplianceSpecParser.findingsFromYamlString(dup));
        assertTrue(e2.getMessage().contains("证据编号重复"), e2.getMessage());
    }

    @Test
    void rejectsMissingTopLevelLists() {
        assertThrows(IllegalArgumentException.class,
                () -> ComplianceSpecParser.controlsFromYamlString("not_controls: []\n"));
        assertThrows(IllegalArgumentException.class,
                () -> ComplianceSpecParser.findingsFromYamlString("other: []\n"));
        assertThrows(IllegalArgumentException.class,
                () -> ComplianceSpecParser.controlsFromYamlString("- a\n- b\n"));
    }
}
