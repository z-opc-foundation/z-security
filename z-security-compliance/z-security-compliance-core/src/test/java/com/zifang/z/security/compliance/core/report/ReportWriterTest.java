package com.zifang.z.security.compliance.core.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.compliance.core.domain.ComplianceFramework;
import com.zifang.z.security.compliance.core.domain.ComplianceReport;
import com.zifang.z.security.compliance.core.domain.ControlItem;
import com.zifang.z.security.compliance.core.domain.EvidenceSeverity;
import com.zifang.z.security.compliance.core.domain.FindingEvidence;
import com.zifang.z.security.compliance.core.engine.ComplianceEngine;
import com.zifang.z.security.compliance.core.engine.ComplianceSampleLoader;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 三套报告器验收：Markdown（缺口分列 / 未评估声明）、JSON（结构 + 追溯字段）、CSV（转义）。
 */
class ReportWriterTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private final ComplianceEngine engine = new ComplianceEngine();

    private ComplianceReport sampleDjcp() {
        return engine.assess(ComplianceSampleLoader.builtinControls(), ComplianceSampleLoader.builtinFindings(),
                ComplianceFramework.DJCP_2_0, 3);
    }

    @Test
    void markdownSeparatesFourStatesAndDeclaresNotAssessed() {
        ComplianceReport report = sampleDjcp();
        String md = new MarkdownReportWriter().write(report);

        assertTrue(md.contains("# 安全合规评估报告"));
        assertTrue(md.contains("等保 2.0"));
        assertTrue(md.contains("目标等级**：LEVEL_3"));
        assertTrue(md.contains("未提供证据 ⇒ NOT_ASSESSED，绝不默认合规"));
        assertTrue(md.contains("### 不合规（NON_COMPLIANT）"));
        assertTrue(md.contains("### 部分合规（PARTIAL）"));
        assertTrue(md.contains("### 未评估（NOT_ASSESSED，未提供证据，不当通过）"));
        assertTrue(md.contains("### 合规（COMPLIANT）"));
        assertTrue(md.contains("DJCP-8.1.3.2"), "不合规控制项应在缺口清单出现");
        assertTrue(md.contains("DJCP-8.1.4.11"), "未评估控制项应单列出现");
        assertTrue(md.contains("z-security-network:E-NET-003"), "证据引用可追溯");
        assertTrue(md.contains("未评估 notAssessed(" + report.notAssessed() + ") 单列、不计入分母"));
        assertTrue(md.contains("按分类汇总"));
        // 通过率按两位小数输出（46.15%）
        assertTrue(md.contains(String.format("%.2f%%", report.passRate() * 100.0)));
        assertFalse(md.contains("null"), "报告不应出现 null");
    }

    @Test
    void jsonReportHasSummaryGapsAndTraceability() throws Exception {
        ComplianceReport report = sampleDjcp();
        JsonNode root = MAPPER.readTree(new JsonReportWriter().write(report));

        JsonNode summary = root.get("summary");
        assertEquals("DJCP_2_0", summary.get("framework").asText());
        assertEquals(3, summary.get("targetLevel").asInt());
        assertEquals(16, summary.get("totalControls").asInt());
        assertEquals(15, summary.get("applicableControls").asInt());
        assertEquals(6, summary.get("compliant").asInt());
        assertEquals(4, summary.get("partial").asInt());
        assertEquals(3, summary.get("nonCompliant").asInt());
        assertEquals(2, summary.get("notAssessed").asInt());
        assertEquals(13, summary.get("assessed").asInt());
        assertEquals(6.0 / 13.0, summary.get("passRate").asDouble(), 1e-3);
        assertTrue(summary.get("rateBasis").asText().contains("不计入分母"));
        assertEquals(9, root.get("gaps").size());
        assertEquals(9, summary.get("gapCount").asInt());

        JsonNode assessments = root.get("assessments");
        assertEquals(15, assessments.size());
        JsonNode nonCompliant = null;
        for (JsonNode a : assessments) {
            if ("DJCP-8.1.3.2".equals(a.get("controlId").asText())) {
                nonCompliant = a;
            }
        }
        assertEquals("NON_COMPLIANT", nonCompliant.get("status").asText());
        assertEquals("HIGH", nonCompliant.get("severity").asText());
        assertEquals("z-security-network", nonCompliant.get("matchedEvidence").get(0).get("sourceRepo").asText());
        assertEquals("E-NET-003", nonCompliant.get("matchedEvidence").get(0).get("evidenceId").asText());
        assertTrue(root.get("byCategory").size() >= 4);
    }

    @Test
    void csvHasFixedHeaderAndEscapesSpecialChars() {
        // 含逗号、引号、换行与制表符的标题/分类 ⇒ 必须按 RFC 4180 加引号、引号翻倍
        ControlItem tricky = new ControlItem("C-1", ComplianceFramework.ISO_27001,
                "标题,含逗号与\"引号\"", "要求", "分类\t含制表符", 0, EvidenceSeverity.HIGH,
                List.of("k_a"), null);
        ControlItem plain = new ControlItem("C-2", ComplianceFramework.ISO_27001,
                "普通标题", "要求", "普通分类", 0, EvidenceSeverity.LOW, List.of("k_a"), null);
        List<FindingEvidence> evidence = List.of(
                new FindingEvidence("E-1", "z-security-baseline", "k_a", EvidenceSeverity.LOW, true, "v", "r", null),
                new FindingEvidence("E-2", "z-security-secret", "k_a", EvidenceSeverity.HIGH, false, "v", "r", null));
        ComplianceReport report = engine.assess(List.of(tricky, plain), evidence, ComplianceFramework.ISO_27001, 0);

        String csv = new GapCsvWriter().write(report);
        String[] lines = csv.split("\n");
        assertEquals(GapCsvWriter.HEADER, lines[0]);
        assertEquals(3, lines.length, "表头 + 2 个控制项");

        // 第一行含引号包裹 + 引号翻倍（PARENTIAL：通过 + 失败）
        String row1 = lines[1];
        assertTrue(row1.startsWith("C-1,ISO_27001,\"标题,含逗号与\"\"引号\"\"\","), "转义后行首:" + row1);
        assertTrue(row1.contains("分类\t含制表符,PARTIAL,HIGH,1,1,"), "制表符不需要引号:" + row1);
        assertTrue(row1.contains("PARTIAL"));
        assertTrue(row1.contains("HIGH"), "severity 取 max(声明 HIGH, 失败 HIGH)");
        assertTrue(row1.contains("z-security-baseline:E-1;z-security-secret:E-2"), "证据引用以分号连接");
        // 第二行普通字段无需包裹
        assertEquals("C-2,ISO_27001,普通标题,普通分类,PARTIAL,HIGH,1,1,z-security-baseline:E-1;z-security-secret:E-2", lines[2]);
    }

    @Test
    void csvEscapeUnitRules() {
        assertEquals("", GapCsvWriter.csv(null));
        assertEquals("plain", GapCsvWriter.csv("plain"));
        assertEquals("\"a,b\"", GapCsvWriter.csv("a,b"));
        assertEquals("\"say \"\"hi\"\"\"", GapCsvWriter.csv("say \"hi\""));
        assertEquals("\"line1\nline2\"", GapCsvWriter.csv("line1\nline2"));
        assertEquals("\"trail\r\"", GapCsvWriter.csv("trail\r"));
    }
}
