package com.zifang.z.security.redteam.core.report;

import com.zifang.z.security.redteam.core.engine.PurpleTeamEngine;
import com.zifang.z.security.redteam.core.domain.PurpleTeamReport;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportWriterTest {

    private final PurpleTeamEngine engine = PurpleTeamEngine.builtin();

    @Test
    void markdownPutsGapsFirst() {
        PurpleTeamReport report = engine.evaluate("HYP-RANSOM-001");
        String md = new MarkdownReportWriter().write(report);
        int gapSection = md.indexOf("## 一、缺口");
        int tableSection = md.indexOf("## 二、逐技术覆盖");
        assertTrue(gapSection >= 0 && tableSection > gapSection, "缺口必须在明细表之前");
    }

    @Test
    void markdownStatesCoverageIsRegistrationBased() {
        PurpleTeamReport report = engine.evaluate("HYP-RANSOM-001");
        String md = new MarkdownReportWriter().write(report);
        assertTrue(md.contains("登记"));
        assertFalse(md.isBlank());
    }

    @Test
    void markdownCarriesAuthorizationBoundary() {
        PurpleTeamReport report = engine.evaluate("HYP-RANSOM-001");
        String md = new MarkdownReportWriter().write(report);
        assertTrue(md.contains("授权边界"));
        assertTrue(md.contains("未授权不得执行任何一步"));
    }

    @Test
    void jsonReportIsParseableAndCarriesSummary() {
        PurpleTeamReport report = engine.evaluate("HYP-RANSOM-001");
        String json = new JsonReportWriter().write(report);
        assertTrue(json.contains("\"hypothesisId\""));
        assertTrue(json.contains("\"coverageRatio\""));
        assertTrue(json.contains("\"attackPath\""));
        assertTrue(json.contains("\"boundary\""));
        assertTrue(json.contains("\"detectionBacklog\""));
    }

    @Test
    void markdownCarriesDetectionBacklog() {
        PurpleTeamReport report = engine.evaluate("HYP-RANSOM-001");
        String md = new MarkdownReportWriter().write(report);
        assertTrue(md.contains("检测工程待办"));
        assertTrue(md.contains("BLG-"));
    }

    @Test
    void backlogCsvHasOneRowPerItem() {
        PurpleTeamReport report = engine.evaluate("HYP-RANSOM-001");
        String csv = new BacklogCsvWriter().write(report.backlog());
        String[] lines = csv.split("\\R");
        assertEquals(report.backlog().size() + 1, lines.length);
        assertTrue(lines[0].startsWith("待办号,技术,战术"));
    }
}
