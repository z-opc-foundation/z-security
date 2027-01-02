package com.zifang.z.security.cloud.core.report;

import com.zifang.z.security.cloud.core.domain.CheckFinding;
import com.zifang.z.security.cloud.core.domain.CloudAuditReport;
import com.zifang.z.security.cloud.core.domain.CloudSnapshot;
import com.zifang.z.security.cloud.core.engine.CloudAuditor;
import com.zifang.z.security.cloud.core.engine.CloudSampleLoader;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 三个报告器验收：JSON 结构 / CSV 转义 / Markdown 关键章节与 inferred 标注。
 */
class ReportWriterTest {

    private static CloudAuditReport sampleReport() {
        return new CloudAuditor().audit(new CloudSampleLoader().load().snapshot());
    }

    @Test
    void jsonReportContainsSummaryFindingsUnknownAndPaths() throws Exception {
        String json = new JsonReportWriter().write(sampleReport());
        JsonNode root = new ObjectMapper().readTree(json);
        assertEquals(16, root.get("summary").get("resources").asInt());
        assertEquals(21, root.get("findings").size());
        assertEquals(9, root.get("unknownItems").size());
        assertEquals(3, root.get("exposurePaths").size());
        assertTrue(root.get("passed").size() > 0);
        assertTrue(root.get("ciem").has("principals"));
        assertEquals(true, root.get("findings").get(0).get("inferred").asBoolean());
        assertEquals("CRITICAL", root.get("exposurePaths").get(0).get("severity").asText());
    }

    @Test
    void csvHasHeaderEscapesCommasQuotesAndNewlines() {
        CheckFinding tricky = new CheckFinding("C-99", com.zifang.z.security.cloud.core.domain.CheckKind.POD_PRIVILEGED,
                com.zifang.z.security.cloud.core.domain.Severity.HIGH, "r,1",
                "POD", "evidence with \"quotes\" and\nnewline", "fix, then retest", true);
        CloudAuditReport report = new CloudAuditReport(1, List.of(), List.of(tricky), List.of(), List.of(),
                List.of(), Map.of());
        String csv = new FindingsCsvWriter().write(report);
        String[] lines = csv.split("\n");
        assertEquals(FindingsCsvWriter.HEADER, lines[0].trim());
        assertTrue(csv.contains("\"r,1\""), csv);
        assertTrue(csv.contains("\"evidence with \"\"quotes\"\" and"), csv);
        assertTrue(csv.contains("\"fix, then retest\""), csv);

        // 同样验证内置样例 CSV 行数 = 1 + 21
        String sampleCsv = new FindingsCsvWriter().write(sampleReport());
        assertEquals(22, sampleCsv.split("\n").length);
    }

    @Test
    void csvEscapesPlainFieldWithoutQuotes() {
        assertEquals("plain", invokeCsv("plain"));
        assertEquals("", invokeCsv(null));
        assertEquals("\"a,b\"", invokeCsv("a,b"));
        assertEquals("\"a\"\"b\"", invokeCsv("a\"b"));
    }

    private static String invokeCsv(String value) {
        try {
            var m = FindingsCsvWriter.class.getDeclaredMethod("csv", String.class);
            m.setAccessible(true);
            return (String) m.invoke(null, value);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    void markdownHasAllSectionsAndInferredMarker() {
        String md = new MarkdownReportWriter().write(sampleReport());
        assertTrue(md.contains("# 云安全态势审计报告（inferred）"), md);
        assertTrue(md.contains("## 一、总览"));
        assertTrue(md.contains("## 二、FAIL 发现（21 条）"));
        assertTrue(md.contains("## 三、公网暴露 / 攻击路径（inferred，3 条）"));
        assertTrue(md.contains("## 四、UNKNOWN（缺字段/无法判定，9 条"));
        assertTrue(md.contains("不入分母"));
        assertTrue(md.contains("acct-root"));
        assertTrue(md.contains("ec2-bastion"));
        assertTrue(md.contains("iam-admin-bot"));
        assertTrue(md.contains("inferred=true"));
    }

    @Test
    void markdownEmptyReportRendersGracefully() {
        CloudAuditReport empty = new CloudAuditReport(0, List.of(), List.of(), List.of(), List.of(),
                List.of(), Map.of());
        String md = new MarkdownReportWriter().write(empty);
        assertTrue(md.contains("无 FAIL 发现"));
        assertTrue(md.contains("无暴露路径"));
        assertTrue(md.contains("无 UNKNOWN 项"));
        assertFalse(md.contains("null"));
        assertEquals(0.0, empty.passRate(), 1e-9);
    }
}
