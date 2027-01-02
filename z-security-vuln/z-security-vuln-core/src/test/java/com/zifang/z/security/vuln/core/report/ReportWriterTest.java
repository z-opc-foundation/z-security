package com.zifang.z.security.vuln.core.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.vuln.core.domain.SlaPolicy;
import com.zifang.z.security.vuln.core.domain.VulnReport;
import com.zifang.z.security.vuln.core.engine.VulnerabilityEngine;
import com.zifang.z.security.vuln.core.engine.VulnYamlLoader;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportWriterTest {

    private static final Instant NOW = Instant.parse("2026-12-16T00:00:00Z");

    private final VulnerabilityEngine engine = new VulnerabilityEngine(SlaPolicy.builtin());
    private final VulnReport report = engine.evaluate(VulnYamlLoader.builtinCatalog(),
            VulnYamlLoader.builtinFindings(), NOW);

    @Test
    void markdownSectionsFollowPriorityOrder() {
        String md = new MarkdownReportWriter().write(report);
        int s1 = md.indexOf("## 一、逾期（最优先）");
        int s2 = md.indexOf("## 二、例外到期");
        int s3 = md.indexOf("## 三、待复测");
        int s4 = md.indexOf("## 四、高优先");
        int s5 = md.indexOf("## 五、未定级");
        int s6 = md.indexOf("## 六、总览与达成率");
        assertTrue(s1 >= 0 && s2 > s1 && s3 > s2 && s4 > s3 && s5 > s4 && s6 > s5,
                "章节顺序必须是 逾期→例外到期→待复测→高优先→未定级→总览");
        // 逾期章节里要能看到两条逾期 finding，且在「例外到期」章节之前
        int f004 = md.indexOf("F-004");
        int f001 = md.indexOf("F-001");
        assertTrue(f004 > s1 && f004 < s2, "F-004 应出现在逾期章节");
        assertTrue(f001 > s1 && f001 < s2, "F-001 应出现在逾期章节");
        assertTrue(md.contains("FIXED（已修复待复测）"));
        assertTrue(md.contains("不参与 SLA 达成率分母"));
        assertTrue(md.contains("SLA 达成率"));
        assertTrue(md.contains("1 / 7"));
        assertTrue(md.contains("Web 前端组"));
    }

    @Test
    void jsonReportIsValidAndCarriesSummary() throws Exception {
        String json = new JsonReportWriter().write(report);
        JsonNode root = new ObjectMapper().readTree(json);
        assertEquals("2026-12-16T00:00:00Z", root.get("generatedAt").asText());
        JsonNode summary = root.get("summary");
        assertEquals(8, summary.get("total").asInt());
        assertEquals(2, summary.get("overdue").asInt());
        assertEquals(1, summary.get("acceptanceExpired").asInt());
        assertEquals(1, summary.get("pendingVerify").asInt());
        assertEquals(6, summary.get("highPriority").asInt());
        assertEquals(1, summary.get("unrated").asInt());
        assertEquals(1.0 / 7.0, summary.get("slaRate").asDouble(), 1e-4);
        assertEquals(2, root.get("overdue").size());
        assertEquals(1, root.get("acceptanceExpired").size());
        assertEquals(1, root.get("pendingVerify").size());
        assertEquals(6, root.get("highPriority").size());
        assertEquals(1, root.get("unrated").size());
        assertEquals(8, root.get("findings").size());
        assertTrue(root.get("byOwner").has("Web 前端组"));
        assertEquals(1, root.get("sla").get("achieved").asInt());
        assertEquals(7, root.get("sla").get("denominator").asInt());
        assertTrue(root.get("sla").get("basis").asText().contains("不含 UNKNOWN"));
        // 风险分与因子一起输出
        JsonNode top = root.get("highPriority").get(0);
        assertEquals("F-001", top.get("findingId").asText());
        assertEquals(18.0, top.get("riskScore").asDouble(), 1e-9);
        assertTrue(top.get("riskFactors").isArray() && top.get("riskFactors").size() >= 4);
    }

    @Test
    void csvHasOneRowPerFindingWithFixedHeader() {
        String csv = new RemediationCsvWriter().write(report);
        String[] lines = csv.split("\n");
        assertEquals(RemediationCsvWriter.HEADER, lines[0]);
        assertEquals("findingId,vulnId,assetId,severity,effectiveStatus,dueAt,overdue,owner", lines[0]);
        assertEquals(report.total() + 1, lines.length, "一行一 finding");
        // F-004：原状态 ACCEPTED_RISK 已到期 ⇒ effectiveStatus 输出 OPEN，且 overdue=true
        String row = java.util.Arrays.stream(lines).filter(l -> l.startsWith("F-004,")).findFirst().orElse(null);
        assertNotNull(row);
        assertEquals("F-004,CVE-2020-11022,public-web,MEDIUM,OPEN,2026-10-01T08:00:00Z,true,Web 前端组", row);
        // F-008：UNKNOWN 级别、dueAt 为空
        String row8 = java.util.Arrays.stream(lines).filter(l -> l.startsWith("F-008,")).findFirst().orElse(null);
        assertEquals("F-008,VULN-INT-2024-001,payment-db,UNKNOWN,TRIAGED,,false,支付平台组", row8);
    }
}
