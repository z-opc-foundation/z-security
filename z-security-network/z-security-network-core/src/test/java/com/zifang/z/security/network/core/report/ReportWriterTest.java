package com.zifang.z.security.network.core.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.network.core.domain.AuditFinding;
import com.zifang.z.security.network.core.domain.DefaultPolicy;
import com.zifang.z.security.network.core.domain.ExposureEntry;
import com.zifang.z.security.network.core.domain.FindingKind;
import com.zifang.z.security.network.core.domain.NetworkAuditReport;
import com.zifang.z.security.network.core.domain.NetworkSample;
import com.zifang.z.security.network.core.domain.Severity;
import com.zifang.z.security.network.core.engine.FirewallAuditor;
import com.zifang.z.security.network.core.engine.NetworkSampleLoader;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportWriterTest {

    private final NetworkAuditReport report = new FirewallAuditor()
            .audit(new NetworkSampleLoader().load().ruleset(), new NetworkSampleLoader().load().segmentation());

    @Test
    @DisplayName("JSON 报告含 summary / findings / exposure 且计数与报告一致")
    void jsonReport() throws Exception {
        String json = new JsonReportWriter().write(report);
        JsonNode root = new ObjectMapper().readTree(json);

        assertEquals(12, root.get("summary").get("rules").asInt());
        assertEquals(13, root.get("summary").get("totalFindings").asInt());
        assertEquals(4, root.get("summary").get("critical").asInt());
        assertEquals(6, root.get("summary").get("exposedServices").asInt());
        assertEquals(13, root.get("findings").size());
        assertEquals(6, root.get("exposure").size());
        assertTrue(root.get("exposure").get(0).get("inferred").asBoolean());
    }

    @Test
    @DisplayName("CSV 一行一条发现，含表头，特殊字符正确转义")
    void csvReport() {
        String csv = new FindingsCsvWriter().write(report);
        String[] lines = csv.split("\n");
        assertEquals("kind,severity,ruleId,inferred,evidence,remediation", lines[0]);
        assertEquals(14, lines.length, "表头 + 13 条发现");

        NetworkAuditReport tiny = new NetworkAuditReport(1, List.of(
                new AuditFinding(FindingKind.NO_LOG_ON_ALLOW, Severity.MEDIUM, "R-9",
                        "含,逗号 和 \"引号\"", "补日志", false)
        ), List.of(new ExposureEntry("R-1", "internet", "dmz", "TCP", "tcp/80", "INFO", true)), DefaultPolicy.UNKNOWN);
        String tinyCsv = new FindingsCsvWriter().write(tiny);
        String row = tinyCsv.split("\n")[1];
        assertTrue(row.contains("\"含,逗号 和 \"\"引号\"\"\""), row);
        assertTrue(row.contains(",false,"));
    }

    @Test
    @DisplayName("Markdown 报告分节齐全并带暴露面表格")
    void markdownReport() {
        String md = new MarkdownReportWriter().write(report);

        assertTrue(md.contains("一"), md);
        assertTrue(md.contains("高危与暴露面"));
        assertTrue(md.contains("遮蔽与冗余"));
        assertTrue(md.contains("分段违规"));
        assertTrue(md.contains("配置缺口与无法判定"));
        assertTrue(md.contains("R-12"));
        assertTrue(md.contains("R-08"));
        assertTrue(md.contains("R-09"));
        assertTrue(md.contains("推断"));
    }
}
