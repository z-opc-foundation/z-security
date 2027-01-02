package com.zifang.z.security.baseline.core.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.baseline.core.domain.BaselineReport;
import com.zifang.z.security.baseline.core.domain.BaselineRule;
import com.zifang.z.security.baseline.core.domain.CheckKind;
import com.zifang.z.security.baseline.core.domain.CheckStatus;
import com.zifang.z.security.baseline.core.domain.Finding;
import com.zifang.z.security.baseline.core.domain.OsFamily;
import com.zifang.z.security.baseline.core.domain.Severity;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportWriterTest {

    private static BaselineReport sampleReport() {
        BaselineRule failedRule = new BaselineRule("LIN-SSH-001", "禁止 root 直接远程登录", OsFamily.LINUX,
                Severity.HIGH, "加固", CheckKind.FILE_CONFIG, "/etc/ssh/sshd_config|PermitRootLogin",
                "notEquals:yes", "设置 PermitRootLogin no", List.of("CIS Linux Benchmark · SSH 服务配置"));
        BaselineRule unknownRule = new BaselineRule("LIN-AUD-001", "审计服务应运行", OsFamily.LINUX,
                Severity.MEDIUM, "审计", CheckKind.PROCESS, "auditd", "equals:running",
                "systemctl enable --now auditd", List.of("等保2.0 三级 · 安全审计"));
        BaselineRule inventoryRule = new BaselineRule("LIN-SUID-001", "SUID 程序清单", OsFamily.LINUX,
                Severity.LOW, "权限", CheckKind.INVENTORY, "find /usr -perm -4000", "inventory",
                "逐个核对", List.of("CIS Linux Benchmark · 文件权限"));

        List<Finding> findings = List.of(
                new Finding(failedRule.id(), failedRule.title(), OsFamily.LINUX, Severity.HIGH, "加固",
                        CheckStatus.FAIL, "yes", "notEquals:yes", failedRule.remediation(), failedRule.references()),
                new Finding(unknownRule.id(), unknownRule.title(), OsFamily.LINUX, Severity.MEDIUM, "审计",
                        CheckStatus.UNKNOWN, "进程状态不可判定: auditd", "equals:running", unknownRule.remediation(), unknownRule.references()),
                new Finding(inventoryRule.id(), inventoryRule.title(), OsFamily.LINUX, Severity.LOW, "权限",
                        CheckStatus.PASS, "/usr/bin/sudo", "inventory", inventoryRule.remediation(), inventoryRule.references()));
        return BaselineReport.of("linux", findings);
    }

    @Test
    void markdownReportCarriesConclusionAndRemediation() {
        String markdown = new MarkdownReportWriter().write(sampleReport());

        assertTrue(markdown.contains("# 终端基线扫描报告"));
        assertTrue(markdown.contains("| 得分 | 90 / 100（等级 B） |"));
        assertTrue(markdown.contains("LIN-SSH-001 禁止 root 直接远程登录"));
        assertTrue(markdown.contains("设置 PermitRootLogin no"));
        assertTrue(markdown.contains("未知项"));
        assertTrue(markdown.contains("现状清单"));
        assertTrue(markdown.contains("/usr/bin/sudo"));
    }

    @Test
    void jsonReportIsMachineReadable() throws Exception {
        String json = new JsonReportWriter().write(sampleReport());
        JsonNode root = new ObjectMapper().readTree(json);

        assertEquals("linux", root.get("target").asText());
        assertEquals(90, root.get("score").asInt());
        assertEquals(1, root.get("failed").asInt());
        assertEquals(1, root.get("unknown").asInt());
        assertEquals(3, root.get("findings").size());
        assertEquals("LIN-SSH-001", root.get("findings").get(0).get("ruleId").asText());
        assertEquals("FAIL", root.get("findings").get(0).get("status").asText());
    }
}
