package com.zifang.z.security.network.core.report;

import com.zifang.z.security.network.core.domain.AuditFinding;
import com.zifang.z.security.network.core.domain.ExposureEntry;
import com.zifang.z.security.network.core.domain.FindingKind;
import com.zifang.z.security.network.core.domain.NetworkAuditReport;

import java.util.List;

/** Markdown 报告（高危/暴露面优先；区分推断与实测）。 */
public class MarkdownReportWriter {

    public String write(NetworkAuditReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append("# 网络安全策略审计报告\n\n");
        sb.append("- 规则数：").append(report.ruleCount()).append("\n");
        sb.append("- 缺省策略声明：").append(report.defaultPolicy()).append("\n");
        sb.append("- 暴露面条目（inferred=按规则推断，非实测可达）：").append(report.exposure().size()).append("\n\n");

        section(sb, "一、高危与暴露面", report.findings(),
                List.of(FindingKind.ANY_ALLOW_SCOPE, FindingKind.ADMIN_PORT_EXPOSED,
                        FindingKind.OVERLY_BROAD_SOURCE, FindingKind.MISSING_DEFAULT_DENY));
        section(sb, "二、遮蔽与冗余", report.findings(),
                List.of(FindingKind.SHADOWED_RULE, FindingKind.REDUNDANT_RULE, FindingKind.NO_LOG_ON_ALLOW));
        section(sb, "三、分段违规", report.findings(), List.of(FindingKind.SEGMENTATION_VIOLATION));
        section(sb, "四、配置缺口与无法判定",
                report.findings(), List.of(FindingKind.REQUIRED_FLOW_MISSING, FindingKind.UNSUPPORTED_VALUE));
        section(sb, "五、无法归类", report.findings(), List.of());

        sb.append("## 暴露面清单（inferred）\n\n");
        if (report.exposure().isEmpty()) {
            sb.append("（无）\n");
        } else {
            sb.append("| 规则 | 区域 | 协议/端口 | 敏感度 |\n|---|---|---|---|\n");
            for (ExposureEntry e : report.exposure()) {
                sb.append("| ").append(e.ruleId()).append(" | ").append(e.fromZone()).append(" -> ")
                        .append(e.toZone()).append(" | ").append(e.protocol()).append("/")
                        .append(e.portLabel()).append(" | ").append(e.sensitivity()).append(" |\n");
            }
        }
        return sb.toString();
    }

    private static void section(StringBuilder sb, String title, List<AuditFinding> findings, List<FindingKind> kinds) {
        sb.append("## ").append(title).append("\n\n");
        int count = 0;
        for (AuditFinding f : findings) {
            if (!kinds.isEmpty() && !kinds.contains(f.kind())) {
                continue;
            }
            count++;
            sb.append("- [").append(f.severity()).append("] ").append(f.kind());
            if (f.ruleId() != null) {
                sb.append("（规则 ").append(f.ruleId()).append("）");
            }
            sb.append("：").append(f.evidence());
            if (f.remediation() != null && !f.remediation().isBlank()) {
                sb.append(" ⇒ 建议：").append(f.remediation());
            }
            sb.append("\n");
        }
        if (count == 0) {
            sb.append("（无）\n");
        }
        sb.append("\n");
    }
}
