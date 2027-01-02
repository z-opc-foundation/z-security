package com.zifang.z.security.cloud.core.report;

import com.zifang.z.security.cloud.core.domain.AuditEntry;
import com.zifang.z.security.cloud.core.domain.CheckFinding;
import com.zifang.z.security.cloud.core.domain.CloudAuditReport;
import com.zifang.z.security.cloud.core.domain.ExposurePath;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import com.zifang.util.core.lang.StringUtil;

/**
 * Markdown 报告器 —— 总览 + FAIL 发现（按级别）+ 暴露路径 + UNKNOWN 单列 + PASS。
 *
 * <p>所有结论标注 {@code inferred}（配置推断，非实测）。
 */
public final class MarkdownReportWriter {

    /**
     * 渲染 Markdown 报告。
     *
     * @param report 审计报告
     * @return Markdown 文本
     */
    public String write(CloudAuditReport report) {
        Map<String, Object> s = report.summaryView();
        StringBuilder md = new StringBuilder();
        md.append("# 云安全态势审计报告（inferred）\n\n");
        md.append("> 只读快照推演：不连云 API、不主动探测、不回写；所有结论为配置推断（inferred）。\n\n");

        md.append("## 一、总览\n\n");
        md.append("| 指标 | 值 |\n|---|---|\n");
        md.append("| 资源数 resources | ").append(s.get("resources")).append(" |\n");
        md.append("| 检查条数 checks | ").append(s.get("checks")).append(" |\n");
        md.append("| FAIL findings | ").append(s.get("totalFindings")).append(" |\n");
        md.append("| CRITICAL / HIGH / MEDIUM / LOW / INFO | ")
                .append(s.get("critical")).append(" / ").append(s.get("high")).append(" / ")
                .append(s.get("medium")).append(" / ").append(s.get("low")).append(" / ")
                .append(s.get("info")).append(" |\n");
        md.append("| PASS | ").append(s.get("passed")).append(" |\n");
        md.append("| UNKNOWN（单列，不入分母） | ").append(s.get("unknown")).append(" |\n");
        md.append("| 通过率 passRate | ").append(String.format(Locale.ROOT, "%.2f%%", report.passRate() * 100))
                .append("（分母 ").append(s.get("passRateDenominator")).append(" = PASS + FAIL） |\n");
        md.append("| 暴露路径 exposurePaths | ").append(s.get("exposurePaths")).append(" |\n\n");
        md.append("口径：").append(s.get("passRateBasis")).append("\n\n");

        md.append("## 二、FAIL 发现（").append(report.findings().size()).append(" 条）\n\n");
        if (report.findings().isEmpty()) {
            md.append("无 FAIL 发现。\n\n");
        } else {
            md.append("| checkId | kind | severity | resourceId | resourceType | evidence | remediation | inferred |\n");
            md.append("|---|---|---|---|---|---|---|---|\n");
            for (CheckFinding f : report.findings()) {
                md.append("| ").append(cell(f.checkId())).append(" | ").append(cell(f.kind() == null ? "" : f.kind().name()))
                        .append(" | ").append(f.severity().name()).append(" | ").append(cell(f.resourceId()))
                        .append(" | ").append(cell(f.resourceType())).append(" | ").append(cell(f.evidence()))
                        .append(" | ").append(cell(f.remediation())).append(" | ").append(f.inferred()).append(" |\n");
            }
            md.append("\n");
        }

        md.append("## 三、公网暴露 / 攻击路径（inferred，").append(report.exposurePaths().size()).append(" 条）\n\n");
        if (report.exposurePaths().isEmpty()) {
            md.append("无暴露路径。\n\n");
        } else {
            for (ExposurePath p : report.exposurePaths()) {
                md.append("- **").append(p.targetResourceId()).append("** · ").append(p.severity().name())
                        .append(" · riskScore=").append(p.riskScore()).append(" · ").append(p.kind())
                        .append(" · ports=").append(p.exposedPorts()).append(" · inferred=").append(p.inferred())
                        .append("\n  - 路径：").append(String.join(" → ", p.hops())).append("\n");
            }
            md.append("\n");
        }

        md.append("## 四、UNKNOWN（缺字段/无法判定，").append(report.unknownItems().size())
                .append(" 条 —— 不判合规、不入通过率分母）\n\n");
        if (report.unknownItems().isEmpty()) {
            md.append("无 UNKNOWN 项。\n\n");
        } else {
            md.append("| checkId | kind | resourceId | evidence |\n|---|---|---|---|\n");
            for (AuditEntry e : report.unknownItems()) {
                md.append("| ").append(cell(e.checkId())).append(" | ").append(cell(e.kind() == null ? "" : e.kind().name()))
                        .append(" | ").append(cell(e.resourceId())).append(" | ").append(cell(e.evidence())).append(" |\n");
            }
            md.append("\n");
        }

        md.append("## 五、PASS（").append(report.passed().size()).append(" 条）\n\n");
        if (report.passed().isEmpty()) {
            md.append("无 PASS 项。\n\n");
        } else {
            for (AuditEntry e : report.passed()) {
                md.append("- ").append(e.checkId()).append(" · ").append(e.resourceId()).append(" · ")
                        .append(e.evidence()).append("\n");
            }
            md.append("\n");
        }

        Object unassessable = report.ciem().get("unassessable");
        List<?> un = unassessable instanceof List<?> l ? l : List.of();
        md.append("## 六、CIEM 不可评估（").append(un.size()).append(" 个主体）\n\n");
        if (un.isEmpty()) {
            md.append("无。\n\n");
        } else {
            for (Object o : un) {
                if (o instanceof Map<?, ?> m) {
                    md.append("- ").append(m.get("principalId")).append("：").append(m.get("reason")).append("\n");
                }
            }
            md.append("\n");
        }
        return md.toString();
    }

    private static String cell(String value) {
        return StringUtil.markdownCell(value);
    }
}
