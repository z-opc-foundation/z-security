package com.zifang.z.security.baseline.core.report;

import com.zifang.z.security.baseline.core.domain.BaselineReport;
import com.zifang.z.security.baseline.core.domain.CheckStatus;
import com.zifang.z.security.baseline.core.domain.Finding;

import java.util.List;

/**
 * Markdown 报告 —— 给人看的那一份。
 *
 * <p>报告顺序固定：**先结论（分数/等级/统计），再不通过项（带整改建议），最后未知项与清单**。
 * 不通过项按风险级别降序排——整改永远从高危开始。
 */
public final class MarkdownReportWriter {

    /**
     * 渲染报告。
     *
     * @param report 扫描报告
     * @return Markdown 文本
     */
    public String write(BaselineReport report) {
        StringBuilder out = new StringBuilder();
        out.append("# 终端基线扫描报告\n\n");
        out.append("| 项 | 值 |\n|---|---|\n");
        out.append("| 目标 OS | ").append(report.target()).append(" |\n");
        out.append("| 得分 | ").append(report.score()).append(" / 100（等级 ").append(report.grade()).append("） |\n");
        out.append("| 检查项 | ").append(report.total()).append(" |\n");
        out.append("| 通过 | ").append(report.statusCounts().getOrDefault(CheckStatus.PASS, 0)).append(" |\n");
        out.append("| 不通过 | ").append(report.failed()).append(" |\n");
        out.append("| 未知 | ").append(report.unknown()).append(" |\n");
        out.append("| 不适用 | ").append(report.statusCounts().getOrDefault(CheckStatus.NOT_APPLICABLE, 0)).append(" |\n\n");

        List<Finding> failed = sorted(report, CheckStatus.FAIL);
        if (!failed.isEmpty()) {
            out.append("## 不通过项（").append(failed.size()).append("）\n\n");
            for (Finding finding : failed) {
                out.append("### ").append(finding.ruleId()).append(' ').append(finding.title()).append("\n\n");
                out.append("- 风险：").append(finding.severity()).append("　分类：").append(finding.category()).append("\n");
                out.append("- 期望：").append(finding.expected()).append("\n");
                out.append("- 实测：").append(nullToDash(finding.actual())).append("\n");
                out.append("- 整改：").append(finding.remediation()).append("\n");
                if (!finding.references().isEmpty()) {
                    out.append("- 依据：").append(String.join("、", finding.references())).append("\n");
                }
                out.append('\n');
            }
        }

        List<Finding> unknown = sorted(report, CheckStatus.UNKNOWN);
        if (!unknown.isEmpty()) {
            out.append("## 未知项（").append(unknown.size()).append("）——取不到事实，需人工确认\n\n");
            for (Finding finding : unknown) {
                out.append("- ").append(finding.ruleId()).append(' ').append(finding.title())
                        .append("　原因：").append(nullToDash(finding.actual()))
                        .append("　期望：").append(finding.expected()).append('\n');
            }
            out.append('\n');
        }

        List<Finding> inventories = report.findings().stream()
                .filter(finding -> "inventory".equals(finding.expected()))
                .toList();
        if (!inventories.isEmpty()) {
            out.append("## 现状清单\n\n");
            for (Finding finding : inventories) {
                out.append("### ").append(finding.ruleId()).append(' ').append(finding.title()).append("\n\n");
                out.append("```\n").append(nullToDash(finding.actual())).append("\n```\n\n");
            }
        }

        return out.toString();
    }

    private List<Finding> sorted(BaselineReport report, CheckStatus status) {
        return report.findings().stream()
                .filter(finding -> finding.status() == status)
                .sorted((left, right) -> Integer.compare(right.severity().weight(), left.severity().weight()))
                .toList();
    }

    private String nullToDash(String value) {
        return value == null || value.isBlank() ? "—" : value;
    }
}
