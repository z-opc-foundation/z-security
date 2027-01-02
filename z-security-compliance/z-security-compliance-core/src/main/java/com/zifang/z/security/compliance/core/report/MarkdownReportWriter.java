package com.zifang.z.security.compliance.core.report;

import com.zifang.z.security.compliance.core.domain.AssessmentStatus;
import com.zifang.z.security.compliance.core.domain.ComplianceReport;
import com.zifang.z.security.compliance.core.domain.ComplianceReport.CategorySummary;
import com.zifang.z.security.compliance.core.domain.ControlAssessment;
import com.zifang.z.security.compliance.core.domain.GapItem;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import com.zifang.util.core.lang.StringUtil;

/**
 * 合规评估 Markdown 报告 —— 章节固定：
 * §一 汇总 → §二 缺口（不合规 / 部分合规 / 未评估分列）→ §三 控制项明细 → §四 按分类汇总
 * → §五 报告口径与未评估声明。
 *
 * <p>核心口径：未评估（NOT_ASSESSED）单列，不当通过；passRate 分母只算已评估项。
 */
public final class MarkdownReportWriter {

    /**
     * 渲染报告。
     *
     * @param report 评估报告
     * @return Markdown 文本
     */
    public String write(ComplianceReport report) {
        StringBuilder out = new StringBuilder();
        out.append("# 安全合规评估报告\n\n");
        out.append("**框架**：").append(report.framework().label()).append("（").append(report.framework().name()).append("）")
                .append(" · **目标等级**：").append(report.targetLevel() == 0 ? "不区分" : "LEVEL_" + report.targetLevel()).append("\n\n");
        out.append("> 核心口径：**未提供证据 ⇒ NOT_ASSESSED，绝不默认合规**；passRate 分母 = 已评估项；")
                .append("缺口清单把不合规 / 部分合规 / 未评估分开列出。\n\n");

        out.append("## 一、汇总\n\n");
        out.append("| 指标 | 数值 |\n|---|---|\n");
        out.append("| 框架控制项总数 | ").append(report.totalControls()).append(" |\n");
        out.append("| 适用控制项（按目标等级过滤后） | ").append(report.applicableControls()).append(" |\n");
        out.append("| 合规 COMPLIANT | ").append(report.compliant()).append(" |\n");
        out.append("| 部分合规 PARTIAL | ").append(report.partial()).append(" |\n");
        out.append("| 不合规 NON_COMPLIANT | ").append(report.nonCompliant()).append(" |\n");
        out.append("| 未评估 NOT_ASSESSED | ").append(report.notAssessed()).append(" |\n");
        out.append("| 已评估（分母） | ").append(report.assessed()).append(" |\n");
        out.append("| 通过率 passRate | ").append(percent(report.passRate())).append(" |\n\n");
        out.append("> ").append(report.rateBasis()).append("\n\n");

        out.append("## 二、缺口清单\n\n");
        appendGapSection(out, "不合规（NON_COMPLIANT）", report, AssessmentStatus.NON_COMPLIANT);
        appendGapSection(out, "部分合规（PARTIAL）", report, AssessmentStatus.PARTIAL);
        appendGapSection(out, "未评估（NOT_ASSESSED，未提供证据，不当通过）", report, AssessmentStatus.NOT_ASSESSED);
        appendGapSection(out, "合规（COMPLIANT）", report, AssessmentStatus.COMPLIANT);

        out.append("## 三、控制项明细\n\n");
        if (report.assessments().isEmpty()) {
            out.append("（无适用控制项）\n\n");
        } else {
            out.append("| 控制项 | 标题 | 分类 | 状态 | 严重度 | 通过/失败 | 证据引用 |\n");
            out.append("|---|---|---|---|---|---|---|\n");
            for (ControlAssessment a : report.assessments()) {
                String refs = a.evidenceRefs().isEmpty() ? "—" : String.join("；", a.evidenceRefs());
                out.append("| ").append(cell(a.controlId()))
                        .append(" | ").append(cell(a.control().title()))
                        .append(" | ").append(cell(a.control().category()))
                        .append(" | ").append(a.status().name())
                        .append(" | ").append(a.severity().name())
                        .append(" | ").append(a.passedCount()).append(" / ").append(a.failedCount())
                        .append(" | ").append(cell(refs))
                        .append(" |\n");
            }
            out.append("\n");
            for (ControlAssessment a : report.assessments()) {
                if (a.isGap()) {
                    out.append("- **").append(a.controlId()).append("**（").append(a.status().name()).append("）：")
                            .append(a.gap());
                    if (!a.recommendation().isEmpty()) {
                        out.append(" ⇒ 整改建议：").append(a.recommendation());
                    }
                    out.append("\n");
                }
            }
            out.append("\n");
        }

        out.append("## 四、按分类汇总\n\n");
        if (report.byCategory().isEmpty()) {
            out.append("（无分类数据）\n\n");
        } else {
            out.append("| 分类 | 适用 | 合规 | 部分 | 不合规 | 未评估 |\n|---|---|---|---|---|---|\n");
            for (Map.Entry<String, CategorySummary> e : report.byCategory().entrySet()) {
                CategorySummary c = e.getValue();
                out.append("| ").append(cell(c.category()))
                        .append(" | ").append(c.total())
                        .append(" | ").append(c.compliant())
                        .append(" | ").append(c.partial())
                        .append(" | ").append(c.nonCompliant())
                        .append(" | ").append(c.notAssessed())
                        .append(" |\n");
            }
            out.append("\n");
        }

        out.append("## 五、口径与未评估声明\n\n");
        out.append("- 本报告是**编排层推演**：输入为控制项库与各仓 finding 证据，只做映射、汇总、缺口推导，不重新扫描、不重复判定规则。\n");
        out.append("- **未提供证据 ⇒ NOT_ASSESSED**：共 ").append(report.notAssessed())
                .append(" 项未评估，全部单列、不计入 passRate 分母，**不得当成合规**。\n");
        out.append("- 四态：COMPLIANT=匹配证据且全通过；NON_COMPLIANT=有失败且无通过；PARTIAL=通过失败并存；NOT_ASSESSED=无匹配证据。\n");
        out.append("- 每条结论可追溯：证据引用形如 `sourceRepo:evidenceId`。\n");
        return out.toString();
    }

    private void appendGapSection(StringBuilder out, String heading, ComplianceReport report, AssessmentStatus status) {
        out.append("### ").append(heading).append("\n\n");
        List<ControlAssessment> list = switch (status) {
            case NON_COMPLIANT -> report.nonCompliantAssessments();
            case PARTIAL -> report.partialAssessments();
            case NOT_ASSESSED -> report.notAssessedAssessments();
            case COMPLIANT -> report.compliantAssessments();
        };
        if (list.isEmpty()) {
            out.append("无。\n\n");
            return;
        }
        out.append("| 控制项 | 标题 | 严重度 | 说明 | 整改建议 |\n|---|---|---|---|---|\n");
        for (ControlAssessment a : list) {
            out.append("| ").append(cell(a.controlId()))
                    .append(" | ").append(cell(a.control().title()))
                    .append(" | ").append(a.severity().name())
                    .append(" | ").append(cell(a.gap().isEmpty() ? "—" : a.gap()))
                    .append(" | ").append(cell(a.recommendation().isEmpty() ? "—" : a.recommendation()))
                    .append(" |\n");
        }
        out.append("\n");
    }

    private static String percent(double rate) {
        return String.format(Locale.ROOT, "%.2f%%", rate * 100.0);
    }

    private static String cell(String value) {
        return StringUtil.markdownCell(value);
    }
}
