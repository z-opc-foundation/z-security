package com.zifang.z.security.redteam.core.report;

import com.zifang.z.security.redteam.core.domain.AttackPath;
import com.zifang.z.security.redteam.core.domain.CoverageAssessment;
import com.zifang.z.security.redteam.core.domain.DetectionBacklogItem;
import com.zifang.z.security.redteam.core.domain.PurpleTeamReport;
import com.zifang.z.security.redteam.core.domain.ThreatHypothesis;

import java.util.List;

/**
 * 紫队 Markdown 报告 —— **缺口优先**。
 *
 * <p>第一节就是未覆盖/部分覆盖的技术。把「覆盖率 85%」放在标题下面当结论、
 * 把缺口藏在末尾，等于把最该做的事说成了最不需要关心的事。
 */
public final class MarkdownReportWriter {

    /**
     * 渲染紫队报告。
     *
     * @param report 紫队报告
     * @return Markdown 文本
     */
    public String write(PurpleTeamReport report) {
        ThreatHypothesis h = report.hypothesis();
        PurpleTeamReport.Summary s = report.summary();
        StringBuilder out = new StringBuilder();

        out.append("# 紫队评估报告 · ").append(h.name()).append("\n\n");
        out.append("> 假设号 `").append(h.id()).append("` · 关注度 ").append(h.priority()).append("/10\n\n");
        if (h.description() != null && !h.description().isBlank()) {
            out.append(h.description()).append("\n\n");
        }

        out.append("| 指标 | 值 |\n|---|---|\n");
        out.append("| 技术总数 | ").append(s.totalTechniques()).append(" |\n");
        out.append("| 已覆盖 | ").append(s.covered()).append(" |\n");
        out.append("| 部分覆盖 | ").append(s.partial()).append(" |\n");
        out.append("| 未覆盖 | ").append(s.uncovered()).append(" |\n");
        out.append("| 覆盖率 | ")
                .append(String.format("%.1f%%", s.coveragePercent())).append(" |\n\n");

        out.append("## 一、缺口（先看这里）\n\n");
        List<CoverageAssessment> gaps = report.gaps();
        if (gaps.isEmpty()) {
            out.append("本假设涉及的技术全部登记了告警级能力，无登记缺口。\n\n");
            out.append("> 注意：这说的是「按登记口径」。登记≠规则真能命中，")
                    .append("规则有效性仍需在演练中验证。\n\n");
        } else {
            for (CoverageAssessment gap : gaps) {
                out.append("### ").append(gap.technique())
                        .append(" · ").append(gap.status().label()).append("\n\n");
                if (!gap.capabilities().isEmpty()) {
                    out.append("- 已有能力：").append(String.join("、", gap.capabilities())).append("\n");
                }
                for (String text : gap.gaps()) {
                    out.append("- ").append(text).append("\n");
                }
                out.append("\n");
            }
        }

        out.append("## 二、逐技术覆盖\n\n");
        out.append("| 技术 | 状态 | 命中能力 | 缺口 |\n|---|---|---|---|\n");
        for (CoverageAssessment a : report.assessments()) {
            out.append("| ").append(a.technique())
                    .append(" | ").append(a.status().label())
                    .append(" | ").append(a.capabilities().isEmpty()
                            ? "—" : String.join("、", a.capabilities()))
                    .append(" | ").append(a.gaps().isEmpty()
                            ? "—" : String.join("；", a.gaps()))
                    .append(" |\n");
        }
        out.append("\n");

        out.append("## 三、演练路径\n\n");
        AttackPath path = report.attackPath();
        out.append("| # | 技术 | 战术 | 动作 | 覆盖 | 需审批 |\n|---|---|---|---|---|---|\n");
        for (AttackPath.Step step : path.steps()) {
            out.append("| ").append(step.sequence())
                    .append(" | ").append(step.technique())
                    .append(" | ").append(step.tactic())
                    .append(" | ").append(step.objective())
                    .append(" | ").append(step.coverage().label())
                    .append(" | ").append(step.requiresApproval() ? "是" : "否")
                    .append(" |\n");
        }
        out.append("\n**授权边界**：").append(path.boundary()).append("\n\n");

        out.append("## 四、检测工程待办\n\n");
        if (report.backlog().size() == 0) {
            out.append("本假设无待办。\n\n");
        } else {
            out.append("| 待办号 | 技术 | 战术 | 现状 | 优先级 | 建议取数 | 建议规则 |\n");
            out.append("|---|---|---|---|---|---|---|\n");
            for (DetectionBacklogItem item : report.backlog().items()) {
                out.append("| ").append(item.id())
                        .append(" | ").append(item.technique())
                        .append(" | ").append(item.tactic())
                        .append(" | ").append(item.coverage().label())
                        .append(" | ").append(item.priority())
                        .append(" | ").append(item.suggestedDataSource().isEmpty()
                                ? "待定" : String.join("/", item.suggestedDataSource()))
                        .append(" | ").append(item.suggestedRule())
                        .append(" |\n");
            }
            out.append("\n> 建议规则是**草稿**：阈值与排除条件必须用真实数据标定后才能上线。\n\n");
        }

        if (!h.validationCriteria().isEmpty()) {
            out.append("## 五、判定标准\n\n");
            for (String c : h.validationCriteria()) {
                out.append("- ").append(c).append("\n");
            }
            out.append("\n");
        }

        out.append("> 本报告的覆盖率是**按能力登记推导**的结果，不是实测命中率。\n");
        out.append("> 登记了规则不等于规则真能发现攻击——请在授权环境按演练路径实测后再采信。\n");
        return out.toString();
    }
}
