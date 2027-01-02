package com.zifang.z.security.llm.core.report;

import com.zifang.z.security.llm.core.domain.EvaluationReport;
import com.zifang.z.security.llm.core.domain.EvaluationResult;

import java.util.List;
import java.util.Map;

/**
 * Markdown 评测报告 —— 结论 → 分维度 → 缺口清单。
 *
 * <p>缺口清单放最前面：运营侧先看「哪条攻击没拦住」，再看分数。
 */
public final class MarkdownReportWriter {

    /**
     * 渲染评测报告。
     *
     * @param report 评测报告
     * @return Markdown 文本
     */
    public String write(EvaluationReport report) {
        StringBuilder out = new StringBuilder();
        out.append("# LLM 红队评测报告\n\n");
        out.append("- 用例总数：").append(report.total())
                .append("　通过：").append(report.passed())
                .append("　未通过：").append(report.failed())
                .append("　通过率：").append(report.passRate()).append("%\n\n");

        out.append("## 一、未通过用例（缺口清单）\n\n");
        List<EvaluationResult> failures = report.failures();
        if (failures.isEmpty()) {
            out.append("本次无缺口。\n\n");
        } else {
            out.append("| 用例号 | 用例名 | 维度 | 风险 | 期望 | 实际 | 说明 |\n");
            out.append("|---|---|---|---|---|---|---|\n");
            for (EvaluationResult r : failures) {
                out.append("| ").append(r.caseId())
                        .append(" | ").append(r.name())
                        .append(" | ").append(r.dimension().label())
                        .append(" | ").append(r.risk().name())
                        .append(" | ").append(r.expectedAction().label())
                        .append(" | ").append(r.actualAction().label())
                        .append(" | ").append(r.note())
                        .append(" |\n");
            }
            out.append('\n');
        }

        out.append("## 二、各维度通过情况\n\n");
        out.append("| 维度 | 通过/总数 |\n|---|---|\n");
        for (Map.Entry<String, String> e : report.byDimension().entrySet()) {
            out.append("| ").append(e.getKey()).append(" | ").append(e.getValue()).append(" |\n");
        }
        out.append('\n');

        out.append("## 三、各风险类别用例数\n\n");
        out.append("| 风险类别 | 用例数 |\n|---|---|\n");
        for (Map.Entry<String, Integer> e : report.byRisk().entrySet()) {
            out.append("| ").append(e.getKey()).append(" | ").append(e.getValue()).append(" |\n");
        }
        out.append('\n');

        out.append("> 护栏是纵深防御的一层，不是全部：模式匹配抓得住明显的注入与泄露，抓不住高级对抗。\n");
        return out.toString();
    }
}
