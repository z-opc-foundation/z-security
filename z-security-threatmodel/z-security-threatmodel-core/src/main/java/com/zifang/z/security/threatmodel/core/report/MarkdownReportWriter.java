package com.zifang.z.security.threatmodel.core.report;

import com.zifang.z.security.threatmodel.core.domain.Mitigation;
import com.zifang.z.security.threatmodel.core.domain.RiskLevel;
import com.zifang.z.security.threatmodel.core.domain.RiskRegister;
import com.zifang.z.security.threatmodel.core.domain.Threat;

import java.util.List;

/**
 * Markdown 风险报告 —— 缺口优先。
 *
 * <p>顺序是刻意的：**未覆盖的威胁 → 全量威胁 → 攻击路径 → 覆盖情况**。
 * 报告给的是「该做什么」，不是「有什么」。
 */
public final class MarkdownReportWriter {

    /**
     * 渲染风险登记册。
     *
     * @param register 风险登记册
     * @return Markdown 文本
     */
    public String write(RiskRegister register) {
        StringBuilder out = new StringBuilder();
        out.append("# 威胁建模报告 — ").append(register.systemName()).append("\n\n");
        out.append("- 最高风险等级：").append(register.topLevel().label())
                .append("（").append(register.topLevel().name()).append("）\n");
        out.append("- 候选威胁数：").append(register.threats().size()).append('\n');
        out.append("- 覆盖率（有措施）：").append(register.matrix().coverageRatio()).append("%\n");
        out.append("- 生成时间：").append(register.generatedAt()).append("\n\n");

        out.append("## 一、未覆盖的威胁（待办）\n\n");
        List<Threat> gaps = register.matrix().threats().stream()
                .filter(t -> !register.matrix().effectivelyCovered(t.id()))
                .toList();
        if (gaps.isEmpty()) {
            out.append("全部威胁均已有已落实的措施。\n\n");
        } else {
            out.append("| 威胁号 | 类别 | 目标 | 攻击向量 | 等级 | 得分 | 置信度 | 现有措施 |\n");
            out.append("|---|---|---|---|---|---|---|---|\n");
            for (Threat t : gaps) {
                out.append("| ").append(t.id())
                        .append(" | ").append(t.category().label())
                        .append(" | ").append(t.targetElementId())
                        .append(" | ").append(t.attackVector())
                        .append(" | ").append(t.level().label())
                        .append(" | ").append(t.score().rounded())
                        .append(" | ").append(t.confidence())
                        .append(" | ").append(describeMitigations(register, t.id()))
                        .append(" |\n");
            }
            out.append('\n');
        }

        out.append("## 二、候选威胁清单\n\n");
        out.append("| 威胁号 | 类别 | 目标 | 流 | 攻击向量 | 等级 | 得分 | 置信度 | 候选 |\n");
        out.append("|---|---|---|---|---|---|---|---|---|\n");
        for (Threat t : register.bySeverity()) {
            out.append("| ").append(t.id())
                    .append(" | ").append(t.category().label())
                    .append(" | ").append(t.targetElementId())
                    .append(" | ").append(t.flowId() == null ? "—" : t.flowId())
                    .append(" | ").append(t.attackVector())
                    .append(" | ").append(t.level().label())
                    .append(" | ").append(t.score().rounded())
                    .append(" | ").append(t.confidence())
                    .append(" | ").append(t.candidate() ? "是（待人工复核）" : "否（已确认）")
                    .append(" |\n");
        }
        out.append('\n');

        if (!register.attackPaths().isEmpty()) {
            out.append("## 三、高可行性攻击路径\n\n");
            out.append("| 可行性 | 路径 |\n|---|---|\n");
            for (var p : register.attackPaths()) {
                out.append("| ").append(p.feasibility()).append(" | ").append(p.describe()).append(" |\n");
            }
            out.append('\n');
        }

        out.append("## 四、按风险等级分布\n\n");
        for (RiskLevel level : RiskLevel.values()) {
            long n = register.threats().stream().filter(t -> t.level() == level).count();
            if (n > 0) {
                out.append("- ").append(level.label()).append("（").append(level.name()).append("）：").append(n).append(" 条\n");
            }
        }
        out.append('\n');

        out.append("> 本清单是 **STRIDE 推导出的候选攻击面**，不是已确认的漏洞。\n");
        out.append("> 置信度是启发式初值，**必须有人复核**后才算数——把「系统性地列了一遍」说成「找到了 N 个漏洞」是误用。\n");
        return out.toString();
    }

    private static String describeMitigations(RiskRegister register, String threatId) {
        List<Mitigation> list = register.matrix().mitigationsFor(threatId);
        if (list.isEmpty()) {
            return "—";
        }
        StringBuilder sb = new StringBuilder();
        for (Mitigation m : list) {
            if (sb.length() > 0) {
                sb.append("；");
            }
            sb.append(m.id()).append("(").append(m.status().label()).append(")");
        }
        return sb.toString();
    }
}
