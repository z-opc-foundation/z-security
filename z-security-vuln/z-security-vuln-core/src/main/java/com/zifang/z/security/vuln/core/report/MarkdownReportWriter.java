package com.zifang.z.security.vuln.core.report;

import com.zifang.z.security.vuln.core.domain.FindingView;
import com.zifang.z.security.vuln.core.domain.VulnReport;

import java.util.List;
import com.zifang.util.core.lang.StringUtil;

/**
 * 脆弱性处置 Markdown 报告 —— <b>逾期最优先</b>。
 *
 * <p>章节顺序固定（即优先级）：
 * §一 逾期（最优先）→ §二 例外到期 → §三 待复测 → §四 高优先 → §五 未定级 → §六 总览与达成率。
 * 把总览放在最前面、或者把「已逾期」埋在高优先清单里，等于让读报告的人自己去翻哪条要炸了。
 */
public final class MarkdownReportWriter {

    /**
     * 渲染报告。
     *
     * @param report 评估报告
     * @return Markdown 文本
     */
    public String write(VulnReport report) {
        StringBuilder out = new StringBuilder();
        out.append("# 脆弱性处置报告\n\n");
        out.append("**评估时刻**：").append(report.generatedAt()).append("\n\n");
        out.append("> 章节顺序即优先级：逾期（最优先）→ 例外到期 → 待复测 → 高优先 → 未定级 → 总览与达成率。\n");
        out.append("> 级别只由 CVSS 派生（无 CVSS ⇒ UNKNOWN，不猜）；FIXED 只是「已修复待复测」，不算关闭；");
        out.append("ACCEPTED_RISK 过期自动失效（视为回到 OPEN，不静默续期）。\n\n");

        out.append("## 一、逾期（最优先）\n\n");
        appendOverdue(out, report.overdue());

        out.append("## 二、例外到期\n\n");
        out.append("> ACCEPTED_RISK 的 acceptedUntil 已过 ⇒ 例外自动失效，有效状态视为回到 OPEN，下文按 OPEN 处理（不静默续期）。\n\n");
        appendAcceptanceExpired(out, report.acceptanceExpired());

        out.append("## 三、待复测\n\n");
        out.append("> 状态为 FIXED（已修复待复测）：**不算关闭**，必须复测通过（VERIFIED）再 CLOSED。\n\n");
        appendPendingVerify(out, report.pendingVerify());

        out.append("## 四、高优先\n\n");
        out.append("> 满足任一：CISA KEV 已知在利用 / exploitAvailable / 资产 internetExposed / 资产关键度 HIGH；按风险分降序（风险分仅用于排序，不重派生级别）。\n\n");
        appendHighPriority(out, report.highPriority());

        out.append("## 五、未定级\n\n");
        out.append("> 无 CVSS ⇒ 级别 UNKNOWN，**不猜级别、不自动给 SLA**（dueAt=null），**不参与 SLA 达成率分母**，需人工定级后再处置。\n\n");
        appendUnrated(out, report.unrated());

        out.append("## 六、总览与达成率\n\n");
        out.append("| 项 | 数量 |\n|---|---|\n");
        out.append("| findings 总数 | ").append(report.total()).append(" |\n");
        out.append("| 逾期 | ").append(report.overdueCount()).append(" |\n");
        out.append("| 例外到期 | ").append(report.acceptanceExpiredCount()).append(" |\n");
        out.append("| 待复测（FIXED） | ").append(report.pendingVerifyCount()).append(" |\n");
        out.append("| 高优先 | ").append(report.highPriorityCount()).append(" |\n");
        out.append("| 未定级（UNKNOWN） | ").append(report.unratedCount()).append(" |\n\n");

        VulnReport.SlaAchievement sla = report.sla();
        out.append("**SLA 达成率**：").append(sla.achieved()).append(" / ").append(sla.denominator())
                .append(" = ").append(percent(sla.rate())).append("\n\n");
        out.append("> 口径：").append(sla.basis()).append("\n\n");

        out.append("### 按 owner 汇总\n\n");
        if (report.byOwner().isEmpty()) {
            out.append("无 owner 数据。\n\n");
        } else {
            out.append("| owner | 总数 | 逾期 | 待复测 | 高优先 | 未定级 |\n|---|---|---|---|---|---|\n");
            for (VulnReport.OwnerSummary o : report.byOwner().values()) {
                out.append("| ").append(cell(o.owner()))
                        .append(" | ").append(o.total())
                        .append(" | ").append(o.overdue())
                        .append(" | ").append(o.pendingVerify())
                        .append(" | ").append(o.highPriority())
                        .append(" | ").append(o.unrated()).append(" |\n");
            }
            out.append("\n");
        }

        out.append("> 本报告是**基于当前目录（漏洞目录 + 资产目录）与当前 findings 快照**的推演；");
        out.append("目录不是全集，不构成「没有其它漏洞」的结论。\n");
        return out.toString();
    }

    private void appendOverdue(StringBuilder out, List<FindingView> list) {
        if (list.isEmpty()) {
            out.append("无逾期项。\n\n");
            return;
        }
        out.append("| finding | 漏洞 | 级别 | CVSS | 资产 | owner | 到期 | 有效状态 | 备注 |\n");
        out.append("|---|---|---|---|---|---|---|---|---|\n");
        for (FindingView v : list) {
            out.append("| ").append(cell(v.findingId()))
                    .append(" | ").append(cell(v.vulnId()))
                    .append(" | ").append(v.severity().name())
                    .append(" | ").append(cvss(v.cvss()))
                    .append(" | ").append(cell(v.assetId()))
                    .append(" | ").append(cell(v.owner()))
                    .append(" | ").append(v.dueAt())
                    .append(" | ").append(v.effectiveStatus().name())
                    .append(" | ").append(cell(v.note() == null ? "" : v.note()))
                    .append(" |\n");
        }
        out.append("\n");
    }

    private void appendAcceptanceExpired(StringBuilder out, List<FindingView> list) {
        if (list.isEmpty()) {
            out.append("无到期的例外。\n\n");
            return;
        }
        out.append("| finding | 漏洞 | 资产 | owner | acceptedUntil | 原接受理由 | 有效状态 |\n");
        out.append("|---|---|---|---|---|---|---|\n");
        for (FindingView v : list) {
            out.append("| ").append(cell(v.findingId()))
                    .append(" | ").append(cell(v.vulnId()))
                    .append(" | ").append(cell(v.assetId()))
                    .append(" | ").append(cell(v.owner()))
                    .append(" | ").append(v.acceptedUntil())
                    .append(" | ").append(cell(v.acceptedReason() == null ? "" : v.acceptedReason()))
                    .append(" | ").append(v.effectiveStatus().name())
                    .append(" |\n");
        }
        out.append("\n");
    }

    private void appendPendingVerify(StringBuilder out, List<FindingView> list) {
        if (list.isEmpty()) {
            out.append("无待复测项。\n\n");
            return;
        }
        out.append("| finding | 漏洞 | 资产 | owner | 到期 | 修复时间 remediatedAt | 是否逾期 |\n");
        out.append("|---|---|---|---|---|---|---|\n");
        for (FindingView v : list) {
            out.append("| ").append(cell(v.findingId()))
                    .append(" | ").append(cell(v.vulnId()))
                    .append(" | ").append(cell(v.assetId()))
                    .append(" | ").append(cell(v.owner()))
                    .append(" | ").append(v.dueAt() == null ? "—" : v.dueAt())
                    .append(" | ").append(v.remediatedAt() == null ? "—" : v.remediatedAt())
                    .append(" | ").append(v.overdue() ? "是" : "否")
                    .append(" |\n");
        }
        out.append("\n");
    }

    private void appendHighPriority(StringBuilder out, List<FindingView> list) {
        if (list.isEmpty()) {
            out.append("无高优先项。\n\n");
            return;
        }
        out.append("| 排序 | finding | 漏洞 | 级别 | CVSS | 风险分 | 风险因子 | 资产 | owner | 状态 |\n");
        out.append("|---|---|---|---|---|---|---|---|---|---|\n");
        int idx = 1;
        for (FindingView v : list) {
            out.append("| ").append(idx++)
                    .append(" | ").append(cell(v.findingId()))
                    .append(" | ").append(cell(v.vulnId()))
                    .append(" | ").append(v.severity().name())
                    .append(" | ").append(cvss(v.cvss()))
                    .append(" | ").append(v.riskScore())
                    .append(" | ").append(cell(String.join("；", v.riskFactors())))
                    .append(" | ").append(cell(v.assetId()))
                    .append(" | ").append(cell(v.owner()))
                    .append(" | ").append(v.effectiveStatus().name())
                    .append(" |\n");
        }
        out.append("\n");
    }

    private void appendUnrated(StringBuilder out, List<FindingView> list) {
        if (list.isEmpty()) {
            out.append("无未定级项。\n\n");
            return;
        }
        out.append("| finding | 漏洞 | 资产 | owner | 状态 | 备注 |\n");
        out.append("|---|---|---|---|---|---|\n");
        for (FindingView v : list) {
            out.append("| ").append(cell(v.findingId()))
                    .append(" | ").append(cell(v.vulnId()))
                    .append(" | ").append(cell(v.assetId()))
                    .append(" | ").append(cell(v.owner()))
                    .append(" | ").append(v.effectiveStatus().name())
                    .append(" | ").append(cell(v.note() == null ? "" : v.note()))
                    .append(" |\n");
        }
        out.append("\n");
    }

    private static String cvss(Double cvss) {
        return cvss == null ? "—" : String.valueOf(cvss);
    }

    private static String percent(double rate) {
        return String.format(java.util.Locale.ROOT, "%.2f%%", rate * 100.0);
    }

    private static String cell(String value) {
        return StringUtil.markdownCell(value);
    }
}
