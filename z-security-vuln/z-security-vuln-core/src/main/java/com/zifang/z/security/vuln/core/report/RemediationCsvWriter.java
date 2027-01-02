package com.zifang.z.security.vuln.core.report;

import com.zifang.z.security.vuln.core.domain.FindingView;
import com.zifang.z.security.vuln.core.domain.VulnReport;
import com.zifang.util.core.lang.StringUtil;

/**
 * 处置清单 CSV —— 一行一条 finding，可直接贴进排期表。
 *
 * <p>表头固定：{@code findingId,vulnId,assetId,severity,effectiveStatus,dueAt,overdue,owner}。
 */
public final class RemediationCsvWriter {

    /** 表头。 */
    public static final String HEADER = "findingId,vulnId,assetId,severity,effectiveStatus,dueAt,overdue,owner";

    /**
     * 渲染 CSV。
     *
     * @param report 评估报告
     * @return CSV 文本（一行一条 finding）
     */
    public String write(VulnReport report) {
        StringBuilder out = new StringBuilder();
        out.append(HEADER).append('\n');
        for (FindingView v : report.findings()) {
            out.append(String.join(",",
                    csv(v.findingId()),
                    csv(v.vulnId()),
                    csv(v.assetId()),
                    csv(v.severity().name()),
                    csv(v.effectiveStatus().name()),
                    v.dueAt() == null ? "" : csv(v.dueAt().toString()),
                    String.valueOf(v.overdue()),
                    csv(v.owner()))).append('\n');
        }
        return out.toString();
    }

    /** CSV 字段转义（含逗号/引号/换行时加引号）。 */
    static String csv(String value) {
        return StringUtil.csvEscape(value);
    }
}
