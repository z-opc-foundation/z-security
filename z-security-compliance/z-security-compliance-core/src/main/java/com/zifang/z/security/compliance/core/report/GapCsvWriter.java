package com.zifang.z.security.compliance.core.report;

import com.zifang.z.security.compliance.core.domain.ComplianceReport;
import com.zifang.z.security.compliance.core.domain.ControlAssessment;
import com.zifang.util.core.lang.StringUtil;

/**
 * 控制项清单 CSV —— 一行一个适用控制项，可直接贴进整改排期表。
 *
 * <p>表头固定：{@code controlId,framework,title,category,status,severity,passedCount,failedCount,evidenceRefs}
 * （evidenceRefs 以分号连接；含逗号/引号/换行时按 CSV 规则加引号、引号翻倍）。
 */
public final class GapCsvWriter {

    /** 表头。 */
    public static final String HEADER = "controlId,framework,title,category,status,severity,passedCount,failedCount,evidenceRefs";

    /**
     * 渲染 CSV。
     *
     * @param report 评估报告
     * @return CSV 文本（一行一个适用控制项）
     */
    public String write(ComplianceReport report) {
        StringBuilder out = new StringBuilder();
        out.append(HEADER).append('\n');
        for (ControlAssessment a : report.assessments()) {
            out.append(String.join(",",
                    csv(a.controlId()),
                    csv(a.control().framework().name()),
                    csv(a.control().title()),
                    csv(a.control().category()),
                    csv(a.status().name()),
                    csv(a.severity().name()),
                    String.valueOf(a.passedCount()),
                    String.valueOf(a.failedCount()),
                    csv(String.join(";", a.evidenceRefs())))).append('\n');
        }
        return out.toString();
    }

    /** CSV 字段转义（含逗号/引号/换行时加引号，引号翻倍）。 */
    static String csv(String value) {
        return StringUtil.csvEscape(value);
    }
}
