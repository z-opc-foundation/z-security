package com.zifang.z.security.cloud.core.report;

import com.zifang.z.security.cloud.core.domain.CheckFinding;
import com.zifang.z.security.cloud.core.domain.CloudAuditReport;
import com.zifang.util.core.lang.StringUtil;

/**
 * 审计发现 CSV —— 一行一条 FAIL finding。
 *
 * <p>表头固定：
 * {@code checkId,kind,severity,resourceId,resourceType,evidence,remediation,inferred}。
 */
public final class FindingsCsvWriter {

    /** 表头。 */
    public static final String HEADER =
            "checkId,kind,severity,resourceId,resourceType,evidence,remediation,inferred";

    /**
     * 渲染 CSV。
     *
     * @param report 审计报告
     * @return CSV 文本
     */
    public String write(CloudAuditReport report) {
        StringBuilder out = new StringBuilder();
        out.append(HEADER).append('\n');
        for (CheckFinding f : report.findings()) {
            out.append(String.join(",",
                    csv(f.checkId()),
                    csv(f.kind() == null ? null : f.kind().name()),
                    csv(f.severity().name()),
                    csv(f.resourceId()),
                    csv(f.resourceType()),
                    csv(f.evidence()),
                    csv(f.remediation()),
                    String.valueOf(f.inferred()))).append('\n');
        }
        return out.toString();
    }

    /** CSV 字段转义（含逗号 / 引号 / 换行时加引号，内部引号翻倍）。 */
    static String csv(String value) {
        return StringUtil.csvEscape(value);
    }
}
