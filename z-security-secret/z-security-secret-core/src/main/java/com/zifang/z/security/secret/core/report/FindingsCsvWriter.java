package com.zifang.z.security.secret.core.report;

import com.zifang.z.security.secret.core.domain.ScanReport;
import com.zifang.z.security.secret.core.domain.SecretFinding;
import com.zifang.util.core.lang.StringUtil;

/**
 * 凭据命中清单 CSV —— 一行一条命中（含已忽略项，ignored 列标出）。
 *
 * <p>列：{@code path,line,rule,kind,severity,certainty,masked,fingerprint,duplicates,ignored}
 */
public final class FindingsCsvWriter {

    /** CSV 表头。 */
    public static final String HEADER = "path,line,rule,kind,severity,certainty,masked,fingerprint,duplicates,ignored";

    /**
     * 渲染命中清单 CSV。
     *
     * @param report 扫描报告
     * @return CSV 文本
     */
    public String write(ScanReport report) {
        StringBuilder out = new StringBuilder();
        out.append(HEADER).append('\n');
        for (SecretFinding f : report.findings()) {
            out.append(String.join(",",
                    csv(f.path()),
                    String.valueOf(f.line()),
                    csv(f.ruleId()),
                    csv(f.kind().name()),
                    csv(f.severity().name()),
                    csv(f.certainty().name()),
                    csv(f.maskedValue()),
                    csv(f.fingerprint()),
                    String.valueOf(f.duplicates()),
                    String.valueOf(f.ignored()))).append('\n');
        }
        return out.toString();
    }

    /** CSV 字段转义（含逗号/引号/换行时加引号）。 */
    static String csv(String value) {
        return StringUtil.csvEscape(value);
    }
}
