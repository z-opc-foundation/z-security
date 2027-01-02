package com.zifang.z.security.network.core.report;

import com.zifang.z.security.network.core.domain.AuditFinding;
import com.zifang.z.security.network.core.domain.NetworkAuditReport;
import com.zifang.util.core.lang.StringUtil;

/** 审计发现 CSV（一行一条）。 */
public class FindingsCsvWriter {

    public String write(NetworkAuditReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append("kind,severity,ruleId,inferred,evidence,remediation\n");
        for (AuditFinding f : report.findings()) {
            sb.append(csv(f.kind().name())).append(',').append(csv(f.severity().name())).append(',')
                    .append(csv(f.ruleId())).append(',').append(f.inferred()).append(',')
                    .append(csv(f.evidence())).append(',').append(csv(f.remediation())).append('\n');
        }
        return sb.toString();
    }

    private static String csv(String value) {
        return StringUtil.csvEscape(value);
    }
}
