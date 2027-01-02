package com.zifang.z.security.network.core.domain;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 一次网络策略审计的完整结果。 */
public final class NetworkAuditReport {

    private final int ruleCount;
    private final List<AuditFinding> findings;
    private final List<ExposureEntry> exposure;
    private final DefaultPolicy defaultPolicy;

    public NetworkAuditReport(int ruleCount, List<AuditFinding> findings, List<ExposureEntry> exposure,
                              DefaultPolicy defaultPolicy) {
        this.ruleCount = ruleCount;
        this.findings = List.copyOf(findings == null ? List.of() : findings);
        this.exposure = List.copyOf(exposure == null ? List.of() : exposure);
        this.defaultPolicy = defaultPolicy == null ? DefaultPolicy.UNKNOWN : defaultPolicy;
    }

    public int ruleCount() {
        return ruleCount;
    }

    public List<AuditFinding> findings() {
        return findings;
    }

    public List<ExposureEntry> exposure() {
        return exposure;
    }

    public DefaultPolicy defaultPolicy() {
        return defaultPolicy;
    }

    /** 按级别计数（含 0 键）。 */
    public Map<String, Integer> countBySeverity() {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (Severity severity : Severity.values()) {
            counts.put(severity.name(), 0);
        }
        for (AuditFinding finding : findings) {
            counts.merge(finding.severity().name(), 1, Integer::sum);
        }
        return counts;
    }

    public List<String> ruleIdsOf(FindingKind kind) {
        List<String> ids = new ArrayList<>();
        for (AuditFinding finding : findings) {
            if (finding.kind() == kind && finding.ruleId() != null) {
                ids.add(finding.ruleId());
            }
        }
        return ids;
    }

    /** 总览视图（summary 供接口用）。 */
    public Map<String, Object> summaryView() {
        Map<String, Integer> bySeverity = countBySeverity();
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("rules", ruleCount);
        summary.put("totalFindings", findings.size());
        summary.put("critical", bySeverity.get(Severity.CRITICAL.name()));
        summary.put("high", bySeverity.get(Severity.HIGH.name()));
        summary.put("medium", bySeverity.get(Severity.MEDIUM.name()));
        summary.put("low", bySeverity.get(Severity.LOW.name()));
        summary.put("info", bySeverity.get(Severity.INFO.name()));
        summary.put("exposedServices", exposure.size());
        summary.put("shadowedRules", ruleIdsOf(FindingKind.SHADOWED_RULE).size());
        summary.put("redundantRules", ruleIdsOf(FindingKind.REDUNDANT_RULE).size());
        summary.put("segmentationViolations", ruleIdsOf(FindingKind.SEGMENTATION_VIOLATION).size());
        return summary;
    }
}
