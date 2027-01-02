package com.zifang.z.security.baseline.core.domain;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * 一次基线扫描的完整结果。
 *
 * <p>评分口径：{@code 100 - Σ(不通过项的 severity 权重)}，下限 0。UNKNOWN 与清单项不扣分。
 */
public record BaselineReport(
        String target,
        List<Finding> findings,
        int score,
        Map<CheckStatus, Integer> statusCounts) {

    public BaselineReport {
        findings = List.copyOf(findings);
        statusCounts = Map.copyOf(statusCounts);
    }

    /** 由结论列表装配报告（评分在此收口，报告与评分不会漂移）。 */
    public static BaselineReport of(String target, List<Finding> findings) {
        Map<CheckStatus, Integer> counts = new EnumMap<>(CheckStatus.class);
        for (CheckStatus status : CheckStatus.values()) {
            counts.put(status, 0);
        }
        int penalty = 0;
        for (Finding finding : findings) {
            counts.merge(finding.status(), 1, Integer::sum);
            if (finding.failed()) {
                penalty += finding.severity().weight();
            }
        }
        return new BaselineReport(target, findings, Math.max(0, 100 - penalty), counts);
    }

    /** 检查项总数。 */
    public int total() {
        return findings.size();
    }

    /** 不通过项数。 */
    public int failed() {
        return statusCounts.getOrDefault(CheckStatus.FAIL, 0);
    }

    /** 判不了的项数（探针取不到事实）。 */
    public int unknown() {
        return statusCounts.getOrDefault(CheckStatus.UNKNOWN, 0);
    }

    /** 不通过项中最高风险级别（无不通过项时为 null）。 */
    public Severity highestFailedSeverity() {
        return findings.stream()
                .filter(Finding::failed)
                .map(Finding::severity)
                .max(java.util.Comparator.comparingInt(Severity::weight))
                .orElse(null);
    }

    /** 等级：≥95 A，≥85 B，≥70 C，否则 D。 */
    public String grade() {
        if (score >= 95) {
            return "A";
        }
        if (score >= 85) {
            return "B";
        }
        if (score >= 70) {
            return "C";
        }
        return "D";
    }
}
