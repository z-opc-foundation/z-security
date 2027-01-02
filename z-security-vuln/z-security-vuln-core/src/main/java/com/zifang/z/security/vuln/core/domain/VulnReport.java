package com.zifang.z.security.vuln.core.domain;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 脆弱性评估报告 —— 一次 {@code evaluate} 产出的全部视图。
 *
 * <p>章节优先级：<b>逾期（最优先）→ 例外到期 → 待复测 → 高优先 → 未定级 → 总览与达成率</b>。
 *
 * @param generatedAt       评估时刻（now）
 * @param findings          全部 findings 视图（按 findingId 排序）
 * @param overdue           逾期清单（按 dueAt 升序）
 * @param acceptanceExpired 例外已到期清单（按 acceptedUntil 升序）
 * @param pendingVerify     待复测清单（FIXED 单列，按 dueAt 升序、无 dueAt 排后）
 * @param highPriority      高优先清单（KEV / exploitAvailable / internetExposed / criticality=HIGH 任一，按 riskScore 降序）
 * @param unrated           未定级清单（UNKNOWN，不参与 SLA 达成率分母）
 * @param sla                SLA 达成率（分子 / 分母 / 口径）
 * @param byOwner           按 owner 汇总
 */
public record VulnReport(
        Instant generatedAt,
        List<FindingView> findings,
        List<FindingView> overdue,
        List<FindingView> acceptanceExpired,
        List<FindingView> pendingVerify,
        List<FindingView> highPriority,
        List<FindingView> unrated,
        SlaAchievement sla,
        Map<String, OwnerSummary> byOwner) {

    public VulnReport {
        findings = findings == null ? List.of() : List.copyOf(findings);
        overdue = overdue == null ? List.of() : List.copyOf(overdue);
        acceptanceExpired = acceptanceExpired == null ? List.of() : List.copyOf(acceptanceExpired);
        pendingVerify = pendingVerify == null ? List.of() : List.copyOf(pendingVerify);
        highPriority = highPriority == null ? List.of() : List.copyOf(highPriority);
        unrated = unrated == null ? List.of() : List.copyOf(unrated);
        byOwner = byOwner == null ? Map.of() : java.util.Collections.unmodifiableMap(new LinkedHashMap<>(byOwner));
    }

    /** 总数。 */
    public int total() {
        return findings.size();
    }

    /** 逾期数。 */
    public int overdueCount() {
        return overdue.size();
    }

    /** 例外到期数。 */
    public int acceptanceExpiredCount() {
        return acceptanceExpired.size();
    }

    /** 待复测数。 */
    public int pendingVerifyCount() {
        return pendingVerify.size();
    }

    /** 高优先数。 */
    public int highPriorityCount() {
        return highPriority.size();
    }

    /** 未定级数。 */
    public int unratedCount() {
        return unrated.size();
    }

    /**
     * SLA 达成率 —— 分子 / 分母 / 口径一起给出。
     *
     * @param achieved   达成条数（合法 VERIFIED/CLOSED 且 verifiedAt ≤ dueAt）
     * @param denominator 分母（已定级且已排 dueAt 的 findings；**不含 UNKNOWN**）
     * @param rate       达成率（分母为 0 ⇒ 0.0）
     * @param basis      分母口径说明
     */
    public record SlaAchievement(int achieved, int denominator, double rate, String basis) {

        public SlaAchievement {
            if (denominator < 0 || achieved < 0 || achieved > denominator) {
                throw new IllegalArgumentException("SLA 达成计数不合法: achieved=" + achieved + ", denominator=" + denominator);
            }
        }
    }

    /**
     * 按 owner 汇总。
     *
     * @param owner        责任团队
     * @param total        该 owner 名下 findings 总数
     * @param overdue      逾期数
     * @param pendingVerify 待复测数
     * @param highPriority 高优先数
     * @param unrated      未定级数
     */
    public record OwnerSummary(String owner, int total, int overdue, int pendingVerify, int highPriority, int unrated) {
    }
}
