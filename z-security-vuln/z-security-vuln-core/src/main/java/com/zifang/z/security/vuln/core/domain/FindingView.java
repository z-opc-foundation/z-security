package com.zifang.z.security.vuln.core.domain;

import java.time.Instant;
import java.util.List;

/**
 * Finding 视图 —— 把 finding 与漏洞、资产、派生级别、有效状态、风险分拼在一行里（报告/接口用）。
 *
 * <p>{@code effectiveStatus}：ACCEPTED_RISK 且 acceptedUntil 已过 ⇒ 视为回到 {@code OPEN}
 * （<b>过期例外自动失效，不静默续期</b>），并置 {@code acceptanceExpired=true}。
 *
 * @param findingId           finding 标识
 * @param vulnId              漏洞号
 * @param cwe                 CWE（可空）
 * @param title               漏洞标题
 * @param cvss                CVSS 分数（可空）
 * @param severity            派生级别（只由 CVSS 决定；无 CVSS ⇒ UNKNOWN）
 * @param assetId             资产标识
 * @param assetName           资产名
 * @param owner               责任团队
 * @param criticality         资产关键度
 * @param internetExposed     资产是否互联网暴露
 * @param kev                 是否 CISA KEV
 * @param exploitAvailable    是否有可用利用
 * @param status              原始处置状态
 * @param effectiveStatus     有效处置状态（过期例外 ⇒ OPEN）
 * @param detectedAt          发现时间
 * @param dueAt               SLA 到期时间（可空）
 * @param remediatedAt        标记 FIXED 的时间（可空）
 * @param verifiedAt          复测通过时间（可空）
 * @param acceptedUntil       接受风险到期时间（可空）
 * @param acceptedReason      接受风险理由（可空）
 * @param falsePositiveReason 误报原因（可空）
 * @param note                备注
 * @param overdue             是否逾期
 * @param acceptanceExpired   例外是否已到期
 * @param highPriority        是否高优先
 * @param unrated             是否未定级（UNKNOWN）
 * @param slaAchieved         是否计入 SLA 达成（VERIFIED/CLOSED 且 verifiedAt ≤ dueAt）
 * @param riskScore           风险分（仅排序用）
 * @param riskFactors         风险因子说明
 */
public record FindingView(
        String findingId,
        String vulnId,
        String cwe,
        String title,
        Double cvss,
        Severity severity,
        String assetId,
        String assetName,
        String owner,
        AssetCriticality criticality,
        boolean internetExposed,
        boolean kev,
        boolean exploitAvailable,
        RemediationStatus status,
        RemediationStatus effectiveStatus,
        Instant detectedAt,
        Instant dueAt,
        Instant remediatedAt,
        Instant verifiedAt,
        Instant acceptedUntil,
        String acceptedReason,
        String falsePositiveReason,
        String note,
        boolean overdue,
        boolean acceptanceExpired,
        boolean highPriority,
        boolean unrated,
        boolean slaAchieved,
        double riskScore,
        List<String> riskFactors) {

    public FindingView {
        if (riskFactors == null) {
            riskFactors = List.of();
        }
        riskFactors = List.copyOf(riskFactors);
    }
}
