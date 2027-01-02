package com.zifang.z.security.vuln.core.domain;

/**
 * 处置状态机 —— 一条 finding 的生命周期。
 *
 * <pre>
 * OPEN ──triage──▶ TRIAGED ──▶ IN_REMEDIATION ──▶ FIXED ──复测通过──▶ VERIFIED ──▶ CLOSED
 *                     │                │
 *                     ├──▶ ACCEPTED_RISK（例外：必须带到期时间，到期自动失效 ⇒ 回到 OPEN）
 *                     ├──▶ FALSE_POSITIVE（必须带原因，复核翻案 ⇒ 回到 OPEN）
 *                     └──▶ IN_REMEDIATION
 * </pre>
 *
 * <p>⚠️ <b>FIXED 不是关闭</b>：FIXED 只是「嘴上说修好了」，必须 VERIFIED（复测通过）再 CLOSED；
 * FIXED 直接 → CLOSED 必须拒绝。
 */
public enum RemediationStatus {

    OPEN("待处置"),
    TRIAGED("已分诊"),
    IN_REMEDIATION("整改中"),
    FIXED("已修复待复测"),
    VERIFIED("复测通过"),
    CLOSED("已关闭"),
    ACCEPTED_RISK("接受风险"),
    FALSE_POSITIVE("误报");

    private final String label;

    RemediationStatus(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }
}
