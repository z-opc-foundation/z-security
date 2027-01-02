package com.zifang.z.security.compliance.core.domain;

/**
 * 控制项评估四态 —— **未提供证据 ⇒ NOT_ASSESSED，绝不默认合规**。
 *
 * <p>判定口径（唯一真源，见 {@code ComplianceEngine}）：
 * <ul>
 *   <li>{@link #NOT_ASSESSED}：没有任何匹配到该控制项的 finding 证据 ⇒ 不能算通过；</li>
 *   <li>{@link #COMPLIANT}：匹配到证据且全部 {@code passed=true}（无失败证据）；</li>
 *   <li>{@link #NON_COMPLIANT}：匹配到证据且存在失败、且没有任何通过证据；</li>
 *   <li>{@link #PARTIAL}：匹配到证据，既有通过也有失败（部分满足）；</li>
 * </ul>
 */
public enum AssessmentStatus {

    COMPLIANT("合规"),
    PARTIAL("部分合规"),
    NON_COMPLIANT("不合规"),
    NOT_ASSESSED("未评估");

    private final String label;

    AssessmentStatus(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 是否已评估（COMPLIANT / PARTIAL / NON_COMPLIANT）—— 决定 passRate 分母是否纳入。 */
    public boolean assessed() {
        return this != NOT_ASSESSED;
    }

    /** 是否构成缺口（非 COMPLIANT 一律是缺口）。 */
    public boolean gap() {
        return this != COMPLIANT;
    }
}
