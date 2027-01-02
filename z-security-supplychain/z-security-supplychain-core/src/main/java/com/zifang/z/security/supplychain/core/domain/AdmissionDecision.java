package com.zifang.z.security.supplychain.core.domain;

/** 准入结论 —— 这个制品能不能放行。 */
public enum AdmissionDecision {

    /** 放行：没触发任何阻断条件。 */
    ALLOW("放行"),
    /** 拒绝：触发了阻断条件。 */
    REJECT("拒绝"),
    /** 待复核：存在不确定项，需要人拍板。 */
    NEEDS_REVIEW("待复核");

    private final String label;

    AdmissionDecision(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 是否放行。 */
    public boolean admitted() {
        return this == ALLOW;
    }
}
