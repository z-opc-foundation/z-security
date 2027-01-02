package com.zifang.z.security.supplychain.core.domain;

/** 许可证判定结论。 */
public enum LicenseVerdict {

    /** 许可：符合策略。 */
    ALLOWED("许可"),
    /** 禁止：命中禁用清单。 */
    DENIED("禁止"),
    /** 待复核：许可证认不出，或策略要求人工判断。 */
    REVIEW_REQUIRED("待复核"),
    /** 未知：组件没带许可证信息。 */
    UNKNOWN("未知");

    private final String label;

    LicenseVerdict(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 是否放行。 */
    public boolean allowed() {
        return this == ALLOWED;
    }
}
