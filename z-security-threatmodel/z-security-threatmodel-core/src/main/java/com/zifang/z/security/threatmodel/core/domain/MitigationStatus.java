package com.zifang.z.security.threatmodel.core.domain;

/**
 * 措施落实状态。
 */
public enum MitigationStatus {

    PLANNED("计划中"),
    IN_PROGRESS("进行中"),
    IMPLEMENTED("已落实"),
    ACCEPTED("已接受风险");

    private final String label;

    MitigationStatus(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 是否真正降低了风险。 */
    public boolean effective() {
        return this == IMPLEMENTED || this == ACCEPTED;
    }
}
