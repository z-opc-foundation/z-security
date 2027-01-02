package com.zifang.z.security.threatmodel.core.domain;

/**
 * 控制类型 —— 措施在防御链上的位置。
 */
public enum MitigationType {

    PREVENT("预防"),
    DETECT("检测"),
    RESPOND("响应"),
    ACCEPT("接受");

    private final String label;

    MitigationType(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }
}
