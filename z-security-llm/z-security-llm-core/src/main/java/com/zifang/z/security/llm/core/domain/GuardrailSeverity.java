package com.zifang.z.security.llm.core.domain;

/**
 * 严重级别。
 */
public enum GuardrailSeverity {

    INFO("提示"),
    LOW("低"),
    MEDIUM("中"),
    HIGH("高"),
    CRITICAL("严重");

    private final String label;

    GuardrailSeverity(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }
}
