package com.zifang.z.security.threatmodel.core.domain;

/**
 * 风险等级。
 */
public enum RiskLevel {

    CRITICAL("极高"),
    HIGH("高"),
    MEDIUM("中"),
    LOW("低");

    private final String label;

    RiskLevel(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /**
     * 由 DREAD 得分（1-10）定级。
     *
     * @param score 得分
     * @return 风险等级
     */
    public static RiskLevel fromScore(double score) {
        if (score >= 8) {
            return CRITICAL;
        }
        if (score >= 5) {
            return HIGH;
        }
        if (score >= 1) {
            return MEDIUM;
        }
        return LOW;
    }
}
