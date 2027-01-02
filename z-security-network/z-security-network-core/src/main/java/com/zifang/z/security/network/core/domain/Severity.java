package com.zifang.z.security.network.core.domain;

/** 审计发现级别（静态分档，权重越大越严重）。 */
public enum Severity {
    CRITICAL(5), HIGH(4), MEDIUM(3), LOW(2), INFO(1);

    private final int weight;

    Severity(int weight) {
        this.weight = weight;
    }

    public int weight() {
        return weight;
    }

    public static Severity parse(String text) {
        if (text == null || text.isBlank()) {
            return MEDIUM;
        }
        return Severity.valueOf(text.trim().toUpperCase());
    }
}
