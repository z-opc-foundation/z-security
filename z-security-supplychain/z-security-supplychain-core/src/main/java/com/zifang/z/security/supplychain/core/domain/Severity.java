package com.zifang.z.security.supplychain.core.domain;

/** 漏洞严重级别。 */
public enum Severity {

    CRITICAL("严重", 9.0),
    HIGH("高", 7.0),
    MEDIUM("中", 4.0),
    LOW("低", 0.1),
    NONE("无", 0.0);

    private final String label;
    private final double floor;

    Severity(String label, double floor) {
        this.label = label;
        this.floor = floor;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 该级别的 CVSS 下界。 */
    public double floor() {
        return floor;
    }

    /**
     * 按 CVSS 分数定级。
     *
     * <p>CVSS v3 的标准分档：9.0+ 严重 / 7.0-8.9 高 / 4.0-6.9 中 / 0.1-3.9 低 / 0 无。
     *
     * @param cvss CVSS 分数
     * @return 级别
     */
    public static Severity fromCvss(double cvss) {
        if (cvss >= 9.0) {
            return CRITICAL;
        }
        if (cvss >= 7.0) {
            return HIGH;
        }
        if (cvss >= 4.0) {
            return MEDIUM;
        }
        if (cvss > 0) {
            return LOW;
        }
        return NONE;
    }
}
