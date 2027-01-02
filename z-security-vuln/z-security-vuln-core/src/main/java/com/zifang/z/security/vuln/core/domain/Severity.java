package com.zifang.z.security.vuln.core.domain;

/**
 * 漏洞严重级别 —— **只由 CVSS 派生**，不单独维护。
 *
 * <p>口径：9.0+ 严重 / 7.0+ 高 / 4.0+ 中 / 0.1+ 低；**没有 CVSS（或 CVSS=0）⇒ UNKNOWN，不猜**。
 * 漏洞目录里只写 CVSS 分数，级别一律走 {@link #fromCvss(double)} 或 {@link #fromNullable(Double)}，
 * 避免「分数 7.5 写了严重」这种对不上的两处真源。
 */
public enum Severity {

    CRITICAL("严重", 9.0, 4),
    HIGH("高", 7.0, 3),
    MEDIUM("中", 4.0, 2),
    LOW("低", 0.1, 1),
    /** 无 CVSS ⇒ 未定级（不猜级别、不自动给 SLA）。 */
    UNKNOWN("未定级", Double.NaN, 0);

    private final String label;
    private final double floor;
    private final int weight;

    Severity(String label, double floor, int weight) {
        this.label = label;
        this.floor = floor;
        this.weight = weight;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 该级别的 CVSS 下界（UNKNOWN 为 NaN）。 */
    public double floor() {
        return floor;
    }

    /** 级别权重（用于风险因子展示，不用于定级）。 */
    public int weight() {
        return weight;
    }

    /**
     * 按 CVSS 分数定级（CVSS v3 分档：9+ 严重 / 7+ 高 / 4+ 中 / 0.1+ 低）。
     *
     * <p><b>CVSS=0 不落在任何档里 ⇒ UNKNOWN，不猜。</b>
     *
     * @param cvss CVSS 分数（0-10）
     * @return 级别
     */
    public static Severity fromCvss(double cvss) {
        if (Double.isNaN(cvss)) {
            return UNKNOWN;
        }
        if (cvss < 0.0 || cvss > 10.0) {
            throw new IllegalArgumentException("CVSS 分数必须在 0-10: " + cvss);
        }
        if (cvss >= 9.0) {
            return CRITICAL;
        }
        if (cvss >= 7.0) {
            return HIGH;
        }
        if (cvss >= 4.0) {
            return MEDIUM;
        }
        if (cvss >= 0.1) {
            return LOW;
        }
        return UNKNOWN;
    }

    /**
     * 可空 CVSS 的定级：null ⇒ UNKNOWN（**无 CVSS 不猜级别**）。
     *
     * @param cvss 可空 CVSS 分数
     * @return 级别
     */
    public static Severity fromNullable(Double cvss) {
        return cvss == null ? UNKNOWN : fromCvss(cvss);
    }
}
