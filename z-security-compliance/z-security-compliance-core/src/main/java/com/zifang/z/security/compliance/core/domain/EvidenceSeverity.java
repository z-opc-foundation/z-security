package com.zifang.z.security.compliance.core.domain;

/**
 * 证据 / 控制项严重级别 —— 权重为唯一排序依据（CRITICAL 4 &gt; HIGH 3 &gt; MEDIUM 2 &gt; LOW 1 &gt; INFO 0）。
 */
public enum EvidenceSeverity {

    CRITICAL("严重", 4),
    HIGH("高", 3),
    MEDIUM("中", 2),
    LOW("低", 1),
    INFO("提示", 0);

    private final String label;
    private final int weight;

    EvidenceSeverity(String label, int weight) {
        this.label = label;
        this.weight = weight;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 级别权重（越大越严重）。 */
    public int weight() {
        return weight;
    }

    /**
     * 解析级别（大小写不敏感；未知抛 {@link IllegalArgumentException}）。
     *
     * @param raw 原始值
     * @return 级别
     */
    public static EvidenceSeverity parse(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("严重级别 severity 不能为空");
        }
        try {
            return EvidenceSeverity.valueOf(raw.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("非法严重级别: " + raw
                    + "（支持: CRITICAL/HIGH/MEDIUM/LOW/INFO）");
        }
    }

    /**
     * 取两者中更严重的一个（用于「缺口严重度派生：只升不降」口径）。
     *
     * @param a 级别 a
     * @param b 级别 b
     * @return 权重较大者
     */
    public static EvidenceSeverity max(EvidenceSeverity a, EvidenceSeverity b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return a.weight >= b.weight ? a : b;
    }
}
