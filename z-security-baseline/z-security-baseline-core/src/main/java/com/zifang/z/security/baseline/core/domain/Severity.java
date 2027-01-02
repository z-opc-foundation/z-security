package com.zifang.z.security.baseline.core.domain;

/**
 * 基线项风险级别 —— 权重同时用于评分扣分。
 *
 * <p>扣分口径固定：HIGH=10、MEDIUM=4、LOW=1；UNKNOWN **不扣分**（判不了 ≠ 不合规，不猜）。
 */
public enum Severity {

    HIGH(10),
    MEDIUM(4),
    LOW(1);

    private final int weight;

    Severity(int weight) {
        this.weight = weight;
    }

    /** 扣分权重。 */
    public int weight() {
        return weight;
    }
}
