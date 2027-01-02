package com.zifang.z.security.vuln.core.domain;

/**
 * 资产关键度 —— 人工登记的业务权重，只用于 SLA 与风险排序。
 */
public enum AssetCriticality {

    HIGH("高", 1.5),
    MEDIUM("中", 0.75),
    LOW("低", 0.0);

    private final String label;
    private final double riskBonus;

    AssetCriticality(String label, double riskBonus) {
        this.label = label;
        this.riskBonus = riskBonus;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 风险排序加分（仅排序用，不改级别）。 */
    public double riskBonus() {
        return riskBonus;
    }
}
