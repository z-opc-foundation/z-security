package com.zifang.z.security.threatmodel.core.domain;

/**
 * DREAD 打分 —— 五个维度各 1-10 分，取均值。
 *
 * <p>D（损害）· R（可复现性）· E（可利用性）· A（受影响用户）· D（可发现性）。
 * 均值 8-10 极高 / 5-7 高 / 1-4 中低。
 */
public record DreadScore(
        int damage,
        int reproducibility,
        int exploitability,
        int affectedUsers,
        int discoverability) {

    public DreadScore {
        check(damage, "Damage");
        check(reproducibility, "Reproducibility");
        check(exploitability, "Exploitability");
        check(affectedUsers, "Affected Users");
        check(discoverability, "Discoverability");
    }

    private static void check(int v, String name) {
        if (v < 1 || v > 10) {
            throw new IllegalArgumentException(name + " 必须在 1-10 之间: " + v);
        }
    }

    /** 风险得分（五维均值）。 */
    public double score() {
        return (damage + reproducibility + exploitability + affectedUsers + discoverability) / 5.0;
    }

    /** 风险等级。 */
    public RiskLevel level() {
        return RiskLevel.fromScore(score());
    }

    /** 得分保留一位小数（报告用）。 */
    public double rounded() {
        return Math.round(score() * 10.0) / 10.0;
    }
}
