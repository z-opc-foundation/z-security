package com.zifang.z.security.redteam.core.domain;

/**
 * 覆盖状态 —— 我方对这个攻击技术「看得见吗」。
 *
 * <p>三档，不是两档：
 * <ul>
 *   <li>{@link #COVERED} —— 有对应检测能力（能告警或能处置）；</li>
 *   <li>{@link #PARTIAL} —— 只留痕不告警，或只有部分战术被覆盖；</li>
 *   <li>{@link #UNCOVERED} —— 完全没有对应能力。</li>
 * </ul>
 *
 * <p>把 PARTIAL 归到 COVERED 是这套工具最容易犯的错——覆盖率会虚高，
 * 而真正的问题恰恰是「以为自己盯着、其实只是路过时留了行日志」。
 */
public enum CoverageStatus {

    /** 完全未覆盖。 */
    UNCOVERED("未覆盖"),
    /** 部分覆盖：只留痕不告警，或只覆盖部分战术。 */
    PARTIAL("部分覆盖"),
    /** 完全覆盖：能告警或能处置。 */
    COVERED("已覆盖");

    private final String label;

    CoverageStatus(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 是否算作真正的覆盖（部分覆盖不算）。 */
    public boolean isCovered() {
        return this == COVERED;
    }
}
