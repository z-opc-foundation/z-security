package com.zifang.z.security.supplychain.core.domain;

/**
 * 清单完整性 —— 这份 SBOM 能支撑多强的结论。
 *
 * <p>完整性决定「无漏洞」这句话能不能说出口：
 * {@link #COMPLETE} 可以说「按当前漏洞库没发现」，
 * {@link #PARTIAL} / {@link #UNKNOWN} 只能说「在已覆盖的部分里没发现」。
 */
public enum SbomCompleteness {

    /** 完整：覆盖全部运行时依赖。 */
    COMPLETE("完整"),
    /** 部分：只覆盖一部分（如只扫了直接依赖、或排除了测试依赖）。 */
    PARTIAL("部分"),
    /** 未知：无法判定清单覆盖到什么程度。 */
    UNKNOWN("未知");

    private final String label;

    SbomCompleteness(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 是否能支撑「无漏洞」这种全称结论。 */
    public boolean supportsAbsenceClaim() {
        return this == COMPLETE;
    }
}
