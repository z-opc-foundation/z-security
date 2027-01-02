package com.zifang.z.security.cloud.core.domain;

/**
 * 严重级别 —— 由检查项 / 权限风险规则<b>静态声明</b>，不派生自 CVSS。
 *
 * <p>CRITICAL 严重 / HIGH 高 / MEDIUM 中 / LOW 低 / INFO 提示（按声明为公网 Web 端口等）。
 */
public enum Severity {

    CRITICAL("严重", 5),
    HIGH("高", 4),
    MEDIUM("中", 3),
    LOW("低", 2),
    INFO("提示", 1);

    private final String label;
    private final int weight;

    Severity(String label, int weight) {
        this.label = label;
        this.weight = weight;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 权重（用于暴露路径排序，不参与定级派生）。 */
    public int weight() {
        return weight;
    }
}
