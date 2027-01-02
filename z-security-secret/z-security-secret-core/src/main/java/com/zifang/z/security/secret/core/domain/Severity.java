package com.zifang.z.security.secret.core.domain;

/**
 * 严重级别 —— **由规则声明**（静态扫描类别），不由 CVSS 分数派生。
 *
 * <p>与 supplychain 不同：这里没有漏洞分数，级别是规则作者对「这类凭据泄露后果」的固定分档。
 */
public enum Severity {

    CRITICAL("严重"),
    HIGH("高"),
    MEDIUM("中"),
    LOW("低");

    private final String label;

    Severity(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 是否属于阻断档（CRITICAL / HIGH）。 */
    public boolean blockingLevel() {
        return this == CRITICAL || this == HIGH;
    }
}
