package com.zifang.z.security.threatintel.core.domain;

/** IOC（失陷指标）类型。 */
public enum IocType {

    IP("IPv4 地址"),
    DOMAIN("域名"),
    HASH_SHA256("SHA-256 摘要"),
    URL("URL"),
    CVE("漏洞编号"),
    EMAIL("邮箱");

    private final String label;

    IocType(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }
}
