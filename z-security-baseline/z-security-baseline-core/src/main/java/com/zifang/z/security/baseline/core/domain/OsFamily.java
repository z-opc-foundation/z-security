package com.zifang.z.security.baseline.core.domain;

/**
 * 目标操作系统族 —— 规则与探针的适用面。
 *
 * <p>规则按 OS 分文件装载（{@code /baseline/rules/linux.yaml} 等），扫描时只跑目标 OS 的规则。
 */
public enum OsFamily {

    LINUX("linux"),
    MACOS("macos"),
    WINDOWS("windows");

    private final String key;

    OsFamily(String key) {
        this.key = key;
    }

    /** 规则文件与命令行用的短键。 */
    public String key() {
        return key;
    }

    /** 按短键解析（大小写不敏感）。 */
    public static OsFamily fromKey(String key) {
        for (OsFamily family : values()) {
            if (family.key.equalsIgnoreCase(key)) {
                return family;
            }
        }
        throw new IllegalArgumentException("未知 OS 族: " + key);
    }
}
