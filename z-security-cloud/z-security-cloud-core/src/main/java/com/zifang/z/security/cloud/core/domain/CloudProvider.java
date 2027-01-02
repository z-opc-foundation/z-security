package com.zifang.z.security.cloud.core.domain;

import java.util.Locale;

/** 云厂商（声明式字段；本仓不连任何云 API）。 */
public enum CloudProvider {
    AWS,
    AZURE,
    GCP,
    ALIYUN,
    UNKNOWN;

    /**
     * 解析厂商字符串：空白 ⇒ UNKNOWN；不认识的值 ⇒ {@link IllegalArgumentException}（不静默当 UNKNOWN）。
     *
     * @param raw 原始文本
     * @return 厂商
     */
    public static CloudProvider parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return UNKNOWN;
        }
        String normalized = raw.trim().toUpperCase(Locale.ROOT);
        for (CloudProvider p : values()) {
            if (p.name().equals(normalized)) {
                return p;
            }
        }
        throw new IllegalArgumentException("非法云厂商 provider: " + raw + "（可选 AWS/AZURE/GCP/ALIYUN/UNKNOWN）");
    }
}
