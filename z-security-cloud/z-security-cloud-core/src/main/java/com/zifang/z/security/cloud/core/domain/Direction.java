package com.zifang.z.security.cloud.core.domain;

import java.util.Locale;

/** 安全组规则方向。 */
public enum Direction {
    INGRESS,
    EGRESS;

    /**
     * 解析方向：空白 ⇒ INGRESS（缺省按入站处理，偏向保守）；不认识 ⇒ IllegalArgumentException。
     *
     * @param raw 原始文本
     * @return 方向
     */
    public static Direction parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return INGRESS;
        }
        String normalized = raw.trim().toUpperCase(Locale.ROOT);
        for (Direction d : values()) {
            if (d.name().equals(normalized)) {
                return d;
            }
        }
        throw new IllegalArgumentException("非法规则方向 direction: " + raw + "（可选 INGRESS/EGRESS）");
    }
}
