package com.zifang.z.security.cloud.core.domain;

import java.util.Locale;

/** IAM 主体类型。 */
public enum PrincipalType {
    ROOT,
    USER,
    ROLE,
    SERVICE_ACCOUNT;

    /**
     * 解析主体类型：空白 ⇒ null（调用方据此记 UNKNOWN_CONFIG）；不认识的值 ⇒ IllegalArgumentException。
     *
     * @param raw 原始文本
     * @return 类型或 null（缺字段）
     */
    public static PrincipalType parseNullable(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String normalized = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_');
        for (PrincipalType t : values()) {
            if (t.name().equals(normalized)) {
                return t;
            }
        }
        throw new IllegalArgumentException("非法 principalType: " + raw + "（可选 ROOT/USER/ROLE/SERVICE_ACCOUNT）");
    }
}
