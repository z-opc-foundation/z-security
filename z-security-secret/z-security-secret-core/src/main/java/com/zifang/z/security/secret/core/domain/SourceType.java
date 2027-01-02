package com.zifang.z.security.secret.core.domain;

/** 扫描目标来源类型。 */
public enum SourceType {
    FILE,
    CONFIG,
    ENV,
    LOG;

    /** 大小写不敏感解析；认不出返回 null。 */
    public static SourceType parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return SourceType.valueOf(raw.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
