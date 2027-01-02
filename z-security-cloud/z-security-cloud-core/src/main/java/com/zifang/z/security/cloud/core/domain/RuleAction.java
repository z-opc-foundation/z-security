package com.zifang.z.security.cloud.core.domain;

import java.util.Locale;

/** 安全组规则动作。 */
public enum RuleAction {
    ALLOW,
    DENY;

    /**
     * 解析动作：空白 ⇒ ALLOW（快照缺省语义）；不认识 ⇒ IllegalArgumentException。
     *
     * @param raw 原始文本
     * @return 动作
     */
    public static RuleAction parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return ALLOW;
        }
        String normalized = raw.trim().toUpperCase(Locale.ROOT);
        for (RuleAction a : values()) {
            if (a.name().equals(normalized)) {
                return a;
            }
        }
        throw new IllegalArgumentException("非法规则动作 action: " + raw + "（可选 ALLOW/DENY）");
    }
}
