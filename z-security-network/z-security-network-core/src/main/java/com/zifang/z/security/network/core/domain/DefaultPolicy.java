package com.zifang.z.security.network.core.domain;

/** 规则表缺省策略。没写 ⇒ UNKNOWN（不假设 deny）。 */
public enum DefaultPolicy {
    DECLARED_DENY, DECLARED_ALLOW, UNKNOWN;

    public static DefaultPolicy parse(String text) {
        if (text == null || text.isBlank()) {
            return UNKNOWN;
        }
        String s = text.trim().toUpperCase();
        if (s.equals("DENY") || s.equals("DROP") || s.equals("DECLARED_DENY")) {
            return DECLARED_DENY;
        }
        if (s.equals("ALLOW") || s.equals("ACCEPT") || s.equals("DECLARED_ALLOW")) {
            return DECLARED_ALLOW;
        }
        if (s.equals("UNKNOWN")) {
            return UNKNOWN;
        }
        throw new IllegalArgumentException("无法识别的 defaultPolicy：" + text);
    }
}
