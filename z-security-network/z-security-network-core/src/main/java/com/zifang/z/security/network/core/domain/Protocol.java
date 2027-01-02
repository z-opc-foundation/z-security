package com.zifang.z.security.network.core.domain;

/** 协议。ANY 覆盖全部协议。 */
public enum Protocol {
    TCP, UDP, ICMP, ANY;

    public boolean covers(Protocol other) {
        return this == ANY || other == null || this == other;
    }

    public static Protocol parse(String text) {
        if (text == null || text.isBlank()) {
            return ANY;
        }
        return Protocol.valueOf(text.trim().toUpperCase());
    }
}
