package com.zifang.z.security.network.core.domain;

/** 规则里的地址匹配值：ANY 或 IPv4 CIDR。解析失败直接抛错（不静默当 ANY）。 */
public final class MatchValue {

    private static final MatchValue ANY = new MatchValue(null);

    private final Ipv4Cidr cidr;

    private MatchValue(Ipv4Cidr cidr) {
        this.cidr = cidr;
    }

    public static MatchValue parse(String text) {
        if (text == null || text.isBlank()) {
            return ANY;
        }
        String s = text.trim();
        if ("any".equalsIgnoreCase(s) || "*".equals(s)) {
            return ANY;
        }
        return new MatchValue(Ipv4Cidr.parse(s));
    }

    public static MatchValue any() {
        return ANY;
    }

    public boolean isAny() {
        return cidr == null || cidr.isAny();
    }

    public Ipv4Cidr cidr() {
        return cidr;
    }

    /** this 是否完整包含 other。other=ANY 而 this 非 ANY 时返回 false（判不出就不猜）。 */
    public boolean covers(MatchValue other) {
        if (this.isAny()) {
            return true;
        }
        if (other.isAny()) {
            return false;
        }
        return this.cidr.contains(other.cidr);
    }

    public boolean containsAddress(String ip) {
        if (isAny()) {
            return true;
        }
        return cidr.containsAddress(ip);
    }

    /** 用于过宽源判定；ANY 返回 0。 */
    public int prefixLength() {
        return isAny() ? 0 : cidr.prefix();
    }

    @Override
    public String toString() {
        return isAny() ? "any" : cidr.toString();
    }
}
