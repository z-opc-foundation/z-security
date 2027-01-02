package com.zifang.z.security.network.core.domain;

/**
 * IPv4 CIDR。
 *
 * <p>掩码口径：prefix==0 ⇒ 0；否则 {@code (0xFFFFFFFFL << (32-prefix)) & 0xFFFFFFFFL}。
 * 网络地址必须与掩码对齐后再比较（主机位清零）。
 */
public final class Ipv4Cidr {

    public static final Ipv4Cidr ANY = new Ipv4Cidr(0, 0);

    private final int network;
    private final int prefix;

    private Ipv4Cidr(int network, int prefix) {
        this.network = network;
        this.prefix = prefix;
    }

    public static Ipv4Cidr parse(String text) {
        if (text == null || text.isBlank()) {
            throw new IllegalArgumentException("CIDR 不能为空");
        }
        String s = text.trim();
        int slash = s.indexOf('/');
        if (slash < 0) {
            return new Ipv4Cidr(parseAddress(s), 32);
        }
        int prefix;
        try {
            prefix = Integer.parseInt(s.substring(slash + 1).trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("CIDR 前缀不是数字：" + text);
        }
        if (prefix < 0 || prefix > 32) {
            throw new IllegalArgumentException("CIDR 前缀必须在 0..32：" + text);
        }
        int address = parseAddress(s.substring(0, slash).trim());
        return new Ipv4Cidr(address & (int) mask(prefix), prefix);
    }

    public static int parseAddress(String ip) {
        String[] parts = ip.split("\\.", -1);
        if (parts.length != 4) {
            throw new IllegalArgumentException("不是合法 IPv4 地址：" + ip);
        }
        int value = 0;
        for (String part : parts) {
            int octet;
            try {
                octet = Integer.parseInt(part);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("不是合法 IPv4 地址：" + ip);
            }
            if (octet < 0 || octet > 255) {
                throw new IllegalArgumentException("不是合法 IPv4 地址：" + ip);
            }
            value = (value << 8) | octet;
        }
        return value;
    }

    static long mask(int prefix) {
        return prefix == 0 ? 0L : (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
    }

    public int prefix() {
        return prefix;
    }

    public boolean isAny() {
        return prefix == 0;
    }

    /** this 是否完整包含 other。 */
    public boolean contains(Ipv4Cidr other) {
        if (this.prefix == 0) {
            return true;
        }
        if (other.prefix < this.prefix) {
            return false;
        }
        long m = mask(this.prefix);
        return (this.network & m) == (other.network & m);
    }

    /** this 是否包含单个 IPv4 地址。 */
    public boolean containsAddress(String ip) {
        return contains(Ipv4Cidr.parse(ip));
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof Ipv4Cidr other)) {
            return false;
        }
        return network == other.network && prefix == other.prefix;
    }

    @Override
    public int hashCode() {
        return 31 * network + prefix;
    }

    @Override
    public String toString() {
        return ((network >>> 24) & 0xFF) + "." + ((network >>> 16) & 0xFF) + "."
                + ((network >>> 8) & 0xFF) + "." + (network & 0xFF) + "/" + prefix;
    }
}
