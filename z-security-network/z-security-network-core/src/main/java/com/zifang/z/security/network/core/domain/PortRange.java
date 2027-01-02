package com.zifang.z.security.network.core.domain;

/** 端口区间（闭区间 0..65535）；ANY = 0..65535。 */
public final class PortRange {

    public static final int MAX_PORT = 65535;
    public static final PortRange ANY = new PortRange(0, MAX_PORT);

    private final int from;
    private final int to;

    public PortRange(int from, int to) {
        if (from < 0 || to > MAX_PORT || from > to) {
            throw new IllegalArgumentException("非法端口区间：" + from + "-" + to);
        }
        this.from = from;
        this.to = to;
    }

    public static PortRange parse(String text) {
        if (text == null || text.isBlank() || "*".equals(text.trim()) || "any".equalsIgnoreCase(text.trim())) {
            return ANY;
        }
        String s = text.trim();
        int dash = s.indexOf('-');
        try {
            if (dash < 0) {
                int p = Integer.parseInt(s);
                return new PortRange(p, p);
            }
            int a = Integer.parseInt(s.substring(0, dash).trim());
            int b = Integer.parseInt(s.substring(dash + 1).trim());
            return new PortRange(a, b);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("无法解析端口/区间：" + text);
        }
    }

    public int from() {
        return from;
    }

    public int to() {
        return to;
    }

    public boolean isAny() {
        return from == 0 && to == MAX_PORT;
    }

    /** this 是否完整包含 other。 */
    public boolean contains(PortRange other) {
        return this.from <= other.from && other.to <= this.to;
    }

    /** this 是否包含单个端口。 */
    public boolean contains(int port) {
        return port >= from && port <= to;
    }

    /** 两个区间是否有交集（用于分段违规与暴露面）。 */
    public boolean intersects(PortRange other) {
        return this.from <= other.to && other.from <= this.to;
    }

    @Override
    public String toString() {
        if (isAny()) {
            return "any";
        }
        return from == to ? String.valueOf(from) : from + "-" + to;
    }
}
