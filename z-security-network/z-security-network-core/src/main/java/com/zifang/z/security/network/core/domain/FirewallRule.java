package com.zifang.z.security.network.core.domain;

/** 一条防火墙规则。order 是首条命中语义的顺序（1 起，升序）。 */
public final class FirewallRule {

    private final String ruleId;
    private final int order;
    private final String name;
    private final String fromZone;
    private final String toZone;
    private final MatchValue src;
    private final MatchValue dst;
    private final Protocol protocol;
    private final PortRange ports;
    private final RuleAction action;
    private final boolean enabled;
    private final boolean log;

    public FirewallRule(String ruleId, int order, String name, String fromZone, String toZone,
                        MatchValue src, MatchValue dst, Protocol protocol, PortRange ports,
                        RuleAction action, boolean enabled, boolean log) {
        if (ruleId == null || ruleId.isBlank()) {
            throw new IllegalArgumentException("ruleId 不能为空");
        }
        if (order < 1) {
            throw new IllegalArgumentException("order 必须 ≥ 1：" + order);
        }
        if (fromZone == null || fromZone.isBlank() || toZone == null || toZone.isBlank()) {
            throw new IllegalArgumentException("fromZone / toZone 不能为空：" + ruleId);
        }
        if (src == null || dst == null || protocol == null || ports == null || action == null) {
            throw new IllegalArgumentException("规则字段不能为空：" + ruleId);
        }
        this.ruleId = ruleId;
        this.order = order;
        this.name = name == null ? ruleId : name;
        this.fromZone = fromZone.trim();
        this.toZone = toZone.trim();
        this.src = src;
        this.dst = dst;
        this.protocol = protocol;
        this.ports = ports;
        this.action = action;
        this.enabled = enabled;
        this.log = log;
    }

    public String ruleId() {
        return ruleId;
    }

    public int order() {
        return order;
    }

    public String name() {
        return name;
    }

    public String fromZone() {
        return fromZone;
    }

    public String toZone() {
        return toZone;
    }

    public MatchValue src() {
        return src;
    }

    public MatchValue dst() {
        return dst;
    }

    public Protocol protocol() {
        return protocol;
    }

    public PortRange ports() {
        return ports;
    }

    public RuleAction action() {
        return action;
    }

    public boolean enabled() {
        return enabled;
    }

    public boolean log() {
        return log;
    }

    @Override
    public String toString() {
        return ruleId + "@" + order + " " + fromZone + "->" + toZone + " " + protocol + " " + src + "->" + dst
                + ":" + ports + " " + action + (enabled ? "" : " (disabled)") + (log ? " log" : "");
    }
}
