package com.zifang.z.security.network.core.domain;

/** 防火墙规则动作。LOG 只记录不终止匹配（与 iptables 一致）。 */
public enum RuleAction {
    ALLOW, DENY, DROP, LOG;

    public boolean terminating() {
        return this != LOG;
    }
}
