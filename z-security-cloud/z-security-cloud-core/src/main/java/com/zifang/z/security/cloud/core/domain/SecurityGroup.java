package com.zifang.z.security.cloud.core.domain;

import java.util.List;

/**
 * 安全组（从 type=NETWORK 且 attributes.kind=SECURITY_GROUP 的 CloudResource 解析而来）。
 *
 * @param id      安全组 id
 * @param ingress 入站规则（出站规则不参与公网暴露判定）
 */
public record SecurityGroup(String id, List<SecurityGroupRule> ingress) {

    public SecurityGroup {
        ingress = ingress == null ? List.of() : List.copyOf(ingress);
    }

    /** 对 0.0.0.0/0 的 ALLOW 入站规则。 */
    public List<SecurityGroupRule> worldAllowIngress() {
        return ingress.stream()
                .filter(r -> r.direction() == Direction.INGRESS)
                .filter(r -> r.action() == RuleAction.ALLOW)
                .filter(SecurityGroupRule::openToWorld)
                .toList();
    }
}
