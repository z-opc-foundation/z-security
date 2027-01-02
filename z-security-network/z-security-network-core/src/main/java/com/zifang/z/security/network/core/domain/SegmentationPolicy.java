package com.zifang.z.security.network.core.domain;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** 分段策略：禁用的区域对 + 必需通路（缺失算 gap 不算漏洞）。 */
public final class SegmentationPolicy {

    /** 禁用的区域对（可限定端口范围；ports=ANY 表示任何端口都禁）。 */
    public record Forbidden(String fromZone, String toZone, PortRange ports, String reason) {
        public Forbidden {
            if (fromZone == null || fromZone.isBlank() || toZone == null || toZone.isBlank()) {
                throw new IllegalArgumentException("forbidden 区域对不能为空");
            }
            ports = ports == null ? PortRange.ANY : ports;
            reason = reason == null || reason.isBlank() ? "分段策略禁用的区域对" : reason;
        }
    }

    /** 必需通路。 */
    public record RequiredFlow(String fromZone, String toZone, Protocol protocol, PortRange ports) {
        public RequiredFlow {
            if (fromZone == null || fromZone.isBlank() || toZone == null || toZone.isBlank()) {
                throw new IllegalArgumentException("requiredFlow 区域对不能为空");
            }
            protocol = protocol == null ? Protocol.ANY : protocol;
            ports = ports == null ? PortRange.ANY : ports;
        }
    }

    private final List<Forbidden> forbidden;
    private final List<RequiredFlow> requiredFlows;

    public SegmentationPolicy(List<Forbidden> forbidden, List<RequiredFlow> requiredFlows) {
        this.forbidden = forbidden == null ? Collections.emptyList() : List.copyOf(forbidden);
        this.requiredFlows = requiredFlows == null ? Collections.emptyList() : List.copyOf(requiredFlows);
    }

    public static SegmentationPolicy empty() {
        return new SegmentationPolicy(new ArrayList<>(), new ArrayList<>());
    }

    public List<Forbidden> forbidden() {
        return forbidden;
    }

    public List<RequiredFlow> requiredFlows() {
        return requiredFlows;
    }
}
