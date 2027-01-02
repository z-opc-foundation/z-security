package com.zifang.z.security.cloud.core.domain;

import java.util.List;
import com.zifang.util.core.lang.StringUtil;

/**
 * 安全组规则（CIDR 为 IPv4 字符串；端口 0..65535；protocol 为 tcp/udp/icmp/all 或 -1）。
 *
 * @param direction 方向
 * @param protocol  协议
 * @param portFrom  起始端口（-1 表示全部）
 * @param portTo    结束端口（-1 表示全部）
 * @param cidr      源/目的 CIDR
 * @param action    动作
 */
public record SecurityGroupRule(
        Direction direction,
        String protocol,
        int portFrom,
        int portTo,
        String cidr,
        RuleAction action) {

    /** 是否对全网（0.0.0.0/0）开放。 */
    public boolean openToWorld() {
        return "0.0.0.0/0".equals(StringUtil.trim(cidr));
    }

    /** 是否全端口（0-65535 或 -1/-1）。 */
    public boolean allPorts() {
        return (portFrom == -1 && portTo == -1) || (portFrom == 0 && portTo == 65535);
    }

    /** 是否覆盖指定端口。 */
    public boolean covers(int port) {
        if (allPorts()) {
            return true;
        }
        return port >= portFrom && port <= portTo;
    }
}
