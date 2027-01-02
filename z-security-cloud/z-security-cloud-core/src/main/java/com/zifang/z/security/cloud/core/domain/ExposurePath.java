package com.zifang.z.security.cloud.core.domain;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 公网暴露 / 攻击路径推演结果 —— 只基于快照里的网络 + 权限关系推导，**不执行、不探测**。
 *
 * @param source           起点（固定 "internet"）
 * @param targetResourceId 终点资源
 * @param hops             路径跳点（可读文本，如 [internet, sg-bastion-open:22/tcp, ec2-bastion]）
 * @param severity         路径风险级别（规则声明）
 * @param riskScore        排序用分值（severity.weight * 10 + 跳数修正）
 * @param exposedPorts     暴露端口文本列表
 * @param kind             "internet-exposure"（公网经安全组直达） / "privilege-escalation"（再经角色信任提权）
 * @param inferred         恒为 true
 */
public record ExposurePath(
        String source,
        String targetResourceId,
        List<String> hops,
        Severity severity,
        int riskScore,
        List<String> exposedPorts,
        String kind,
        boolean inferred) {

    public ExposurePath {
        source = source == null ? "internet" : source;
        hops = hops == null ? List.of() : List.copyOf(hops);
        severity = severity == null ? Severity.INFO : severity;
        exposedPorts = exposedPorts == null ? List.of() : List.copyOf(exposedPorts);
        kind = kind == null ? "internet-exposure" : kind;
        inferred = true;
    }

    /** 接口视图。 */
    public Map<String, Object> toView() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", source);
        m.put("targetResourceId", targetResourceId);
        m.put("hops", hops);
        m.put("severity", severity.name());
        m.put("severityLabel", severity.label());
        m.put("riskScore", riskScore);
        m.put("exposedPorts", exposedPorts);
        m.put("kind", kind);
        m.put("inferred", inferred);
        return m;
    }
}
