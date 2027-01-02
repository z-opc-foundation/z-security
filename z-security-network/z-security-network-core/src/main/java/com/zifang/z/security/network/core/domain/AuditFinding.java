package com.zifang.z.security.network.core.domain;

/** 一条审计发现。inferred=true 表示「按规则推断」，不代表实测可达。 */
public record AuditFinding(FindingKind kind, Severity severity, String ruleId,
                           String evidence, String remediation, boolean inferred) {

    /** 序列化视图。 */
    public java.util.Map<String, Object> toView() {
        java.util.Map<String, Object> view = new java.util.LinkedHashMap<>();
        view.put("kind", kind.name());
        view.put("severity", severity.name());
        view.put("ruleId", ruleId);
        view.put("evidence", evidence);
        view.put("remediation", remediation);
        view.put("inferred", inferred);
        return view;
    }
}
