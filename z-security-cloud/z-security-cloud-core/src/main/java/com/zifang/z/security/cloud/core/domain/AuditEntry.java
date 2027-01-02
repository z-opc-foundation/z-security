package com.zifang.z.security.cloud.core.domain;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 一次检查的审计条目（PASS / FAIL / UNKNOWN 三态之一）。
 *
 * <p>通过率分母只算 FAIL + PASS；UNKNOWN 单列（缺字段 ≠ 合规）。
 *
 * @param checkId      检查编号
 * @param kind         检查项
 * @param severity     规则声明的级别（PASS/UNKNOWN 也保留声明值便于展示）
 * @param resourceId   资源 id
 * @param resourceType 资源类型
 * @param status       结果状态
 * @param evidence     证据 / 判定依据
 * @param remediation  修复建议（FAIL 必有；PASS/UNKNOWN 可为说明）
 * @param inferred     恒为 true
 */
public record AuditEntry(
        String checkId,
        CheckKind kind,
        Severity severity,
        String resourceId,
        String resourceType,
        CheckStatus status,
        String evidence,
        String remediation,
        boolean inferred) {

    public AuditEntry {
        severity = severity == null ? Severity.INFO : severity;
        status = status == null ? CheckStatus.UNKNOWN : status;
        inferred = true;
    }

    /** FAIL 条目转 CheckFinding；非 FAIL 返回 null。 */
    public CheckFinding toFinding() {
        if (status != CheckStatus.FAIL) {
            return null;
        }
        return new CheckFinding(checkId, kind, severity, resourceId, resourceType, evidence, remediation, true);
    }

    /** 接口视图。 */
    public Map<String, Object> toView() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("checkId", checkId);
        m.put("kind", kind == null ? null : kind.name());
        m.put("severity", severity.name());
        m.put("severityLabel", severity.label());
        m.put("resourceId", resourceId);
        m.put("resourceType", resourceType);
        m.put("status", status.name());
        m.put("evidence", evidence);
        m.put("remediation", remediation);
        m.put("inferred", inferred);
        return m;
    }
}
