package com.zifang.z.security.cloud.core.domain;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 检查发现（FAIL 条目）。所有结论均为**配置推断**（{@code inferred=true}），不是实测/联网探测结果。
 *
 * @param checkId     检查编号（如 C-01 / CIEM-01）
 * @param kind        检查项种类
 * @param severity    规则静态声明的严重级别（不派生自 CVSS）
 * @param resourceId  关联资源 / principal id
 * @param resourceType 资源类型（字符串，principal 为 IAM）
 * @param evidence    证据（快照里读到的原始字段/规则）
 * @param remediation 修复建议
 * @param inferred    恒为 true（推断语义）
 */
public record CheckFinding(
        String checkId,
        CheckKind kind,
        Severity severity,
        String resourceId,
        String resourceType,
        String evidence,
        String remediation,
        boolean inferred) {

    public CheckFinding {
        severity = severity == null ? Severity.INFO : severity;
        inferred = true;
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
        m.put("evidence", evidence);
        m.put("remediation", remediation);
        m.put("inferred", inferred);
        return m;
    }
}
