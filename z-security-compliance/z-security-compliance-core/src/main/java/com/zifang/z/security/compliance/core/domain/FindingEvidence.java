package com.zifang.z.security.compliance.core.domain;

/**
 * finding 证据 —— 来自某个安全仓的一条检查结果（结构化 JSON/YAML 或宿主注入）。
 *
 * <p>可追溯口径：每条证据必须带 {@code sourceRepo}（如 z-security-baseline / z-security-network /
 * z-security-secret / z-security-vuln / z-security-cloud / z-security-supplychain）与
 * {@code evidenceId}，控制项结论里以 {@code sourceRepo:evidenceId} 引用回具体证据。
 *
 * @param evidenceId    证据编号（如 E-BASE-001），全量唯一
 * @param sourceRepo    来源仓（如 z-security-baseline）
 * @param kind          finding 类型（与 ControlItem.mapsTo 匹配，如 host_ssh_hardening）
 * @param severity      严重度
 * @param passed        是否通过（true=检查通过，false=检查失败）
 * @param observedValue 观察值 / 证据摘要
 * @param resourceId    对象标识（资产 / 主机 / 集群 / 制品，可空）
 * @param note          备注（可空）
 */
public record FindingEvidence(
        String evidenceId,
        String sourceRepo,
        String kind,
        EvidenceSeverity severity,
        boolean passed,
        String observedValue,
        String resourceId,
        String note) {

    public FindingEvidence {
        if (evidenceId == null || evidenceId.isBlank()) {
            throw new IllegalArgumentException("证据编号 evidenceId 不能为空");
        }
        if (sourceRepo == null || sourceRepo.isBlank()) {
            throw new IllegalArgumentException("证据来源仓 sourceRepo 不能为空: " + evidenceId);
        }
        if (kind == null || kind.isBlank()) {
            throw new IllegalArgumentException("证据类型 kind 不能为空: " + evidenceId);
        }
        if (severity == null) {
            throw new IllegalArgumentException("证据严重度 severity 不能为空: " + evidenceId);
        }
        if (observedValue == null) {
            observedValue = "";
        }
    }

    /** 可追溯引用：{@code sourceRepo:evidenceId}。 */
    public String reference() {
        return sourceRepo + ":" + evidenceId;
    }

    /** 是否失败证据。 */
    public boolean failed() {
        return !passed;
    }
}
