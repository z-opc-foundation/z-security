package com.zifang.z.security.cloud.core.domain;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 云安全审计报告 —— 一次 {@code audit} 的完整结果（CSPM + CIEM + 暴露路径）。
 *
 * @param resourceCount  快照资源数
 * @param entries        全部审计条目（PASS/FAIL/UNKNOWN 三态）
 * @param findings       FAIL 发现的 CheckFinding 列表
 * @param passed         PASS 条目
 * @param unknownItems   UNKNOWN 条目（缺字段，不判合规、不入通过率分母）
 * @param exposurePaths  暴露/攻击路径（inferred=true）
 * @param ciem           CIEM 分析视图（principal 分析 / unassessable / 建议）
 */
public record CloudAuditReport(
        int resourceCount,
        List<AuditEntry> entries,
        List<CheckFinding> findings,
        List<AuditEntry> passed,
        List<AuditEntry> unknownItems,
        List<ExposurePath> exposurePaths,
        Map<String, Object> ciem) {

    public CloudAuditReport {
        entries = entries == null ? List.of() : List.copyOf(entries);
        findings = findings == null ? List.of() : List.copyOf(findings);
        passed = passed == null ? List.of() : List.copyOf(passed);
        unknownItems = unknownItems == null ? List.of() : List.copyOf(unknownItems);
        exposurePaths = exposurePaths == null ? List.of() : List.copyOf(exposurePaths);
        ciem = ciem == null ? Map.of() : java.util.Collections.unmodifiableMap(new LinkedHashMap<>(ciem));
    }

    /** 按级别计数（含 0 键）。 */
    public Map<String, Integer> countBySeverity() {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (Severity s : Severity.values()) {
            counts.put(s.name(), 0);
        }
        for (CheckFinding f : findings) {
            counts.merge(f.severity().name(), 1, Integer::sum);
        }
        return counts;
    }

    /**
     * 通过率：分母只算 PASS + FAIL，UNKNOWN 单列不进入分母（缺字段 ≠ 合规）。
     *
     * @return 0.0 ~ 1.0；分母为 0 时 0.0
     */
    public double passRate() {
        int denominator = passed.size() + findings.size();
        return denominator == 0 ? 0.0 : (double) passed.size() / denominator;
    }

    /** 总览视图（供接口 / 报告器使用）。 */
    public Map<String, Object> summaryView() {
        Map<String, Integer> bySeverity = countBySeverity();
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("resources", resourceCount);
        s.put("checks", entries.size());
        s.put("totalFindings", findings.size());
        s.put("critical", bySeverity.get(Severity.CRITICAL.name()));
        s.put("high", bySeverity.get(Severity.HIGH.name()));
        s.put("medium", bySeverity.get(Severity.MEDIUM.name()));
        s.put("low", bySeverity.get(Severity.LOW.name()));
        s.put("info", bySeverity.get(Severity.INFO.name()));
        s.put("passed", passed.size());
        s.put("unknown", unknownItems.size());
        s.put("passRate", passRate());
        s.put("passRateDenominator", passed.size() + findings.size());
        s.put("passRateBasis", "通过率分母 = PASS + FAIL；UNKNOWN（缺字段/无法判定）单列，不判合规也不入分母");
        s.put("exposurePaths", exposurePaths.size());
        return s;
    }
}
