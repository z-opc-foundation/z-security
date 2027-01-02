package com.zifang.z.security.secret.core.domain;

import java.util.List;

/**
 * 凭据扫描报告。
 *
 * <p>{@code findings} 是**全量清单（含被忽略项）**：
 * <ul>
 *   <li>{@link #activeFindings()} —— 未被忽略的命中；</li>
 *   <li>{@link #ignoredFindings()} —— 被白名单忽略的命中（含原因，不静默丢）；</li>
 *   <li>{@link #blockingFindings()} —— 阻断项（未忽略 + CONFIRMED_PATTERN + CRITICAL/HIGH）；</li>
 *   <li>{@link #reviewFindings()} —— 待人工复核项（未忽略的非阻断项，含熵可疑与 MEDIUM 以下）。</li>
 * </ul>
 *
 * @param findings    全量命中清单（含已忽略）
 * @param summary     计数汇总
 * @param gateVerdict 准入结论
 */
public record ScanReport(List<SecretFinding> findings, ScanSummary summary, GateVerdict gateVerdict) {

    public ScanReport {
        findings = findings == null ? List.of() : List.copyOf(findings);
        if (summary == null) {
            throw new IllegalArgumentException("summary 不能为空");
        }
        if (gateVerdict == null) {
            throw new IllegalArgumentException("gateVerdict 不能为空");
        }
    }

    /** 未被忽略的命中。 */
    public List<SecretFinding> activeFindings() {
        return findings.stream().filter(f -> !f.ignored()).toList();
    }

    /** 已忽略清单（含原因）。 */
    public List<SecretFinding> ignoredFindings() {
        return findings.stream().filter(SecretFinding::ignored).toList();
    }

    /** 阻断项：未忽略 + 结构命中 + CRITICAL/HIGH。 */
    public List<SecretFinding> blockingFindings() {
        return findings.stream().filter(SecretFinding::blocking).toList();
    }

    /** 待人工复核：未忽略且不是阻断项（熵可疑 / MEDIUM 以下结构命中）。 */
    public List<SecretFinding> reviewFindings() {
        return findings.stream().filter(f -> !f.ignored() && !f.blocking()).toList();
    }
}
