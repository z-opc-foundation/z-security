package com.zifang.z.security.threatmodel.core.domain;

import java.util.List;

/**
 * 安全控制矩阵 —— 威胁 × 措施 的覆盖情况。
 *
 * <p>这张矩阵是整个仓的落点：威胁清单是「有哪些攻击面」，
 * 矩阵是「哪些还没人管」。**没有覆盖的威胁才是真正要做的事。**
 *
 * @param threats         威胁列表
 * @param mitigations     措施列表
 * @param uncoveredThreats 没有措施覆盖的威胁号
 * @param coverageRatio   覆盖率（0-100）
 */
public record SecurityControlMatrix(
        List<Threat> threats,
        List<Mitigation> mitigations,
        List<String> uncoveredThreats,
        int coverageRatio) {

    public SecurityControlMatrix {
        threats = threats == null ? List.of() : List.copyOf(threats);
        mitigations = mitigations == null ? List.of() : List.copyOf(mitigations);
        uncoveredThreats = uncoveredThreats == null ? List.of() : List.copyOf(uncoveredThreats);
    }

    /** 某威胁的措施列表。 */
    public List<Mitigation> mitigationsFor(String threatId) {
        return mitigations.stream().filter(m -> m.threatIds().contains(threatId)).toList();
    }

    /** 某威胁是否已有**已落实**的措施。 */
    public boolean effectivelyCovered(String threatId) {
        return mitigationsFor(threatId).stream().anyMatch(m -> m.status().effective());
    }
}
