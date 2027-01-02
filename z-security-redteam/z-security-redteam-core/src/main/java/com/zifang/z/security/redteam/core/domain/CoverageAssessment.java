package com.zifang.z.security.redteam.core.domain;

import java.util.List;

/**
 * 覆盖评估 —— 「这个技术我方看得见吗」的结论。
 *
 * <p>结论是**推导出来的**，依据是检测能力的登记情况：
 * 有能力且能告警 ⇒ 已覆盖；有能力但只留痕 ⇒ 部分覆盖；没能力 ⇒ 未覆盖。
 * 它是待人工复核的判断，不是「已验证的安全事实」。
 *
 * @param technique        ATT&CK 技术号
 * @param status           覆盖状态
 * @param capabilities     命中的能力号
 * @param matchedTactics   被能力覆盖的战术
 * @param missingTactics   该技术涉及但没被覆盖的战术
 * @param gaps             缺口说明（为空表示无缺口）
 */
public record CoverageAssessment(
        String technique,
        CoverageStatus status,
        List<String> capabilities,
        List<String> matchedTactics,
        List<String> missingTactics,
        List<String> gaps) {

    public CoverageAssessment {
        if (technique == null || technique.isBlank()) {
            throw new IllegalArgumentException("技术号不能为空");
        }
        if (status == null) {
            throw new IllegalArgumentException("覆盖状态不能为空: " + technique);
        }
        if (capabilities == null) {
            capabilities = List.of();
        }
        if (matchedTactics == null) {
            matchedTactics = List.of();
        }
        if (missingTactics == null) {
            missingTactics = List.of();
        }
        if (gaps == null) {
            gaps = List.of();
        }
        capabilities = List.copyOf(capabilities);
        matchedTactics = List.copyOf(matchedTactics);
        missingTactics = List.copyOf(missingTactics);
        gaps = List.copyOf(gaps);
    }

    /** 是否有缺口。 */
    public boolean hasGap() {
        return status != CoverageStatus.COVERED;
    }
}
