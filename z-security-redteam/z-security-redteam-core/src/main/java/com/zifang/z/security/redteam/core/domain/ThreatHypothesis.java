package com.zifang.z.security.redteam.core.domain;

import java.util.List;

/**
 * 威胁假设 —— 一个待验证的具体说法。
 *
 * <p>画像是「某类人通常这么做」，假设是「假设他这样打我们，
 * 我方在第 N 步能发现」。每个假设带**可验证的判定标准**——
 * 没有判定标准的假设不是假设，是感觉。
 *
 * @param id                假设号
 * @param name              假设名
 * @param profileId         关联画像号
 * @param description       假设描述
 * @param techniqueIds      假设涉及的技术号（攻击者会用到的）
 * @param expectedSignals   期望观察到的信号（我方应能看到什么）
 * @param validationCriteria 验证判定标准（看到什么算这条假设成立）
 * @param priority          关注度（1-10）
 */
public record ThreatHypothesis(
        String id,
        String name,
        String profileId,
        String description,
        List<String> techniqueIds,
        List<String> expectedSignals,
        List<String> validationCriteria,
        int priority) {

    public ThreatHypothesis {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("假设号不能为空");
        }
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("假设名不能为空: " + id);
        }
        if (techniqueIds == null || techniqueIds.isEmpty()) {
            throw new IllegalArgumentException("假设必须带技术清单: " + id);
        }
        if (expectedSignals == null) {
            expectedSignals = List.of();
        }
        if (validationCriteria == null) {
            validationCriteria = List.of();
        }
        techniqueIds = List.copyOf(techniqueIds);
        expectedSignals = List.copyOf(expectedSignals);
        validationCriteria = List.copyOf(validationCriteria);
        if (priority < 1 || priority > 10) {
            throw new IllegalArgumentException("关注度必须在 1-10: " + id);
        }
    }
}
