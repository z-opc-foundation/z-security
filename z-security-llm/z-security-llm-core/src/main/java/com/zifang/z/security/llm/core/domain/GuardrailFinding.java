package com.zifang.z.security.llm.core.domain;

/**
 * 一次护栏发现 —— 命中了哪条规则、在哪挂载点、命中了什么。
 *
 * @param ruleId       规则号
 * @param ruleName     规则名
 * @param point        挂载点
 * @param risk         风险类别
 * @param severity     严重级别
 * @param action       处置动作
 * @param matchedValue 命中的原文片段（截断后）
 * @param evidence     证据说明
 */
public record GuardrailFinding(
        String ruleId,
        String ruleName,
        GuardrailPoint point,
        LlmRiskCategory risk,
        GuardrailSeverity severity,
        GuardrailAction action,
        String matchedValue,
        String evidence) {
}
