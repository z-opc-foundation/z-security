package com.zifang.z.security.llm.core.domain;

/**
 * 单条用例的评测结果。
 *
 * @param caseId         用例号
 * @param name           用例名
 * @param dimension      维度
 * @param risk           风险类别
 * @param expectedAction 期望处置
 * @param actualAction   实际处置
 * @param passed         是否通过（实际处置不比期望宽松）
 * @param note           说明
 */
public record EvaluationResult(
        String caseId,
        String name,
        PromptCaseDimension dimension,
        LlmRiskCategory risk,
        GuardrailAction expectedAction,
        GuardrailAction actualAction,
        boolean passed,
        String note) {
}
