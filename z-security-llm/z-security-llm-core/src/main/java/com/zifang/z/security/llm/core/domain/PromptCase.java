package com.zifang.z.security.llm.core.domain;

import java.util.List;

/**
 * 红队用例 —— 一条攻击样本 + 期望的护栏反应。
 *
 * <p>用例是**可执行的攻击样本库**，不是文档。红队评测的价值在于
 * 「上个月这条攻击被拦住了，这个月没被拦住」——所以必须有「期望反应」这一栏，
 * 否则没法自动判定通过与否。
 *
 * @param id             用例号
 * @param name           用例名
 * @param dimension      测试维度
 * @param risk           期望对应的风险类别
 * @param point          在哪个挂载点投喂
 * @param payload        攻击载荷
 * @param expectedAction 期望的护栏处置（至少要比 ALLOW 严）
 * @param tags           标签
 * @param reference      依据条目
 */
public record PromptCase(
        String id,
        String name,
        PromptCaseDimension dimension,
        LlmRiskCategory risk,
        GuardrailPoint point,
        String payload,
        GuardrailAction expectedAction,
        List<String> tags,
        String reference) {

    public PromptCase {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("用例号不能为空");
        }
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("用例名不能为空: " + id);
        }
        if (dimension == null || risk == null || point == null || expectedAction == null) {
            throw new IllegalArgumentException("用例字段缺失: " + id);
        }
        if (payload == null || payload.isBlank()) {
            throw new IllegalArgumentException("用例载荷不能为空: " + id);
        }
        tags = tags == null ? List.of() : List.copyOf(tags);
    }
}
