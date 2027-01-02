package com.zifang.z.security.llm.core.domain;

import java.util.List;

/**
 * 护栏规则 —— 「在哪个挂载点、命中什么模式、命中了怎么办」。
 *
 * <p>规则是资产：装载期就卡质量（id 唯一、模式可编译、必须有处置动作与依据），
 * 坏规则不许进内存。规则本体是**启发式模式**，不是语义理解——
 * 它能抓住明显的注入与泄露，**抓不住高级对抗**（业界共识：提示注入没有完美解，只能纵深防御）。
 *
 * @param id         规则号
 * @param name       规则名
 * @param point      挂载点
 * @param risk       对应的 OWASP LLM 风险类别
 * @param severity   严重级别
 * @param action     命中后的处置
 * @param patterns   正则模式（命中即算）
 * @param keywords   关键词（命中即算，大小写不敏感）
 * @param reference  依据条目
 */
public record GuardrailRule(
        String id,
        String name,
        GuardrailPoint point,
        LlmRiskCategory risk,
        GuardrailSeverity severity,
        GuardrailAction action,
        List<String> patterns,
        List<String> keywords,
        String reference) {

    public GuardrailRule {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("规则号不能为空");
        }
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("规则名不能为空: " + id);
        }
        if (point == null || risk == null || severity == null || action == null) {
            throw new IllegalArgumentException("规则字段缺失: " + id);
        }
        if ((patterns == null || patterns.isEmpty()) && (keywords == null || keywords.isEmpty())) {
            throw new IllegalArgumentException("规则必须至少带一个模式或关键词: " + id);
        }
        patterns = patterns == null ? List.of() : List.copyOf(patterns);
        keywords = keywords == null ? List.of() : List.copyOf(keywords);
    }

    /** 本仓护栏规则没有「依据可空」——引用只写依据名，不写会漂移的精确条款号。 */
    public boolean hasReference() {
        return reference != null && !reference.isBlank();
    }
}
