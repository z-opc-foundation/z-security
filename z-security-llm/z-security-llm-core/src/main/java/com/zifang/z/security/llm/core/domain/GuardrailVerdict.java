package com.zifang.z.security.llm.core.domain;

import java.util.List;

/**
 * 一次护栏判定的结论。
 *
 * @param point    挂载点
 * @param findings 发现列表（空 = 未命中任何规则）
 * @param action   汇总结论（取所有命中里最严格的那个）
 */
public record GuardrailVerdict(
        GuardrailPoint point,
        List<GuardrailFinding> findings,
        GuardrailAction action) {

    public GuardrailVerdict {
        findings = findings == null ? List.of() : List.copyOf(findings);
        if (action == null) {
            action = GuardrailAction.ALLOW;
        }
    }

    /** 是否放行。 */
    public boolean allowed() {
        return action == GuardrailAction.ALLOW || action == GuardrailAction.WARN;
    }

    /** 命中条数。 */
    public int count() {
        return findings.size();
    }
}
