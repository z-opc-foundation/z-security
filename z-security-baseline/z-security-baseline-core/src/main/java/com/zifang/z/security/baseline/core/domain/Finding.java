package com.zifang.z.security.baseline.core.domain;

import java.util.List;

/**
 * 一条规则的检查结论。
 *
 * @param ruleId      规则号
 * @param title       规则标题
 * @param os          目标 OS
 * @param severity    风险级别
 * @param category    分类
 * @param status      结论
 * @param actual      实测值（取不到事实时为 {@code null}）
 * @param expected    期望判定式（原文回显，便于报告对账）
 * @param remediation 整改建议
 * @param references  依据条目
 */
public record Finding(
        String ruleId,
        String title,
        OsFamily os,
        Severity severity,
        String category,
        CheckStatus status,
        String actual,
        String expected,
        String remediation,
        List<String> references) {

    public Finding {
        references = references == null ? List.of() : List.copyOf(references);
    }

    /** 是否为不通过项。 */
    public boolean failed() {
        return status == CheckStatus.FAIL;
    }
}
