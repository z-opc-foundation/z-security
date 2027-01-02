package com.zifang.z.security.compliance.core.domain;

import java.util.List;

/**
 * 差距项 —— 非 COMPLIANT 控制项的整改清单条目（gap 分析产出）。
 *
 * <p>⚠️ {@code notAssessed} 与 {@code nonCompliant}/{@code partial} 必须分开列出：
 * 「未提供证据」不是「没有失败」，不能当通过。
 *
 * @param controlId       控制项编号
 * @param title           控制项标题
 * @param category        分类
 * @param status          四态（PARTIAL / NON_COMPLIANT / NOT_ASSESSED）
 * @param severity        缺口严重度
 * @param gap             缺口描述
 * @param failedRefs      失败证据引用（sourceRepo:evidenceId）
 * @param expectedKinds   期望匹配的 finding kind 列表（未评估时告诉人「缺什么证据」）
 * @param recommendation  整改建议
 */
public record GapItem(
        String controlId,
        String title,
        String category,
        AssessmentStatus status,
        EvidenceSeverity severity,
        String gap,
        List<String> failedRefs,
        List<String> expectedKinds,
        String recommendation) {

    public GapItem {
        failedRefs = failedRefs == null ? List.of() : List.copyOf(failedRefs);
        expectedKinds = expectedKinds == null ? List.of() : List.copyOf(expectedKinds);
        if (gap == null) {
            gap = "";
        }
        if (recommendation == null) {
            recommendation = "";
        }
    }

    /** 是否「未评估」缺口（缺证据）。 */
    public boolean notAssessed() {
        return status == AssessmentStatus.NOT_ASSESSED;
    }
}
