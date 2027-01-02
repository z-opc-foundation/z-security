package com.zifang.z.security.compliance.core.domain;

import java.util.ArrayList;
import java.util.List;

/**
 * 单个控制项的评估结论 —— 可追到具体 finding（{@code sourceRepo:evidenceId}）。
 *
 * @param control        控制项
 * @param status         四态结论（COMPLIANT / PARTIAL / NON_COMPLIANT / NOT_ASSESSED）
 * @param matchedEvidence 匹配到的证据（按输入顺序）
 * @param passedCount    通过证据数
 * @param failedCount    失败证据数
 * @param gap            缺口描述（非 COMPLIANT 时给出）
 * @param recommendation 整改建议（非 COMPLIANT 时给出）
 * @param severity       缺口严重度（COMPLIANT 时为控制项声明级别；缺口时 = 控制项声明与失败证据最高级别的较大者）
 */
public record ControlAssessment(
        ControlItem control,
        AssessmentStatus status,
        List<FindingEvidence> matchedEvidence,
        int passedCount,
        int failedCount,
        String gap,
        String recommendation,
        EvidenceSeverity severity) {

    public ControlAssessment {
        if (control == null) {
            throw new IllegalArgumentException("控制项 control 不能为空");
        }
        if (status == null) {
            throw new IllegalArgumentException("评估状态 status 不能为空: " + control.controlId());
        }
        matchedEvidence = matchedEvidence == null ? List.of() : List.copyOf(matchedEvidence);
        if (passedCount < 0 || failedCount < 0) {
            throw new IllegalArgumentException("passedCount/failedCount 不能为负: " + control.controlId());
        }
        if (severity == null) {
            severity = control.severity();
        }
        if (gap == null) {
            gap = "";
        }
        if (recommendation == null) {
            recommendation = "";
        }
    }

    /** 控制项编号。 */
    public String controlId() {
        return control.controlId();
    }

    /** 证据可追溯引用列表（{@code sourceRepo:evidenceId}）。 */
    public List<String> evidenceRefs() {
        List<String> out = new ArrayList<>();
        for (FindingEvidence e : matchedEvidence) {
            out.add(e.reference());
        }
        return out;
    }

    /** 失败证据引用列表。 */
    public List<String> failedRefs() {
        List<String> out = new ArrayList<>();
        for (FindingEvidence e : matchedEvidence) {
            if (e.failed()) {
                out.add(e.reference());
            }
        }
        return out;
    }

    /** 是否缺口（非 COMPLIANT）。 */
    public boolean isGap() {
        return status.gap();
    }
}
