package com.zifang.z.security.compliance.core.engine;

import com.zifang.z.security.compliance.core.domain.AssessmentStatus;
import com.zifang.z.security.compliance.core.domain.ComplianceFramework;
import com.zifang.z.security.compliance.core.domain.ComplianceReport;
import com.zifang.z.security.compliance.core.domain.ComplianceReport.CategorySummary;
import com.zifang.z.security.compliance.core.domain.ControlAssessment;
import com.zifang.z.security.compliance.core.domain.ControlItem;
import com.zifang.z.security.compliance.core.domain.EvidenceSeverity;
import com.zifang.z.security.compliance.core.domain.FindingEvidence;
import com.zifang.z.security.compliance.core.domain.GapItem;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 合规评估引擎 —— <b>只做映射、汇总、缺口推导</b>；不重新扫描、不重复判定规则。
 *
 * <p>核心口径（写死在代码里，与 README 一致）：
 * <ol>
 *   <li><b>合规是编排层，不是新扫描器</b>：输入 = 控制项库 + 各仓 finding 证据，按
 *       {@code control.mapsTo ∩ evidence.kind} 匹配；</li>
 *   <li><b>未提供证据 ⇒ NOT_ASSESSED，绝不默认合规</b>：没有匹配证据的控制项既不算通过、也不算失败；</li>
 *   <li><b>四态判定</b>：
 *       匹配到证据且无 failed ⇒ COMPLIANT；
 *       匹配到证据含 failed 且无 passed ⇒ NON_COMPLIANT；
 *       两者都有 ⇒ PARTIAL；
 *       无匹配证据 ⇒ NOT_ASSESSED；</li>
 *   <li><b>等级过滤</b>：只纳入 {@code minLevel <= targetLevel}（或 minLevel==0）的控制项；
 *       等保未指定默认 LEVEL_3；不适用项不计入任何统计；</li>
 *   <li><b>passRate 分母只算已评估项</b> = compliant + partial + nonCompliant；notAssessed 单列不计入；</li>
 *   <li><b>缺口严重度</b>（唯一真源）：COMPLIANT 取控制项声明 severity；缺口取
 *       {@code max(控制项声明 severity, 全部失败证据的 severity)}（只升不降；未评估无失败证据 ⇒ 控制项声明值）；</li>
 *   <li><b>证据可追溯</b>：每个结论带 {@code sourceRepo:evidenceId} 引用。</li>
 * </ol>
 */
public final class ComplianceEngine {

    /**
     * 评估（默认等级 = 框架默认：等保 LEVEL_3；ISO 0）。
     *
     * @param controls  控制项池（可含多框架，按 framework 过滤）
     * @param evidence  finding 证据
     * @param framework 目标框架
     * @return 报告
     */
    public ComplianceReport assess(List<ControlItem> controls, List<FindingEvidence> evidence,
                                   ComplianceFramework framework) {
        return assess(controls, evidence, framework, framework == null ? 3 : framework.defaultLevel());
    }

    /**
     * 评估。
     *
     * @param controls    控制项池（可含多框架；库内 controlId 重复 ⇒ IllegalArgumentException）
     * @param evidence    finding 证据（可空 = 无证据 ⇒ 全部 NOT_ASSESSED）
     * @param framework   目标框架（null 或未知 ⇒ IllegalArgumentException）
     * @param targetLevel 目标等级（等保 1-4；ISO 传 0 或忽略 ⇒ 全部纳入）
     * @return 报告
     */
    public ComplianceReport assess(List<ControlItem> controls, List<FindingEvidence> evidence,
                                   ComplianceFramework framework, int targetLevel) {
        if (framework == null) {
            throw new IllegalArgumentException("合规框架 framework 不能为空（DJCP_2_0 / ISO_27001）");
        }
        if (controls == null) {
            throw new IllegalArgumentException("控制项列表 controls 不能为空");
        }
        if (targetLevel < 0 || targetLevel > 4) {
            throw new IllegalArgumentException("目标等级 targetLevel 必须在 0-4 之间: " + targetLevel);
        }
        int effectiveLevel = framework == ComplianceFramework.ISO_27001 ? 0 : targetLevel;
        List<FindingEvidence> evs = evidence == null ? List.of() : evidence;
        for (FindingEvidence e : evs) {
            if (e == null) {
                throw new IllegalArgumentException("证据列表里不能有空元素");
            }
        }

        List<ControlItem> ofFramework = new ArrayList<>();
        java.util.Set<String> seenIds = new java.util.HashSet<>();
        for (ControlItem c : controls) {
            if (c == null) {
                throw new IllegalArgumentException("控制项列表里不能有空元素");
            }
            if (!seenIds.add(c.controlId())) {
                throw new IllegalArgumentException("控制项编号重复: " + c.controlId());
            }
            if (c.framework() == framework) {
                ofFramework.add(c);
            }
        }

        List<ControlAssessment> assessments = new ArrayList<>();
        int compliant = 0;
        int partial = 0;
        int nonCompliant = 0;
        int notAssessed = 0;
        Map<String, int[]> categoryAcc = new LinkedHashMap<>();
        List<GapItem> gaps = new ArrayList<>();

        for (ControlItem control : ofFramework) {
            if (!control.appliesTo(effectiveLevel)) {
                continue; // 不适用项不计入
            }
            List<FindingEvidence> matched = match(control, evs);
            ControlAssessment assessment = judge(control, matched);
            assessments.add(assessment);
            switch (assessment.status()) {
                case COMPLIANT -> compliant++;
                case PARTIAL -> partial++;
                case NON_COMPLIANT -> nonCompliant++;
                case NOT_ASSESSED -> notAssessed++;
            }
            int[] acc = categoryAcc.computeIfAbsent(control.category(), k -> new int[5]);
            acc[0]++;
            switch (assessment.status()) {
                case COMPLIANT -> acc[1]++;
                case PARTIAL -> acc[2]++;
                case NON_COMPLIANT -> acc[3]++;
                case NOT_ASSESSED -> acc[4]++;
            }
            if (assessment.isGap()) {
                gaps.add(new GapItem(
                        control.controlId(), control.title(), control.category(), assessment.status(),
                        assessment.severity(), assessment.gap(), assessment.failedRefs(), control.mapsTo(),
                        assessment.recommendation()));
            }
        }

        int applicable = assessments.size();
        int assessed = compliant + partial + nonCompliant;
        double passRate = assessed == 0 ? 0.0 : Math.round((compliant / (double) assessed) * 10000.0) / 10000.0;

        Map<String, CategorySummary> byCategory = new LinkedHashMap<>();
        for (Map.Entry<String, int[]> e : categoryAcc.entrySet()) {
            int[] a = e.getValue();
            byCategory.put(e.getKey(), new CategorySummary(e.getKey(), a[0], a[1], a[2], a[3], a[4]));
        }

        return new ComplianceReport(
                framework, effectiveLevel, ofFramework.size(), applicable,
                compliant, partial, nonCompliant, notAssessed, passRate,
                byCategory, gaps, assessments);
    }

    /** 按 control.mapsTo 与 evidence.kind 匹配证据（保持证据输入顺序；一条证据可被多个控制项引用）。 */
    private static List<FindingEvidence> match(ControlItem control, List<FindingEvidence> evidence) {
        if (control.mapsTo().isEmpty()) {
            return List.of();
        }
        List<FindingEvidence> out = new ArrayList<>();
        for (FindingEvidence e : evidence) {
            if (control.mapsTo().contains(e.kind())) {
                out.add(e);
            }
        }
        return out;
    }

    /** 四态判定 + 缺口描述 + 严重度派生。 */
    private static ControlAssessment judge(ControlItem control, List<FindingEvidence> matched) {
        if (matched.isEmpty()) {
            return new ControlAssessment(
                    control, AssessmentStatus.NOT_ASSESSED, List.of(), 0, 0,
                    "未提供证据：控制项 " + control.controlId() + " 没有匹配到任何 finding 证据（期望 kind: "
                            + String.join("/", control.mapsTo()) + "），不计为合规",
                    recommendation(control, "请先接入来源仓对该控制项的检查证据（期望 kind: "
                            + String.join("/", control.mapsTo()) + "）；在证据到位前本项保持未评估"),
                    control.severity());
        }
        int passed = 0;
        int failed = 0;
        List<String> failedRefs = new ArrayList<>();
        EvidenceSeverity severity = control.severity();
        for (FindingEvidence e : matched) {
            if (e.passed()) {
                passed++;
            } else {
                failed++;
                failedRefs.add(e.reference());
                severity = EvidenceSeverity.max(severity, e.severity());
            }
        }
        if (failed == 0) {
            return new ControlAssessment(
                    control, AssessmentStatus.COMPLIANT, matched, passed, 0,
                    "", "", control.severity());
        }
        StringBuilder gap = new StringBuilder();
        if (passed == 0) {
            gap.append("不合规：匹配到 ").append(failed).append(" 条失败证据（")
                    .append(String.join("、", failedRefs)).append("），无通过证据");
            return new ControlAssessment(
                    control, AssessmentStatus.NON_COMPLIANT, matched, passed, failed,
                    gap.toString(),
                    recommendation(control, "按失败证据逐条整改：" + control.title()),
                    severity);
        }
        gap.append("部分合规：通过 ").append(passed).append(" 条、失败 ").append(failed)
                .append(" 条（").append(String.join("、", failedRefs)).append("）");
        return new ControlAssessment(
                control, AssessmentStatus.PARTIAL, matched, passed, failed,
                gap.toString(),
                recommendation(control, "优先整改失败证据（" + String.join("、", failedRefs) + "），复测通过后复核本项"),
                severity);
    }

    private static String recommendation(ControlItem control, String fallback) {
        String g = control.guidance();
        return g == null || g.isBlank() ? fallback : g;
    }
}
