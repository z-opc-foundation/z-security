package com.zifang.z.security.compliance.core.domain;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 合规评估报告 —— 一次 {@code assess} 产出的全部视图。
 *
 * <p>核心口径（与 README 一致）：
 * <ul>
 *   <li><b>passRate 分母只算已评估项</b> = {@code compliant + partial + nonCompliant}；
 *       {@code notAssessed} <b>单列、不计入分母</b>（未提供证据不是通过，也不是失败）；</li>
 *   <li>分母为 0（全部未评估）⇒ {@code passRate = 0.0}，并如实说明；</li>
 *   <li>缺口清单把 {@code nonCompliant / partial / notAssessed / compliant} 分开列出。</li>
 * </ul>
 *
 * @param framework          框架
 * @param targetLevel        评估等级（等保 2.0 目标等级；ISO 为 0）
 * @param totalControls      库中该框架控制项总数（未过滤前）
 * @param applicableControls 按 targetLevel 过滤后纳入评估的控制项数
 * @param compliant          合规数
 * @param partial            部分合规数
 * @param nonCompliant       不合规数
 * @param notAssessed        未评估数
 * @param passRate           通过率 = compliant / (compliant + partial + nonCompliant)（已评估口径，四舍五入 4 位）
 * @param byCategory         按分类汇总
 * @param gaps               缺口清单（PARTIAL + NON_COMPLIANT + NOT_ASSESSED）
 * @param assessments        全部控制项结论（按控制项顺序）
 */
public record ComplianceReport(
        ComplianceFramework framework,
        int targetLevel,
        int totalControls,
        int applicableControls,
        int compliant,
        int partial,
        int nonCompliant,
        int notAssessed,
        double passRate,
        Map<String, CategorySummary> byCategory,
        List<GapItem> gaps,
        List<ControlAssessment> assessments) {

    public ComplianceReport {
        byCategory = byCategory == null ? Map.of() : java.util.Collections.unmodifiableMap(new LinkedHashMap<>(byCategory));
        gaps = gaps == null ? List.of() : List.copyOf(gaps);
        assessments = assessments == null ? List.of() : List.copyOf(assessments);
    }

    /** 已评估项数（passRate 分母）。 */
    public int assessed() {
        return compliant + partial + nonCompliant;
    }

    /** 缺口数（PARTIAL + NON_COMPLIANT + NOT_ASSESSED）。 */
    public int gapCount() {
        return gaps.size();
    }

    /** 合规清单（COMPLIANT 项）。 */
    public List<ControlAssessment> compliantAssessments() {
        return byStatus(AssessmentStatus.COMPLIANT);
    }

    /** 部分合规清单（PARTIAL 项）。 */
    public List<ControlAssessment> partialAssessments() {
        return byStatus(AssessmentStatus.PARTIAL);
    }

    /** 不合规清单（NON_COMPLIANT 项）。 */
    public List<ControlAssessment> nonCompliantAssessments() {
        return byStatus(AssessmentStatus.NON_COMPLIANT);
    }

    /** 未评估清单（NOT_ASSESSED 项）—— 单列，不当通过。 */
    public List<ControlAssessment> notAssessedAssessments() {
        return byStatus(AssessmentStatus.NOT_ASSESSED);
    }

    /** 按分类的缺口严重度分布（缺口清单按 severity 计数）。 */
    public Map<String, Integer> bySeverity() {
        Map<String, Integer> out = new LinkedHashMap<>();
        for (EvidenceSeverity s : EvidenceSeverity.values()) {
            out.put(s.name(), 0);
        }
        for (GapItem g : gaps) {
            out.merge(g.severity().name(), 1, Integer::sum);
        }
        return out;
    }

    /** 口径说明（分母是什么、未评估怎么算）。 */
    public String rateBasis() {
        return "passRate = compliant(" + compliant + ") / 已评估(" + assessed()
                + " = compliant + partial + nonCompliant)；未评估 notAssessed(" + notAssessed
                + ") 单列、不计入分母；未提供证据不默认合规。";
    }

    /** 汇总视图（给 web / JSON 报告用）。 */
    public Map<String, Object> summaryView() {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("framework", framework.name());
        s.put("frameworkLabel", framework.label());
        s.put("targetLevel", targetLevel);
        s.put("totalControls", totalControls);
        s.put("applicableControls", applicableControls);
        s.put("compliant", compliant);
        s.put("partial", partial);
        s.put("nonCompliant", nonCompliant);
        s.put("notAssessed", notAssessed);
        s.put("assessed", assessed());
        s.put("gapCount", gapCount());
        s.put("passRate", passRate);
        s.put("rateBasis", rateBasis());
        s.put("bySeverity", bySeverity());
        return s;
    }

    private List<ControlAssessment> byStatus(AssessmentStatus status) {
        List<ControlAssessment> out = new ArrayList<>();
        for (ControlAssessment a : assessments) {
            if (a.status() == status) {
                out.add(a);
            }
        }
        return out;
    }

    /**
     * 按分类汇总。
     *
     * @param category     分类
     * @param total        该类适用控制项数
     * @param compliant    合规数
     * @param partial      部分合规数
     * @param nonCompliant 不合规数
     * @param notAssessed  未评估数
     */
    public record CategorySummary(String category, int total, int compliant, int partial, int nonCompliant, int notAssessed) {

        /** 该类已评估数。 */
        public int assessed() {
            return compliant + partial + nonCompliant;
        }
    }
}
