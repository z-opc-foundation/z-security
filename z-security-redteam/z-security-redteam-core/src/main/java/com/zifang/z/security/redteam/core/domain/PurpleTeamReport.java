package com.zifang.z.security.redteam.core.domain;

import java.util.List;

/**
 * 紫队评估报告 —— 一次「假设 × 我方能力」的对照结果。
 *
 * @param hypothesis  被评估的假设
 * @param assessments 逐技术的覆盖评估
 * @param attackPath  编排出的演练路径
 * @param backlog     检测工程待办（由缺口翻译而来）
 * @param summary     汇总统计
 */
public record PurpleTeamReport(
        ThreatHypothesis hypothesis,
        List<CoverageAssessment> assessments,
        AttackPath attackPath,
        DetectionBacklog backlog,
        Summary summary) {

    public PurpleTeamReport {
        if (hypothesis == null) {
            throw new IllegalArgumentException("假设不能为空");
        }
        if (assessments == null) {
            assessments = List.of();
        }
        assessments = List.copyOf(assessments);
        if (backlog == null) {
            throw new IllegalArgumentException("检测工程待办不能为空");
        }
        if (summary == null) {
            throw new IllegalArgumentException("汇总不能为空");
        }
    }

    /** 有缺口的技术（缺口优先的报告口径）。 */
    public List<CoverageAssessment> gaps() {
        return assessments.stream().filter(CoverageAssessment::hasGap).toList();
    }

    /** 汇总统计。 */
    public record Summary(
            int totalTechniques,
            int covered,
            int partial,
            int uncovered,
            double coverageRatio) {

        public Summary {
            if (totalTechniques < 0 || covered < 0 || partial < 0 || uncovered < 0) {
                throw new IllegalArgumentException("汇总计数不能为负");
            }
            if (coverageRatio < 0 || coverageRatio > 1) {
                throw new IllegalArgumentException("覆盖率必须在 0-1: " + coverageRatio);
            }
        }

        /** 覆盖率按小数（0-1）给出。 */
        public double coveragePercent() {
            return coverageRatio * 100;
        }
    }
}
