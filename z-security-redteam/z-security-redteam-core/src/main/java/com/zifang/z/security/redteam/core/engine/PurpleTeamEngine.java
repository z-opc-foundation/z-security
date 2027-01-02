package com.zifang.z.security.redteam.core.engine;

import com.zifang.z.security.redteam.core.domain.AttackPath;
import com.zifang.z.security.redteam.core.domain.CoverageAssessment;
import com.zifang.z.security.redteam.core.domain.CoverageStatus;
import com.zifang.z.security.redteam.core.domain.PurpleTeamReport;
import com.zifang.z.security.redteam.core.domain.ThreatHypothesis;

import java.util.ArrayList;
import java.util.List;

/**
 * 紫队编排器 —— 「假设 × 我方能力 ⇒ 覆盖度结论 + 演练路径」。
 *
 * <p>这是本仓的入口。调用方给一个假设（或用内置假设库里的），
 * 拿到三样东西：**逐技术覆盖评估**、**演练路径**、**汇总**。
 */
public final class PurpleTeamEngine {

    private final ThreatProfileCatalog catalog;
    private final CapabilityCatalog capabilities;
    private final CoverageAnalyzer coverageAnalyzer;
    private final AttackPathPlanner pathPlanner;
    private final BacklogBuilder backlogBuilder;

    /**
     * 用内置画像库与内置能力目录建编排器。
     *
     * @return 编排器
     */
    public static PurpleTeamEngine builtin() {
        return new PurpleTeamEngine(ThreatProfileCatalog.builtin(), CapabilityCatalog.builtin());
    }

    /**
     * 用给定画像库与能力目录建编排器。
     *
     * @param catalog      画像库
     * @param capabilities 能力目录
     */
    public PurpleTeamEngine(ThreatProfileCatalog catalog, CapabilityCatalog capabilities) {
        this.catalog = catalog;
        this.capabilities = capabilities;
        this.coverageAnalyzer = new CoverageAnalyzer(catalog);
        this.pathPlanner = new AttackPathPlanner(catalog);
        this.backlogBuilder = new BacklogBuilder(catalog);
    }

    /**
     * 评估一个假设。
     *
     * @param hypothesis 威胁假设
     * @return 紫队报告
     */
    public PurpleTeamReport evaluate(ThreatHypothesis hypothesis) {
        if (hypothesis == null) {
            throw new IllegalArgumentException("假设不能为空");
        }
        List<CoverageAssessment> assessments =
                coverageAnalyzer.assess(hypothesis, capabilities.capabilities());
        AttackPath path = pathPlanner.plan(hypothesis, assessments);
        return new PurpleTeamReport(hypothesis, assessments, path,
                backlogBuilder.build(hypothesis, assessments),
                summarize(assessments));
    }

    /**
     * 按假设号评估。
     *
     * @param hypothesisId 假设号
     * @return 紫队报告
     */
    public PurpleTeamReport evaluate(String hypothesisId) {
        ThreatHypothesis hypothesis = catalog.hypothesis(hypothesisId)
                .orElseThrow(() -> new IllegalArgumentException("假设不存在: " + hypothesisId));
        return evaluate(hypothesis);
    }

    /**
     * 评估全部假设。
     *
     * @return 紫队报告列表
     */
    public List<PurpleTeamReport> evaluateAll() {
        List<PurpleTeamReport> out = new ArrayList<>();
        for (ThreatHypothesis h : catalog.hypotheses()) {
            out.add(evaluate(h));
        }
        return out;
    }

    /**
     * 汇总统计。
     *
     * <p>覆盖率口径：**已覆盖 / 总技术数**。部分覆盖不计入已覆盖——
     * 只留痕不告警的技术算进去，覆盖率会虚高，而那正是最需要被看见的盲区。
     */
    private static PurpleTeamReport.Summary summarize(List<CoverageAssessment> assessments) {
        int total = assessments.size();
        int covered = 0;
        int partial = 0;
        int uncovered = 0;
        for (CoverageAssessment a : assessments) {
            if (a.status() == CoverageStatus.COVERED) {
                covered++;
            } else if (a.status() == CoverageStatus.PARTIAL) {
                partial++;
            } else {
                uncovered++;
            }
        }
        double ratio = total == 0 ? 0 : (double) covered / total;
        return new PurpleTeamReport.Summary(total, covered, partial, uncovered, ratio);
    }

    /** 画像库。 */
    public ThreatProfileCatalog catalog() {
        return catalog;
    }

    /** 能力目录。 */
    public CapabilityCatalog capabilities() {
        return capabilities;
    }
}
