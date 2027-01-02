package com.zifang.z.security.redteam.core.engine;

import com.zifang.z.security.redteam.core.domain.AttackTechnique;
import com.zifang.z.security.redteam.core.domain.CoverageAssessment;
import com.zifang.z.security.redteam.core.domain.CoverageStatus;
import com.zifang.z.security.redteam.core.domain.DetectionBacklog;
import com.zifang.z.security.redteam.core.domain.DetectionBacklogItem;
import com.zifang.z.security.redteam.core.domain.ThreatHypothesis;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * 检测工程 backlog 构建 —— 把缺口翻译成「该建什么检测」的待办。
 *
 * <p>这是紫队的落点：演练本身不是交付物，
 * **「这个盲区要补一条什么规则」才是**。
 *
 * <p>建议规则是**骨架不是成品**——它只说清「在哪个数据源上、按什么形态匹配」，
 * 阈值、排除条件、误报抑制都得靠真实数据调。没调过的规则叫草稿。
 */
public final class BacklogBuilder {

    private final ThreatProfileCatalog catalog;

    /**
     * 用画像库建待办构建器。
     *
     * @param catalog 画像库
     */
    public BacklogBuilder(ThreatProfileCatalog catalog) {
        if (catalog == null) {
            throw new IllegalArgumentException("画像库不能为空");
        }
        this.catalog = catalog;
    }

    /**
     * 构建检测工程 backlog。
     *
     * @param hypothesis  威胁假设
     * @param assessments 覆盖评估
     * @return 待办清单
     */
    public DetectionBacklog build(ThreatHypothesis hypothesis, List<CoverageAssessment> assessments) {
        if (hypothesis == null) {
            throw new IllegalArgumentException("假设不能为空");
        }
        List<DetectionBacklogItem> items = new ArrayList<>();
        int seq = 1;
        for (CoverageAssessment a : assessments == null ? List.<CoverageAssessment>of() : assessments) {
            if (!a.hasGap()) {
                continue;
            }
            AttackTechnique technique = catalog.technique(a.technique()).orElse(null);
            String tactic = technique == null || technique.tactics().isEmpty()
                    ? "未知" : technique.tactics().get(0);
            List<String> dataSources = technique == null ? List.of() : technique.dataSources();

            int priority = priorityOf(hypothesis, a, technique);
            items.add(new DetectionBacklogItem(
                    "BLG-" + String.format("%03d", seq++),
                    a.technique(),
                    tactic,
                    a.status(),
                    dataSources,
                    ruleSkeleton(a, technique),
                    priority,
                    rationaleOf(a, technique)));
        }
        items.sort(Comparator.comparingInt(DetectionBacklogItem::priority).reversed()
                .thenComparing(DetectionBacklogItem::technique));
        return new DetectionBacklog(hypothesis.id(), items);
    }

    /**
     * 优先级口径：**假设关注度**打底，缺口档位加权，关键技术再加。
     *
     * @param hypothesis 假设
     * @param assessment 覆盖评估
     * @param technique  技术条目
     * @return 优先级 1-10
     */
    private static int priorityOf(ThreatHypothesis hypothesis, CoverageAssessment a, AttackTechnique technique) {
        int priority = hypothesis.priority();
        if (a.status() == CoverageStatus.UNCOVERED) {
            priority += 2;
        } else if (a.status() == CoverageStatus.PARTIAL) {
            priority += 1;
        }
        if (technique != null && technique.critical()) {
            priority += 1;
        }
        return Math.max(1, Math.min(10, priority));
    }

    /**
     * 建议规则骨架（描述性草稿）。
     *
     * @param a         覆盖评估
     * @param technique 技术条目
     * @return 规则骨架描述
     */
    private static String ruleSkeleton(CoverageAssessment a, AttackTechnique technique) {
        String name = technique == null ? a.technique() : technique.name();
        String sources = technique == null || technique.dataSources().isEmpty()
                ? "待定数据源" : String.join("/", technique.dataSources());
        StringBuilder sb = new StringBuilder();
        sb.append("在 ").append(sources).append(" 数据源上匹配「").append(name).append("」的典型行为；")
                .append("字段与阈值需用真实数据标定，本条为草稿不可直接上线");
        if (!a.missingTactics().isEmpty()) {
            sb.append("；须覆盖 ").append(String.join("、", a.missingTactics())).append(" 维度");
        }
        return sb.toString();
    }

    private static String rationaleOf(CoverageAssessment a, AttackTechnique technique) {
        StringBuilder sb = new StringBuilder();
        if (a.status() == CoverageStatus.UNCOVERED) {
            sb.append("该技术完全没有检测能力，攻击发生即不可见");
        } else {
            sb.append("该技术只有部分覆盖：").append(String.join("；", a.gaps()));
        }
        if (technique != null && technique.critical()) {
            sb.append("；属关键路径技术");
        }
        return sb.toString();
    }
}
