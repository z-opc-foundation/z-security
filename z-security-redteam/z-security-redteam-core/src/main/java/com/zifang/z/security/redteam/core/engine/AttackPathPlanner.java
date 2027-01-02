package com.zifang.z.security.redteam.core.engine;

import com.zifang.z.security.redteam.core.domain.AttackPath;
import com.zifang.z.security.redteam.core.domain.AttackTechnique;
import com.zifang.z.security.redteam.core.domain.CoverageAssessment;
import com.zifang.z.security.redteam.core.domain.CoverageStatus;
import com.zifang.z.security.redteam.core.domain.Tactic;
import com.zifang.z.security.redteam.core.domain.ThreatHypothesis;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 演练路径编排 —— 把假设里的技术排成一条可执行的**验证**路径。
 *
 * <p>排序口径：**按攻击链顺序**（技术所属战术在 {@link Tactic} 枚举里的位置）。
 * 侦察在前、影响在后——反过来的话，验证顺序就不符合真实攻击节奏，
 * 测出来的「能发现」也只是在理想顺序下的假象。
 *
 * <p>⚠️ 步骤内容是**检测验证动作**，不是攻击动作：
 * 「触发登录失败序列，看我方告不告警」，而不是「爆破某台主机」。
 */
public final class AttackPathPlanner {

    /** 授权边界声明 —— 每条路径都必须带着它。 */
    public static final String DEFAULT_BOUNDARY =
            "仅限已授权测试环境；步骤为检测验证动作，不含利用代码，不指向生产系统；"
                    + "执行前须取得书面授权，未授权不得执行任何一步。";

    private final ThreatProfileCatalog catalog;

    /**
     * 用画像库建编排器。
     *
     * @param catalog 画像库
     */
    public AttackPathPlanner(ThreatProfileCatalog catalog) {
        if (catalog == null) {
            throw new IllegalArgumentException("画像库不能为空");
        }
        this.catalog = catalog;
    }

    /**
     * 编排演练路径。
     *
     * @param hypothesis  威胁假设
     * @param assessments 覆盖评估（与技术一一对应）
     * @return 演练路径
     */
    public AttackPath plan(ThreatHypothesis hypothesis, List<CoverageAssessment> assessments) {
        if (hypothesis == null) {
            throw new IllegalArgumentException("假设不能为空");
        }
        Map<String, CoverageAssessment> byTechnique = new LinkedHashMap<>();
        for (CoverageAssessment a : assessments == null ? List.<CoverageAssessment>of() : assessments) {
            byTechnique.put(a.technique(), a);
        }

        List<AttackTechnique> techniques = new ArrayList<>();
        for (String techniqueId : hypothesis.techniqueIds()) {
            AttackTechnique t = catalog.technique(techniqueId).orElse(null);
            if (t == null) {
                throw new IllegalArgumentException("假设 " + hypothesis.id() + " 引用了未登记的技术: " + techniqueId);
            }
            techniques.add(t);
        }

        techniques.sort(Comparator
                .comparingInt((AttackTechnique t) -> earliestTacticOrder(t))
                .thenComparing(AttackTechnique::id));

        List<AttackPath.Step> steps = new ArrayList<>();
        int sequence = 1;
        for (AttackTechnique t : techniques) {
            CoverageStatus status = statusOf(byTechnique.get(t.id()));
            steps.add(new AttackPath.Step(
                    sequence++,
                    t.id(),
                    primaryTactic(t),
                    "触发「" + t.name() + "」相关行为，观察我方是否产生对应告警",
                    "预期信号：" + (hypothesis.expectedSignals().isEmpty()
                            ? "该技术对应告警" : String.join("；", hypothesis.expectedSignals())),
                    status,
                    status != CoverageStatus.COVERED));
        }
        return new AttackPath(hypothesis.id(), steps, DEFAULT_BOUNDARY);
    }

    /** 技术没被评估时按未覆盖算。 */
    private static CoverageStatus statusOf(CoverageAssessment assessment) {
        return assessment == null ? CoverageStatus.UNCOVERED : assessment.status();
    }

    /**
     * 技术涉及多个战术时，取攻击链上**最早**的那个作为排序依据。
     *
     * @param t 技术条目
     * @return 最早战术的链上位置
     */
    private int earliestTacticOrder(AttackTechnique t) {
        int min = Integer.MAX_VALUE;
        for (String name : t.tactics()) {
            Tactic tactic = Tactic.fromName(name);
            if (tactic != null) {
                min = Math.min(min, tactic.order());
            }
        }
        return min;
    }

    /** 技术的首个（最早）战术名。 */
    private String primaryTactic(AttackTechnique t) {
        String best = null;
        int min = Integer.MAX_VALUE;
        for (String name : t.tactics()) {
            Tactic tactic = Tactic.fromName(name);
            if (tactic != null && tactic.order() < min) {
                min = tactic.order();
                best = name;
            }
        }
        return best == null ? (t.tactics().isEmpty() ? "未知" : t.tactics().get(0)) : best;
    }
}
