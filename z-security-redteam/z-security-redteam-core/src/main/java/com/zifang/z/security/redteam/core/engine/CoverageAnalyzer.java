package com.zifang.z.security.redteam.core.engine;

import com.zifang.z.security.redteam.core.domain.AttackTechnique;
import com.zifang.util.core.lang.StringUtil;
import com.zifang.z.security.redteam.core.domain.CoverageAssessment;
import com.zifang.z.security.redteam.core.domain.CoverageStatus;
import com.zifang.z.security.redteam.core.domain.DetectionCapability;
import com.zifang.z.security.redteam.core.domain.ThreatHypothesis;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 覆盖度分析 —— 「这个攻击技术我方看得见吗」。
 *
 * <p>判定口径（三条，一起构成结论）：
 * <ol>
 *   <li>**没有任何检测能力** ⇒ 未覆盖；</li>
 *   <li>**有能力但只留痕不告警** ⇒ 部分覆盖（人没看就等于没有）；</li>
 *   <li>**能告警，但该技术的部分战术没被能力覆盖** ⇒ 部分覆盖。</li>
 * </ol>
 *
 * <p>能力登记里没写战术的，视为覆盖该技术的全部战术——
 * 登记口径宽松时不能反过来判成缺口，否则结论会被噪音淹掉。
 */
public final class CoverageAnalyzer {

    private final ThreatProfileCatalog catalog;

    /**
     * 用画像库建分析器。
     *
     * @param catalog 画像库（用于取技术涉及的战术）
     */
    public CoverageAnalyzer(ThreatProfileCatalog catalog) {
        if (catalog == null) {
            throw new IllegalArgumentException("画像库不能为空");
        }
        this.catalog = catalog;
    }

    /**
     * 评估一个假设下的全部技术。
     *
     * @param hypothesis   威胁假设
     * @param capabilities 我方已登记的检测能力
     * @return 逐技术的覆盖评估
     */
    public List<CoverageAssessment> assess(ThreatHypothesis hypothesis, List<DetectionCapability> capabilities) {
        if (hypothesis == null) {
            throw new IllegalArgumentException("假设不能为空");
        }
        List<DetectionCapability> caps = capabilities == null ? List.of() : capabilities;
        List<CoverageAssessment> out = new ArrayList<>();
        for (String techniqueId : hypothesis.techniqueIds()) {
            out.add(assessOne(techniqueId, caps));
        }
        return out;
    }

    private CoverageAssessment assessOne(String techniqueId, List<DetectionCapability> capabilities) {
        List<DetectionCapability> matched = capabilities.stream()
                .filter(c -> techniqueId.equals(c.technique()))
                .toList();

        if (matched.isEmpty()) {
            return new CoverageAssessment(techniqueId, CoverageStatus.UNCOVERED,
                    List.of(), List.of(), List.of(),
                    List.of("无任何检测能力登记：收到该技术的活动不会被发现"));
        }

        boolean alerting = matched.stream().anyMatch(DetectionCapability::alerting);
        List<String> capabilityIds = matched.stream().map(DetectionCapability::id).toList();

        Set<String> coveredTactics = new LinkedHashSet<>();
        for (DetectionCapability c : matched) {
            coveredTactics.addAll(c.tactics());
        }

        List<String> techniqueTactics = catalog.technique(techniqueId)
                .map(AttackTechnique::tactics)
                .orElse(List.of());
        List<String> missingTactics = new ArrayList<>();
        for (String tactic : techniqueTactics) {
            if (!coveredTactics.isEmpty() && !containsTactic(coveredTactics, tactic)) {
                missingTactics.add(tactic);
            }
        }

        List<String> gaps = new ArrayList<>();
        if (!alerting) {
            gaps.add("仅有留痕能力，无告警：活动被记下来了，但没人会被叫醒");
        }
        if (!missingTactics.isEmpty()) {
            gaps.add("该技术涉及的战术未全覆盖，缺：" + String.join("、", missingTactics));
        }

        CoverageStatus status;
        if (!alerting || !missingTactics.isEmpty()) {
            status = CoverageStatus.PARTIAL;
        } else {
            status = CoverageStatus.COVERED;
        }
        return new CoverageAssessment(techniqueId, status, capabilityIds,
                List.copyOf(coveredTactics), missingTactics, gaps);
    }

    /**
     * 战术名比较归一化（空格/连字符 vs 下划线、大小写）。
     *
     * @param coveredTactics 已覆盖战术
     * @param tactic         待比战术
     * @return 是否命中
     */
    private static boolean containsTactic(Set<String> coveredTactics, String tactic) {
        String normalized = normalizeTactic(tactic);
        for (String covered : coveredTactics) {
            if (normalizeTactic(covered).equals(normalized)) {
                return true;
            }
        }
        return false;
    }

    private static String normalizeTactic(String value) {
        return StringUtil.trimToEmpty(value).replace(' ', '_').replace('-', '_').toUpperCase();
    }
}
