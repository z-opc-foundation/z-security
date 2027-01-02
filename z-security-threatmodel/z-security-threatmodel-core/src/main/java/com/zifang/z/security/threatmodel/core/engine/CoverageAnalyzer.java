package com.zifang.z.security.threatmodel.core.engine;

import com.zifang.z.security.threatmodel.core.domain.Mitigation;
import com.zifang.z.security.threatmodel.core.domain.SecurityControlMatrix;
import com.zifang.z.security.threatmodel.core.domain.Threat;

import java.util.ArrayList;
import java.util.List;

/**
 * 覆盖度分析 —— 「哪些威胁还没人管」。
 *
 * <p>威胁清单是「有哪些攻击面」，覆盖矩阵是「哪些是空白」。
 * **没被覆盖的威胁才是真正要做的事**——这才是这套工具的落点，
 * 而不是「生成了一份看起来很全的威胁列表」。
 *
 * <p>覆盖口径分两档：
 * <ul>
 *   <li><b>有措施</b>：哪怕措施还在计划中，也算「有归属」；</li>
 *   <li><b>已落实</b>：措施状态为已落实或已接受风险，才算真正被覆盖。</li>
 * </ul>
 */
public final class CoverageAnalyzer {

    /**
     * 生成控制矩阵。
     *
     * @param threats     威胁清单
     * @param mitigations 措施清单
     * @return 控制矩阵
     */
    public SecurityControlMatrix build(List<Threat> threats, List<Mitigation> mitigations) {
        List<String> uncovered = new ArrayList<>();
        for (Threat t : threats) {
            boolean hasAny = mitigations.stream().anyMatch(m -> m.threatIds().contains(t.id()));
            if (!hasAny) {
                uncovered.add(t.id());
            }
        }
        int ratio = threats.isEmpty() ? 100
                : (int) Math.round((threats.size() - uncovered.size()) * 100.0 / threats.size());
        return new SecurityControlMatrix(threats, mitigations, uncovered, ratio);
    }

    /**
     * 真正未被覆盖的威胁（有措施但都还没落实的也算）。
     *
     * @param matrix 控制矩阵
     * @return 威胁号列表
     */
    public List<String> effectivelyUncovered(SecurityControlMatrix matrix) {
        List<String> result = new ArrayList<>();
        for (Threat t : matrix.threats()) {
            if (!matrix.effectivelyCovered(t.id())) {
                result.add(t.id());
            }
        }
        return result;
    }

    /**
     * 缺措施的高危威胁（按风险从高到低）。
     *
     * @param matrix 控制矩阵
     * @return 威胁列表
     */
    public List<Threat> criticalGaps(SecurityControlMatrix matrix) {
        List<String> uncovered = effectivelyUncovered(matrix);
        return matrix.threats().stream()
                .filter(t -> uncovered.contains(t.id()))
                .sorted((a, b) -> {
                    // 枚举序小 = 风险高 ⇒ 升序排即从高到低
                    int c = a.level().ordinal() - b.level().ordinal();
                    return c != 0 ? c : Double.compare(b.score().score(), a.score().score());
                })
                .toList();
    }
}
