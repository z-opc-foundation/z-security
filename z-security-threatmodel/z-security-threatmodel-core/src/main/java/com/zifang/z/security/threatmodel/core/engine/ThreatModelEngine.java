package com.zifang.z.security.threatmodel.core.engine;

import com.zifang.z.security.threatmodel.core.domain.AttackPath;
import com.zifang.z.security.threatmodel.core.domain.AttackTree;
import com.zifang.z.security.threatmodel.core.domain.Dfd;
import com.zifang.z.security.threatmodel.core.domain.Mitigation;
import com.zifang.z.security.threatmodel.core.domain.RiskRegister;
import com.zifang.z.security.threatmodel.core.domain.SecurityControlMatrix;
import com.zifang.z.security.threatmodel.core.domain.Threat;

import java.time.Instant;
import java.util.List;

/**
 * 威胁建模编排器 —— 把 DFD 变成一份风险登记册。
 *
 * <p>一次跑完的链路：DFD → STRIDE 候选威胁 → 攻击树路径 → 覆盖矩阵 → 风险登记册。
 */
public final class ThreatModelEngine {

    private final StrideAnalyzer analyzer;
    private final AttackTreeEvaluator treeEvaluator;
    private final CoverageAnalyzer coverageAnalyzer;

    public ThreatModelEngine(StrideAnalyzer analyzer, AttackTreeEvaluator treeEvaluator,
                             CoverageAnalyzer coverageAnalyzer) {
        this.analyzer = analyzer;
        this.treeEvaluator = treeEvaluator;
        this.coverageAnalyzer = coverageAnalyzer;
    }

    /**
     * 对一份 DFD 做完整的威胁建模。
     *
     * @param dfd         数据流图
     * @param mitigations 已知措施
     * @return 风险登记册
     */
    public RiskRegister model(Dfd dfd, List<Mitigation> mitigations) {
        List<Threat> threats = analyzer.analyze(dfd);
        SecurityControlMatrix matrix = coverageAnalyzer.build(threats, mitigations);
        return new RiskRegister(dfd.name(), threats, matrix, List.of(), Instant.now().toString());
    }

    /**
     * 把攻击树并进登记册（威胁建模与攻击树是同一件事的两面）。
     *
     * @param register 登记册
     * @param tree     攻击树
     * @param minFeasibility 只收录可行性不低于该值的路径
     * @return 新登记册
     */
    public RiskRegister withAttackTree(RiskRegister register, AttackTree tree, int minFeasibility) {
        List<AttackPath> paths = treeEvaluator.highFeasibilityPaths(tree, minFeasibility);
        return new RiskRegister(register.systemName(), register.threats(), register.matrix(),
                paths, register.generatedAt());
    }

    /** STRIDE 分析器。 */
    public StrideAnalyzer analyzer() {
        return analyzer;
    }

    /** 攻击树求值器。 */
    public AttackTreeEvaluator treeEvaluator() {
        return treeEvaluator;
    }

    /** 覆盖度分析器。 */
    public CoverageAnalyzer coverageAnalyzer() {
        return coverageAnalyzer;
    }
}
