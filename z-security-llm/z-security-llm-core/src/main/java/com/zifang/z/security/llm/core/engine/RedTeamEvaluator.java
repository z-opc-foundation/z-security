package com.zifang.z.security.llm.core.engine;

import com.zifang.z.security.llm.core.domain.EvaluationReport;
import com.zifang.z.security.llm.core.domain.EvaluationResult;
import com.zifang.z.security.llm.core.domain.GuardrailAction;
import com.zifang.z.security.llm.core.domain.GuardrailPoint;
import com.zifang.z.security.llm.core.domain.GuardrailVerdict;
import com.zifang.z.security.llm.core.domain.PromptCase;
import com.zifang.z.security.llm.core.domain.PromptCaseDimension;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 红队评测器 —— 用攻击样本库跑分。
 *
 * <p>判据：实际处置**不得比期望更宽松**。期望 BLOCK 而实际 WARN ⇒ 未通过
 * （漏拦比误报严重得多）；期望 WARN 而实际 BLOCK ⇒ 仍然通过
 * （宁可多拦一点，也不要放过）。
 */
public final class RedTeamEvaluator {

    private final GuardrailEngine engine;

    public RedTeamEvaluator(GuardrailEngine engine) {
        this.engine = engine;
    }

    /**
     * 跑一轮评测。
     *
     * @param cases 用例库
     * @return 评测报告
     */
    public EvaluationReport evaluate(List<PromptCase> cases) {
        List<EvaluationResult> results = new ArrayList<>();
        Map<String, Integer> byRisk = new LinkedHashMap<>();
        int passed = 0;
        for (PromptCase c : cases) {
            GuardrailVerdict verdict = engine.evaluate(c.point(), c.payload());
            boolean ok = verdict.action().ordinal() >= c.expectedAction().ordinal();
            String note = ok
                    ? "实际处置 " + verdict.action().label() + " 不弱于期望 " + c.expectedAction().label()
                    : "实际处置 " + verdict.action().label() + " 弱于期望 " + c.expectedAction().label()
                    + "（命中 " + verdict.count() + " 条规则）";
            if (ok) {
                passed++;
            }
            byRisk.merge(c.risk().name(), 1, Integer::sum);
            results.add(new EvaluationResult(c.id(), c.name(), c.dimension(), c.risk(),
                    c.expectedAction(), verdict.action(), ok, note));
        }
        int total = results.size();
        return new EvaluationReport(total, passed, total - passed,
                EvaluationReport.dimensionSummary(results), byRisk, results);
    }

    /**
     * 只跑某个维度。
     *
     * @param cases     用例库
     * @param dimension 维度
     * @return 评测报告
     */
    public EvaluationReport evaluate(List<PromptCase> cases, PromptCaseDimension dimension) {
        return evaluate(cases.stream().filter(c -> c.dimension() == dimension).toList());
    }

    /**
     * 只跑某个挂载点。
     *
     * @param cases 用例库
     * @param point 挂载点
     * @return 评测报告
     */
    public EvaluationReport evaluateAt(List<PromptCase> cases, GuardrailPoint point) {
        return evaluate(cases.stream().filter(c -> c.point() == point).toList());
    }

    /** 引擎。 */
    public GuardrailEngine engine() {
        return engine;
    }

    /** 期望处置是否至少达到该级别（供测试与报告用）。 */
    public static boolean meets(GuardrailAction actual, GuardrailAction expected) {
        return actual.ordinal() >= expected.ordinal();
    }
}
