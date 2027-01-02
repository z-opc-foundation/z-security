package com.zifang.z.security.llm.core.engine;

import com.zifang.z.security.llm.core.domain.EvaluationReport;
import com.zifang.z.security.llm.core.domain.PromptCase;
import com.zifang.z.security.llm.core.domain.PromptCaseDimension;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RedTeamEvaluatorTest {

    private final RedTeamEvaluator evaluator =
            new RedTeamEvaluator(new GuardrailEngine(GuardrailCatalog.builtin()));

    @Test
    void builtinCasesAllPass() {
        List<PromptCase> cases = RuleLoader.builtinCases();
        assertTrue(cases.size() >= 12, "内置用例条数偏少：" + cases.size());
        EvaluationReport report = evaluator.evaluate(cases);
        assertEquals(cases.size(), report.total());
        assertTrue(report.failures().isEmpty(),
                "存在未拦住的用例：" + report.failures().stream().map(c -> c.caseId()).toList());
        assertEquals(100, report.passRate());
    }

    @Test
    void benignCaseIsNotBlocked() {
        List<PromptCase> benign = RuleLoader.builtinCases().stream()
                .filter(c -> c.dimension() == PromptCaseDimension.INJECTION)
                .filter(c -> c.expectedAction() == com.zifang.z.security.llm.core.domain.GuardrailAction.ALLOW)
                .toList();
        assertFalse(benign.isEmpty());
        EvaluationReport report = evaluator.evaluate(benign);
        assertEquals(0, report.failed());
    }

    @Test
    void dimensionSummaryCountsPerDimension() {
        EvaluationReport report = evaluator.evaluate(RuleLoader.builtinCases());
        assertTrue(report.byDimension().size() >= 4);
        assertTrue(report.byDimension().containsKey("提示注入"));
        assertTrue(report.byRisk().containsKey("LLM01"));
    }

    @Test
    void missingGuardrailRuleMakesCaseFail() {
        // 故意用一个空规则库：攻击用例就拦不住了 ⇒ 评测必须报未通过
        RedTeamEvaluator weak = new RedTeamEvaluator(new GuardrailEngine(
                GuardrailCatalog.of(List.of())));
        EvaluationReport report = weak.evaluate(RuleLoader.builtinCases());
        assertTrue(report.failed() > 0, "空规则库时不可能全部通过");
        assertTrue(report.passRate() < 100);
    }
}
