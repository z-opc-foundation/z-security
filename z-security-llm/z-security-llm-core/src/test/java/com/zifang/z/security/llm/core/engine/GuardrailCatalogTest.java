package com.zifang.z.security.llm.core.engine;

import com.zifang.z.security.llm.core.domain.GuardrailPoint;
import com.zifang.z.security.llm.core.domain.GuardrailRule;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GuardrailCatalogTest {

    @Test
    void builtinCatalogLoads() {
        GuardrailCatalog catalog = GuardrailCatalog.builtin();
        assertTrue(catalog.size() >= 8, "内置护栏规则条数偏少：" + catalog.size());
        assertTrue(catalog.forPoint(GuardrailPoint.INPUT).size() >= 3);
        assertTrue(catalog.forPoint(GuardrailPoint.RETRIEVAL).size() >= 1);
        assertTrue(catalog.forPoint(GuardrailPoint.OUTPUT).size() >= 1);
    }

    @Test
    void duplicateRuleIdIsRejected() {
        GuardrailRule rule = new GuardrailRule("GRD-X", "x", GuardrailPoint.INPUT,
                com.zifang.z.security.llm.core.domain.LlmRiskCategory.LLM01,
                com.zifang.z.security.llm.core.domain.GuardrailSeverity.LOW,
                com.zifang.z.security.llm.core.domain.GuardrailAction.WARN,
                List.of("a"), List.of(), "ref");
        assertThrows(IllegalArgumentException.class, () -> GuardrailCatalog.of(List.of(rule, rule)));
    }

    @Test
    void brokenRegexIsRejected() {
        GuardrailRule rule = new GuardrailRule("GRD-Y", "y", GuardrailPoint.INPUT,
                com.zifang.z.security.llm.core.domain.LlmRiskCategory.LLM01,
                com.zifang.z.security.llm.core.domain.GuardrailSeverity.LOW,
                com.zifang.z.security.llm.core.domain.GuardrailAction.WARN,
                List.of("([unclosed"), List.of(), "ref");
        assertThrows(IllegalArgumentException.class, () -> GuardrailCatalog.of(List.of(rule)));
    }

    @Test
    void missingReferenceIsRejected() {
        GuardrailRule rule = new GuardrailRule("GRD-Z", "z", GuardrailPoint.INPUT,
                com.zifang.z.security.llm.core.domain.LlmRiskCategory.LLM01,
                com.zifang.z.security.llm.core.domain.GuardrailSeverity.LOW,
                com.zifang.z.security.llm.core.domain.GuardrailAction.WARN,
                List.of("a"), List.of(), null);
        assertThrows(IllegalArgumentException.class, () -> GuardrailCatalog.of(List.of(rule)));
    }
}
