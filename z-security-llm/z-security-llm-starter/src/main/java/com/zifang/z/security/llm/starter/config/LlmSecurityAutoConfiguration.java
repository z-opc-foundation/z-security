package com.zifang.z.security.llm.starter.config;

import com.zifang.z.security.llm.core.engine.GuardrailCatalog;
import com.zifang.z.security.llm.core.engine.GuardrailEngine;
import com.zifang.z.security.llm.core.engine.RedTeamEvaluator;
import com.zifang.z.security.llm.core.engine.RuleLoader;
import com.zifang.z.security.llm.core.engine.ToolPolicyEngine;
import com.zifang.z.security.llm.core.domain.PromptCase;
import com.zifang.z.security.llm.core.domain.ToolPolicy;
import com.zifang.z.security.llm.core.report.JsonReportWriter;
import com.zifang.z.security.llm.core.report.MarkdownReportWriter;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

import java.util.List;

/** 自动装配 —— 宿主放 starter jar 就能给 LLM 应用加护栏。 */
@AutoConfiguration
public class LlmSecurityAutoConfiguration {

    /** 护栏规则库（内置）。 */
    @Bean
    @ConditionalOnMissingBean
    public GuardrailCatalog guardrailCatalog() {
        return GuardrailCatalog.builtin();
    }

    /** 护栏引擎。 */
    @Bean
    @ConditionalOnMissingBean
    public GuardrailEngine guardrailEngine(GuardrailCatalog catalog) {
        return new GuardrailEngine(catalog);
    }

    /** 工具策略引擎（内置策略已登记）。 */
    @Bean
    @ConditionalOnMissingBean
    public ToolPolicyEngine toolPolicyEngine() {
        ToolPolicyEngine engine = new ToolPolicyEngine();
        List<ToolPolicy> policies = RuleLoader.builtinToolPolicies();
        engine.registerAll(policies);
        return engine;
    }

    /** 红队评测器。 */
    @Bean
    @ConditionalOnMissingBean
    public RedTeamEvaluator redTeamEvaluator(GuardrailEngine engine) {
        return new RedTeamEvaluator(engine);
    }

    /** 内置红队用例库。 */
    @Bean
    @ConditionalOnMissingBean(name = "builtinPromptCases")
    public List<PromptCase> builtinPromptCases() {
        return RuleLoader.builtinCases();
    }

    /** Markdown 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public MarkdownReportWriter llmMarkdownReportWriter() {
        return new MarkdownReportWriter();
    }

    /** JSON 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public JsonReportWriter llmJsonReportWriter() {
        return new JsonReportWriter();
    }
}
