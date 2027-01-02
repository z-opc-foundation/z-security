package com.zifang.z.security.llm.starter.config;

import com.zifang.z.security.llm.core.engine.GuardrailCatalog;
import com.zifang.z.security.llm.core.engine.GuardrailEngine;
import com.zifang.z.security.llm.core.engine.RedTeamEvaluator;
import com.zifang.z.security.llm.core.engine.ToolPolicyEngine;
import com.zifang.z.security.llm.core.report.JsonReportWriter;
import com.zifang.z.security.llm.core.report.MarkdownReportWriter;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class LlmSecurityAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(LlmSecurityAutoConfiguration.class));

    @Test
    void enginesAreAssembled() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(LlmSecurityAutoConfiguration.class);
            assertThat(context).hasSingleBean(GuardrailCatalog.class);
            assertThat(context).hasSingleBean(GuardrailEngine.class);
            assertThat(context).hasSingleBean(ToolPolicyEngine.class);
            assertThat(context).hasSingleBean(RedTeamEvaluator.class);
            assertThat(context).hasSingleBean(MarkdownReportWriter.class);
            assertThat(context).hasSingleBean(JsonReportWriter.class);
        });
    }

    @Test
    void toolPoliciesAreRegisteredOnStartup() {
        runner.run(context -> {
            ToolPolicyEngine engine = context.getBean(ToolPolicyEngine.class);
            assertThat(engine.registeredTools()).contains("read_file", "send_email", "execute_shell");
        });
    }

    @Test
    void hostCanOverrideCatalog() {
        GuardrailCatalog custom = GuardrailCatalog.builtin();
        runner.withBean("guardrailCatalog", GuardrailCatalog.class, () -> custom).run(context -> {
            assertThat(context.getBean(GuardrailCatalog.class)).isSameAs(custom);
        });
    }
}
