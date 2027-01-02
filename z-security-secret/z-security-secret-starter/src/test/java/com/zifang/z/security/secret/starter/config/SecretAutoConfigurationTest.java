package com.zifang.z.security.secret.starter.config;

import com.zifang.z.security.secret.core.domain.AllowlistPolicy;
import com.zifang.z.security.secret.core.engine.RuleCatalog;
import com.zifang.z.security.secret.core.engine.SecretScanEngine;
import com.zifang.z.security.secret.core.report.FindingsCsvWriter;
import com.zifang.z.security.secret.core.report.JsonReportWriter;
import com.zifang.z.security.secret.core.report.MarkdownReportWriter;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 嵌入式装配验收：宿主只放 starter 也能拿到引擎 / 规则库 / 白名单 / 三个报告器。
 */
class SecretAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SecretAutoConfiguration.class));

    @Test
    void enginesAreAssembled() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(SecretAutoConfiguration.class);
            assertThat(context).hasSingleBean(SecretScanEngine.class);
            assertThat(context).hasSingleBean(RuleCatalog.class);
            assertThat(context).hasSingleBean(AllowlistPolicy.class);
            assertThat(context).hasSingleBean(MarkdownReportWriter.class);
            assertThat(context).hasSingleBean(JsonReportWriter.class);
            assertThat(context).hasSingleBean(FindingsCsvWriter.class);
        });
    }

    @Test
    void builtinCataloguesAreLoaded() {
        runner.run(context -> {
            assertThat(context.getBean(RuleCatalog.class).size()).isGreaterThanOrEqualTo(12);
            assertThat(context.getBean(RuleCatalog.class).enabled()).isNotEmpty();
            AllowlistPolicy policy = context.getBean(AllowlistPolicy.class);
            assertThat(policy.pathPatterns()).isNotEmpty();
            assertThat(policy.placeholderPatterns()).isNotEmpty();
        });
    }

    @Test
    void hostCanOverrideAllowlistAndEngine() {
        AllowlistPolicy empty = AllowlistPolicy.empty();
        SecretScanEngine customEngine = new SecretScanEngine();
        runner.withBean("allowlistPolicy", AllowlistPolicy.class, () -> empty)
                .withBean("secretScanEngine", SecretScanEngine.class, () -> customEngine)
                .run(context -> {
                    assertThat(context.getBean(AllowlistPolicy.class)).isSameAs(empty);
                    assertThat(context.getBean(SecretScanEngine.class)).isSameAs(customEngine);
                });
    }

    @Test
    void builtinEngineScansBuiltinSamplesToFail() {
        runner.run(context -> {
            SecretScanEngine engine = context.getBean(SecretScanEngine.class);
            RuleCatalog catalog = context.getBean(RuleCatalog.class);
            AllowlistPolicy policy = context.getBean(AllowlistPolicy.class);
            var report = engine.scan(
                    com.zifang.z.security.secret.core.engine.SampleTargetsLoader.builtin(),
                    catalog.list(), policy);
            assertThat(report.gateVerdict().name()).isEqualTo("FAIL");
            assertThat(report.blockingFindings()).isNotEmpty();
            assertThat(report.ignoredFindings()).isNotEmpty();
        });
    }
}
