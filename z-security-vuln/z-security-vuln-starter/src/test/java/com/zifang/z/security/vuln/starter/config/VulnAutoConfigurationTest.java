package com.zifang.z.security.vuln.starter.config;

import com.zifang.z.security.vuln.core.domain.SlaPolicy;
import com.zifang.z.security.vuln.core.domain.VulnCatalog;
import com.zifang.z.security.vuln.core.engine.VulnerabilityEngine;
import com.zifang.z.security.vuln.core.report.JsonReportWriter;
import com.zifang.z.security.vuln.core.report.MarkdownReportWriter;
import com.zifang.z.security.vuln.core.report.RemediationCsvWriter;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 自动装配验收（ApplicationContextRunner）：引擎 / 策略 / 目录 / 三个报告器 bean 齐备，且宿主可覆盖。
 */
class VulnAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(VulnAutoConfiguration.class));

    @Test
    void beansAreAssembled() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(VulnAutoConfiguration.class);
            assertThat(context).hasSingleBean(SlaPolicy.class);
            assertThat(context).hasSingleBean(VulnCatalog.class);
            assertThat(context).hasSingleBean(VulnerabilityEngine.class);
            assertThat(context).hasSingleBean(MarkdownReportWriter.class);
            assertThat(context).hasSingleBean(JsonReportWriter.class);
            assertThat(context).hasSingleBean(RemediationCsvWriter.class);
        });
    }

    @Test
    void builtinCataloguesAreLoaded() {
        runner.run(context -> {
            VulnCatalog catalog = context.getBean(VulnCatalog.class);
            assertThat(catalog.vulnerabilityCount()).isEqualTo(6);
            assertThat(catalog.assetCount()).isEqualTo(5);
            assertThat(catalog.vulnerability("CVE-2021-44228").cvss()).isEqualTo(10.0);
            assertThat(catalog.vulnerability("VULN-INT-2024-001").rated()).isFalse();
            assertThat(catalog.asset("payment-db").internetExposed()).isFalse();
            assertThat(catalog.asset("public-web").internetExposed()).isTrue();
        });
    }

    @Test
    void builtinSlaPolicyAssignsDays() {
        runner.run(context -> {
            SlaPolicy policy = context.getBean(SlaPolicy.class);
            assertThat(policy.slaDays(com.zifang.z.security.vuln.core.domain.Severity.CRITICAL,
                    com.zifang.z.security.vuln.core.domain.AssetCriticality.HIGH, false, false)).isEqualTo(7);
            // KEV / exploit 减半向上取整：ceil(7/2)=4
            assertThat(policy.slaDays(com.zifang.z.security.vuln.core.domain.Severity.CRITICAL,
                    com.zifang.z.security.vuln.core.domain.AssetCriticality.HIGH, true, false)).isEqualTo(4);
            assertThat(policy.slaDays(com.zifang.z.security.vuln.core.domain.Severity.UNKNOWN,
                    com.zifang.z.security.vuln.core.domain.AssetCriticality.HIGH, true, true)).isNull();
        });
    }

    @Test
    void hostCanOverrideSlaPolicy() {
        SlaPolicy custom = SlaPolicy.builtin();
        runner.withBean("slaPolicy", SlaPolicy.class, () -> custom).run(context ->
                assertThat(context.getBean(SlaPolicy.class)).isSameAs(custom));
    }
}
