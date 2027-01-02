package com.zifang.z.security.supplychain.starter.config;

import com.zifang.z.security.supplychain.core.domain.AdmissionPolicy;
import com.zifang.z.security.supplychain.core.domain.LicensePolicy;
import com.zifang.z.security.supplychain.core.engine.ArtifactVerifier;
import com.zifang.z.security.supplychain.core.engine.DependencyAnalyzer;
import com.zifang.z.security.supplychain.core.engine.LicenseClassifier;
import com.zifang.z.security.supplychain.core.engine.SupplyChainEngine;
import com.zifang.z.security.supplychain.core.engine.VulnerabilityDb;
import com.zifang.z.security.supplychain.core.engine.VulnerabilityMatcher;
import com.zifang.z.security.supplychain.core.report.JsonReportWriter;
import com.zifang.z.security.supplychain.core.report.MarkdownReportWriter;
import com.zifang.z.security.supplychain.core.report.VulnerabilityCsvWriter;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class SupplyChainAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SupplyChainAutoConfiguration.class));

    @Test
    void enginesAreAssembled() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(SupplyChainAutoConfiguration.class);
            assertThat(context).hasSingleBean(VulnerabilityDb.class);
            assertThat(context).hasSingleBean(LicensePolicy.class);
            assertThat(context).hasSingleBean(AdmissionPolicy.class);
            assertThat(context).hasSingleBean(VulnerabilityMatcher.class);
            assertThat(context).hasSingleBean(LicenseClassifier.class);
            assertThat(context).hasSingleBean(ArtifactVerifier.class);
            assertThat(context).hasSingleBean(DependencyAnalyzer.class);
            assertThat(context).hasSingleBean(SupplyChainEngine.class);
            assertThat(context).hasSingleBean(MarkdownReportWriter.class);
            assertThat(context).hasSingleBean(JsonReportWriter.class);
            assertThat(context).hasSingleBean(VulnerabilityCsvWriter.class);
        });
    }

    @Test
    void builtinCataloguesAreLoaded() {
        runner.run(context -> {
            assertThat(context.getBean(VulnerabilityDb.class).size()).isGreaterThanOrEqualTo(5);
            assertThat(context.getBean(LicensePolicy.class).allowed()).isNotEmpty();
            assertThat(context.getBean(LicensePolicy.class).denied()).isNotEmpty();
        });
    }

    @Test
    void hostCanOverrideAdmissionPolicy() {
        AdmissionPolicy permissive = AdmissionPolicy.permissive();
        runner.withBean("admissionPolicy", AdmissionPolicy.class, () -> permissive).run(context -> {
            assertThat(context.getBean(AdmissionPolicy.class)).isSameAs(permissive);
        });
    }

    @Test
    void defaultAdmissionPolicyIsStrict() {
        runner.run(context -> {
            assertThat(context.getBean(AdmissionPolicy.class).requireSignature()).isTrue();
        });
    }
}
