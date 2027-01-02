package com.zifang.z.security.compliance.starter.config;

import com.zifang.z.security.compliance.core.engine.ComplianceEngine;
import com.zifang.z.security.compliance.core.report.GapCsvWriter;
import com.zifang.z.security.compliance.core.report.JsonReportWriter;
import com.zifang.z.security.compliance.core.report.MarkdownReportWriter;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 自动装配验收（ApplicationContextRunner）：引擎 / 三报告器 bean 齐备，且宿主可覆盖。
 */
class ComplianceAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ComplianceAutoConfiguration.class));

    @Test
    void beansAreAssembled() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(ComplianceAutoConfiguration.class);
            assertThat(context).hasSingleBean(ComplianceEngine.class);
            assertThat(context).hasSingleBean(MarkdownReportWriter.class);
            assertThat(context).hasSingleBean(JsonReportWriter.class);
            assertThat(context).hasSingleBean(GapCsvWriter.class);
        });
    }

    @Test
    void hostCanOverrideEngine() {
        ComplianceEngine custom = new ComplianceEngine();
        runner.withBean("complianceEngine", ComplianceEngine.class, () -> custom).run(context ->
                assertThat(context.getBean(ComplianceEngine.class)).isSameAs(custom));
    }

    @Test
    void hostCanOverrideReportWriters() {
        MarkdownReportWriter custom = new MarkdownReportWriter();
        runner.withBean("markdownReportWriter", MarkdownReportWriter.class, () -> custom).run(context ->
                assertThat(context.getBean(MarkdownReportWriter.class)).isSameAs(custom));
    }

    @Test
    void engineBeanCanAssessBuiltinSample() {
        runner.run(context -> {
            ComplianceEngine engine = context.getBean(ComplianceEngine.class);
            var sample = com.zifang.z.security.compliance.core.engine.ComplianceSampleLoader.builtinSample();
            var report = engine.assess(sample.controls(), sample.findings(),
                    com.zifang.z.security.compliance.core.domain.ComplianceFramework.DJCP_2_0);
            assertThat(report.applicableControls()).isEqualTo(15);
            assertThat(report.notAssessed()).isEqualTo(2);
        });
    }
}
