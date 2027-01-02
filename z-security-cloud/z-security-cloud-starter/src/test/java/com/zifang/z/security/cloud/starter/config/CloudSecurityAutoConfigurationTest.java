package com.zifang.z.security.cloud.starter.config;

import com.zifang.z.security.cloud.core.engine.CiemAnalyzer;
import com.zifang.z.security.cloud.core.engine.CloudAuditor;
import com.zifang.z.security.cloud.core.engine.CloudSampleLoader;
import com.zifang.z.security.cloud.core.engine.CspmChecker;
import com.zifang.z.security.cloud.core.engine.ExposureAnalyzer;
import com.zifang.z.security.cloud.core.report.FindingsCsvWriter;
import com.zifang.z.security.cloud.core.report.JsonReportWriter;
import com.zifang.z.security.cloud.core.report.MarkdownReportWriter;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 自动装配验收（ApplicationContextRunner）：引擎 / 样例 / 三报告器 bean 齐备，且宿主可覆盖。
 */
class CloudSecurityAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(CloudSecurityAutoConfiguration.class));

    @Test
    void beansAreAssembled() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(CloudSecurityAutoConfiguration.class);
            assertThat(context).hasSingleBean(CspmChecker.class);
            assertThat(context).hasSingleBean(CiemAnalyzer.class);
            assertThat(context).hasSingleBean(ExposureAnalyzer.class);
            assertThat(context).hasSingleBean(CloudAuditor.class);
            assertThat(context).hasSingleBean(CloudSampleLoader.class);
            assertThat(context).hasSingleBean(MarkdownReportWriter.class);
            assertThat(context).hasSingleBean(JsonReportWriter.class);
            assertThat(context).hasSingleBean(FindingsCsvWriter.class);
        });
    }

    @Test
    void builtinSampleLoadsWithFixedShape() {
        runner.run(context -> {
            CloudSampleLoader loader = context.getBean(CloudSampleLoader.class);
            var sample = loader.load();
            assertThat(sample.resources()).hasSize(16);
            assertThat(sample.usagePrincipals()).isEqualTo(4);
            assertThat(sample.snapshot().usagePresent()).isTrue();
            assertThat(sample.rawSnapshotMap().get("provider")).isEqualTo("AWS");
        });
    }

    @Test
    void builtinAuditRunsEndToEnd() {
        runner.run(context -> {
            CloudAuditor auditor = context.getBean(CloudAuditor.class);
            CloudSampleLoader loader = context.getBean(CloudSampleLoader.class);
            var report = auditor.audit(loader.load().snapshot());
            assertThat(report.findings()).hasSize(21);
            assertThat(report.passed()).hasSize(45);
            assertThat(report.unknownItems()).hasSize(9);
            assertThat(report.exposurePaths()).hasSize(3);
            assertThat(report.passRate()).isCloseTo(45.0 / 66.0, org.assertj.core.data.Offset.offset(1e-9));
        });
    }

    @Test
    void hostCanOverrideCiemAnalyzer() {
        CiemAnalyzer custom = new CiemAnalyzer();
        runner.withBean("ciemAnalyzer", CiemAnalyzer.class, () -> custom).run(context ->
                assertThat(context.getBean(CiemAnalyzer.class)).isSameAs(custom));
    }

    @Test
    void hostCanOverrideAuditor() {
        CloudAuditor custom = new CloudAuditor();
        runner.withBean("cloudAuditor", CloudAuditor.class, () -> custom).run(context ->
                assertThat(context.getBean(CloudAuditor.class)).isSameAs(custom));
    }
}
