package com.zifang.z.security.network.starter.config;

import com.zifang.z.security.network.core.domain.NetworkAuditReport;
import com.zifang.z.security.network.core.domain.NetworkSample;
import com.zifang.z.security.network.core.engine.FirewallAuditor;
import com.zifang.z.security.network.core.engine.NetworkSampleLoader;
import com.zifang.z.security.network.core.report.FindingsCsvWriter;
import com.zifang.z.security.network.core.report.JsonReportWriter;
import com.zifang.z.security.network.core.report.MarkdownReportWriter;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class NetworkAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(NetworkAutoConfiguration.class));

    @Test
    void enginesAreAssembled() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(NetworkAutoConfiguration.class);
            assertThat(context).hasSingleBean(FirewallAuditor.class);
            assertThat(context).hasSingleBean(NetworkSampleLoader.class);
            assertThat(context).hasSingleBean(MarkdownReportWriter.class);
            assertThat(context).hasSingleBean(JsonReportWriter.class);
            assertThat(context).hasSingleBean(FindingsCsvWriter.class);
        });
    }

    @Test
    void embeddedSampleAuditsThroughAssembledBeans() {
        runner.run(context -> {
            NetworkSample sample = context.getBean(NetworkSampleLoader.class).load();
            NetworkAuditReport report = context.getBean(FirewallAuditor.class)
                    .audit(sample.ruleset(), sample.segmentation());
            assertThat(report.ruleCount()).isEqualTo(12);
            assertThat(report.findings()).hasSize(13);
            assertThat(context.getBean(JsonReportWriter.class).write(report)).contains("\"totalFindings\" : 13");
            assertThat(context.getBean(MarkdownReportWriter.class).write(report)).contains("分段违规");
            assertThat(context.getBean(FindingsCsvWriter.class).write(report).split("\n")).hasSize(14);
        });
    }

    @Test
    void hostCanOverrideAuditor() {
        FirewallAuditor custom = new FirewallAuditor();
        runner.withBean("firewallAuditor", FirewallAuditor.class, () -> custom).run(context -> {
            assertThat(context.getBean(FirewallAuditor.class)).isSameAs(custom);
        });
    }
}
