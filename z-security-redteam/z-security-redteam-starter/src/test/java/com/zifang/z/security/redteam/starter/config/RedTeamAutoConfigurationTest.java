package com.zifang.z.security.redteam.starter.config;

import com.zifang.z.security.redteam.core.engine.AttackPathPlanner;
import com.zifang.z.security.redteam.core.engine.BacklogBuilder;
import com.zifang.z.security.redteam.core.engine.CapabilityCatalog;
import com.zifang.z.security.redteam.core.engine.CoverageAnalyzer;
import com.zifang.z.security.redteam.core.engine.PurpleTeamEngine;
import com.zifang.z.security.redteam.core.engine.ThreatProfileCatalog;
import com.zifang.z.security.redteam.core.report.BacklogCsvWriter;
import com.zifang.z.security.redteam.core.report.JsonReportWriter;
import com.zifang.z.security.redteam.core.report.MarkdownReportWriter;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class RedTeamAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(RedTeamAutoConfiguration.class));

    @Test
    void enginesAreAssembled() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(RedTeamAutoConfiguration.class);
            assertThat(context).hasSingleBean(ThreatProfileCatalog.class);
            assertThat(context).hasSingleBean(CapabilityCatalog.class);
            assertThat(context).hasSingleBean(CoverageAnalyzer.class);
            assertThat(context).hasSingleBean(AttackPathPlanner.class);
            assertThat(context).hasSingleBean(BacklogBuilder.class);
            assertThat(context).hasSingleBean(PurpleTeamEngine.class);
            assertThat(context).hasSingleBean(MarkdownReportWriter.class);
            assertThat(context).hasSingleBean(JsonReportWriter.class);
            assertThat(context).hasSingleBean(BacklogCsvWriter.class);
        });
    }

    @Test
    void builtinCatalogsAreLoaded() {
        runner.run(context -> {
            assertThat(context.getBean(ThreatProfileCatalog.class).profileCount()).isGreaterThanOrEqualTo(4);
            assertThat(context.getBean(CapabilityCatalog.class).size()).isGreaterThanOrEqualTo(10);
        });
    }

    @Test
    void hostCanOverrideCapabilityCatalog() {
        CapabilityCatalog custom = CapabilityCatalog.builtin();
        runner.withBean("capabilityCatalog", CapabilityCatalog.class, () -> custom).run(context -> {
            assertThat(context.getBean(CapabilityCatalog.class)).isSameAs(custom);
        });
    }

    @Test
    void engineCanEvaluateBuiltinHypothesis() {
        runner.run(context -> {
            PurpleTeamEngine engine = context.getBean(PurpleTeamEngine.class);
            assertThat(engine.evaluate("HYP-RANSOM-001").summary().totalTechniques()).isGreaterThan(0);
        });
    }
}
