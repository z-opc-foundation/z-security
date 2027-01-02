package com.zifang.z.security.threatmodel.starter.config;

import com.zifang.z.security.threatmodel.core.engine.AttackTreeEvaluator;
import com.zifang.z.security.threatmodel.core.engine.CoverageAnalyzer;
import com.zifang.z.security.threatmodel.core.engine.StrideAnalyzer;
import com.zifang.z.security.threatmodel.core.engine.ThreatModelEngine;
import com.zifang.z.security.threatmodel.core.engine.ThreatTemplateCatalog;
import com.zifang.z.security.threatmodel.core.report.ControlMatrixCsvWriter;
import com.zifang.z.security.threatmodel.core.report.JsonReportWriter;
import com.zifang.z.security.threatmodel.core.report.MarkdownReportWriter;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class ThreatModelAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ThreatModelAutoConfiguration.class));

    @Test
    void enginesAreAssembled() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(ThreatModelAutoConfiguration.class);
            assertThat(context).hasSingleBean(ThreatTemplateCatalog.class);
            assertThat(context).hasSingleBean(StrideAnalyzer.class);
            assertThat(context).hasSingleBean(AttackTreeEvaluator.class);
            assertThat(context).hasSingleBean(CoverageAnalyzer.class);
            assertThat(context).hasSingleBean(ThreatModelEngine.class);
            assertThat(context).hasSingleBean(MarkdownReportWriter.class);
            assertThat(context).hasSingleBean(JsonReportWriter.class);
            assertThat(context).hasSingleBean(ControlMatrixCsvWriter.class);
        });
    }

    @Test
    void builtinTemplateCatalogIsLoaded() {
        runner.run(context -> {
            ThreatTemplateCatalog catalog = context.getBean(ThreatTemplateCatalog.class);
            assertThat(catalog.size()).isGreaterThanOrEqualTo(8);
        });
    }

    @Test
    void hostCanOverrideTemplateCatalog() {
        ThreatTemplateCatalog custom = ThreatTemplateCatalog.builtin();
        runner.withBean("threatTemplateCatalog", ThreatTemplateCatalog.class, () -> custom).run(context -> {
            assertThat(context.getBean(ThreatTemplateCatalog.class)).isSameAs(custom);
        });
    }
}
