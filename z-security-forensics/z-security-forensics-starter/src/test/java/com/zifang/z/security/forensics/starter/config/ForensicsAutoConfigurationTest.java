package com.zifang.z.security.forensics.starter.config;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class ForensicsAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ForensicsAutoConfiguration.class));

    @Test
    void collectorAndWriterAreAssembled() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(ForensicsAutoConfiguration.class);
            assertThat(context).hasSingleBean(com.zifang.z.security.forensics.core.engine.EvidenceCollector.class);
            assertThat(context).hasSingleBean(com.zifang.z.security.forensics.core.engine.ForensicsPackageWriter.class);
        });
    }
}
