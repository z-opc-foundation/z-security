package com.zifang.z.security.telemetry.starter.config;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class TelemetryAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(TelemetryAutoConfiguration.class));

    @Test
    void collectorAndSourcesAreAssembled() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(TelemetryAutoConfiguration.class);
            assertThat(context).hasSingleBean(com.zifang.z.security.telemetry.core.engine.TelemetryCollector.class);
            assertThat(context).hasSingleBean(com.zifang.z.security.telemetry.core.spi.CommandRunner.class);
            assertThat(context.getBeansOfType(com.zifang.z.security.telemetry.core.spi.TelemetrySource.class)).hasSize(5);
        });
    }
}
