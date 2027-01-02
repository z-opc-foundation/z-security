package com.zifang.z.security.detect.starter.config;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class DetectAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(DetectAutoConfiguration.class));

    @Test
    void engineAndSuppressorAreAssembled() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(DetectAutoConfiguration.class);
            assertThat(context).hasSingleBean(com.zifang.z.security.detect.core.engine.DetectionEngine.class);
            assertThat(context).hasSingleBean(com.zifang.z.security.detect.core.engine.AlertSuppressor.class);
            assertThat(context.getBean(com.zifang.z.security.detect.core.engine.DetectionEngine.class).rules())
                    .isNotEmpty();
        });
    }
}
