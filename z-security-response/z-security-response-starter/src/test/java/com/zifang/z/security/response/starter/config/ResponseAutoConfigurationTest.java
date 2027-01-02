package com.zifang.z.security.response.starter.config;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class ResponseAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ResponseAutoConfiguration.class));

    @Test
    void engineAndGateAreAssembled() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(ResponseAutoConfiguration.class);
            assertThat(context).hasSingleBean(com.zifang.z.security.response.core.engine.ResponseEngine.class);
            assertThat(context).hasSingleBean(com.zifang.z.security.response.core.spi.ApprovalGate.class);
        });
    }
}
