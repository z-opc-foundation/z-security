package com.zifang.z.security.baseline.starter.config;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class BaselineAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(BaselineAutoConfiguration.class));

    @Test
    void engineIsAssembledWithBuiltinRules() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(BaselineAutoConfiguration.class);
            assertThat(context).hasSingleBean(com.zifang.z.security.baseline.core.engine.BaselineEngine.class);
            assertThat(context).hasSingleBean(com.zifang.z.security.baseline.core.probe.SystemProbe.class);
            assertThat(context.getBean(com.zifang.z.security.baseline.core.engine.BaselineEngine.class).rules())
                    .isNotEmpty();
        });
    }

    @Test
    void hostCanOverrideProbeWithItsOwnBean() {
        runner.withBean(com.zifang.z.security.baseline.core.probe.SystemProbe.class,
                        () -> new com.zifang.z.security.baseline.core.probe.LocalSystemProbe())
                .run(context -> assertThat(context).hasSingleBean(com.zifang.z.security.baseline.core.probe.SystemProbe.class));
    }
}
