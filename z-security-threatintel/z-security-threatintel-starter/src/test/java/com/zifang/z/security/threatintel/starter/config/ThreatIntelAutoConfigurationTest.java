package com.zifang.z.security.threatintel.starter.config;

import com.zifang.z.security.threatintel.core.engine.AttackCatalog;
import com.zifang.z.security.threatintel.core.engine.HuntEngine;
import com.zifang.z.security.threatintel.core.engine.IocImporter;
import com.zifang.z.security.threatintel.core.engine.IocLibrary;
import com.zifang.z.security.threatintel.core.engine.MatchEngine;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class ThreatIntelAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ThreatIntelAutoConfiguration.class));

    @Test
    void enginesAreAssembled() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(ThreatIntelAutoConfiguration.class);
            assertThat(context).hasSingleBean(IocLibrary.class);
            assertThat(context).hasSingleBean(IocImporter.class);
            assertThat(context).hasSingleBean(MatchEngine.class);
            assertThat(context).hasSingleBean(HuntEngine.class);
            assertThat(context).hasSingleBean(AttackCatalog.class);
        });
    }

    @Test
    void hostCanOverrideLibrary() {
        IocLibrary custom = new com.zifang.z.security.threatintel.core.engine.InMemoryIocLibrary();
        runner.withBean("iocLibrary", IocLibrary.class, () -> custom).run(context -> {
            assertThat(context).hasSingleBean(IocLibrary.class);
            assertThat(context.getBean(IocLibrary.class)).isSameAs(custom);
        });
    }
}
