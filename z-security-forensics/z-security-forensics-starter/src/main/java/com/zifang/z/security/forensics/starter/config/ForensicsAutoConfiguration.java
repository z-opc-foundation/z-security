package com.zifang.z.security.forensics.starter.config;

import com.zifang.z.security.forensics.core.engine.EvidenceCollector;
import com.zifang.z.security.forensics.core.engine.ForensicsPackageWriter;
import com.zifang.z.security.forensics.core.spi.CommandRunner;
import com.zifang.z.security.forensics.core.spi.LocalCommandRunner;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/** 自动装配 —— 宿主放 starter jar 就能取证。 */
@AutoConfiguration
public class ForensicsAutoConfiguration {

    /** 命令执行器。 */
    @Bean
    @ConditionalOnMissingBean
    public CommandRunner forensicsCommandRunner() {
        return new LocalCommandRunner();
    }

    /** 证据采集器。 */
    @Bean
    @ConditionalOnMissingBean
    public EvidenceCollector evidenceCollector(CommandRunner runner) {
        return new EvidenceCollector(runner);
    }

    /** 取证包导出与校验器。 */
    @Bean
    @ConditionalOnMissingBean
    public ForensicsPackageWriter forensicsPackageWriter() {
        return new ForensicsPackageWriter();
    }
}
