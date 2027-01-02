package com.zifang.z.security.threatintel.starter.config;

import com.zifang.z.security.threatintel.core.engine.AttackCatalog;
import com.zifang.z.security.threatintel.core.engine.HuntEngine;
import com.zifang.z.security.threatintel.core.engine.IocImporter;
import com.zifang.z.security.threatintel.core.engine.IocLibrary;
import com.zifang.z.security.threatintel.core.engine.InMemoryIocLibrary;
import com.zifang.z.security.threatintel.core.engine.MatchEngine;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/** 自动装配 —— 宿主放 starter jar 就能做指标匹配与狩猎。 */
@AutoConfiguration
public class ThreatIntelAutoConfiguration {

    /** 指标库（内存实现，可被宿主替换成数据库 / MISP 同步）。 */
    @Bean
    @ConditionalOnMissingBean
    public IocLibrary iocLibrary() {
        return new InMemoryIocLibrary();
    }

    /** 指标导入器。 */
    @Bean
    @ConditionalOnMissingBean
    public IocImporter iocImporter() {
        return new IocImporter();
    }

    /** 指标匹配引擎。 */
    @Bean
    @ConditionalOnMissingBean
    public MatchEngine matchEngine(IocLibrary library) {
        return new MatchEngine(library);
    }

    /** 狩猎引擎。 */
    @Bean
    @ConditionalOnMissingBean
    public HuntEngine huntEngine() {
        return new HuntEngine();
    }

    /** ATT&CK 技术目录（内置）。 */
    @Bean
    @ConditionalOnMissingBean
    public AttackCatalog attackCatalog() {
        return AttackCatalog.builtin();
    }
}
