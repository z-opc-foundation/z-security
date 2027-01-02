package com.zifang.z.security.detect.starter.config;

import com.zifang.z.security.detect.core.engine.AlertSuppressor;
import com.zifang.z.security.detect.core.engine.DetectionEngine;
import com.zifang.z.security.detect.core.rule.RuleLoader;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/** 自动装配 —— 宿主放 starter jar 就能跑检测。 */
@AutoConfiguration
public class DetectAutoConfiguration {

    /** 检测引擎（默认装载内置规则库）。 */
    @Bean
    @ConditionalOnMissingBean
    public DetectionEngine detectionEngine() {
        return new DetectionEngine(RuleLoader.loadBuiltin());
    }

    /** 告警抑制器（默认 15 分钟内同规则同设备只放行一条）。 */
    @Bean
    @ConditionalOnMissingBean
    public AlertSuppressor alertSuppressor() {
        return new AlertSuppressor(900L);
    }
}
