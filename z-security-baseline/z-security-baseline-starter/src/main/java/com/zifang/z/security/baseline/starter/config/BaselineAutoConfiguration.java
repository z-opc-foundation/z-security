package com.zifang.z.security.baseline.starter.config;

import com.zifang.z.security.baseline.core.engine.BaselineEngine;
import com.zifang.z.security.baseline.core.probe.LocalSystemProbe;
import com.zifang.z.security.baseline.core.probe.SystemProbe;
import com.zifang.z.security.baseline.core.report.JsonReportWriter;
import com.zifang.z.security.baseline.core.report.MarkdownReportWriter;
import com.zifang.z.security.baseline.core.rule.RuleCatalog;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * 自动装配 —— 宿主放一个 starter jar 就能拿到基线引擎。
 *
 * <p>全部 {@code @ConditionalOnMissingBean}：宿主若已有自己的探针（接自己的采集通道）或自己的规则目录，
 * 直接覆盖即可，不与宿主抢。
 */
@AutoConfiguration
public class BaselineAutoConfiguration {

    /** 探针：默认本机只读探针。 */
    @Bean
    @ConditionalOnMissingBean
    public SystemProbe baselineSystemProbe() {
        return new LocalSystemProbe();
    }

    /** 引擎：默认装载内置规则库。 */
    @Bean
    @ConditionalOnMissingBean
    public BaselineEngine baselineEngine(SystemProbe systemProbe) {
        return new BaselineEngine(RuleCatalog.loadBuiltin(), systemProbe);
    }

    /** Markdown 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public MarkdownReportWriter baselineMarkdownReportWriter() {
        return new MarkdownReportWriter();
    }

    /** JSON 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public JsonReportWriter baselineJsonReportWriter() {
        return new JsonReportWriter();
    }
}
