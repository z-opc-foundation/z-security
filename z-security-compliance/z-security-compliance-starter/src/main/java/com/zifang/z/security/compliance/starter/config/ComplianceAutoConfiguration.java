package com.zifang.z.security.compliance.starter.config;

import com.zifang.z.security.compliance.core.engine.ComplianceEngine;
import com.zifang.z.security.compliance.core.report.GapCsvWriter;
import com.zifang.z.security.compliance.core.report.JsonReportWriter;
import com.zifang.z.security.compliance.core.report.MarkdownReportWriter;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * 自动装配 —— 宿主放 starter jar 就能做安全合规评估（引擎 + 三套报告器）。
 *
 * <p>所有 bean 都是 {@code @ConditionalOnMissingBean}：宿主可覆盖引擎 / 报告器。
 * 控制项库与 finding 证据由宿主/K8s 注入（内置样例通过 {@code ComplianceSampleLoader} 读取）。
 */
@AutoConfiguration
public class ComplianceAutoConfiguration {

    /** 合规评估引擎（映射 / 汇总 / 缺口推导；不做扫描）。 */
    @Bean
    @ConditionalOnMissingBean
    public ComplianceEngine complianceEngine() {
        return new ComplianceEngine();
    }

    /** Markdown 报告器（缺口分列 + 未评估声明）。 */
    @Bean
    @ConditionalOnMissingBean
    public MarkdownReportWriter complianceMarkdownReportWriter() {
        return new MarkdownReportWriter();
    }

    /** JSON 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public JsonReportWriter complianceJsonReportWriter() {
        return new JsonReportWriter();
    }

    /** 控制项清单 CSV 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public GapCsvWriter gapCsvWriter() {
        return new GapCsvWriter();
    }
}
