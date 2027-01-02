package com.zifang.z.security.cloud.starter.config;

import com.zifang.z.security.cloud.core.engine.CiemAnalyzer;
import com.zifang.z.security.cloud.core.engine.CloudAuditor;
import com.zifang.z.security.cloud.core.engine.CloudSampleLoader;
import com.zifang.z.security.cloud.core.engine.CspmChecker;
import com.zifang.z.security.cloud.core.engine.ExposureAnalyzer;
import com.zifang.z.security.cloud.core.report.FindingsCsvWriter;
import com.zifang.z.security.cloud.core.report.JsonReportWriter;
import com.zifang.z.security.cloud.core.report.MarkdownReportWriter;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * 自动装配 —— 宿主放 starter jar 就能做云安全态势审计（CSPM + CIEM + 暴露路径 + 三个报告器）。
 *
 * <p>所有 bean 都是 {@code @ConditionalOnMissingBean}：宿主可覆盖任意引擎组件。
 */
@AutoConfiguration
public class CloudSecurityAutoConfiguration {

    /** CSPM 配置检查器。 */
    @Bean
    @ConditionalOnMissingBean
    public CspmChecker cspmChecker() {
        return new CspmChecker();
    }

    /** CIEM 权限治理分析器。 */
    @Bean
    @ConditionalOnMissingBean
    public CiemAnalyzer ciemAnalyzer() {
        return new CiemAnalyzer();
    }

    /** 公网暴露 / 攻击路径推演器。 */
    @Bean
    @ConditionalOnMissingBean
    public ExposureAnalyzer exposureAnalyzer() {
        return new ExposureAnalyzer();
    }

    /** 云安全审计编排器。 */
    @Bean
    @ConditionalOnMissingBean
    public CloudAuditor cloudAuditor(CspmChecker cspmChecker, CiemAnalyzer ciemAnalyzer,
                                     ExposureAnalyzer exposureAnalyzer) {
        return new CloudAuditor(cspmChecker, ciemAnalyzer, exposureAnalyzer);
    }

    /** 内置样例装载器（cloud/samples/snapshot.yaml + usage.yaml）。 */
    @Bean
    @ConditionalOnMissingBean
    public CloudSampleLoader cloudSampleLoader() {
        return new CloudSampleLoader();
    }

    /** Markdown 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public MarkdownReportWriter cloudMarkdownReportWriter() {
        return new MarkdownReportWriter();
    }

    /** JSON 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public JsonReportWriter cloudJsonReportWriter() {
        return new JsonReportWriter();
    }

    /** 审计发现 CSV 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public FindingsCsvWriter cloudFindingsCsvWriter() {
        return new FindingsCsvWriter();
    }
}
