package com.zifang.z.security.supplychain.starter.config;

import com.zifang.z.security.supplychain.core.domain.AdmissionPolicy;
import com.zifang.z.security.supplychain.core.domain.LicensePolicy;
import com.zifang.z.security.supplychain.core.engine.ArtifactVerifier;
import com.zifang.z.security.supplychain.core.engine.DependencyAnalyzer;
import com.zifang.z.security.supplychain.core.engine.LicenseClassifier;
import com.zifang.z.security.supplychain.core.engine.LicensePolicyLoader;
import com.zifang.z.security.supplychain.core.engine.SupplyChainEngine;
import com.zifang.z.security.supplychain.core.engine.VulnerabilityDb;
import com.zifang.z.security.supplychain.core.engine.VulnerabilityMatcher;
import com.zifang.z.security.supplychain.core.report.JsonReportWriter;
import com.zifang.z.security.supplychain.core.report.MarkdownReportWriter;
import com.zifang.z.security.supplychain.core.report.VulnerabilityCsvWriter;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/** 自动装配 —— 宿主放 starter jar 就能做供应链准入。 */
@AutoConfiguration
public class SupplyChainAutoConfiguration {

    /** 漏洞库（内置样例）。 */
    @Bean
    @ConditionalOnMissingBean
    public VulnerabilityDb vulnerabilityDb() {
        return VulnerabilityDb.builtin();
    }

    /** 许可证策略（内置）。 */
    @Bean
    @ConditionalOnMissingBean
    public LicensePolicy licensePolicy() {
        return LicensePolicyLoader.builtin();
    }

    /** 准入策略（默认严格）。 */
    @Bean
    @ConditionalOnMissingBean
    public AdmissionPolicy admissionPolicy() {
        return AdmissionPolicy.strict();
    }

    /** 漏洞匹配器。 */
    @Bean
    @ConditionalOnMissingBean
    public VulnerabilityMatcher vulnerabilityMatcher() {
        return new VulnerabilityMatcher();
    }

    /** 许可证判定器。 */
    @Bean
    @ConditionalOnMissingBean
    public LicenseClassifier licenseClassifier() {
        return new LicenseClassifier();
    }

    /** 制品核验器。 */
    @Bean
    @ConditionalOnMissingBean
    public ArtifactVerifier artifactVerifier() {
        return new ArtifactVerifier();
    }

    /** 依赖影响面分析器。 */
    @Bean
    @ConditionalOnMissingBean
    public DependencyAnalyzer dependencyAnalyzer() {
        return new DependencyAnalyzer();
    }

    /** 供应链编排器。 */
    @Bean
    @ConditionalOnMissingBean
    public SupplyChainEngine supplyChainEngine(VulnerabilityDb db, LicensePolicy licensePolicy,
                                               AdmissionPolicy admissionPolicy) {
        return new SupplyChainEngine(db, licensePolicy, admissionPolicy);
    }

    /** Markdown 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public MarkdownReportWriter supplychainMarkdownReportWriter() {
        return new MarkdownReportWriter();
    }

    /** JSON 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public JsonReportWriter supplychainJsonReportWriter() {
        return new JsonReportWriter();
    }

    /** 漏洞清单 CSV 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public VulnerabilityCsvWriter vulnerabilityCsvWriter() {
        return new VulnerabilityCsvWriter();
    }
}
