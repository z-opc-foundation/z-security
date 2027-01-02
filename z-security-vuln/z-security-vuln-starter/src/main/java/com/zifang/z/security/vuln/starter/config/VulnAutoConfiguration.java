package com.zifang.z.security.vuln.starter.config;

import com.zifang.z.security.vuln.core.domain.SlaPolicy;
import com.zifang.z.security.vuln.core.domain.VulnCatalog;
import com.zifang.z.security.vuln.core.engine.VulnerabilityEngine;
import com.zifang.z.security.vuln.core.engine.VulnYamlLoader;
import com.zifang.z.security.vuln.core.report.JsonReportWriter;
import com.zifang.z.security.vuln.core.report.MarkdownReportWriter;
import com.zifang.z.security.vuln.core.report.RemediationCsvWriter;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * 自动装配 —— 宿主放 starter jar 就能做脆弱性处置闭环（引擎 + 内置 SLA/目录 + 三个报告器）。
 *
 * <p>所有 bean 都是 {@code @ConditionalOnMissingBean}：宿主可覆盖 SLA 策略 / 资产×漏洞目录。
 */
@AutoConfiguration
public class VulnAutoConfiguration {

    /** SLA 策略（内置表：Severity × AssetCriticality → 自然日；KEV/exploit 减半向上取整；UNKNOWN 不给 SLA）。 */
    @Bean
    @ConditionalOnMissingBean
    public SlaPolicy slaPolicy() {
        return SlaPolicy.builtin();
    }

    /** 漏洞目录 + 资产目录（内置样例）。 */
    @Bean
    @ConditionalOnMissingBean
    public VulnCatalog vulnCatalog() {
        return VulnYamlLoader.builtinCatalog();
    }

    /** 脆弱性处置引擎（状态机 + SLA + 报告评估）。 */
    @Bean
    @ConditionalOnMissingBean
    public VulnerabilityEngine vulnerabilityEngine(SlaPolicy slaPolicy, VulnCatalog vulnCatalog) {
        return new VulnerabilityEngine(slaPolicy, vulnCatalog);
    }

    /** Markdown 报告器（逾期最优先）。 */
    @Bean
    @ConditionalOnMissingBean
    public MarkdownReportWriter vulnMarkdownReportWriter() {
        return new MarkdownReportWriter();
    }

    /** JSON 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public JsonReportWriter vulnJsonReportWriter() {
        return new JsonReportWriter();
    }

    /** 处置清单 CSV 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public RemediationCsvWriter remediationCsvWriter() {
        return new RemediationCsvWriter();
    }
}
