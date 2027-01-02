package com.zifang.z.security.network.starter.config;

import com.zifang.z.security.network.core.engine.FirewallAuditor;
import com.zifang.z.security.network.core.engine.NetworkSampleLoader;
import com.zifang.z.security.network.core.report.FindingsCsvWriter;
import com.zifang.z.security.network.core.report.JsonReportWriter;
import com.zifang.z.security.network.core.report.MarkdownReportWriter;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/** 自动装配 —— 宿主放 starter jar 就能做防火墙策略审计。 */
@AutoConfiguration
public class NetworkAutoConfiguration {

    /** 防火墙策略审计引擎。 */
    @Bean
    @ConditionalOnMissingBean
    public FirewallAuditor firewallAuditor() {
        return new FirewallAuditor();
    }

    /** 内置样例装载器（zones / firewall-rules / segmentation）。 */
    @Bean
    @ConditionalOnMissingBean
    public NetworkSampleLoader networkSampleLoader() {
        return new NetworkSampleLoader();
    }

    /** Markdown 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public MarkdownReportWriter networkMarkdownReportWriter() {
        return new MarkdownReportWriter();
    }

    /** JSON 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public JsonReportWriter networkJsonReportWriter() {
        return new JsonReportWriter();
    }

    /** 审计发现 CSV 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public FindingsCsvWriter networkFindingsCsvWriter() {
        return new FindingsCsvWriter();
    }
}
