package com.zifang.z.security.redteam.starter.config;

import com.zifang.z.security.redteam.core.engine.AttackPathPlanner;
import com.zifang.z.security.redteam.core.engine.BacklogBuilder;
import com.zifang.z.security.redteam.core.engine.CapabilityCatalog;
import com.zifang.z.security.redteam.core.engine.CoverageAnalyzer;
import com.zifang.z.security.redteam.core.engine.PurpleTeamEngine;
import com.zifang.z.security.redteam.core.engine.ThreatProfileCatalog;
import com.zifang.z.security.redteam.core.report.BacklogCsvWriter;
import com.zifang.z.security.redteam.core.report.JsonReportWriter;
import com.zifang.z.security.redteam.core.report.MarkdownReportWriter;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/** 自动装配 —— 宿主放 starter jar 就能跑紫队评估。 */
@AutoConfiguration
public class RedTeamAutoConfiguration {

    /** 威胁画像库（内置）。 */
    @Bean
    @ConditionalOnMissingBean
    public ThreatProfileCatalog threatProfileCatalog() {
        return ThreatProfileCatalog.builtin();
    }

    /** 检测能力目录（内置）。 */
    @Bean
    @ConditionalOnMissingBean
    public CapabilityCatalog capabilityCatalog() {
        return CapabilityCatalog.builtin();
    }

    /** 覆盖度分析器。 */
    @Bean
    @ConditionalOnMissingBean
    public CoverageAnalyzer redteamCoverageAnalyzer(ThreatProfileCatalog catalog) {
        return new CoverageAnalyzer(catalog);
    }

    /** 演练路径编排器。 */
    @Bean
    @ConditionalOnMissingBean
    public AttackPathPlanner attackPathPlanner(ThreatProfileCatalog catalog) {
        return new AttackPathPlanner(catalog);
    }

    /** 检测工程待办构建器。 */
    @Bean
    @ConditionalOnMissingBean
    public BacklogBuilder backlogBuilder(ThreatProfileCatalog catalog) {
        return new BacklogBuilder(catalog);
    }

    /** 紫队编排器。 */
    @Bean
    @ConditionalOnMissingBean
    public PurpleTeamEngine purpleTeamEngine(ThreatProfileCatalog catalog, CapabilityCatalog capabilities) {
        return new PurpleTeamEngine(catalog, capabilities);
    }

    /** Markdown 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public MarkdownReportWriter redteamMarkdownReportWriter() {
        return new MarkdownReportWriter();
    }

    /** JSON 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public JsonReportWriter redteamJsonReportWriter() {
        return new JsonReportWriter();
    }

    /** 检测工程待办 CSV 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public BacklogCsvWriter backlogCsvWriter() {
        return new BacklogCsvWriter();
    }
}
