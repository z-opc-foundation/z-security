package com.zifang.z.security.threatmodel.starter.config;

import com.zifang.z.security.threatmodel.core.engine.AttackTreeEvaluator;
import com.zifang.z.security.threatmodel.core.engine.CoverageAnalyzer;
import com.zifang.z.security.threatmodel.core.engine.StrideAnalyzer;
import com.zifang.z.security.threatmodel.core.engine.ThreatModelEngine;
import com.zifang.z.security.threatmodel.core.engine.ThreatTemplateCatalog;
import com.zifang.z.security.threatmodel.core.report.ControlMatrixCsvWriter;
import com.zifang.z.security.threatmodel.core.report.JsonReportWriter;
import com.zifang.z.security.threatmodel.core.report.MarkdownReportWriter;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/** 自动装配 —— 宿主放 starter jar 就能做威胁建模。 */
@AutoConfiguration
public class ThreatModelAutoConfiguration {

    /** 威胁模板库（内置）。 */
    @Bean
    @ConditionalOnMissingBean
    public ThreatTemplateCatalog threatTemplateCatalog() {
        return ThreatTemplateCatalog.builtin();
    }

    /** STRIDE 分析器。 */
    @Bean
    @ConditionalOnMissingBean
    public StrideAnalyzer strideAnalyzer(ThreatTemplateCatalog catalog) {
        return new StrideAnalyzer(catalog);
    }

    /** 攻击树求值器。 */
    @Bean
    @ConditionalOnMissingBean
    public AttackTreeEvaluator attackTreeEvaluator() {
        return new AttackTreeEvaluator();
    }

    /** 覆盖度分析器。 */
    @Bean
    @ConditionalOnMissingBean
    public CoverageAnalyzer threatmodelCoverageAnalyzer() {
        return new CoverageAnalyzer();
    }

    /** 威胁建模编排器。 */
    @Bean
    @ConditionalOnMissingBean
    public ThreatModelEngine threatModelEngine(StrideAnalyzer analyzer, AttackTreeEvaluator treeEvaluator,
                                               CoverageAnalyzer threatmodelCoverageAnalyzer) {
        return new ThreatModelEngine(analyzer, treeEvaluator, threatmodelCoverageAnalyzer);
    }

    /** Markdown 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public MarkdownReportWriter threatmodelMarkdownReportWriter() {
        return new MarkdownReportWriter();
    }

    /** JSON 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public JsonReportWriter threatmodelJsonReportWriter() {
        return new JsonReportWriter();
    }

    /** 控制矩阵 CSV 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public ControlMatrixCsvWriter controlMatrixCsvWriter() {
        return new ControlMatrixCsvWriter();
    }
}
