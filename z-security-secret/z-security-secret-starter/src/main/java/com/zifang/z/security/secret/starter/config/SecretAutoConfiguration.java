package com.zifang.z.security.secret.starter.config;

import com.zifang.z.security.secret.core.domain.AllowlistPolicy;
import com.zifang.z.security.secret.core.engine.AllowlistPolicyLoader;
import com.zifang.z.security.secret.core.engine.RuleCatalog;
import com.zifang.z.security.secret.core.engine.SecretScanEngine;
import com.zifang.z.security.secret.core.report.FindingsCsvWriter;
import com.zifang.z.security.secret.core.report.JsonReportWriter;
import com.zifang.z.security.secret.core.report.MarkdownReportWriter;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * 自动装配 —— 宿主放 starter jar 就能做凭据泄露扫描。
 *
 * <p>装配清单：{@link SecretScanEngine}、内置 {@link RuleCatalog}、{@link AllowlistPolicy}、
 * 三个报告器（Markdown / JSON / CSV）；全部 {@code @ConditionalOnMissingBean}，宿主可覆盖。
 */
@AutoConfiguration
public class SecretAutoConfiguration {

    /** 内置规则目录（secret/rules/secret-rules.yaml）。 */
    @Bean
    @ConditionalOnMissingBean
    public RuleCatalog ruleCatalog() {
        return RuleCatalog.builtin();
    }

    /** 内置白名单策略（secret/allowlist/allowlist.yaml）。 */
    @Bean
    @ConditionalOnMissingBean
    public AllowlistPolicy allowlistPolicy() {
        return AllowlistPolicyLoader.builtin();
    }

    /** 凭据扫描引擎（纯内存，不写盘、不联网）。 */
    @Bean
    @ConditionalOnMissingBean
    public SecretScanEngine secretScanEngine() {
        return new SecretScanEngine();
    }

    /** Markdown 报告器（阻断项优先，只含掩码与指纹）。 */
    @Bean
    @ConditionalOnMissingBean
    public MarkdownReportWriter secretMarkdownReportWriter() {
        return new MarkdownReportWriter();
    }

    /** JSON 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public JsonReportWriter secretJsonReportWriter() {
        return new JsonReportWriter();
    }

    /** 命中清单 CSV 报告器。 */
    @Bean
    @ConditionalOnMissingBean
    public FindingsCsvWriter findingsCsvWriter() {
        return new FindingsCsvWriter();
    }
}
