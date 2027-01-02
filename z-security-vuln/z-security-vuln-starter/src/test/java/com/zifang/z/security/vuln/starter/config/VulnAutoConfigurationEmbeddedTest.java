package com.zifang.z.security.vuln.starter.config;

import com.zifang.z.security.vuln.core.domain.SlaPolicy;
import com.zifang.z.security.vuln.core.domain.VulnCatalog;
import com.zifang.z.security.vuln.core.engine.VulnerabilityEngine;
import com.zifang.z.security.vuln.core.report.JsonReportWriter;
import com.zifang.z.security.vuln.core.report.MarkdownReportWriter;
import com.zifang.z.security.vuln.core.report.RemediationCsvWriter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.test.context.SpringBootTest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * 嵌入式 @SpringBootTest（测试宿主 @SpringBootApplication，不需要 H2）：
 * 宿主只放 starter jar（自动装配走 META-INF/spring/...AutoConfiguration.imports）⇒ 引擎与报告器 bean 齐备。
 */
@SpringBootTest(classes = VulnAutoConfigurationEmbeddedTest.TestHost.class)
class VulnAutoConfigurationEmbeddedTest {

    /** 测试宿主：只负责提供一个最小 Spring Boot 应用上下文。 */
    @SpringBootApplication
    static class TestHost {
    }

    @Autowired
    private SlaPolicy slaPolicy;
    @Autowired
    private VulnCatalog vulnCatalog;
    @Autowired
    private VulnerabilityEngine engine;
    @Autowired
    private MarkdownReportWriter markdownReportWriter;
    @Autowired
    private JsonReportWriter jsonReportWriter;
    @Autowired
    private RemediationCsvWriter remediationCsvWriter;

    @Test
    void embeddedHostAssemblesAllBeans() {
        assertNotNull(slaPolicy);
        assertNotNull(vulnCatalog);
        assertNotNull(engine);
        assertNotNull(markdownReportWriter);
        assertNotNull(jsonReportWriter);
        assertNotNull(remediationCsvWriter);
        assertEquals(6, vulnCatalog.vulnerabilityCount());
        assertEquals(5, vulnCatalog.assetCount());
        assertNotNull(engine.slaPolicy());
        assertNotNull(engine.defaultCatalog());
    }
}
