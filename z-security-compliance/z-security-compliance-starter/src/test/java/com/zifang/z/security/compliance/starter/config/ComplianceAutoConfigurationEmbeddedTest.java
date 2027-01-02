package com.zifang.z.security.compliance.starter.config;

import com.zifang.z.security.compliance.core.domain.ComplianceFramework;
import com.zifang.z.security.compliance.core.domain.ComplianceReport;
import com.zifang.z.security.compliance.core.engine.ComplianceEngine;
import com.zifang.z.security.compliance.core.engine.ComplianceSampleLoader;
import com.zifang.z.security.compliance.core.report.GapCsvWriter;
import com.zifang.z.security.compliance.core.report.JsonReportWriter;
import com.zifang.z.security.compliance.core.report.MarkdownReportWriter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.test.context.SpringBootTest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 嵌入式 @SpringBootTest（测试宿主 @SpringBootApplication，不需要 H2）：
 * 宿主只放 starter jar（自动装配走 META-INF/spring/...AutoConfiguration.imports）⇒ 引擎与报告器 bean 齐备。
 */
@SpringBootTest(classes = ComplianceAutoConfigurationEmbeddedTest.TestHost.class)
class ComplianceAutoConfigurationEmbeddedTest {

    /** 测试宿主：只负责提供一个最小 Spring Boot 应用上下文。 */
    @SpringBootApplication
    static class TestHost {
    }

    @Autowired
    private ComplianceEngine engine;
    @Autowired
    private MarkdownReportWriter markdownReportWriter;
    @Autowired
    private JsonReportWriter jsonReportWriter;
    @Autowired
    private GapCsvWriter gapCsvWriter;

    @Test
    void embeddedHostAssemblesAllBeansAndRunsAssessment() {
        assertNotNull(engine);
        assertNotNull(markdownReportWriter);
        assertNotNull(jsonReportWriter);
        assertNotNull(gapCsvWriter);

        var sample = ComplianceSampleLoader.builtinSample();
        ComplianceReport report = engine.assess(sample.controls(), sample.findings(), ComplianceFramework.DJCP_2_0);
        assertEquals(15, report.applicableControls());
        assertEquals(6, report.compliant());
        assertEquals(4, report.partial());
        assertEquals(3, report.nonCompliant());
        assertEquals(2, report.notAssessed());
        assertTrue(markdownReportWriter.write(report).contains("未评估"));
        assertTrue(jsonReportWriter.write(report).contains("\"passRate\""));
        assertTrue(gapCsvWriter.write(report).startsWith(GapCsvWriter.HEADER));
    }
}
