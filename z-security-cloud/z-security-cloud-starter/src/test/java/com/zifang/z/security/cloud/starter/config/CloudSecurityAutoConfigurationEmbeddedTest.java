package com.zifang.z.security.cloud.starter.config;

import com.zifang.z.security.cloud.core.engine.CiemAnalyzer;
import com.zifang.z.security.cloud.core.engine.CloudAuditor;
import com.zifang.z.security.cloud.core.engine.CloudSampleLoader;
import com.zifang.z.security.cloud.core.engine.CspmChecker;
import com.zifang.z.security.cloud.core.engine.ExposureAnalyzer;
import com.zifang.z.security.cloud.core.report.FindingsCsvWriter;
import com.zifang.z.security.cloud.core.report.JsonReportWriter;
import com.zifang.z.security.cloud.core.report.MarkdownReportWriter;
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
@SpringBootTest(classes = CloudSecurityAutoConfigurationEmbeddedTest.TestHost.class)
class CloudSecurityAutoConfigurationEmbeddedTest {

    /** 测试宿主：只负责提供一个最小 Spring Boot 应用上下文。 */
    @SpringBootApplication
    static class TestHost {
    }

    @Autowired
    private CspmChecker cspmChecker;
    @Autowired
    private CiemAnalyzer ciemAnalyzer;
    @Autowired
    private ExposureAnalyzer exposureAnalyzer;
    @Autowired
    private CloudAuditor cloudAuditor;
    @Autowired
    private CloudSampleLoader cloudSampleLoader;
    @Autowired
    private MarkdownReportWriter markdownReportWriter;
    @Autowired
    private JsonReportWriter jsonReportWriter;
    @Autowired
    private FindingsCsvWriter findingsCsvWriter;

    @Test
    void embeddedHostAssemblesAllBeans() {
        assertNotNull(cspmChecker);
        assertNotNull(ciemAnalyzer);
        assertNotNull(exposureAnalyzer);
        assertNotNull(cloudAuditor);
        assertNotNull(cloudSampleLoader);
        assertNotNull(markdownReportWriter);
        assertNotNull(jsonReportWriter);
        assertNotNull(findingsCsvWriter);
    }

    @Test
    void embeddedHostCanAuditBuiltinSample() {
        var sample = cloudSampleLoader.load();
        var report = cloudAuditor.audit(sample.snapshot());
        assertEquals(16, sample.resources().size());
        assertEquals(21, report.findings().size());
        assertEquals(45, report.passed().size());
        assertEquals(9, report.unknownItems().size());
        assertEquals(3, report.exposurePaths().size());
        assertNotNull(jsonReportWriter.write(report));
        assertNotNull(markdownReportWriter.write(report));
        assertEquals(22, findingsCsvWriter.write(report).split("\n").length);
    }
}
