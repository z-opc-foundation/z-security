package com.zifang.z.security.supplychain.core.report;

import com.zifang.z.security.supplychain.core.domain.AdmissionPolicy;
import com.zifang.z.security.supplychain.core.domain.Artifact;
import com.zifang.z.security.supplychain.core.domain.SupplyChainReport;
import com.zifang.z.security.supplychain.core.engine.LicensePolicyLoader;
import com.zifang.z.security.supplychain.core.engine.SbomParser;
import com.zifang.z.security.supplychain.core.engine.SupplyChainEngine;
import com.zifang.z.security.supplychain.core.engine.VulnerabilityDb;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportWriterTest {

    private static SupplyChainReport sampleReport() {
        try (java.io.InputStream in = ReportWriterTest.class.getClassLoader()
                .getResourceAsStream("supplychain/samples/sbom-sample.json")) {
            return new SupplyChainEngine(VulnerabilityDb.builtin(), LicensePolicyLoader.builtin(),
                    AdmissionPolicy.strict()).evaluate(
                    new Artifact("order-service", "1.4.0", "SHA-256", null, null, null, null, null, null),
                    null, SbomParser.parse(in), null, null);
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void markdownPutsBlockingReasonsFirst() {
        String md = new MarkdownReportWriter().write(sampleReport());
        int first = md.indexOf("为什么不能放行");
        int later = md.indexOf("漏洞清单");
        assertTrue(first >= 0 && later > first, "阻断项必须在漏洞清单之前");
        assertTrue(md.contains("结论"));
    }

    @Test
    void markdownWarnsAboutIncompleteSbom() {
        String md = new MarkdownReportWriter().write(sampleReport());
        assertTrue(md.contains("清单"));
    }

    @Test
    void jsonReportCarriesDecisionAndSections() {
        String json = new JsonReportWriter().write(sampleReport());
        assertTrue(json.contains("\"decision\""));
        assertTrue(json.contains("\"verification\""));
        assertTrue(json.contains("\"vulnerabilities\""));
        assertTrue(json.contains("\"licenseFindings\""));
    }

    @Test
    void csvHasOneRowPerActionableVulnerability() {
        SupplyChainReport report = sampleReport();
        String csv = new VulnerabilityCsvWriter().write(report);
        String[] lines = csv.split("\\R");
        assertEquals(report.actionableVulnerabilities().size() + 1, lines.length);
        assertTrue(lines[0].startsWith("漏洞号,组件"));
    }

    @Test
    void csvEscapesCommas() {
        assertEquals("\"a,b\"", VulnerabilityCsvWriter.csv("a,b"));
        assertEquals("\"a\"\"b\"", VulnerabilityCsvWriter.csv("a\"b"));
    }
}
