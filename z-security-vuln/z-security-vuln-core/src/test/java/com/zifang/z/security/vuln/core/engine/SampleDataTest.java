package com.zifang.z.security.vuln.core.engine;

import com.zifang.z.security.vuln.core.domain.Asset;
import com.zifang.z.security.vuln.core.domain.AssetCriticality;
import com.zifang.z.security.vuln.core.domain.Finding;
import com.zifang.z.security.vuln.core.domain.RemediationStatus;
import com.zifang.z.security.vuln.core.domain.Severity;
import com.zifang.z.security.vuln.core.domain.Vulnerability;
import com.zifang.z.security.vuln.core.domain.VulnCatalog;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 内置样例资源验收（漏洞目录 6 条 / 资产目录 5 台 / findings 8 条）与 YAML 装载校验。
 */
class SampleDataTest {

    @Test
    void builtinVulnerabilityCatalogHasSixEntries() {
        List<Vulnerability> vulns = new ArrayList<>(VulnYamlLoader.builtinCatalog().vulnerabilities());
        assertEquals(6, vulns.size());

        Vulnerability log4j = vulns.stream().filter(v -> v.vulnId().equals("CVE-2021-44228")).findFirst().orElseThrow();
        assertEquals(10.0, log4j.cvss(), 1e-9);
        assertEquals(Severity.CRITICAL, log4j.severity());
        assertTrue(log4j.kev());
        assertTrue(log4j.exploitAvailable());
        assertEquals("CWE-502", log4j.cwe());

        Vulnerability spring = vulns.stream().filter(v -> v.vulnId().equals("CVE-2022-22965")).findFirst().orElseThrow();
        assertEquals(9.8, spring.cvss(), 1e-9);
        assertEquals(Severity.CRITICAL, spring.severity());

        Vulnerability jackson = vulns.stream().filter(v -> v.vulnId().equals("CVE-2023-35116")).findFirst().orElseThrow();
        assertEquals(7.5, jackson.cvss(), 1e-9);
        assertEquals(Severity.HIGH, jackson.severity());

        Vulnerability unrated = vulns.stream().filter(v -> v.vulnId().equals("VULN-INT-2024-001")).findFirst().orElseThrow();
        assertNull(unrated.cvss());
        assertEquals(Severity.UNKNOWN, unrated.severity(), "无 CVSS ⇒ UNKNOWN 不猜");

        Vulnerability xss = vulns.stream().filter(v -> "CWE-79".equals(v.cwe())).findFirst().orElseThrow();
        assertEquals(6.1, xss.cvss(), 1e-9);
        assertEquals(Severity.MEDIUM, xss.severity());

        Vulnerability low = vulns.stream().filter(v -> v.cvss() != null && v.cvss() == 2.1).findFirst().orElseThrow();
        assertEquals(Severity.LOW, low.severity());
    }

    @Test
    void builtinAssetCatalogHasFiveAssets() {
        VulnCatalog catalog = VulnYamlLoader.builtinCatalog();
        assertEquals(5, catalog.assetCount());

        Asset paymentDb = catalog.asset("payment-db");
        assertNotNull(paymentDb);
        assertFalse(paymentDb.internetExposed());
        assertEquals(AssetCriticality.HIGH, paymentDb.criticality());

        Asset publicWeb = catalog.asset("public-web");
        assertNotNull(publicWeb);
        assertTrue(publicWeb.internetExposed());
        assertEquals(AssetCriticality.HIGH, publicWeb.criticality());

        assertEquals(AssetCriticality.MEDIUM, catalog.asset("ci-runner").criticality());
        assertEquals(AssetCriticality.HIGH, catalog.asset("bastion").criticality());
        assertEquals(AssetCriticality.LOW, catalog.asset("dev-box").criticality());
    }

    @Test
    void builtinFindingsCoverAllEightScenarios() {
        List<Finding> findings = VulnYamlLoader.builtinFindings();
        assertEquals(8, findings.size());

        // F-001 逾期 OPEN
        assertScenario(findings, "F-001", RemediationStatus.OPEN, "CVE-2021-44228", "public-web");
        // F-002 FIXED 待复测
        assertScenario(findings, "F-002", RemediationStatus.FIXED, "CVE-2022-22965", "payment-db");
        // F-003 ACCEPTED_RISK 未到期
        Finding f003 = assertScenario(findings, "F-003", RemediationStatus.ACCEPTED_RISK, "CVE-2023-35116", "bastion");
        assertNotNull(f003.acceptedUntil());
        assertTrue(f003.acceptedUntil().isAfter(Instant.parse("2026-12-16T00:00:00Z")));
        // F-004 ACCEPTED_RISK 已到期
        Finding f004 = assertScenario(findings, "F-004", RemediationStatus.ACCEPTED_RISK, "CVE-2020-11022", "public-web");
        assertNotNull(f004.acceptedUntil());
        assertTrue(f004.acceptedUntil().isBefore(Instant.parse("2026-12-16T00:00:00Z")));
        // F-005 VERIFIED 按期
        Finding f005 = assertScenario(findings, "F-005", RemediationStatus.VERIFIED, "CVE-2020-15250", "dev-box");
        assertNotNull(f005.verifiedAt());
        assertFalse(f005.verifiedAt().isAfter(f005.dueAt()), "F-005 应按期（verifiedAt ≤ dueAt）");
        // F-006 VERIFIED 逾期
        Finding f006 = assertScenario(findings, "F-006", RemediationStatus.VERIFIED, "CVE-2022-22965", "ci-runner");
        assertNotNull(f006.verifiedAt());
        assertTrue(f006.verifiedAt().isAfter(f006.dueAt()), "F-006 应超出 SLA（verifiedAt > dueAt）");
        // F-007 FALSE_POSITIVE（带原因）
        Finding f007 = assertScenario(findings, "F-007", RemediationStatus.FALSE_POSITIVE, "CVE-2023-35116", "dev-box");
        assertNotNull(f007.falsePositiveReason());
        assertFalse(f007.falsePositiveReason().isBlank());
        // F-008 UNKNOWN 未定级（dueAt 为空）
        Finding f008 = assertScenario(findings, "F-008", RemediationStatus.TRIAGED, "VULN-INT-2024-001", "payment-db");
        assertNull(f008.dueAt());
    }

    @Test
    void snapshotEpochIsBeforeSampleExceptionExpiry() {
        // F-004 的例外（2026-11-20 到期）在快照时刻（2026-11-01）尚未到期 ⇒ 样例登记校验可通过
        assertEquals(Instant.parse("2026-11-01T00:00:00Z"), VulnYamlLoader.BUILTIN_SNAPSHOT_AT);
    }

    @Test
    void loaderRejectsIllegalStatusAndMissingDetectedAt() {
        String badStatus = "findings:\n  - findingId: X-1\n    vulnId: CVE-2021-44228\n    assetId: public-web\n    status: NOPE\n    detectedAt: \"2026-11-01T00:00:00Z\"\n";
        IllegalArgumentException e1 = assertThrows(IllegalArgumentException.class,
                () -> VulnYamlLoader.findingsFromYaml(new java.io.ByteArrayInputStream(badStatus.getBytes())));
        assertTrue(e1.getMessage().contains("非法处置状态"), e1.getMessage());

        String noDetected = "findings:\n  - findingId: X-2\n    vulnId: CVE-2021-44228\n    assetId: public-web\n    status: OPEN\n";
        IllegalArgumentException e2 = assertThrows(IllegalArgumentException.class,
                () -> VulnYamlLoader.findingsFromYaml(new java.io.ByteArrayInputStream(noDetected.getBytes())));
        assertTrue(e2.getMessage().contains("detectedAt"), e2.getMessage());
    }

    private static Finding assertScenario(List<Finding> findings, String findingId, RemediationStatus status,
                                          String vulnId, String assetId) {
        Finding f = findings.stream().filter(x -> x.findingId().equals(findingId)).findFirst().orElseThrow();
        assertEquals(status, f.status(), findingId);
        assertEquals(vulnId, f.vulnId(), findingId);
        assertEquals(assetId, f.assetId(), findingId);
        return f;
    }
}
