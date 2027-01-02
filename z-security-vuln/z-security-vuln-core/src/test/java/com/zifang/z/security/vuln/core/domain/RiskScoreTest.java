package com.zifang.z.security.vuln.core.domain;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RiskScoreTest {

    private static final Asset INTERNET_HIGH =
            new Asset("public-web", "对外门户", "Web 前端组", AssetCriticality.HIGH, true, "prod-dmz");
    private static final Asset INTERNAL_LOW =
            new Asset("dev-box", "研发沙箱机", "研发效能组", AssetCriticality.LOW, false, "office-dev");

    @Test
    void scoreIsSumOfFactorsWithExplanations() {
        Vulnerability log4j = new Vulnerability("CVE-2021-44228", "CWE-502", "Log4Shell", 10.0, true, true, "2021-12-10");
        RiskScore rs = RiskScore.of(log4j, INTERNET_HIGH);
        // 10 + KEV 3 + exploit 2 + exposed 1.5 + HIGH 1.5 = 18.0
        assertEquals(18.0, rs.score(), 1e-9);
        assertEquals(5, rs.factors().size());
        assertTrue(rs.factors().stream().anyMatch(f -> f.contains("CISA KEV")));
        assertTrue(rs.factors().stream().anyMatch(f -> f.contains("exploitAvailable")));
        assertTrue(rs.factors().stream().anyMatch(f -> f.contains("internetExposed")));
        assertTrue(rs.factors().stream().anyMatch(f -> f.contains("HIGH")));
    }

    @Test
    void kevAndExploitRaiseScoreWithoutChangingSeverity() {
        Vulnerability plain = new Vulnerability("V1", null, "t", 7.5, false, false, null);
        Vulnerability kev = new Vulnerability("V1", null, "t", 7.5, true, false, null);
        double s1 = RiskScore.of(plain, INTERNAL_LOW).score();
        double s2 = RiskScore.of(kev, INTERNAL_LOW).score();
        assertEquals(7.5, s1, 1e-9);
        assertEquals(10.5, s2, 1e-9);
        // 级别只由 CVSS 决定，风险分不重派生级别
        assertEquals(Severity.HIGH, plain.severity());
        assertEquals(Severity.HIGH, kev.severity());
    }

    @Test
    void unknownCvssCountsAsZeroAndSaysSo() {
        Vulnerability unknown = new Vulnerability("VULN-INT", "CWE-639", "内部", null, false, false, null);
        RiskScore rs = RiskScore.of(unknown, new Asset("payment-db", "支付主库", "支付平台组",
                AssetCriticality.HIGH, false, "prod-core"));
        // 0 + HIGH 1.5
        assertEquals(1.5, rs.score(), 1e-9);
        assertTrue(rs.factors().get(0).contains("无 CVSS"));
        assertTrue(rs.factors().get(0).contains("不猜"));
    }

    @Test
    void criticalityBonusDiffers() {
        Vulnerability v = new Vulnerability("V1", null, "t", 5.0, false, false, null);
        double high = RiskScore.of(v, new Asset("a", "a", "o", AssetCriticality.HIGH, false, null)).score();
        double medium = RiskScore.of(v, new Asset("a", "a", "o", AssetCriticality.MEDIUM, false, null)).score();
        double low = RiskScore.of(v, new Asset("a", "a", "o", AssetCriticality.LOW, false, null)).score();
        assertEquals(6.5, high, 1e-9);
        assertEquals(5.75, medium, 1e-9);
        assertEquals(5.0, low, 1e-9);
    }
}
