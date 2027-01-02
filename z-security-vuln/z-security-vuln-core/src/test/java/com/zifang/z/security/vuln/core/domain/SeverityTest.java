package com.zifang.z.security.vuln.core.domain;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SeverityTest {

    @Test
    void cvssBandsFollowV3() {
        assertEquals(Severity.CRITICAL, Severity.fromCvss(10.0));
        assertEquals(Severity.CRITICAL, Severity.fromCvss(9.0));
        assertEquals(Severity.HIGH, Severity.fromCvss(8.9));
        assertEquals(Severity.HIGH, Severity.fromCvss(7.0));
        assertEquals(Severity.MEDIUM, Severity.fromCvss(6.9));
        assertEquals(Severity.MEDIUM, Severity.fromCvss(4.0));
        assertEquals(Severity.LOW, Severity.fromCvss(3.9));
        assertEquals(Severity.LOW, Severity.fromCvss(0.1));
    }

    @Test
    void zeroCvssAndNullAreUnknownNotGuessed() {
        // 0.0 不落在任何档里 ⇒ 不猜
        assertEquals(Severity.UNKNOWN, Severity.fromCvss(0.0));
        // 无 CVSS ⇒ UNKNOWN，不猜级别
        assertEquals(Severity.UNKNOWN, Severity.fromNullable(null));
        assertEquals(Severity.HIGH, Severity.fromNullable(7.5));
    }

    @Test
    void outOfRangeCvssIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> Severity.fromCvss(-0.1));
        assertThrows(IllegalArgumentException.class, () -> Severity.fromCvss(10.1));
    }

    @Test
    void vulnerabilityDerivesSeverityOnlyFromCvss() {
        Vulnerability rated = new Vulnerability("CVE-2023-35116", "CWE-502", "jackson", 7.5, false, false, "2023-06-28");
        assertEquals(Severity.HIGH, rated.severity());

        Vulnerability unrated = new Vulnerability("VULN-INT-2024-001", "CWE-639", "内部越权", null, true, true, "2024-08-01");
        // 无 CVSS ⇒ UNKNOWN，哪怕打了 KEV/exploit 标记也不猜级别
        assertEquals(Severity.UNKNOWN, unrated.severity());
        assertEquals(false, unrated.rated());
    }

    @Test
    void vulnerabilityRejectsBlankIdAndOutOfRangeCvss() {
        assertThrows(IllegalArgumentException.class,
                () -> new Vulnerability(" ", null, "x", 5.0, false, false, null));
        assertThrows(IllegalArgumentException.class,
                () -> new Vulnerability("CVE-X", null, "x", 11.0, false, false, null));
    }

    @Test
    void weightsAndLabels() {
        assertEquals(4, Severity.CRITICAL.weight());
        assertEquals(0, Severity.UNKNOWN.weight());
        assertEquals("未定级", Severity.UNKNOWN.label());
        assertEquals("高", AssetCriticality.HIGH.label());
        assertEquals("待处置", RemediationStatus.OPEN.label());
        assertEquals("已修复待复测", RemediationStatus.FIXED.label());
    }

    @Test
    void assetRequiresOwnerAndCriticality() {
        Asset ok = new Asset("payment-db", "支付主库", "支付平台组", AssetCriticality.HIGH, false, "prod-core");
        assertEquals("支付平台组", ok.owner());
        assertThrows(IllegalArgumentException.class,
                () -> new Asset("a", "a", " ", AssetCriticality.HIGH, false, null));
        assertThrows(IllegalArgumentException.class,
                () -> new Asset("a", "a", "owner", null, false, null));
    }
}
