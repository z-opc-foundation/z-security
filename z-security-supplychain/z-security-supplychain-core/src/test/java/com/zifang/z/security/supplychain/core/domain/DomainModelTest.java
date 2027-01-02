package com.zifang.z.security.supplychain.core.domain;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DomainModelTest {

    @Test
    void severityFollowsCvssBands() {
        assertEquals(Severity.CRITICAL, Severity.fromCvss(9.8));
        assertEquals(Severity.HIGH, Severity.fromCvss(7.0));
        assertEquals(Severity.MEDIUM, Severity.fromCvss(5.5));
        assertEquals(Severity.LOW, Severity.fromCvss(2.0));
        assertEquals(Severity.NONE, Severity.fromCvss(0));
    }

    @Test
    void completenessGatesAbsenceClaim() {
        assertTrue(SbomCompleteness.COMPLETE.supportsAbsenceClaim());
        assertFalse(SbomCompleteness.PARTIAL.supportsAbsenceClaim());
        assertFalse(SbomCompleteness.UNKNOWN.supportsAbsenceClaim());
    }

    @Test
    void matchConfidenceActionableSemantics() {
        assertTrue(MatchConfidence.EXACT.actionable());
        assertTrue(MatchConfidence.UNDETERMINED.actionable());
        assertFalse(MatchConfidence.NOT_AFFECTED.actionable());
    }

    @Test
    void licenseVerdictAllowedOnlyWhenAllowed() {
        assertTrue(LicenseVerdict.ALLOWED.allowed());
        assertFalse(LicenseVerdict.DENIED.allowed());
        assertFalse(LicenseVerdict.REVIEW_REQUIRED.allowed());
        assertFalse(LicenseVerdict.UNKNOWN.allowed());
    }

    @Test
    void admissionDecisionAdmittedOnlyWhenAllow() {
        assertTrue(AdmissionDecision.ALLOW.admitted());
        assertFalse(AdmissionDecision.REJECT.admitted());
        assertFalse(AdmissionDecision.NEEDS_REVIEW.admitted());
    }

    @Test
    void artifactRequiresDigestAlgorithm() {
        assertThrows(IllegalArgumentException.class, () -> new Artifact(
                "a", "1.0", " ", null, null, null, null, null, null));
    }

    @Test
    void artifactSignedSemantics() {
        Artifact unsigned = new Artifact("a", "1.0", "SHA-256", null, null, null, null, null, null);
        assertFalse(unsigned.signed());
        Artifact signed = new Artifact("a", "1.0", "SHA-256", null, "sig", "SHA256withRSA", "k", null, null);
        assertTrue(signed.signed());
    }

    @Test
    void vulnerabilityRejectsOutOfRangeCvss() {
        assertThrows(IllegalArgumentException.class, () -> new Vulnerability(
                "CVE-1", Severity.HIGH, 11.0, List.of(), List.of(), null));
    }

    @Test
    void sbomComponentRequiresVersion() {
        assertThrows(IllegalArgumentException.class, () -> new SbomComponent(
                "a", " ", null, null, "library", List.of(), "required", true, 1));
    }

    @Test
    void sbomComponentCoordinateIncludesGroup() {
        SbomComponent c = new SbomComponent("jackson-databind", "2.15.1", null,
                "com.fasterxml.jackson.core", "library", List.of("Apache-2.0"), "required", true, 1);
        assertEquals("com.fasterxml.jackson.core:jackson-databind:2.15.1", c.coordinate());
    }

    @Test
    void admissionPolicyRejectsOutOfRangeCvss() {
        assertThrows(IllegalArgumentException.class,
                () -> new AdmissionPolicy(12.0, true, true, true, true, true));
    }

    @Test
    void strictPolicyIsStricterThanPermissive() {
        assertTrue(AdmissionPolicy.strict().maxBlockingCvss() < AdmissionPolicy.permissive().maxBlockingCvss());
        assertTrue(AdmissionPolicy.strict().requireSignature());
        assertFalse(AdmissionPolicy.permissive().requireSignature());
    }
}
