package com.zifang.z.security.supplychain.core.engine;

import com.zifang.z.security.supplychain.core.domain.AdmissionDecision;
import com.zifang.z.security.supplychain.core.domain.AdmissionPolicy;
import com.zifang.z.security.supplychain.core.domain.Artifact;
import com.zifang.z.security.supplychain.core.domain.LicensePolicy;
import com.zifang.z.security.supplychain.core.domain.Sbom;
import com.zifang.z.security.supplychain.core.domain.SbomCompleteness;
import com.zifang.z.security.supplychain.core.domain.SbomComponent;
import com.zifang.z.security.supplychain.core.domain.SupplyChainReport;
import com.zifang.z.security.supplychain.core.domain.Vulnerability;
import com.zifang.z.security.supplychain.core.domain.Severity;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SupplyChainEngineTest {

    private static Sbom sampleSbom() {
        try (InputStream in = SupplyChainEngineTest.class.getClassLoader()
                .getResourceAsStream("supplychain/samples/sbom-sample.json")) {
            return SbomParser.parse(in);
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Sbom simpleSbom(SbomCompleteness completeness, SbomComponent... components) {
        return new Sbom("S", "svc:1.0.0", List.of(components), Map.of(),
                "2026-12-15T00:00:00Z", "test", completeness);
    }

    private static SbomComponent lib(String name, String version, String license) {
        return new SbomComponent(name, version, "ref:" + name, "g", "library",
                license == null ? List.of() : List.of(license), "required", true, 1);
    }

    private static Artifact unsignedArtifact() {
        return new Artifact("svc", "1.0.0", "SHA-256", null, null, null, null, null, null);
    }

    private static SupplyChainEngine engine(AdmissionPolicy admission) {
        return new SupplyChainEngine(VulnerabilityDb.builtin(), LicensePolicyLoader.builtin(), admission);
    }

    @Test
    void strictPolicyRejectsSampleSbom() {
        SupplyChainReport report = engine(AdmissionPolicy.strict())
                .evaluate(unsignedArtifact(), null, sampleSbom(), null, null);
        assertEquals(AdmissionDecision.REJECT, report.decision());
        assertFalse(report.blockingReasons().isEmpty());
        assertTrue(report.blockingReasons().stream().anyMatch(r -> r.contains("未签名")));
        assertTrue(report.blockingReasons().stream().anyMatch(r -> r.contains("CVE-2021-44228")));
        assertTrue(report.blockingReasons().stream().anyMatch(r -> r.contains("GPL-3.0")));
    }

    @Test
    void permissivePolicyAllowsCleanArtifact() {
        Sbom clean = simpleSbom(SbomCompleteness.COMPLETE, lib("guava", "31.1-jre", "MIT"));
        SupplyChainReport report = engine(AdmissionPolicy.permissive())
                .evaluate(unsignedArtifact(), null, clean, null, null);
        assertEquals(AdmissionDecision.ALLOW, report.decision());
        assertTrue(report.blockingReasons().isEmpty());
    }

    @Test
    void partialSbomLeadsToReviewWhenNotRequired() {
        Sbom partial = simpleSbom(SbomCompleteness.PARTIAL, lib("guava", "31.1-jre", "MIT"));
        SupplyChainReport report = engine(AdmissionPolicy.permissive())
                .evaluate(unsignedArtifact(), null, partial, null, null);
        assertEquals(AdmissionDecision.NEEDS_REVIEW, report.decision());
        assertTrue(report.reviewReasons().stream().anyMatch(r -> r.contains("完整性")));
    }

    @Test
    void partialSbomBlocksUnderStrictPolicy() {
        Sbom partial = simpleSbom(SbomCompleteness.PARTIAL, lib("guava", "31.1-jre", "MIT"));
        SupplyChainReport report = engine(AdmissionPolicy.strict())
                .evaluate(unsignedArtifact(), null, partial, null, null);
        assertEquals(AdmissionDecision.REJECT, report.decision());
    }

    @Test
    void undeterminedMatchIsReviewUnderPermissiveAndBlockingUnderStrict() {
        VulnerabilityDb db = VulnerabilityDb.of(List.of(
                new Vulnerability("CVE-X", Severity.HIGH, 7.5,
                        List.of(new Vulnerability.Affected("mystery", "1.0.0", "2.0.0", null)),
                        List.of(), "2026-01-01")));
        Sbom sbom = simpleSbom(SbomCompleteness.COMPLETE, lib("mystery", "latest", "MIT"));
        Artifact artifact = new Artifact("svc", "1.0.0", "SHA-256", null, null, null, null, null, null);

        SupplyChainReport permissive = new SupplyChainEngine(db, LicensePolicyLoader.builtin(),
                AdmissionPolicy.permissive()).evaluate(artifact, null, sbom, null, null);
        assertEquals(AdmissionDecision.NEEDS_REVIEW, permissive.decision());

        SupplyChainReport strict = new SupplyChainEngine(db, LicensePolicyLoader.builtin(),
                AdmissionPolicy.strict()).evaluate(artifact, null, sbom, null, null);
        assertTrue(strict.blockingReasons().stream().anyMatch(r -> r.contains("版本区间判不出来")));
    }

    @Test
    void digestMismatchAlwaysBlocks() {
        Sbom clean = simpleSbom(SbomCompleteness.COMPLETE, lib("guava", "31.1-jre", "MIT"));
        Artifact artifact = new Artifact("svc", "1.0.0", "SHA-256", "a".repeat(64),
                null, null, null, null, null);
        SupplyChainReport report = engine(AdmissionPolicy.permissive())
                .evaluate(artifact, "content".getBytes(StandardCharsets.UTF_8), clean, null, null);
        assertEquals(AdmissionDecision.REJECT, report.decision());
        assertTrue(report.blockingReasons().stream().anyMatch(r -> r.contains("摘要不一致")));
    }

    @Test
    void deniedLicenseBlocks() {
        Sbom sbom = simpleSbom(SbomCompleteness.COMPLETE, lib("gpl-lib", "1.0.0", "GPL-3.0"));
        SupplyChainReport report = engine(AdmissionPolicy.permissive())
                .evaluate(unsignedArtifact(), null, sbom, null, null);
        assertEquals(AdmissionDecision.REJECT, report.decision());
        assertTrue(report.blockingReasons().stream().anyMatch(r -> r.contains("许可证禁止")));
    }

    @Test
    void unknownLicenseIsReviewNotBlockUnderPermissive() {
        Sbom sbom = simpleSbom(SbomCompleteness.COMPLETE, lib("no-license", "1.0.0", null));
        SupplyChainReport report = engine(AdmissionPolicy.permissive())
                .evaluate(unsignedArtifact(), null, sbom, null, null);
        assertEquals(AdmissionDecision.NEEDS_REVIEW, report.decision());
        assertTrue(report.reviewReasons().stream().anyMatch(r -> r.contains("许可证")));
    }

    @Test
    void allowRequiresNoBlockingAndNoReview() {
        Sbom clean = simpleSbom(SbomCompleteness.COMPLETE, lib("guava", "31.1-jre", "MIT"));
        SupplyChainReport report = engine(AdmissionPolicy.permissive())
                .evaluate(unsignedArtifact(), null, clean, null, null);
        assertEquals(AdmissionDecision.ALLOW, report.decision());
        assertTrue(report.reviewReasons().isEmpty());
    }
}
