package com.zifang.z.security.supplychain.core.engine;

import com.zifang.z.security.supplychain.core.domain.LicenseFinding;
import com.zifang.z.security.supplychain.core.domain.LicensePolicy;
import com.zifang.z.security.supplychain.core.domain.LicenseVerdict;
import com.zifang.z.security.supplychain.core.domain.Sbom;
import com.zifang.z.security.supplychain.core.domain.SbomCompleteness;
import com.zifang.z.security.supplychain.core.domain.SbomComponent;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class LicenseClassifierTest {

    private final LicenseClassifier classifier = new LicenseClassifier();
    private final LicensePolicy policy = LicensePolicyLoader.builtin();

    private static SbomComponent component(String name, String... licenses) {
        return new SbomComponent(name, "1.0.0", "pkg:maven/g/" + name + "@1.0.0", "g",
                "library", List.of(licenses), "required", true, 1);
    }

    @Test
    void allowedLicensePasses() {
        LicenseFinding f = classifier.classify(component("a", "Apache-2.0"), policy);
        assertEquals(LicenseVerdict.ALLOWED, f.verdict());
    }

    @Test
    void deniedLicenseIsRejected() {
        LicenseFinding f = classifier.classify(component("a", "GPL-3.0"), policy);
        assertEquals(LicenseVerdict.DENIED, f.verdict());
    }

    @Test
    void deniedWinsOverAllowedWhenBothPresent() {
        // 双许可里只要有一个命中禁用清单就不放行——不能因为另一个是 MIT 就放行。
        LicenseFinding f = classifier.classify(component("a", "MIT", "GPL-3.0"), policy);
        assertEquals(LicenseVerdict.DENIED, f.verdict());
    }

    @Test
    void unknownDeclaredLicenseNeedsReview() {
        LicenseFinding f = classifier.classify(component("a", "Custom-Proprietary-1.0"), policy);
        assertEquals(LicenseVerdict.REVIEW_REQUIRED, f.verdict());
    }

    @Test
    void missingLicenseUsesPolicyUnknownVerdict() {
        LicenseFinding f = classifier.classify(component("a"), policy);
        assertEquals(LicenseVerdict.REVIEW_REQUIRED, f.verdict());
        assertEquals(true, f.licenses().isEmpty());
    }

    @Test
    void licenseMatchingIsCaseInsensitive() {
        LicenseFinding f = classifier.classify(component("a", "apache-2.0"), policy);
        assertEquals(LicenseVerdict.ALLOWED, f.verdict());
    }

    @Test
    void builtinPolicyHasBothLists() {
        assertEquals(true, !policy.allowed().isEmpty());
        assertEquals(true, !policy.denied().isEmpty());
        assertEquals(true, policy.allowed().contains("MIT"));
        assertEquals(true, policy.denied().contains("GPL-3.0"));
    }

    @Test
    void classifiesWholeSbom() {
        Sbom sbom = new Sbom("S1", "svc:1.0.0",
                List.of(component("a", "MIT"), component("b", "GPL-3.0")),
                java.util.Map.of(), "2026-12-15T00:00:00Z", "test", SbomCompleteness.COMPLETE);
        assertEquals(2, classifier.classify(sbom, policy).size());
    }
}
