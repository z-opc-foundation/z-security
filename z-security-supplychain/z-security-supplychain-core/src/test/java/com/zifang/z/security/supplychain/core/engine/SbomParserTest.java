package com.zifang.z.security.supplychain.core.engine;

import com.zifang.z.security.supplychain.core.domain.Sbom;
import com.zifang.z.security.supplychain.core.domain.SbomCompleteness;
import com.zifang.z.security.supplychain.core.domain.SbomComponent;
import org.junit.jupiter.api.Test;

import java.io.InputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SbomParserTest {

    private static Sbom parseSample() {
        try (InputStream in = SbomParser.class.getClassLoader()
                .getResourceAsStream("supplychain/samples/sbom-sample.json")) {
            if (in == null) {
                throw new IllegalStateException("sample sbom missing");
            }
            return SbomParser.parse(in);
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void sampleSbomParses() {
        Sbom sbom = parseSample();
        assertEquals("order-service:1.4.0", sbom.subject());
        assertEquals("syft", sbom.tool());
        assertEquals(8, sbom.size());
        assertEquals(SbomCompleteness.PARTIAL, sbom.completeness());
    }

    @Test
    void directAndTransitiveAreSeparated() {
        Sbom sbom = parseSample();
        assertEquals(3, sbom.directDependencies().size());
        assertEquals(5, sbom.transitiveDependencies().size());
    }

    @Test
    void componentCarriesLicensesAndDepth() {
        Sbom sbom = parseSample();
        SbomComponent jackson = sbom.component("jackson-databind").orElseThrow();
        assertEquals("2.15.1", jackson.version());
        assertEquals("Apache-2.0", jackson.licenses().get(0));
        assertEquals(1, jackson.depth());
        assertTrue(jackson.directDependency());
    }

    @Test
    void licenseByNameIsAlsoAccepted() {
        Sbom sbom = parseSample();
        SbomComponent sdk = sbom.component("internal-sdk").orElseThrow();
        assertEquals("Custom-Proprietary-1.0", sdk.licenses().get(0));
    }

    @Test
    void componentWithoutLicenseHasEmptyList() {
        Sbom sbom = parseSample();
        assertTrue(sbom.component("mystery-util").orElseThrow().licenses().isEmpty());
    }

    @Test
    void dependencyGraphIsParsed() {
        Sbom sbom = parseSample();
        assertTrue(sbom.dependencies().get("order-service").size() == 3);
        assertTrue(sbom.dependencies().containsKey("pkg:maven/com.google.guava/guava@31.1-jre"));
    }

    @Test
    void missingCompletenessIsUnknownNotComplete() {
        String json = """
                {
                  "bomFormat": "CycloneDX",
                  "serialNumber": "urn:uuid:1",
                  "metadata": { "component": { "name": "svc", "version": "1.0.0" } },
                  "components": [
                    { "name": "a", "version": "1.0.0" }
                  ]
                }
                """;
        Sbom sbom = SbomParser.parse(json);
        assertEquals(SbomCompleteness.UNKNOWN, sbom.completeness(),
                "没声明完整性必须判 UNKNOWN，不能默认 COMPLETE");
    }

    @Test
    void componentWithoutVersionIsRejected() {
        String json = """
                {
                  "bomFormat": "CycloneDX",
                  "serialNumber": "urn:uuid:1",
                  "components": [ { "name": "a" } ]
                }
                """;
        assertThrows(IllegalArgumentException.class, () -> SbomParser.parse(json));
    }

    @Test
    void emptyComponentsAreAllowedButCompletenessStillReported() {
        String json = """
                {
                  "bomFormat": "CycloneDX",
                  "serialNumber": "urn:uuid:1",
                  "completeness": "unknown",
                  "components": []
                }
                """;
        Sbom sbom = SbomParser.parse(json);
        assertEquals(0, sbom.size());
        assertEquals(SbomCompleteness.UNKNOWN, sbom.completeness());
    }
}
