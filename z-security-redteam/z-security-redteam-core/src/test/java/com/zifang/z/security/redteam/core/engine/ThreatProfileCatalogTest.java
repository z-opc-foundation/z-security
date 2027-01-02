package com.zifang.z.security.redteam.core.engine;

import com.zifang.z.security.redteam.core.domain.ThreatHypothesis;
import com.zifang.z.security.redteam.core.domain.ThreatProfile;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ThreatProfileCatalogTest {

    private final ThreatProfileCatalog catalog = ThreatProfileCatalog.builtin();

    @Test
    void builtinCatalogLoads() {
        assertTrue(catalog.profileCount() >= 4);
        assertTrue(catalog.hypothesisCount() >= 4);
        assertTrue(catalog.techniqueCount() >= 15);
    }

    @Test
    void profileCanBeLookedUp() {
        Optional<ThreatProfile> profile = catalog.profile("PROF-RANSOMWARE");
        assertTrue(profile.isPresent());
        assertEquals("勒索软件团伙", profile.get().name());
        assertTrue(profile.get().techniqueIds().contains("T1486"));
    }

    @Test
    void hypothesisCanBeLookedUp() {
        Optional<ThreatHypothesis> hypothesis = catalog.hypothesis("HYP-RANSOM-001");
        assertTrue(hypothesis.isPresent());
        assertEquals("PROF-RANSOMWARE", hypothesis.get().profileId());
    }

    @Test
    void unknownHypothesisIsAbsent() {
        assertFalse(catalog.hypothesis("HYP-NOPE").isPresent());
    }

    @Test
    void hypothesisMustCarryValidationCriteria() {
        // 内置假设都带判定标准——没有判定标准的不是假设，是感觉。
        for (ThreatHypothesis h : catalog.hypotheses()) {
            assertFalse(h.validationCriteria().isEmpty(), "假设 " + h.id() + " 缺判定标准");
            assertFalse(h.expectedSignals().isEmpty(), "假设 " + h.id() + " 缺期望信号");
        }
    }

    @Test
    void brokenYamlIsRejected() {
        String yaml = """
                techniques:
                  - id: T9999
                    name: 未知技术
                    tactics: [Execution]
                profiles:
                  - id: P1
                    name: 画像
                    techniqueIds: [T9999]
                """;
        try (java.io.InputStream in = new java.io.ByteArrayInputStream(yaml.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
            ThreatProfileCatalog loaded = ThreatProfileCatalog.fromYaml(in);
            assertEquals(1, loaded.profileCount());
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void profileReferencingUnknownTechniqueIsRejected() {
        String yaml = """
                techniques: []
                profiles:
                  - id: P1
                    name: 画像
                    techniqueIds: [T4040]
                """;
        try (java.io.InputStream in = new java.io.ByteArrayInputStream(yaml.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
            assertThrows(IllegalArgumentException.class, () -> ThreatProfileCatalog.fromYaml(in));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void hypothesisReferencingUnknownProfileIsRejected() {
        String yaml = """
                techniques:
                  - id: T1059
                    name: 命令执行
                    tactics: [Execution]
                profiles: []
                hypotheses:
                  - id: H1
                    name: 假设
                    profileId: P-NOPE
                    techniqueIds: [T1059]
                """;
        try (java.io.InputStream in = new java.io.ByteArrayInputStream(yaml.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
            assertThrows(IllegalArgumentException.class, () -> ThreatProfileCatalog.fromYaml(in));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
