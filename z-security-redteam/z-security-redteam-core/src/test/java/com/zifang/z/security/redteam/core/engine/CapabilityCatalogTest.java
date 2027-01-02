package com.zifang.z.security.redteam.core.engine;

import com.zifang.z.security.redteam.core.domain.DetectionMode;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CapabilityCatalogTest {

    private final CapabilityCatalog catalog = CapabilityCatalog.builtin();

    @Test
    void builtinCatalogLoads() {
        assertTrue(catalog.size() >= 10);
    }

    @Test
    void everyCapabilityBindsATechniqueAndMode() {
        for (var c : catalog.capabilities()) {
            assertTrue(c.technique() != null && !c.technique().isBlank());
            assertEquals(true, c.mode() != null);
        }
    }

    @Test
    void duplicateCapabilityIdIsRejected() {
        var c = new com.zifang.z.security.redteam.core.domain.DetectionCapability(
                "C1", "标题", "T1059", java.util.List.of("Execution"), DetectionMode.ALERT, "PROCESS", null);
        assertThrows(IllegalArgumentException.class, () -> CapabilityCatalog.of(java.util.List.of(c, c)));
    }

    @Test
    void unknownModeIsRejectedAtLoad() {
        String yaml = """
                capabilities:
                  - id: C1
                    title: 标题
                    technique: T1059
                    tactics: [Execution]
                    mode: TELEPATHY
                    dataSource: PROCESS
                """;
        try (java.io.InputStream in = new java.io.ByteArrayInputStream(
                yaml.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
            assertThrows(IllegalArgumentException.class, () -> CapabilityCatalog.fromYaml(in));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
