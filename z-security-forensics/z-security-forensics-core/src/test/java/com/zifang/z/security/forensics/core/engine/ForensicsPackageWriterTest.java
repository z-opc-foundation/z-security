package com.zifang.z.security.forensics.core.engine;

import com.zifang.z.security.forensics.core.domain.Evidence;
import com.zifang.z.security.forensics.core.domain.EvidenceManifest;
import com.zifang.z.security.forensics.core.domain.EvidenceType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ForensicsPackageWriterTest {

    @Test
    void packageIsWrittenAndVerifies(@TempDir Path tempDir) throws Exception {
        Path source = tempDir.resolve("suspect.bin");
        Files.writeString(source, "abc", StandardCharsets.UTF_8);
        String digest = EvidenceCollector.sha256(source);
        EvidenceManifest manifest = new EvidenceManifest("case-001", "dev-1", Instant.now(), List.of(
                new Evidence("file:" + source, EvidenceType.FILE, source.toString(), digest, 3L,
                        Instant.now(), "dev-1", Map.of("mode", "644"))));

        ForensicsPackageWriter writer = new ForensicsPackageWriter();
        Path packageDir = tempDir.resolve("case-001");
        writer.write(packageDir, manifest);

        assertTrue(Files.isRegularFile(packageDir.resolve("manifest.json")));
        assertTrue(Files.isRegularFile(packageDir.resolve("checksums.sha256")));
        assertTrue(Files.isRegularFile(packageDir.resolve("evidence").resolve("file_" + tempDir.getFileName() + "_suspect.bin"))
                || Files.list(packageDir.resolve("evidence")).findAny().isPresent());

        ForensicsPackageWriter.VerificationReport report = writer.verify(packageDir);
        assertTrue(report.passed(), "取证包应自校验通过: " + report.failures());
    }

    @Test
    void tamperedEvidenceFailsVerification(@TempDir Path tempDir) throws Exception {
        Path source = tempDir.resolve("suspect.bin");
        Files.writeString(source, "abc", StandardCharsets.UTF_8);
        String digest = EvidenceCollector.sha256(source);
        EvidenceManifest manifest = new EvidenceManifest("case-001", "dev-1", Instant.now(), List.of(
                new Evidence("file:" + source, EvidenceType.FILE, source.toString(), digest, 3L,
                        Instant.now(), "dev-1", Map.of())));

        ForensicsPackageWriter writer = new ForensicsPackageWriter();
        Path packageDir = tempDir.resolve("case-001");
        writer.write(packageDir, manifest);

        // 篡改证据副本 ⇒ 校验必须失败（这正是取证包的意义）。
        try (java.util.stream.Stream<Path> files = Files.list(packageDir.resolve("evidence"))) {
            Path copy = files.findFirst().orElseThrow();
            Files.writeString(copy, "tampered", StandardCharsets.UTF_8);
        }

        ForensicsPackageWriter.VerificationReport report = writer.verify(packageDir);
        assertFalse(report.passed());
        assertEquals(1, report.failures().size());
    }

    @Test
    void missingChecksumFileFailsVerification(@TempDir Path tempDir) {
        ForensicsPackageWriter.VerificationReport report = new ForensicsPackageWriter().verify(tempDir);

        assertFalse(report.passed());
        assertTrue(report.failures().get(0).contains("checksums.sha256"));
    }
}
