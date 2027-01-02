package com.zifang.z.security.forensics.core.engine;

import com.zifang.z.security.forensics.core.domain.Evidence;
import com.zifang.z.security.forensics.core.domain.EvidenceType;
import com.zifang.z.security.forensics.core.spi.CommandRunner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EvidenceCollectorTest {

    private static final CommandRunner NO_COMMAND = command -> null;

    @Test
    void fileEvidenceCarriesDigestAndMetadata(@TempDir Path tempDir) throws Exception {
        Path source = tempDir.resolve("evidence.bin");
        Files.writeString(source, "abc", StandardCharsets.UTF_8);

        Evidence evidence = new EvidenceCollector(NO_COMMAND).collectFile("dev-1", source.toString());

        assertEquals(EvidenceType.FILE, evidence.type());
        assertTrue(evidence.verifiable());
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", evidence.sha256());
        assertEquals(3L, evidence.sizeBytes());
        assertEquals("dev-1", evidence.deviceId());
        assertNotNull(evidence.attributes().get("mode"));
    }

    @Test
    void missingFileIsRecordedAsMissingNotSkipped(@TempDir Path tempDir) {
        Evidence evidence = new EvidenceCollector(NO_COMMAND).collectFile("dev-1", tempDir.resolve("nope").toString());

        assertFalse(evidence.verifiable());
        assertEquals("MISSING", evidence.attributes().get("status"));
    }

    @Test
    void directoryEvidenceCountsEntries(@TempDir Path tempDir) throws Exception {
        Files.writeString(tempDir.resolve("a.txt"), "a");
        Files.writeString(tempDir.resolve("b.txt"), "b");

        Evidence evidence = new EvidenceCollector(NO_COMMAND).collectDirectory("dev-1", tempDir.toString());

        assertEquals(EvidenceType.DIRECTORY, evidence.type());
        assertEquals("2", evidence.attributes().get("entryCount"));
        assertTrue(evidence.verifiable());
    }

    @Test
    void processSnapshotIsCollected() {
        Evidence evidence = new EvidenceCollector(NO_COMMAND).collectProcessSnapshot("dev-1");

        assertEquals(EvidenceType.PROCESS, evidence.type());
        assertTrue(Integer.parseInt(evidence.attributes().get("processCount")) > 0);
    }

    @Test
    void networkSnapshotWithoutLsofIsMarkedUnavailable() {
        Evidence evidence = new EvidenceCollector(NO_COMMAND).collectNetworkSnapshot("dev-1");

        assertEquals(EvidenceType.NETWORK, evidence.type());
        assertEquals("UNAVAILABLE", evidence.attributes().get("status"));
    }
}
