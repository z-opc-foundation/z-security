package com.zifang.z.security.response.core.impl;

import com.zifang.z.security.response.core.domain.ActionResult;
import com.zifang.z.security.response.core.domain.ActionStatus;
import com.zifang.z.security.response.core.domain.ResponseAction;
import com.zifang.z.security.response.core.domain.ResponseActionType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LocalActionExecutorTest {

    @Test
    void quarantineMovesFileAndReturnsUndoToken(@TempDir Path tempDir) throws Exception {
        Path source = tempDir.resolve("suspect.bin");
        Files.writeString(source, "payload", StandardCharsets.UTF_8);
        Path quarantine = tempDir.resolve("quarantine");
        LocalActionExecutor executor = new LocalActionExecutor(quarantine);

        ActionResult result = executor.execute(new ResponseAction("step-1", ResponseActionType.QUARANTINE_FILE,
                source.toString(), Map.of(), false, true));

        assertEquals(ActionStatus.SUCCESS, result.status());
        assertTrue(result.reversible());
        assertFalse(Files.exists(source), "原文件应已被移走");
        try (java.util.stream.Stream<Path> files = Files.list(quarantine)) {
            assertEquals(1, files.count(), "隔离区应有且仅有隔离出来的文件");
        }
    }

    @Test
    void collectEvidenceComputesSha256(@TempDir Path tempDir) throws Exception {
        Path source = tempDir.resolve("evidence.bin");
        Files.writeString(source, "abc", StandardCharsets.UTF_8);
        LocalActionExecutor executor = new LocalActionExecutor(tempDir.resolve("quarantine"));

        ActionResult result = executor.execute(new ResponseAction("step-1", ResponseActionType.COLLECT_EVIDENCE,
                source.toString(), Map.of(), false, false));

        assertEquals(ActionStatus.SUCCESS, result.status());
        assertTrue(result.message().startsWith("sha256="));
        assertTrue(result.message().contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    }

    @Test
    void privilegedActionsAreReportedAsNotSupported() {
        LocalActionExecutor executor = new LocalActionExecutor();

        ActionResult result = executor.execute(new ResponseAction("step-1", ResponseActionType.ISOLATE_DEVICE,
                "device-1", Map.of(), false, false));

        assertEquals(ActionStatus.NOT_SUPPORTED, result.status());
        assertTrue(result.message().contains("特权"));
    }

    @Test
    void invalidPidFailsWithoutExecutingAnything() {
        LocalActionExecutor executor = new LocalActionExecutor();

        ActionResult result = executor.execute(new ResponseAction("step-1", ResponseActionType.KILL_PROCESS,
                "not-a-pid", Map.of(), false, false));

        assertEquals(ActionStatus.FAILED, result.status());
    }

    @Test
    void missingFileFailsHonestly(@TempDir Path tempDir) {
        LocalActionExecutor executor = new LocalActionExecutor(tempDir.resolve("quarantine"));

        ActionResult result = executor.execute(new ResponseAction("step-1", ResponseActionType.QUARANTINE_FILE,
                tempDir.resolve("nope.bin").toString(), Map.of(), false, true));

        assertEquals(ActionStatus.FAILED, result.status());
        assertTrue(result.message().contains("不存在"));
    }
}
