package com.zifang.z.security.response.core.engine;

import com.zifang.z.security.response.core.domain.ActionResult;
import com.zifang.z.security.response.core.domain.ActionStatus;
import com.zifang.z.security.response.core.domain.ResponseAction;
import com.zifang.z.security.response.core.domain.ResponseActionType;
import com.zifang.z.security.response.core.impl.LocalActionExecutor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UndoServiceTest {

    @Test
    void quarantineCanBeUndone(@TempDir Path tempDir) throws Exception {
        Path source = tempDir.resolve("suspect.bin");
        Files.writeString(source, "payload", StandardCharsets.UTF_8);
        LocalActionExecutor executor = new LocalActionExecutor(tempDir.resolve("quarantine"));
        UndoService undoService = new UndoService(executor);

        ActionResult result = executor.execute(new ResponseAction("step-1", ResponseActionType.QUARANTINE_FILE,
                source.toString(), Map.of(), false, true));
        undoService.register(result);

        Optional<String> error = undoService.undo(result.undoToken());

        assertTrue(error.isEmpty(), "回滚应成功: " + error);
        assertTrue(Files.exists(source), "原文件应被搬回");
        assertEquals("payload", Files.readString(source));
    }

    @Test
    void unknownTokenFailsWithReason(@TempDir Path tempDir) {
        UndoService undoService = new UndoService(new LocalActionExecutor(tempDir.resolve("quarantine")));

        Optional<String> error = undoService.undo("no-such-token");

        assertTrue(error.isPresent());
        assertTrue(error.get().contains("令牌不存在"));
    }

    @Test
    void nonReversibleResultRegistersNothing(@TempDir Path tempDir) {
        UndoService undoService = new UndoService(new LocalActionExecutor(tempDir.resolve("quarantine")));

        undoService.register(new ActionResult("step-1", ResponseActionType.COLLECT_EVIDENCE, "/tmp/x",
                ActionStatus.SUCCESS, "ok", java.time.Instant.now(), null));

        assertTrue(undoService.undoTokens().isEmpty());
    }
}
