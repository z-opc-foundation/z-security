package com.zifang.z.security.response.core.engine;

import com.zifang.z.security.response.core.domain.ActionResult;
import com.zifang.z.security.response.core.domain.ActionStatus;
import com.zifang.z.security.response.core.domain.Playbook;
import com.zifang.z.security.response.core.domain.ResponseAction;
import com.zifang.z.security.response.core.domain.ResponseActionType;
import com.zifang.z.security.response.core.spi.ActionExecutor;
import com.zifang.z.security.response.core.spi.ApprovalGate;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ResponseEngineTest {

    private static Playbook playbook(ResponseAction... actions) {
        return new Playbook("PB-TEST", "测试剧本", "", List.of(actions), List.of());
    }

    private static ResponseAction action(String id, boolean requireApproval) {
        return new ResponseAction(id, ResponseActionType.COLLECT_EVIDENCE, "/tmp/x", Map.of(), requireApproval, false);
    }

    private static ActionExecutor recordingExecutor() {
        return new ActionExecutor() {
            @Override
            public com.zifang.z.security.response.core.domain.ActionResult execute(ResponseAction action) {
                return new com.zifang.z.security.response.core.domain.ActionResult(action.id(), action.type(), action.target(),
                        ActionStatus.SUCCESS, "ok", java.time.Instant.now(), null);
            }

            @Override
            public String name() {
                return "recording";
            }
        };
    }

    @Test
    void stepsExecuteInDeclaredOrder() {
        ResponseEngine engine = new ResponseEngine(recordingExecutor());

        List<ActionResult> results = engine.execute(playbook(action("a", false), action("b", false), action("c", false)));

        assertEquals(3, results.size());
        assertEquals("a", results.get(0).actionId());
        assertEquals("b", results.get(1).actionId());
        assertEquals("c", results.get(2).actionId());
    }

    @Test
    void unapprovedActionIsPendingNotExecuted() {
        ResponseEngine engine = new ResponseEngine(recordingExecutor(), ApprovalGate.DENY_ALL);

        List<ActionResult> results = engine.execute(playbook(action("a", true)));

        assertEquals(ActionStatus.PENDING_APPROVAL, results.get(0).status());
    }

    @Test
    void approvedActionIsExecuted() {
        ResponseEngine engine = new ResponseEngine(recordingExecutor(), (actionId, target) -> true);

        List<ActionResult> results = engine.execute(playbook(action("a", true)));

        assertEquals(ActionStatus.SUCCESS, results.get(0).status());
    }

    @Test
    void oneFailingStepDoesNotStopThePlaybook() {
        ActionExecutor exploding = new ActionExecutor() {
            @Override
            public com.zifang.z.security.response.core.domain.ActionResult execute(ResponseAction action) {
                if ("a".equals(action.id())) {
                    throw new IllegalStateException("炸了");
                }
                return new com.zifang.z.security.response.core.domain.ActionResult(action.id(), action.type(), action.target(),
                        ActionStatus.SUCCESS, "ok", java.time.Instant.now(), null);
            }

            @Override
            public String name() {
                return "exploding";
            }
        };
        ResponseEngine engine = new ResponseEngine(exploding);

        List<ActionResult> results = engine.execute(playbook(action("a", false), action("b", false)));

        assertEquals(2, results.size());
        assertEquals(ActionStatus.FAILED, results.get(0).status());
        assertTrue(results.get(0).message().contains("炸了"));
        assertEquals(ActionStatus.SUCCESS, results.get(1).status());
    }
}
