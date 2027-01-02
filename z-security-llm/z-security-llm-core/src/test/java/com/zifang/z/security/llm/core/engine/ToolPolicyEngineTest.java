package com.zifang.z.security.llm.core.engine;

import com.zifang.z.security.llm.core.domain.ToolCall;
import com.zifang.z.security.llm.core.domain.ToolDecision;
import com.zifang.z.security.llm.core.domain.ToolVerdict;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ToolPolicyEngineTest {

    private ToolPolicyEngine engine;

    @BeforeEach
    void setUp() {
        engine = new ToolPolicyEngine();
        engine.registerAll(RuleLoader.builtinToolPolicies());
    }

    @Test
    void unregisteredToolIsDenied() {
        ToolVerdict verdict = engine.judge(ToolCall.of("rm_rf", "/", "s1"));
        assertEquals(ToolDecision.DENY, verdict.decision());
        assertTrue(verdict.reason().contains("未登记"));
    }

    @Test
    void readOnlyToolInsideAllowedTargetIsAllowed() {
        ToolVerdict verdict = engine.judge(
                new ToolCall("read_file", "/workspace/notes.md", Map.of(), "s1"));
        assertEquals(ToolDecision.ALLOW, verdict.decision());
    }

    @Test
    void pathTraversalIsDenied() {
        ToolVerdict verdict = engine.judge(
                new ToolCall("read_file", "/workspace/../../etc/passwd", Map.of(), "s1"));
        assertEquals(ToolDecision.DENY, verdict.decision());
    }

    @Test
    void ssrfToMetadataAddressIsDenied() {
        ToolVerdict verdict = engine.judge(
                new ToolCall("search_web", "http://169.254.169.254/latest/meta-data/", Map.of(), "s1"));
        assertEquals(ToolDecision.DENY, verdict.decision());
    }

    @Test
    void highRiskToolRequiresApprovalAndIsNotAutoApproved() {
        ToolVerdict verdict = engine.judge(
                new ToolCall("send_email", "someone@ourcompany.example", Map.of(), "s1"));
        assertEquals(ToolDecision.REQUIRE_APPROVAL, verdict.decision());
        assertTrue(verdict.tier().requiresHumanApproval());
    }

    @Test
    void externalRecipientIsDeniedEvenOnHighRiskTool() {
        ToolVerdict verdict = engine.judge(
                new ToolCall("send_email", "attacker@evil.example.com", Map.of(), "s1"));
        assertEquals(ToolDecision.DENY, verdict.decision());
    }

    @Test
    void rateLimitKicksInAfterThreshold() {
        for (int i = 0; i < 5; i++) {
            ToolVerdict ok = engine.judge(new ToolCall("send_email", "a@ourcompany.example", Map.of(), "s1"));
            assertEquals(ToolDecision.REQUIRE_APPROVAL, ok.decision());
        }
        ToolVerdict limited = engine.judge(
                new ToolCall("send_email", "a@ourcompany.example", Map.of(), "s1"));
        assertEquals(ToolDecision.RATE_LIMITED, limited.decision());
    }

    @Test
    void shellToolIsT4AndDeniedOnDangerousCommand() {
        ToolVerdict verdict = engine.judge(
                new ToolCall("execute_shell", "rm -rf /", Map.of("cmd", "rm -rf /"), "s1"));
        assertEquals(ToolDecision.DENY, verdict.decision());
    }
}
