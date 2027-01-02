package com.zifang.z.security.redteam.core.engine;

import com.zifang.z.security.redteam.core.domain.AttackPath;
import com.zifang.z.security.redteam.core.domain.CoverageStatus;
import com.zifang.z.security.redteam.core.domain.Tactic;
import com.zifang.z.security.redteam.core.domain.ThreatHypothesis;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AttackPathPlannerTest {

    private final ThreatProfileCatalog catalog = ThreatProfileCatalog.builtin();
    private final AttackPathPlanner planner = new AttackPathPlanner(catalog);

    private static ThreatHypothesis hypothesis(String... techniques) {
        return new ThreatHypothesis("H-T", "测试假设", "PROF-RANSOMWARE", "描述",
                List.of(techniques), List.of("信号"), List.of("判定标准"), 5);
    }

    @Test
    void stepsFollowAttackChainOrder() {
        // T1486（Impact）应排在 T1566（Initial Access）之后。
        AttackPath path = planner.plan(hypothesis("T1486", "T1566"), List.of());
        assertEquals(2, path.stepCount());
        assertEquals("T1566", path.steps().get(0).technique());
        assertEquals("T1486", path.steps().get(1).technique());
        assertEquals(1, path.steps().get(0).sequence());
        assertEquals(2, path.steps().get(1).sequence());
    }

    @Test
    void tacticOrderMatchesKillChain() {
        assertTrue(Tactic.INITIAL_ACCESS.order() < Tactic.EXECUTION.order());
        assertTrue(Tactic.EXECUTION.order() < Tactic.PERSISTENCE.order());
        assertTrue(Tactic.LATERAL_MOVEMENT.order() < Tactic.IMPACT.order());
    }

    @Test
    void uncoveredStepRequiresApproval() {
        AttackPath path = planner.plan(hypothesis("T1003"), List.of());
        assertTrue(path.steps().get(0).requiresApproval());
        assertEquals(CoverageStatus.UNCOVERED, path.steps().get(0).coverage());
    }

    @Test
    void everyPathCarriesAuthorizationBoundary() {
        AttackPath path = planner.plan(hypothesis("T1059"), List.of());
        assertFalse(path.boundary().isBlank());
        assertTrue(path.boundary().contains("授权"));
        assertTrue(path.boundary().contains("不含利用代码"));
    }

    @Test
    void unknownTechniqueIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> planner.plan(hypothesis("T0000"), List.of()));
    }

    @Test
    void stepObjectiveIsVerificationNotExploitation() {
        AttackPath path = planner.plan(hypothesis("T1059"), List.of());
        String objective = path.steps().get(0).objective();
        assertTrue(objective.contains("观察"));
    }
}
