package com.zifang.z.security.threatmodel.core.engine;

import com.zifang.z.security.threatmodel.core.domain.AttackPath;
import com.zifang.z.security.threatmodel.core.domain.AttackTree;
import com.zifang.z.security.threatmodel.core.domain.AttackTreeNode;
import com.zifang.z.security.threatmodel.core.domain.AttackTreeNodeKind;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AttackTreeEvaluatorTest {

    private final AttackTreeEvaluator evaluator = new AttackTreeEvaluator();

    private static AttackTree sampleTree() {
        AttackTreeNode leafA = AttackTreeNode.leaf("n1", "利用未修补漏洞", 8);
        AttackTreeNode leafB = AttackTreeNode.leaf("n2", "弱口令爆破", 6);
        AttackTreeNode leafC = AttackTreeNode.leaf("n3", "社会工程", 3);
        AttackTreeNode orGate = new AttackTreeNode("n4", "取得初始访问", AttackTreeNodeKind.OR, 0,
                List.of(leafA, leafB, leafC));
        AttackTreeNode leafD = AttackTreeNode.leaf("n5", "本地提权", 7);
        AttackTreeNode andGate = new AttackTreeNode("n6", "获得管理员权限", AttackTreeNodeKind.AND, 0,
                List.of(orGate, leafD));
        return new AttackTree("AT-001", "获得管理员权限", andGate, List.of("n5"));
    }

    @Test
    void orGateTakesMaxFeasibility() {
        AttackTree tree = sampleTree();
        AttackTreeNode orGate = tree.root().children().get(0);
        assertEquals(8, evaluator.feasibility(orGate));
    }

    @Test
    void andGateTakesMinFeasibility() {
        assertEquals(7, evaluator.feasibility(sampleTree().root()));
    }

    @Test
    void pathsAreEnumeratedToLeaves() {
        List<AttackPath> paths = evaluator.paths(sampleTree());
        assertEquals(3, paths.size());
        for (AttackPath p : paths) {
            assertEquals("n5", p.leaf().id());
        }
    }

    @Test
    void highFeasibilityFilterWorks() {
        List<AttackPath> paths = evaluator.highFeasibilityPaths(sampleTree(), 7);
        assertEquals(3, paths.size());
        assertTrue(paths.stream().allMatch(p -> p.feasibility() >= 7));
    }

    @Test
    void pureOrTreeKeepsPerPathFeasibility() {
        AttackTreeNode leafA = AttackTreeNode.leaf("m1", "手段甲", 8);
        AttackTreeNode leafB = AttackTreeNode.leaf("m2", "手段乙", 3);
        AttackTreeNode or = new AttackTreeNode("m0", "或", AttackTreeNodeKind.OR, 0, List.of(leafA, leafB));
        List<AttackPath> paths = evaluator.paths(new AttackTree("AT-002", "目标", or, List.of()));
        assertEquals(2, paths.size());
        assertEquals(8, paths.get(0).feasibility());
        assertEquals(3, paths.get(1).feasibility());
    }

    @Test
    void defensePointsAreLocated() {
        assertEquals(List.of("本地提权"), evaluator.defensePoints(sampleTree()));
    }

    @Test
    void pathDescriptionReadsAsChain() {
        AttackPath path = evaluator.paths(sampleTree()).get(0);
        assertTrue(path.describe().contains("→"));
        assertTrue(path.describe().contains("获得管理员权限"));
    }
}
