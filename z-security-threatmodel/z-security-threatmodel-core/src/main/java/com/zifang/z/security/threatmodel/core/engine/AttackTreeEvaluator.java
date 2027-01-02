package com.zifang.z.security.threatmodel.core.engine;

import com.zifang.z.security.threatmodel.core.domain.AttackPath;
import com.zifang.z.security.threatmodel.core.domain.AttackTree;
import com.zifang.z.security.threatmodel.core.domain.AttackTreeNode;
import com.zifang.z.security.threatmodel.core.domain.AttackTreeNodeKind;

import java.util.ArrayList;
import java.util.List;

/**
 * 攻击树求值器 —— 枚举攻击路径并算可行性。
 *
 * <p>可行性口径：
 * <ul>
 *   <li>叶子：节点自带的可行性（1-10）；</li>
 *   <li>与门（AND）：所有子节点都要满足 ⇒ 可行性取**最小**；</li>
 *   <li>或门（OR）：任一子节点满足即可 ⇒ 可行性取**最大**。</li>
 * </ul>
 *
 * <p>这条口径是攻击树的核心：与门是「最难的那一步决定整条路」，或门是「最容易的那一步决定整条路」。
 * 用错方向会把「最难攻破的路径」排到最前面——正好排反了。
 */
public final class AttackTreeEvaluator {

    /**
     * 枚举全部攻击路径。
     *
     * <p>路径语义（**与门串联、或门分支**）：
     * <ul>
     *   <li>或门（OR）：任一子节点即可 ⇒ 分支，每个子节点各出一条路径；</li>
     *   <li>与门（AND）：所有子节点都必须满足 ⇒ 串联，各子节点的路径做**组合**，
     *       组合后才是完整的一条攻击路径。</li>
     * </ul>
     * 与门做组合会让路径数相乘，所以设了上限——超了就截断并说明，
     * 宁可少列也不要默默算出一堆没人看的路径。
     *
     * @param tree 攻击树
     * @return 路径列表
     */
    public List<AttackPath> paths(AttackTree tree) {
        List<AttackPath> result = new ArrayList<>();
        for (List<AttackTreeNode> branch : branchPaths(tree.root())) {
            result.add(new AttackPath(branch, pathFeasibility(branch)));
        }
        return result;
    }

    /**
     * 一条路径的可行性 = 路径上所有**与门**中最紧的那道约束。
     *
     * <p>与门是「所有子步骤都要满足」⇒ 整条路径被最难的那步卡住；
     * 若路径上没有与门（纯或门链），则取末端的叶子可行性——
     * 这时是「最容易的那一步决定这条路」。
     */
    private int pathFeasibility(List<AttackTreeNode> branch) {
        int min = -1;
        for (AttackTreeNode node : branch) {
            if (node.kind() == AttackTreeNodeKind.AND) {
                int f = feasibility(node);
                min = min < 0 ? f : Math.min(min, f);
            }
        }
        if (min >= 0) {
            return min;
        }
        AttackTreeNode last = branch.get(branch.size() - 1);
        return last.kind() == AttackTreeNodeKind.LEAF ? last.feasibility() : feasibility(last);
    }

    /**
     * 与门的分支组合数上限（防止路径数爆炸）。
     */
    private static final int MAX_BRANCH_COMBINATIONS = 500;

    /**
     * 求一个节点展开后的分支列表。
     *
     * @param node 节点
     * @return 分支列表（每个分支是一条节点链）
     */
    private List<List<AttackTreeNode>> branchPaths(AttackTreeNode node) {
        if (node.kind() == AttackTreeNodeKind.LEAF || node.children().isEmpty()) {
            return List.of(List.of(node));
        }
        if (node.kind() == AttackTreeNodeKind.OR) {
            List<List<AttackTreeNode>> result = new ArrayList<>();
            for (AttackTreeNode child : node.children()) {
                for (List<AttackTreeNode> sub : branchPaths(child)) {
                    List<AttackTreeNode> branch = new ArrayList<>();
                    branch.add(node);
                    branch.addAll(sub);
                    result.add(branch);
                }
            }
            return result;
        }
        // AND：各子分支做组合
        List<List<AttackTreeNode>> combined = List.of(List.of(node));
        for (AttackTreeNode child : node.children()) {
            List<List<AttackTreeNode>> childBranches = branchPaths(child);
            List<List<AttackTreeNode>> next = new ArrayList<>();
            for (List<AttackTreeNode> prefix : combined) {
                for (List<AttackTreeNode> suffix : childBranches) {
                    if (next.size() >= MAX_BRANCH_COMBINATIONS) {
                        break;
                    }
                    List<AttackTreeNode> merged = new ArrayList<>(prefix);
                    merged.addAll(suffix);
                    next.add(merged);
                }
                if (next.size() >= MAX_BRANCH_COMBINATIONS) {
                    break;
                }
            }
            combined = next;
        }
        return combined;
    }

    /**
     * 枚举高可行性路径（可行性 ≥ 阈值）。
     *
     * @param tree      攻击树
     * @param threshold 阈值
     * @return 路径列表
     */
    public List<AttackPath> highFeasibilityPaths(AttackTree tree, int threshold) {
        return paths(tree).stream().filter(p -> p.feasibility() >= threshold).toList();
    }

    /**
     * 路径可行性。
     *
     * @param node 节点
     * @return 可行性 1-10
     */
    public int feasibility(AttackTreeNode node) {
        if (node.kind() == AttackTreeNodeKind.LEAF) {
            return node.feasibility();
        }
        if (node.children().isEmpty()) {
            return node.feasibility();
        }
        int acc = node.kind() == AttackTreeNodeKind.AND ? 10 : 0;
        for (AttackTreeNode child : node.children()) {
            int f = feasibility(child);
            if (node.kind() == AttackTreeNodeKind.AND) {
                acc = Math.min(acc, f);
            } else {
                acc = Math.max(acc, f);
            }
        }
        return acc;
    }

    /**
     * 找出树上标了防御点的节点（防御点即缓解措施应落位的地方）。
     *
     * @param tree 攻击树
     * @return 防御节点标签列表
     */
    public List<String> defensePoints(AttackTree tree) {
        List<String> result = new ArrayList<>();
        collectDefense(tree.root(), tree.defenseNodes(), result);
        return result;
    }

    private void collectDefense(AttackTreeNode node, List<String> defenseIds, List<String> out) {
        if (node == null) {
            return;
        }
        if (defenseIds.contains(node.id())) {
            out.add(node.label());
        }
        for (AttackTreeNode child : node.children()) {
            collectDefense(child, defenseIds, out);
        }
    }
}
