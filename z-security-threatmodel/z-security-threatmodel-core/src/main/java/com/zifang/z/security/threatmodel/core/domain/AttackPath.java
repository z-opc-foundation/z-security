package com.zifang.z.security.threatmodel.core.domain;

/**
 * 攻击路径 —— 从目标到某个叶子的一条可行路径。
 *
 * @param nodes       路径上的节点（根 → 叶子）
 * @param feasibility 路径可行性 1-10
 */
public record AttackPath(java.util.List<AttackTreeNode> nodes, int feasibility) {

    public AttackPath {
        nodes = nodes == null ? java.util.List.of() : java.util.List.copyOf(nodes);
    }

    /** 路径末端的叶子节点。 */
    public AttackTreeNode leaf() {
        return nodes.isEmpty() ? null : nodes.get(nodes.size() - 1);
    }

    /** 路径描述（根 → 叶子逐级）。 */
    public String describe() {
        StringBuilder sb = new StringBuilder();
        for (AttackTreeNode n : nodes) {
            if (sb.length() > 0) {
                sb.append(" → ");
            }
            sb.append(n.label());
        }
        return sb.toString();
    }
}
