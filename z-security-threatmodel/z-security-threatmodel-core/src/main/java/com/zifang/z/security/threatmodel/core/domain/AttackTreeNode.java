package com.zifang.z.security.threatmodel.core.domain;

import java.util.List;

/**
 * 攻击树节点 —— 目标驱动的路径分解。
 *
 * @param id          节点号
 * @param label       节点描述
 * @param kind        节点类型（叶子 / 与门 / 或门）
 * @param feasibility 可行性 1-10（叶子的可行性；与或门由子节点推导）
 * @param children    子节点
 */
public record AttackTreeNode(String id, String label, AttackTreeNodeKind kind, int feasibility, List<AttackTreeNode> children) {

    public AttackTreeNode {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("节点号不能为空");
        }
        if (label == null || label.isBlank()) {
            throw new IllegalArgumentException("节点描述不能为空: " + id);
        }
        if (kind == null) {
            throw new IllegalArgumentException("节点类型不能为空: " + id);
        }
        if (feasibility < 0 || feasibility > 10) {
            throw new IllegalArgumentException("可行性必须在 0-10: " + id);
        }
        children = children == null ? List.of() : List.copyOf(children);
        if (kind == AttackTreeNodeKind.LEAF && !children.isEmpty()) {
            throw new IllegalArgumentException("叶子节点不能有子节点: " + id);
        }
        if (kind != AttackTreeNodeKind.LEAF && children.isEmpty()) {
            throw new IllegalArgumentException("与/或门必须带子节点: " + id);
        }
    }

    /** 便捷构造叶子。 */
    public static AttackTreeNode leaf(String id, String label, int feasibility) {
        return new AttackTreeNode(id, label, AttackTreeNodeKind.LEAF, feasibility, List.of());
    }
}
