package com.zifang.z.security.threatmodel.core.domain;

import java.util.List;

/**
 * 攻击树 —— 以攻击者目标为根的路径分解。
 *
 * @param id         攻击树号
 * @param goal       攻击者目标（如「获取管理员权限」）
 * @param root       根节点
 * @param defenseNodes 防御节点标记（哪些节点是防御点）
 */
public record AttackTree(String id, String goal, AttackTreeNode root, List<String> defenseNodes) {

    public AttackTree {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("攻击树号不能为空");
        }
        if (goal == null || goal.isBlank()) {
            throw new IllegalArgumentException("攻击目标不能为空: " + id);
        }
        if (root == null) {
            throw new IllegalArgumentException("攻击树必须有根节点: " + id);
        }
        defenseNodes = defenseNodes == null ? List.of() : List.copyOf(defenseNodes);
    }
}
