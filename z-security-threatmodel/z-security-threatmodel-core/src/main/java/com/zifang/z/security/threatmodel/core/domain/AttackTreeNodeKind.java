package com.zifang.z.security.threatmodel.core.domain;

/**
 * 攻击树节点类型。
 */
public enum AttackTreeNodeKind {

    /** 叶子：一个原子手段。 */
    LEAF("叶子"),

    /** 与门：所有子节点都要满足。 */
    AND("与门"),

    /** 或门：任一子节点满足即可。 */
    OR("或门");

    private final String label;

    AttackTreeNodeKind(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }
}
