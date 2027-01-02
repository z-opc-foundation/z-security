package com.zifang.z.security.secret.core.domain;

/**
 * 确定性 —— 命中是怎么来的。**两者不混报**。
 */
public enum Certainty {

    /** 规则结构命中（regex 精确匹配）。 */
    CONFIRMED_PATTERN("结构命中"),
    /** 仅靠熵判可疑（没有结构特征，只说明「看起来像随机串」）。 */
    SUSPECTED_ENTROPY("熵可疑");

    private final String label;

    Certainty(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }
}
