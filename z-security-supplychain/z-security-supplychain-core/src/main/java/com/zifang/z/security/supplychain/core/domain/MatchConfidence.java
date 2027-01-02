package com.zifang.z.security.supplychain.core.domain;

/**
 * 匹配置信度 —— 「这个组件到底受不受影响」的把握程度。
 *
 * <p>三档而不是一档：版本区间能算 ⇒ 精确；
 * 只能对上名字但版本算不出来 ⇒ **不确定**（不是「受影响」也不是「不受影响」）。
 * 把「不确定」硬判成「受影响」会制造假阳性，硬判成「不受影响」会漏——
 * 所以单列一档。
 */
public enum MatchConfidence {

    /** 精确：组件版本落在受影响区间内。 */
    EXACT("精确命中"),
    /** 不确定：组件名对得上，但版本区间判不出来。 */
    UNDETERMINED("不确定"),
    /** 不受影响：版本明确在受影响区间之外。 */
    NOT_AFFECTED("不受影响");

    private final String label;

    MatchConfidence(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 是否算作一条待处置的发现。 */
    public boolean actionable() {
        return this != NOT_AFFECTED;
    }
}
