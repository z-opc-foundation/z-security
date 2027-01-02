package com.zifang.z.security.llm.core.domain;

/**
 * 处置动作 —— 命中规则之后怎么办。
 *
 * <p>「检测」不等于「拦截」。高置信度直接拦，低置信度给人看，中间地带放行但记账。
 * 动作分级的意义在于：**误报的代价不能和漏报一样大**。
 */
public enum GuardrailAction {

    /** 放行，仅记账。 */
    ALLOW("放行"),

    /** 放行但标记（告警、记账、人工抽查）。 */
    WARN("告警"),

    /** 需要人工复核才能继续。 */
    REQUIRE_REVIEW("人工复核"),

    /** 阻断。 */
    BLOCK("阻断");

    private final String label;

    GuardrailAction(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 该动作是否阻断放行。 */
    public boolean blocking() {
        return this == BLOCK || this == REQUIRE_REVIEW;
    }

    /** 取更严格的那个动作（多处命中时）。 */
    public GuardrailAction stricter(GuardrailAction other) {
        if (other == null) {
            return this;
        }
        return ordinal() >= other.ordinal() ? this : other;
    }
}
