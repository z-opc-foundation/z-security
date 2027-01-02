package com.zifang.z.security.llm.core.domain;

/**
 * 工具调用判定 —— 放行 / 限速 / 需人工确认 / 拒绝。
 */
public enum ToolDecision {

    /** 允许执行。 */
    ALLOW("允许执行"),

    /** 允许但被限速（超了每分钟上限）。 */
    RATE_LIMITED("超限速"),

    /** 需人工确认后才执行。 */
    REQUIRE_APPROVAL("需人工确认"),

    /** 拒绝执行。 */
    DENY("拒绝");

    private final String label;

    ToolDecision(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 是否放行执行。 */
    public boolean executable() {
        return this == ALLOW;
    }
}
