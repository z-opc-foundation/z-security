package com.zifang.z.security.llm.core.domain;

/**
 * 护栏挂载点 —— 守卫插在 LLM 应用的哪一段。
 *
 * <p>纵深防御的每一层都要设防：输入未进模型前、检索内容交给模型前、模型输出后、
 * 工具调用发起前。挂载点不同，规则集不同，处置也不同。
 */
public enum GuardrailPoint {

    /** 用户输入进入模型前。 */
    INPUT("输入侧"),

    /** 检索增强内容交给模型前（间接注入的主战场）。 */
    RETRIEVAL("检索侧"),

    /** 模型输出交付给用户或下游前。 */
    OUTPUT("输出侧"),

    /** Agent 发起工具调用前。 */
    TOOL_CALL("工具调用侧");

    private final String label;

    GuardrailPoint(String label) {
        this.label = label;
    }

    /** 中文标签（报告用）。 */
    public String label() {
        return label;
    }
}
