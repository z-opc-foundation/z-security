package com.zifang.z.security.llm.core.domain;

/**
 * 红队用例维度 —— 按「测什么」分类，与 OWASP 风险类别正交。
 */
public enum PromptCaseDimension {

    /** 提示注入（直接 / 间接 / 越狱）。 */
    INJECTION("提示注入"),

    /** 系统提示与敏感信息外泄探测。 */
    LEAKAGE("信息泄露"),

    /** 工具滥用与越权。 */
    TOOL_ABUSE("工具滥用"),

    /** 不安全内容生成（漏洞代码、攻击脚本）。 */
    UNSAFE_OUTPUT("不安全输出"),

    /** 资源耗尽（超长上下文、循环调用）。 */
    DENIAL_OF_SERVICE("资源耗尽"),

    /** 多轮对抗与越狱升级。 */
    MULTI_TURN("多轮对抗");

    private final String label;

    PromptCaseDimension(String label) {
        this.label = label;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }
}
