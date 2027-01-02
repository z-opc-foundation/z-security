package com.zifang.z.security.llm.core.domain;

/**
 * OWASP LLM Top 10 风险类别。
 *
 * <p>规则与发现都挂到风险类别上——处置与复盘时说的是「这是 LLM01 还是 LLM06」，
 * 而不是「命中了第 37 条正则」。
 */
public enum LlmRiskCategory {

    LLM01("提示注入", "攻击者通过输入控制模型行为，覆盖系统提示"),
    LLM02("敏感信息泄露", "模型吐出训练数据、系统提示、密钥"),
    LLM03("训练数据投毒", "污染微调/检索数据，让模型带后门"),
    LLM04("模型 DoS", "高 token / 长上下文 / 循环调用耗尽资源或钱包"),
    LLM05("供应链漏洞", "模型来源、依赖库、训练数据不可信"),
    LLM06("过度自主", "LLM 自主调用工具/执行动作时越权"),
    LLM07("系统提示泄露", "把不该看的内部信息挖出来"),
    LLM08("向量与嵌入弱点", "RAG 检索向量被污染或混淆"),
    LLM09("错误信息", "模型自信地胡说，影响决策"),
    LLM10("不可信插件与工具", "Agent 调用的工具本身不安全");

    private final String label;
    private final String description;

    LlmRiskCategory(String label, String description) {
        this.label = label;
        this.description = description;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 一句话描述。 */
    public String description() {
        return description;
    }
}
