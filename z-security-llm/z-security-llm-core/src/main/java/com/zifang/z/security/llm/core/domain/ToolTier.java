package com.zifang.z.security.llm.core.domain;

/**
 * 工具权限档位 —— Agent 调用工具的风险分级。
 *
 * <p>档位决定「要不要人工确认」，不决定「能不能调」——
 * 能不能调看白名单，能不能自动放行看档位。
 */
public enum ToolTier {

    /** 只读查询。低风险，自动执行。 */
    T1("只读", "直接执行，记日志"),

    /** 写操作但影响面小。中风险，限速 + 提示。 */
    T2("低风险写", "限速执行 + 摘要提示"),

    /** 写操作影响外部。高风险，必须人工确认（HITL）。 */
    T3("高风险写", "HITL 强制确认"),

    /** 执行任意命令 / 改 IAM / 跨账户。极高风险，双人审批 + 审计。 */
    T4("高危命令", "强制审批 + 审计");

    private final String label;
    private final String control;

    ToolTier(String label, String control) {
        this.label = label;
        this.control = control;
    }

    /** 中文标签。 */
    public String label() {
        return label;
    }

    /** 控制口径。 */
    public String control() {
        return control;
    }

    /** 该档位是否必须人工确认。 */
    public boolean requiresHumanApproval() {
        return this == T3 || this == T4;
    }
}
