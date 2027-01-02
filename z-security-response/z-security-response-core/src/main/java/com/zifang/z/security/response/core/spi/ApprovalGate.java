package com.zifang.z.security.response.core.spi;

/**
 * 审批闸门 —— 人工放行才执行的动作。
 *
 * <p>默认实现恒为「不批准」（{@link #DENY_ALL}）：**默认安全**。
 * 宿主接入审批流（工单、值班、确认弹窗）后替换本实现。
 */
public interface ApprovalGate {

    /** 恒不批准的闸门（默认）。 */
    ApprovalGate DENY_ALL = (actionId, target) -> false;

    /**
     * 该动作是否已获批。
     *
     * @param actionId 动作号
     * @param target   作用对象
     * @return 已批准返回 true
     */
    boolean isApproved(String actionId, String target);
}
