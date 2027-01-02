package com.zifang.z.security.response.core.domain;

import java.time.Instant;

/**
 * 动作执行结果。
 *
 * @param actionId  动作号
 * @param type      动作类型
 * @param target    作用对象
 * @param status    执行状态
 * @param message   结果说明（失败原因 / 降级说明）
 * @param executedAt 执行时间
 * @param undoToken 回滚令牌（可撤销动作才有；凭它可回退）
 */
public record ActionResult(
        String actionId,
        ResponseActionType type,
        String target,
        ActionStatus status,
        String message,
        Instant executedAt,
        String undoToken) {

    public ActionResult {
        message = message == null ? "" : message;
    }

    /** 是否成功。 */
    public boolean succeeded() {
        return status == ActionStatus.SUCCESS;
    }

    /** 是否拿到回滚令牌。 */
    public boolean reversible() {
        return undoToken != null && !undoToken.isBlank();
    }
}
