package com.zifang.z.security.llm.core.domain;

/**
 * 工具调用判定结论。
 *
 * @param toolName   工具名
 * @param decision   判定
 * @param reason     理由（人可读）
 * @param policy     命中的策略（若命中）
 * @param tier       命中的权限档位（若命中）
 */
public record ToolVerdict(
        String toolName,
        ToolDecision decision,
        String reason,
        ToolPolicy policy,
        ToolTier tier) {
}
