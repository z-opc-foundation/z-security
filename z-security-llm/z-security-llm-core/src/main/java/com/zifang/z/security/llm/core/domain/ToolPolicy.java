package com.zifang.z.security.llm.core.domain;

import java.util.List;
import java.util.Map;

/**
 * 工具策略 —— 一个工具能干什么、到什么程度。
 *
 * @param toolName           工具名
 * @param tier               权限档位
 * @param allowedTargets     允许的作用对象白名单（路径前缀 / 域名 / 表名 …）
 * @param deniedPatterns     参数里的禁止模式（如 {@code ../}、内网 IP、多语句 SQL）
 * @param maxCallsPerMinute  每分钟调用上限（0 = 不限）
 * @param reversible         是否可撤销（可撤销才允许自动执行高风险档）
 * @param parameters         参数说明
 * @param reference          依据条目
 */
public record ToolPolicy(
        String toolName,
        ToolTier tier,
        List<String> allowedTargets,
        List<String> deniedPatterns,
        int maxCallsPerMinute,
        boolean reversible,
        Map<String, String> parameters,
        String reference) {

    public ToolPolicy {
        if (toolName == null || toolName.isBlank()) {
            throw new IllegalArgumentException("工具名不能为空");
        }
        if (tier == null) {
            throw new IllegalArgumentException("工具权限档位不能为空: " + toolName);
        }
        if (maxCallsPerMinute < 0) {
            throw new IllegalArgumentException("调用上限不能为负: " + toolName);
        }
        allowedTargets = allowedTargets == null ? List.of() : List.copyOf(allowedTargets);
        deniedPatterns = deniedPatterns == null ? List.of() : List.copyOf(deniedPatterns);
        parameters = parameters == null ? Map.of() : Map.copyOf(parameters);
    }
}
