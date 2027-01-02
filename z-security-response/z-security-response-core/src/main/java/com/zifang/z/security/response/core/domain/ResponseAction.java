package com.zifang.z.security.response.core.domain;

import java.util.Map;

/**
 * 响应动作 —— 「做什么、对谁做、要什么参数、要不要审批、能不能撤」。
 *
 * @param id              动作号（剧本内唯一）
 * @param type            动作类型
 * @param target          作用对象（pid / 文件路径 / 地址 / 服务名）
 * @param parameters      参数（键值对）
 * @param requireApproval 是否需要人工审批
 * @param reversible      是否可撤销（可撤销的动作才产出回滚令牌）
 */
public record ResponseAction(
        String id,
        ResponseActionType type,
        String target,
        Map<String, String> parameters,
        boolean requireApproval,
        boolean reversible) {

    public ResponseAction {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("动作号不能为空");
        }
        if (type == null) {
            throw new IllegalArgumentException("动作类型不能为空: " + id);
        }
        if (target == null || target.isBlank()) {
            throw new IllegalArgumentException("动作对象不能为空: " + id);
        }
        parameters = parameters == null ? Map.of() : Map.copyOf(parameters);
    }
}
