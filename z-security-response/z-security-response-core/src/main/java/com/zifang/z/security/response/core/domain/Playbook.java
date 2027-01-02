package com.zifang.z.security.response.core.domain;

import java.util.List;

/**
 * 处置剧本 —— 一串按序执行的动作。
 *
 * <p>剧本是**声明式**的（YAML 描述），执行由引擎按序驱动；这样「先取证、再隔离、最后封禁」
 * 这种顺序要求写在剧本里，而不是散在代码里。
 *
 * @param id          剧本号
 * @param title       标题
 * @param description 适用场景说明
 * @param steps       动作序列（按序执行）
 * @param references  依据条目
 */
public record Playbook(
        String id,
        String title,
        String description,
        List<ResponseAction> steps,
        List<String> references) {

    public Playbook {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("剧本号不能为空");
        }
        if (steps == null || steps.isEmpty()) {
            throw new IllegalArgumentException("剧本必须至少有一个动作: " + id);
        }
        steps = List.copyOf(steps);
        references = references == null ? List.of() : List.copyOf(references);
    }
}
