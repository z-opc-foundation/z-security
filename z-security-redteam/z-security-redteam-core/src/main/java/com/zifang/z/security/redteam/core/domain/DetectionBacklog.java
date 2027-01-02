package com.zifang.z.security.redteam.core.domain;

import java.util.List;

/**
 * 检测工程 backlog —— 一批待办的集合。
 *
 * @param hypothesisId 关联假设号
 * @param items        待办条目（按优先级降序）
 */
public record DetectionBacklog(String hypothesisId, List<DetectionBacklogItem> items) {

    public DetectionBacklog {
        if (hypothesisId == null || hypothesisId.isBlank()) {
            throw new IllegalArgumentException("假设号不能为空");
        }
        if (items == null) {
            items = List.of();
        }
        items = List.copyOf(items);
    }

    /** 待办数。 */
    public int size() {
        return items.size();
    }

    /** 最高优先级（无待办时返回 0）。 */
    public int topPriority() {
        return items.isEmpty() ? 0 : items.get(0).priority();
    }
}
