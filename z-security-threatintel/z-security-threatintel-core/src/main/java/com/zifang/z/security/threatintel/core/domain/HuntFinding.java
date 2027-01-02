package com.zifang.z.security.threatintel.core.domain;

import java.util.List;

/**
 * 一次狩猎的发现。
 *
 * @param queryId      查询号
 * @param title        查询标题
 * @param eventIds     命中的事件 id
 * @param count        命中条数
 * @param windowMinutes 时间窗（分钟）
 * @param detail       说明
 */
public record HuntFinding(
        String queryId,
        String title,
        List<String> eventIds,
        int count,
        int windowMinutes,
        String detail) {

    public HuntFinding {
        eventIds = eventIds == null ? List.of() : List.copyOf(eventIds);
    }
}
