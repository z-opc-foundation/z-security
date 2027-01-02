package com.zifang.z.security.threatintel.core.domain;

/**
 * 狩猎查询 —— 「带着假设去翻历史数据」。
 *
 * @param queryId      查询号
 * @param title        标题（写清假设）
 * @param category     限定事件类别（空 = 不限）
 * @param field        匹配字段（object / subject / attributes.xxx）
 * @param operator     算子（EQUALS / CONTAINS）
 * @param value        取值
 * @param windowMinutes 时间窗（分钟）
 */
public record HuntQuery(
        String queryId,
        String title,
        String category,
        String field,
        Operator operator,
        String value,
        int windowMinutes) {

    /** 匹配算子。 */
    public enum Operator {
        EQUALS,
        CONTAINS
    }

    public HuntQuery {
        if (queryId == null || queryId.isBlank()) {
            throw new IllegalArgumentException("查询号不能为空");
        }
        if (operator == null) {
            throw new IllegalArgumentException("查询算子不能为空: " + queryId);
        }
        value = value == null ? "" : value;
    }
}
