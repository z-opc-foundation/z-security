package com.zifang.z.security.detect.core.domain;

/**
 * 命中条件 —— 字段 + 算子 + 取值。
 *
 * <p>字段名支持两类：事件自身字段（{@code category} / {@code action} / {@code subject} /
 * {@code object} / {@code outcome} / {@code deviceId}）与属性字段（{@code attributes.xxx}）。
 */
public record Condition(String field, Operator operator, String value) {

    /** 条件算子。 */
    public enum Operator {
        EQUALS,
        NOT_EQUALS,
        CONTAINS,
        NOT_CONTAINS,
        REGEX,
        EXISTS,
        STARTS_WITH,
        ENDS_WITH
    }

    public Condition {
        if (field == null || field.isBlank()) {
            throw new IllegalArgumentException("条件字段不能为空");
        }
        if (operator == null) {
            throw new IllegalArgumentException("条件算子不能为空: " + field);
        }
        value = value == null ? "" : value;
    }

    /** 便捷构造：等值条件。 */
    public static Condition equals(String field, String value) {
        return new Condition(field, Operator.EQUALS, value);
    }
}
