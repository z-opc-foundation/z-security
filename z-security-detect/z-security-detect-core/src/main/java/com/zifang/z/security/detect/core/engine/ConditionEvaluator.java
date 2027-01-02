package com.zifang.z.security.detect.core.engine;

import com.zifang.z.security.detect.core.domain.Condition;
import com.zifang.z.security.detect.core.domain.EndpointEvent;

import java.util.Locale;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * 条件求值 —— 把一条规则条件落到一个事件上。
 *
 * <p>取值来源：事件自身字段或 {@code attributes.xxx}。取值不到时**一律判不满足**：
 * 事实缺失不能当「满足」也不能当「不满足地猜」，判不满足 ⇒ 不命中 ⇒ 不出告警，
 * 比凭缺失事实编出告警安全（漏报可查，误报伤信任）。
 */
public final class ConditionEvaluator {

    private ConditionEvaluator() {
    }

    /**
     * 判断事件是否满足条件。
     *
     * @param condition 条件
     * @param event     事件
     * @return 满足返回 true
     */
    public static boolean matches(Condition condition, EndpointEvent event) {
        String actual = valueOf(condition.field(), event);
        switch (condition.operator()) {
            case EXISTS:
                return actual != null && !actual.isBlank();
            case EQUALS:
                return actual != null && actual.equalsIgnoreCase(condition.value());
            case NOT_EQUALS:
                return actual == null || !actual.equalsIgnoreCase(condition.value());
            case CONTAINS:
                return actual != null && actual.toLowerCase(Locale.ROOT).contains(condition.value().toLowerCase(Locale.ROOT));
            case NOT_CONTAINS:
                return actual == null || !actual.toLowerCase(Locale.ROOT).contains(condition.value().toLowerCase(Locale.ROOT));
            case STARTS_WITH:
                return actual != null && actual.toLowerCase(Locale.ROOT).startsWith(condition.value().toLowerCase(Locale.ROOT));
            case ENDS_WITH:
                return actual != null && actual.toLowerCase(Locale.ROOT).endsWith(condition.value().toLowerCase(Locale.ROOT));
            case REGEX:
                return actual != null && regexMatches(condition.value(), actual);
            default:
                return false;
        }
    }

    /** 取字段值；取不到返回 {@code null}。 */
    static String valueOf(String field, EndpointEvent event) {
        if (field == null) {
            return null;
        }
        return switch (field) {
            case "category" -> event.category() == null ? null : event.category().name();
            case "action" -> event.action();
            case "subject" -> event.subject();
            case "object" -> event.object();
            case "outcome" -> event.outcome();
            case "deviceId" -> event.deviceId();
            case "eventId" -> event.eventId();
            default -> {
                if (field.startsWith("attributes.")) {
                    yield event.attributes().get(field.substring("attributes.".length()));
                }
                yield null;
            }
        };
    }

    private static boolean regexMatches(String regex, String actual) {
        try {
            return Pattern.compile(regex, Pattern.CASE_INSENSITIVE).matcher(actual).find();
        } catch (PatternSyntaxException e) {
            return false;
        }
    }
}
