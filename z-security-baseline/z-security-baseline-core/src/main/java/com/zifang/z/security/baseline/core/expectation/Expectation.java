package com.zifang.z.security.baseline.core.expectation;

import java.util.Arrays;
import com.zifang.util.core.lang.StringUtil;
import java.util.Locale;

/**
 * 期望判定式 —— 规则里 {@code expect} 字段的解析与匹配。
 *
 * <p>支持写法：
 * <pre>
 *   equals:X          实际值等于 X
 *   notEquals:X       实际值不等于 X
 *   contains:X        实际值（含多行）含 X
 *   notContains:X     实际值（含多行）不含 X
 *   anyOf:A|B|C       实际值命中其中之一
 *   max:N             实际值为数字且 ≤ N
 *   min:N             实际值为数字且 ≥ N
 *   present           实际值非空
 *   absent            实际值为空
 * </pre>
 *
 * <p>比较一律**大小写不敏感**、并先 trim —— 配置项大小写差异不该变成合规差异。
 */
public final class Expectation {

    /** 判定算子。 */
    private enum Op {
        EQUALS,
        NOT_EQUALS,
        CONTAINS,
        NOT_CONTAINS,
        ANY_OF,
        MAX,
        MIN,
        PRESENT,
        ABSENT
    }

    private final Op op;
    private final String value;

    private Expectation(Op op, String value) {
        this.op = op;
        this.value = value;
    }

    /**
     * 解析判定式。
     *
     * @param spec 判定式原文（空串按 {@code present} 处理）
     * @return 解析结果
     */
    public static Expectation parse(String spec) {
        String raw = StringUtil.trimToEmpty(spec);
        if (raw.isEmpty()) {
            return new Expectation(Op.PRESENT, null);
        }
        int sep = raw.indexOf(':');
        if (sep < 0) {
            return switch (raw.toLowerCase(Locale.ROOT)) {
                case "present" -> new Expectation(Op.PRESENT, null);
                case "absent" -> new Expectation(Op.ABSENT, null);
                default -> new Expectation(Op.EQUALS, raw);
            };
        }
        String head = raw.substring(0, sep).trim().toLowerCase(Locale.ROOT);
        String tail = raw.substring(sep + 1).trim();
        return switch (head) {
            case "equals", "eq" -> new Expectation(Op.EQUALS, tail);
            case "notequals", "ne" -> new Expectation(Op.NOT_EQUALS, tail);
            case "contains" -> new Expectation(Op.CONTAINS, tail);
            case "notcontains" -> new Expectation(Op.NOT_CONTAINS, tail);
            case "anyof" -> new Expectation(Op.ANY_OF, tail);
            case "max" -> new Expectation(Op.MAX, tail);
            case "min" -> new Expectation(Op.MIN, tail);
            case "present" -> new Expectation(Op.PRESENT, null);
            case "absent" -> new Expectation(Op.ABSENT, null);
            default -> throw new IllegalArgumentException("不支持的判定式: " + spec);
        };
    }

    /**
     * 判定实际值是否满足期望。
     *
     * @param actual 实测值（null 视为空）
     * @return 满足返回 true
     */
    public boolean matches(String actual) {
        String normalized = StringUtil.trimToEmpty(actual);
        switch (op) {
            case PRESENT:
                return !normalized.isEmpty();
            case ABSENT:
                return normalized.isEmpty();
            case EQUALS:
                return normalized.equalsIgnoreCase(value);
            case NOT_EQUALS:
                return !normalized.equalsIgnoreCase(value);
            case CONTAINS:
                return contains(normalized, value);
            case NOT_CONTAINS:
                return !contains(normalized, value);
            case ANY_OF:
                return Arrays.stream(value.split("\\|"))
                        .map(String::trim)
                        .anyMatch(candidate -> normalized.equalsIgnoreCase(candidate));
            case MAX:
                return asNumber(normalized) <= asNumber(value);
            case MIN:
                return asNumber(normalized) >= asNumber(value);
            default:
                return false;
        }
    }

    /** 多行实际值：任一行含关键字即算含（命令输出常常一行一条）。 */
    private static boolean contains(String actual, String keyword) {
        if (actual.isEmpty() || keyword == null || keyword.isEmpty()) {
            return false;
        }
        return actual.toLowerCase(Locale.ROOT).contains(keyword.toLowerCase(Locale.ROOT));
    }

    private static double asNumber(String value) {
        try {
            return Double.parseDouble(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("判定式要求数值，实际拿到: " + value, e);
        }
    }

    /** 判定式原文（报告回显用）。 */
    public String spec() {
        return value == null ? op.name().toLowerCase(Locale.ROOT) : op.name().toLowerCase(Locale.ROOT) + ":" + value;
    }
}
