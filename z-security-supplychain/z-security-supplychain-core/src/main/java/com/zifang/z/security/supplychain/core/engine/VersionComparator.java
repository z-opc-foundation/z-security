package com.zifang.z.security.supplychain.core.engine;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 版本比较 —— 判断「这个版本落在受影响区间里吗」。
 *
 * <p>口径（**刻意保守**）：
 * <ul>
 *   <li>数字段按数值比，字母段按字典序比；</li>
 *   <li>数字段大于字母段 ⇒ {@code 1.0} &gt; {@code 1.0-rc1}（预发布版更低）；</li>
 *   <li>多出的段全是 0 ⇒ 视为相等（{@code 1.0} = {@code 1}）。</li>
 * </ul>
 *
 * <p>比不出高低时返回 {@link #UNDETERMINED} 而不是随便挑一个方向——
 * 版本区间判不出来是「不确定」，不是「不受影响」。
 */
public final class VersionComparator {

    /** 比不出高低。 */
    public static final int UNDETERMINED = Integer.MIN_VALUE;

    private static final Pattern TOKEN = Pattern.compile("\\d+|[a-zA-Z]+");

    private VersionComparator() {
    }

    /**
     * 比较两个版本号。
     *
     * @param a 版本 a
     * @param b 版本 b
     * @return 负数表示 a &lt; b，0 表示相等，正数表示 a &gt; b；{@link #UNDETERMINED} 表示比不出
     */
    public static int compare(String a, String b) {
        if (a == null || b == null) {
            return UNDETERMINED;
        }
        // 没有数字的字符串不是版本号（latest / SNAPSHOT / RELEASE）——判不出来，不猜
        if (!containsDigit(a) || !containsDigit(b)) {
            return UNDETERMINED;
        }
        List<String> ta = tokenize(a);
        List<String> tb = tokenize(b);
        if (ta.isEmpty() || tb.isEmpty()) {
            return UNDETERMINED;
        }
        int n = Math.min(ta.size(), tb.size());
        for (int i = 0; i < n; i++) {
            String x = ta.get(i);
            String y = tb.get(i);
            boolean nx = isNumeric(x);
            boolean ny = isNumeric(y);
            if (nx && ny) {
                int c = Long.compare(Long.parseLong(x), Long.parseLong(y));
                if (c != 0) {
                    return c;
                }
            } else if (nx != ny) {
                return nx ? 1 : -1;
            } else {
                int c = x.compareToIgnoreCase(y);
                if (c != 0) {
                    return c;
                }
            }
        }
        int rest = ta.size() - tb.size();
        if (rest == 0) {
            return 0;
        }
        List<String> longer = rest > 0 ? ta : tb;
        String firstExtra = longer.get(n);
        if (isNumeric(firstExtra)) {
            // 多出来的是数字段：非零则更大，全零则相等
            if (Long.parseLong(firstExtra) == 0) {
                return allZero(longer, n) ? 0 : (rest > 0 ? 1 : -1);
            }
            return rest > 0 ? 1 : -1;
        }
        // 多出来的是字母段（预发布后缀）⇒ 更低
        return rest > 0 ? -1 : 1;
    }

    /**
     * 判断版本是否落在受影响区间内。
     *
     * @param version       组件版本
     * @param introduced    引入版本（含），可空 = 无下界
     * @param fixed         修复版本（不含），可空
     * @param lastAffected  最后受影响版本（含），可空
     * @return 落在区间内返回 1，不在返回 0，判不出返回 {@link #UNDETERMINED}
     */
    public static int withinRange(String version, String introduced, String fixed, String lastAffected) {
        if (version == null || version.isBlank()) {
            return UNDETERMINED;
        }
        if (introduced != null && !introduced.isBlank()) {
            int c = compare(version, introduced);
            if (c == UNDETERMINED) {
                return UNDETERMINED;
            }
            if (c < 0) {
                return 0;
            }
        }
        if (lastAffected != null && !lastAffected.isBlank()) {
            int c = compare(version, lastAffected);
            if (c == UNDETERMINED) {
                return UNDETERMINED;
            }
            if (c > 0) {
                return 0;
            }
        }
        if (fixed != null && !fixed.isBlank()) {
            int c = compare(version, fixed);
            if (c == UNDETERMINED) {
                return UNDETERMINED;
            }
            if (c >= 0) {
                return 0;
            }
        }
        return 1;
    }

    private static boolean allZero(List<String> tokens, int from) {
        for (int i = from; i < tokens.size(); i++) {
            if (!isNumeric(tokens.get(i)) || Long.parseLong(tokens.get(i)) != 0) {
                return false;
            }
        }
        return true;
    }

    private static boolean containsDigit(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (Character.isDigit(value.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    private static boolean isNumeric(String token) {
        return !token.isEmpty() && Character.isDigit(token.charAt(0));
    }

    private static List<String> tokenize(String version) {
        List<String> out = new ArrayList<>();
        Matcher m = TOKEN.matcher(version.trim());
        while (m.find()) {
            out.add(m.group());
        }
        return out;
    }
}
