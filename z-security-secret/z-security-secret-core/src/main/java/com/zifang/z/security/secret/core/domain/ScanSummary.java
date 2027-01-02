package com.zifang.z.security.secret.core.domain;

import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;

/**
 * 扫描汇总 —— 计数口径（含已忽略项；忽略数单列）。
 *
 * @param files           扫描文件数
 * @param findings        命中总数（含已忽略清单）
 * @param activeFindings  未被忽略的命中数
 * @param ignored         已忽略命中数
 * @param duplicates      被合并的重复出现次数
 * @param bySeverity      按严重级别计数（含已忽略）
 * @param byKind          按凭据类别计数（含已忽略）
 * @param byCertainty     按确定性计数（含已忽略）
 */
public record ScanSummary(
        int files,
        int findings,
        int activeFindings,
        int ignored,
        int duplicates,
        Map<Severity, Integer> bySeverity,
        Map<SecretKind, Integer> byKind,
        Map<Certainty, Integer> byCertainty) {

    public ScanSummary {
        bySeverity = immutableEnumMap(Severity.class, bySeverity);
        byKind = immutableEnumMap(SecretKind.class, byKind);
        byCertainty = immutableEnumMap(Certainty.class, byCertainty);
    }

    private static <E extends Enum<E>> Map<E, Integer> immutableEnumMap(Class<E> type, Map<E, Integer> raw) {
        EnumMap<E, Integer> out = new EnumMap<>(type);
        for (E constant : type.getEnumConstants()) {
            out.put(constant, 0);
        }
        if (raw != null) {
            for (Map.Entry<E, Integer> e : raw.entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    out.put(e.getKey(), e.getValue());
                }
            }
        }
        return Collections.unmodifiableMap(out);
    }

    /** 某个级别的计数（null 当 0）。 */
    public int count(Severity severity) {
        Integer v = bySeverity.get(severity);
        return v == null ? 0 : v;
    }

    /** 某个确定性的计数（null 当 0）。 */
    public int count(Certainty certainty) {
        Integer v = byCertainty.get(certainty);
        return v == null ? 0 : v;
    }
}
