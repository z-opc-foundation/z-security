package com.zifang.z.security.vuln.core.domain;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * SLA 策略 —— {@code Severity × AssetCriticality → 处置天数}（自然日）。
 *
 * <p>口径（写死如下）：
 * <ul>
 *   <li>天数按 <b>严重级别 × 资产关键度</b> 查表；</li>
 *   <li><b>KEV 或 exploitAvailable 命中任一项 ⇒ SLA 减半、向上取整</b>（{@code ceil(days / 2)}，最少 1 天）；
 *       两项同时命中只减一次（不叠乘）—— 缩短的是处置窗口，<b>不改 CVSS、不改级别</b>；</li>
 *   <li><b>UNKNOWN（无 CVSS）⇒ 不自动给 SLA</b>（{@link #dueAt} 返回 null，报告单列「未定级待处置」）；</li>
 *   <li>到期时间 = 分诊时刻 + 天数（自然日，见 {@link ChronoUnit#DAYS}）。</li>
 * </ul>
 */
public final class SlaPolicy {

    /** 缩短规则说明（报告/样例接口原样输出）。 */
    public static final String SHORTEN_RULE =
            "KEV 或 exploitAvailable 命中任一项 ⇒ SLA 天数减半并向上取整（至少 1 天）；两项同时命中只减一次；"
                    + "缩短 SLA 不改 CVSS、不改级别。无 CVSS（UNKNOWN）⇒ 不自动给 SLA（dueAt=null），"
                    + "单列「未定级待处置」，不参与 SLA 达成率分母。";

    private final Map<Severity, Map<AssetCriticality, Integer>> days;

    public SlaPolicy(Map<Severity, Map<AssetCriticality, Integer>> days) {
        if (days == null || days.isEmpty()) {
            throw new IllegalArgumentException("SLA 策略表不能为空");
        }
        Map<Severity, Map<AssetCriticality, Integer>> copy = new EnumMap<>(Severity.class);
        for (Map.Entry<Severity, Map<AssetCriticality, Integer>> e : days.entrySet()) {
            copy.put(e.getKey(), new EnumMap<>(e.getValue()));
        }
        this.days = copy;
    }

    /**
     * 内置 SLA 表（自然日）：
     *
     * <pre>
     *             asset HIGH  MEDIUM  LOW
     * CRITICAL          7      15    30
     * HIGH             15      30    45
     * MEDIUM           30      45    60
     * LOW              60      90   120
     * UNKNOWN         ——      ——    ——   （无 CVSS 不自动给 SLA）
     * </pre>
     */
    public static SlaPolicy builtin() {
        Map<Severity, Map<AssetCriticality, Integer>> table = new EnumMap<>(Severity.class);
        table.put(Severity.CRITICAL, row(7, 15, 30));
        table.put(Severity.HIGH, row(15, 30, 45));
        table.put(Severity.MEDIUM, row(30, 45, 60));
        table.put(Severity.LOW, row(60, 90, 120));
        return new SlaPolicy(table);
    }

    private static Map<AssetCriticality, Integer> row(int high, int medium, int low) {
        Map<AssetCriticality, Integer> row = new EnumMap<>(AssetCriticality.class);
        row.put(AssetCriticality.HIGH, high);
        row.put(AssetCriticality.MEDIUM, medium);
        row.put(AssetCriticality.LOW, low);
        return row;
    }

    /**
     * 查 SLA 天数。
     *
     * @param severity       派生级别
     * @param criticality    资产关键度
     * @param kev            是否 CISA KEV
     * @param exploitAvailable 是否有可用利用
     * @return 处置天数；UNKNOWN 或未配置 ⇒ null（不自动给 SLA）
     */
    public Integer slaDays(Severity severity, AssetCriticality criticality, boolean kev, boolean exploitAvailable) {
        if (severity == null || severity == Severity.UNKNOWN || criticality == null) {
            return null;
        }
        Map<AssetCriticality, Integer> row = days.get(severity);
        if (row == null) {
            return null;
        }
        Integer base = row.get(criticality);
        if (base == null) {
            return null;
        }
        if (kev || exploitAvailable) {
            int shortened = (int) Math.ceil(base / 2.0);
            return Math.max(1, shortened);
        }
        return base;
    }

    /**
     * 算到期时间（自然日）。
     *
     * @param triagedAt   分诊时刻
     * @param severity    派生级别
     * @param criticality 资产关键度
     * @param kev         是否 CISA KEV
     * @param exploitAvailable 是否有可用利用
     * @return 到期时间；UNKNOWN ⇒ null（不自动给 SLA）
     */
    public Instant dueAt(Instant triagedAt, Severity severity, AssetCriticality criticality,
                         boolean kev, boolean exploitAvailable) {
        Integer d = slaDays(severity, criticality, kev, exploitAvailable);
        if (d == null) {
            return null;
        }
        if (triagedAt == null) {
            throw new IllegalArgumentException("分诊时刻 triagedAt 不能为空");
        }
        return triagedAt.plus(d, ChronoUnit.DAYS);
    }

    /** 策略表（只读视图，供样例接口/报告展示）。 */
    public Map<String, Map<String, Integer>> table() {
        Map<String, Map<String, Integer>> out = new LinkedHashMap<>();
        for (Severity s : Severity.values()) {
            Map<AssetCriticality, Integer> row = days.get(s);
            if (row == null || row.isEmpty()) {
                continue;
            }
            Map<String, Integer> r = new LinkedHashMap<>();
            for (Map.Entry<AssetCriticality, Integer> e : row.entrySet()) {
                r.put(e.getKey().name(), e.getValue());
            }
            out.put(s.name(), Collections.unmodifiableMap(r));
        }
        return Collections.unmodifiableMap(out);
    }

    /** 缩短规则说明。 */
    public String shortenRule() {
        return SHORTEN_RULE;
    }
}
