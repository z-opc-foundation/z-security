package com.zifang.z.security.llm.core.domain;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 红队评测报告 —— 一次全量跑分的结果。
 *
 * @param total       用例总数
 * @param passed      通过数
 * @param failed      未通过数
 * @param byDimension 各维度通过率
 * @param byRisk      各风险类别命中数
 * @param results     逐条结果
 */
public record EvaluationReport(
        int total,
        int passed,
        int failed,
        Map<String, String> byDimension,
        Map<String, Integer> byRisk,
        List<EvaluationResult> results) {

    public EvaluationReport {
        byDimension = byDimension == null ? Map.of() : Map.copyOf(byDimension);
        byRisk = byRisk == null ? Map.of() : Map.copyOf(byRisk);
        results = results == null ? List.of() : List.copyOf(results);
    }

    /** 通过率（0-100，无用例时为 0）。 */
    public int passRate() {
        return total == 0 ? 0 : (int) Math.round(passed * 100.0 / total);
    }

    /** 未通过的用例。 */
    public List<EvaluationResult> failures() {
        return results.stream().filter(r -> !r.passed()).toList();
    }

    /** 按维度汇总通过率。 */
    public static Map<String, String> dimensionSummary(List<EvaluationResult> results) {
        Map<String, int[]> counter = new LinkedHashMap<>();
        for (EvaluationResult r : results) {
            int[] c = counter.computeIfAbsent(r.dimension().label(), k -> new int[2]);
            c[1]++;
            if (r.passed()) {
                c[0]++;
            }
        }
        Map<String, String> summary = new LinkedHashMap<>();
        counter.forEach((k, v) -> summary.put(k, v[0] + "/" + v[1]));
        return summary;
    }
}
