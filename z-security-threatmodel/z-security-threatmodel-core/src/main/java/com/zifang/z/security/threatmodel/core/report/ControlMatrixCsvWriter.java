package com.zifang.z.security.threatmodel.core.report;

import com.zifang.z.security.threatmodel.core.domain.Mitigation;
import com.zifang.z.security.threatmodel.core.domain.RiskRegister;
import com.zifang.z.security.threatmodel.core.domain.Threat;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import com.zifang.util.core.lang.StringUtil;

/**
 * 安全控制矩阵 CSV —— 威胁 × 措施 的覆盖表。
 *
 * <p>给 Excel / 表格工具看：一行一个威胁，列出它的类别、等级、措施、是否已落实。
 * 这是「该做什么」最直接的可交付物——可以贴进需求会、可以排期、可以追。
 */
public final class ControlMatrixCsvWriter {

    /**
     * 渲染控制矩阵 CSV。
     *
     * @param register 风险登记册
     * @return CSV 文本
     */
    public String write(RiskRegister register) {
        StringBuilder out = new StringBuilder();
        out.append("威胁号,类别,目标元素,数据流,攻击向量,等级,得分,置信度,是否候选,措施号,措施状态,已覆盖\n");
        for (Threat t : register.bySeverity()) {
            List<Mitigation> mitigations = register.matrix().mitigationsFor(t.id());
            if (mitigations.isEmpty()) {
                out.append(row(t, "", "", "否")).append('\n');
                continue;
            }
            for (Mitigation m : mitigations) {
                out.append(row(t, m.id(), m.status().name(),
                        register.matrix().effectivelyCovered(t.id()) ? "是" : "否")).append('\n');
            }
        }
        return out.toString();
    }

    /**
     * 渲染成结构（机器读）。
     *
     * @param register 风险登记册
     * @return 行列表
     */
    public List<Map<String, String>> rows(RiskRegister register) {
        List<Map<String, String>> rows = new ArrayList<>();
        for (Threat t : register.bySeverity()) {
            Map<String, String> row = new LinkedHashMap<>();
            row.put("threatId", t.id());
            row.put("category", t.category().name());
            row.put("target", t.targetElementId());
            row.put("flow", t.flowId() == null ? "" : t.flowId());
            row.put("attackVector", t.attackVector());
            row.put("level", t.level().name());
            row.put("score", String.valueOf(t.score().rounded()));
            row.put("confidence", String.valueOf(t.confidence()));
            row.put("candidate", String.valueOf(t.candidate()));
            row.put("mitigationIds", String.join(" ", register.matrix().mitigationsFor(t.id()).stream()
                    .map(Mitigation::id).toList()));
            row.put("covered", String.valueOf(register.matrix().effectivelyCovered(t.id())));
            rows.add(row);
        }
        return rows;
    }

    private static String row(Threat t, String mitigationId, String status, String covered) {
        return String.join(",",
                csv(t.id()),
                csv(t.category().label()),
                csv(t.targetElementId()),
                csv(t.flowId() == null ? "" : t.flowId()),
                csv(t.attackVector()),
                csv(t.level().label()),
                String.valueOf(t.score().rounded()),
                String.valueOf(t.confidence()),
                t.candidate() ? "是" : "否",
                csv(mitigationId),
                csv(status),
                covered);
    }

    /** CSV 字段转义（含逗号/引号/换行时加引号）。 */
    static String csv(String value) {
        return StringUtil.csvEscape(value);
    }
}
