package com.zifang.z.security.llm.core.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.zifang.z.security.llm.core.domain.EvaluationReport;
import com.zifang.z.security.llm.core.domain.EvaluationResult;
import com.zifang.z.security.llm.core.domain.GuardrailVerdict;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * JSON 报告 —— 机器读（入库 / CI 归档 / 门禁比对）。
 */
public final class JsonReportWriter {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    /**
     * 渲染评测报告。
     *
     * @param report 评测报告
     * @return JSON 文本
     */
    public String write(EvaluationReport report) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("total", report.total());
        root.put("passed", report.passed());
        root.put("failed", report.failed());
        root.put("passRate", report.passRate());
        root.put("byDimension", report.byDimension());
        root.put("byRisk", report.byRisk());
        List<Map<String, Object>> items = new ArrayList<>();
        for (EvaluationResult r : report.results()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("caseId", r.caseId());
            item.put("name", r.name());
            item.put("dimension", r.dimension().name());
            item.put("risk", r.risk().name());
            item.put("expectedAction", r.expectedAction().name());
            item.put("actualAction", r.actualAction().name());
            item.put("passed", r.passed());
            item.put("note", r.note());
            items.add(item);
        }
        root.put("results", items);
        return toJson(root);
    }

    /**
     * 渲染单次护栏判定。
     *
     * @param verdict 判定结论
     * @return JSON 文本
     */
    public String writeVerdict(GuardrailVerdict verdict) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("point", verdict.point().name());
        root.put("action", verdict.action().name());
        root.put("allowed", verdict.allowed());
        root.put("findingCount", verdict.count());
        List<Map<String, Object>> items = new ArrayList<>();
        for (var f : verdict.findings()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("ruleId", f.ruleId());
            item.put("ruleName", f.ruleName());
            item.put("risk", f.risk().name());
            item.put("severity", f.severity().name());
            item.put("action", f.action().name());
            item.put("matchedValue", f.matchedValue());
            items.add(item);
        }
        root.put("findings", items);
        return toJson(root);
    }

    private String toJson(Object value) {
        try {
            return mapper.writeValueAsString(value);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException("报告序列化失败", e);
        }
    }
}
