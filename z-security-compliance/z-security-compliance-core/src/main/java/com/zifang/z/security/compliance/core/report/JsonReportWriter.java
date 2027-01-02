package com.zifang.z.security.compliance.core.report;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.zifang.z.security.compliance.core.domain.ComplianceReport;
import com.zifang.z.security.compliance.core.domain.ControlAssessment;
import com.zifang.z.security.compliance.core.domain.FindingEvidence;
import com.zifang.z.security.compliance.core.domain.GapItem;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 合规评估 JSON 报告 —— 机器读（入库 / 跨仓比对 / 趋势）。
 */
public final class JsonReportWriter {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    /**
     * 渲染报告。
     *
     * @param report 评估报告
     * @return JSON 文本
     */
    public String write(ComplianceReport report) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("summary", report.summaryView());
        root.put("byCategory", byCategory(report));
        root.put("gaps", gaps(report));
        root.put("assessments", assessments(report));
        try {
            return mapper.writeValueAsString(root);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("报告序列化失败", e);
        }
    }

    private static Map<String, Object> byCategory(ComplianceReport report) {
        Map<String, Object> out = new LinkedHashMap<>();
        report.byCategory().forEach((k, v) -> {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("category", v.category());
            item.put("total", v.total());
            item.put("compliant", v.compliant());
            item.put("partial", v.partial());
            item.put("nonCompliant", v.nonCompliant());
            item.put("notAssessed", v.notAssessed());
            out.put(k, item);
        });
        return out;
    }

    private static List<Map<String, Object>> gaps(ComplianceReport report) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (GapItem g : report.gaps()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("controlId", g.controlId());
            item.put("title", g.title());
            item.put("category", g.category());
            item.put("status", g.status().name());
            item.put("severity", g.severity().name());
            item.put("gap", g.gap());
            item.put("failedRefs", g.failedRefs());
            item.put("expectedKinds", g.expectedKinds());
            item.put("recommendation", g.recommendation());
            out.add(item);
        }
        return out;
    }

    private static List<Map<String, Object>> assessments(ComplianceReport report) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (ControlAssessment a : report.assessments()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("controlId", a.controlId());
            item.put("framework", a.control().framework().name());
            item.put("title", a.control().title());
            item.put("category", a.control().category());
            item.put("minLevel", a.control().minLevel());
            item.put("mapsTo", a.control().mapsTo());
            item.put("status", a.status().name());
            item.put("statusLabel", a.status().label());
            item.put("severity", a.severity().name());
            item.put("passedCount", a.passedCount());
            item.put("failedCount", a.failedCount());
            item.put("gap", a.gap());
            item.put("recommendation", a.recommendation());
            item.put("evidenceRefs", a.evidenceRefs());
            item.put("failedRefs", a.failedRefs());
            List<Map<String, Object>> evs = new ArrayList<>();
            for (FindingEvidence e : a.matchedEvidence()) {
                Map<String, Object> ev = new LinkedHashMap<>();
                ev.put("reference", e.reference());
                ev.put("evidenceId", e.evidenceId());
                ev.put("sourceRepo", e.sourceRepo());
                ev.put("kind", e.kind());
                ev.put("severity", e.severity().name());
                ev.put("passed", e.passed());
                ev.put("observedValue", e.observedValue());
                ev.put("resourceId", e.resourceId());
                ev.put("note", e.note());
                evs.add(ev);
            }
            item.put("matchedEvidence", evs);
            out.add(item);
        }
        return out;
    }
}
