package com.zifang.z.security.cloud.core.report;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.zifang.z.security.cloud.core.domain.AuditEntry;
import com.zifang.z.security.cloud.core.domain.CheckFinding;
import com.zifang.z.security.cloud.core.domain.CloudAuditReport;
import com.zifang.z.security.cloud.core.domain.ExposurePath;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * JSON 报告器 —— 输出 stable-shaped 的 JSON（summary / findings / passed / unknownItems / exposurePaths / ciem）。
 */
public final class JsonReportWriter {

    private final ObjectMapper mapper;

    public JsonReportWriter() {
        this.mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
    }

    /**
     * 渲染 JSON 报告。
     *
     * @param report 审计报告
     * @return JSON 文本
     */
    public String write(CloudAuditReport report) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("summary", report.summaryView());
        root.put("findings", views(report.findings()));
        root.put("passed", entryViews(report.passed()));
        root.put("unknownItems", entryViews(report.unknownItems()));
        root.put("exposurePaths", pathViews(report.exposurePaths()));
        root.put("ciem", report.ciem());
        try {
            return mapper.writeValueAsString(root);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("JSON 报告序列化失败", e);
        }
    }

    private static List<Map<String, Object>> views(List<CheckFinding> findings) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (CheckFinding f : findings) {
            out.add(f.toView());
        }
        return out;
    }

    private static List<Map<String, Object>> entryViews(List<AuditEntry> entries) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (AuditEntry e : entries) {
            out.add(e.toView());
        }
        return out;
    }

    private static List<Map<String, Object>> pathViews(List<ExposurePath> paths) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (ExposurePath p : paths) {
            out.add(p.toView());
        }
        return out;
    }
}
