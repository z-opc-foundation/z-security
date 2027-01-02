package com.zifang.z.security.baseline.core.report;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.zifang.z.security.baseline.core.domain.BaselineReport;
import com.zifang.z.security.baseline.core.domain.Finding;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * JSON 报告 —— 给机器看的那一份（管控面入库、CI 归档、基线对比都吃它）。
 *
 * <p>结构刻意做成**扁平列表**而非多层嵌套：下游只要 {@code findings[]} 就能做基线对比与差分告警。
 */
public final class JsonReportWriter {

    private final ObjectMapper mapper = new ObjectMapper()
            .enable(SerializationFeature.INDENT_OUTPUT);

    /**
     * 渲染报告。
     *
     * @param report 扫描报告
     * @return JSON 文本
     */
    public String write(BaselineReport report) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("target", report.target());
        root.put("score", report.score());
        root.put("grade", report.grade());
        root.put("total", report.total());
        root.put("failed", report.failed());
        root.put("unknown", report.unknown());
        root.put("statusCounts", report.statusCounts());
        root.put("findings", report.findings().stream().map(this::toMap).toList());
        try {
            return mapper.writeValueAsString(root);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("基线报告序列化失败", e);
        }
    }

    private Map<String, Object> toMap(Finding finding) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("ruleId", finding.ruleId());
        item.put("title", finding.title());
        item.put("os", finding.os().key());
        item.put("severity", finding.severity().name());
        item.put("category", finding.category());
        item.put("status", finding.status().name());
        item.put("actual", finding.actual());
        item.put("expected", finding.expected());
        item.put("remediation", finding.remediation());
        item.put("references", finding.references());
        return item;
    }

    /** 供上层取规则 id 列表（基线对比用）。 */
    public List<String> ruleIds(BaselineReport report) {
        return report.findings().stream().map(Finding::ruleId).toList();
    }
}
