package com.zifang.z.security.secret.core.report;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.zifang.z.security.secret.core.domain.ScanReport;
import com.zifang.z.security.secret.core.domain.SecretFinding;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 凭据扫描 JSON 报告 —— 机器读（入库 / 跨仓比对 / 趋势）；只含掩码与指纹，不含原文。
 */
public final class JsonReportWriter {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    /**
     * 渲染报告。
     *
     * @param report 扫描报告
     * @return JSON 文本
     */
    public String write(ScanReport report) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("gateVerdict", report.gateVerdict().name());
        root.put("summary", toSummaryMap(report));
        root.put("findings", toFindingMaps(report.activeFindings()));
        root.put("ignored", toFindingMaps(report.ignoredFindings()));
        try {
            return mapper.writeValueAsString(root);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("报告序列化失败", e);
        }
    }

    /** 汇总映射（与 web 端返回同形）。 */
    public static Map<String, Object> toSummaryMap(ScanReport report) {
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("files", report.summary().files());
        summary.put("findings", report.summary().findings());
        summary.put("activeFindings", report.summary().activeFindings());
        summary.put("ignored", report.summary().ignored());
        summary.put("duplicates", report.summary().duplicates());
        summary.put("bySeverity", report.summary().bySeverity());
        summary.put("byKind", report.summary().byKind());
        summary.put("byCertainty", report.summary().byCertainty());
        return summary;
    }

    /** 单个 finding 的映射（只含掩码 / 指纹 / 元信息）。 */
    public static Map<String, Object> toFindingMap(SecretFinding f) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("findingId", f.findingId());
        item.put("path", f.path());
        item.put("line", f.line());
        item.put("column", f.column());
        item.put("ruleId", f.ruleId());
        item.put("kind", f.kind().name());
        item.put("severity", f.severity().name());
        item.put("certainty", f.certainty().name());
        item.put("maskedValue", f.maskedValue());
        item.put("fingerprint", f.fingerprint());
        item.put("contextMasked", f.contextMasked());
        item.put("verified", f.verified());
        item.put("ignored", f.ignored());
        item.put("ignoreReason", f.ignoreReason());
        item.put("duplicates", f.duplicates());
        item.put("note", f.note());
        return item;
    }

    /** 多个 finding 转映射列表。 */
    public static List<Map<String, Object>> toFindingMaps(List<SecretFinding> findings) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (SecretFinding f : findings) {
            out.add(toFindingMap(f));
        }
        return out;
    }
}
