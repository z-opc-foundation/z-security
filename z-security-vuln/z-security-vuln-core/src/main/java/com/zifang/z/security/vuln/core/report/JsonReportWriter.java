package com.zifang.z.security.vuln.core.report;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.zifang.z.security.vuln.core.domain.FindingView;
import com.zifang.z.security.vuln.core.domain.VulnReport;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 脆弱性 JSON 报告 —— 机器读（入库 / 跨仓比对 / 趋势）。
 *
 * <p>时间统一输出 ISO-8601 字符串（core 不引 jsr310，手工转，避免宿主 Jackson 配置差异）。
 */
public final class JsonReportWriter {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    /**
     * 渲染报告。
     *
     * @param report 评估报告
     * @return JSON 文本
     */
    public String write(VulnReport report) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("generatedAt", str(report.generatedAt()));

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("total", report.total());
        summary.put("overdue", report.overdueCount());
        summary.put("acceptanceExpired", report.acceptanceExpiredCount());
        summary.put("pendingVerify", report.pendingVerifyCount());
        summary.put("highPriority", report.highPriorityCount());
        summary.put("unrated", report.unratedCount());
        summary.put("slaRate", report.sla().rate());
        root.put("summary", summary);

        Map<String, Object> sla = new LinkedHashMap<>();
        sla.put("achieved", report.sla().achieved());
        sla.put("denominator", report.sla().denominator());
        sla.put("rate", report.sla().rate());
        sla.put("basis", report.sla().basis());
        root.put("sla", sla);

        root.put("findings", views(report.findings()));
        root.put("overdue", views(report.overdue()));
        root.put("acceptanceExpired", views(report.acceptanceExpired()));
        root.put("pendingVerify", views(report.pendingVerify()));
        root.put("highPriority", views(report.highPriority()));
        root.put("unrated", views(report.unrated()));

        Map<String, Object> byOwner = new LinkedHashMap<>();
        for (Map.Entry<String, VulnReport.OwnerSummary> e : report.byOwner().entrySet()) {
            VulnReport.OwnerSummary o = e.getValue();
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("owner", o.owner());
            item.put("total", o.total());
            item.put("overdue", o.overdue());
            item.put("pendingVerify", o.pendingVerify());
            item.put("highPriority", o.highPriority());
            item.put("unrated", o.unrated());
            byOwner.put(e.getKey(), item);
        }
        root.put("byOwner", byOwner);

        try {
            return mapper.writeValueAsString(root);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("报告序列化失败", e);
        }
    }

    private static List<Map<String, Object>> views(List<FindingView> list) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (FindingView v : list) {
            out.add(view(v));
        }
        return out;
    }

    private static Map<String, Object> view(FindingView v) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("findingId", v.findingId());
        item.put("vulnId", v.vulnId());
        item.put("cwe", v.cwe());
        item.put("title", v.title());
        item.put("cvss", v.cvss());
        item.put("severity", v.severity().name());
        item.put("assetId", v.assetId());
        item.put("assetName", v.assetName());
        item.put("owner", v.owner());
        item.put("criticality", v.criticality().name());
        item.put("internetExposed", v.internetExposed());
        item.put("kev", v.kev());
        item.put("exploitAvailable", v.exploitAvailable());
        item.put("status", v.status().name());
        item.put("effectiveStatus", v.effectiveStatus().name());
        item.put("detectedAt", str(v.detectedAt()));
        item.put("dueAt", str(v.dueAt()));
        item.put("remediatedAt", str(v.remediatedAt()));
        item.put("verifiedAt", str(v.verifiedAt()));
        item.put("acceptedUntil", str(v.acceptedUntil()));
        item.put("acceptedReason", v.acceptedReason());
        item.put("falsePositiveReason", v.falsePositiveReason());
        item.put("note", v.note());
        item.put("overdue", v.overdue());
        item.put("acceptanceExpired", v.acceptanceExpired());
        item.put("highPriority", v.highPriority());
        item.put("unrated", v.unrated());
        item.put("slaAchieved", v.slaAchieved());
        item.put("riskScore", v.riskScore());
        item.put("riskFactors", v.riskFactors());
        return item;
    }

    private static String str(java.time.Instant instant) {
        return instant == null ? null : instant.toString();
    }
}
