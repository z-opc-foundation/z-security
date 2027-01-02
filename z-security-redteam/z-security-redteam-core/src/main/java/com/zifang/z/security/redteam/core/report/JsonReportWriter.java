package com.zifang.z.security.redteam.core.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.zifang.z.security.redteam.core.domain.AttackPath;
import com.zifang.z.security.redteam.core.domain.CoverageAssessment;
import com.zifang.z.security.redteam.core.domain.PurpleTeamReport;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 紫队 JSON 报告 —— 机器读（入库 / 跨仓比对 / 趋势跟踪）。
 */
public final class JsonReportWriter {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    /**
     * 渲染紫队报告。
     *
     * @param report 紫队报告
     * @return JSON 文本
     */
    public String write(PurpleTeamReport report) {
        PurpleTeamReport.Summary s = report.summary();
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("hypothesisId", report.hypothesis().id());
        root.put("hypothesisName", report.hypothesis().name());
        root.put("profileId", report.hypothesis().profileId());
        root.put("priority", report.hypothesis().priority());
        root.put("coverageRatio", s.coverageRatio());
        root.put("summary", Map.of(
                "total", s.totalTechniques(),
                "covered", s.covered(),
                "partial", s.partial(),
                "uncovered", s.uncovered()));

        List<Map<String, Object>> assessments = new ArrayList<>();
        for (CoverageAssessment a : report.assessments()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("technique", a.technique());
            item.put("status", a.status().name());
            item.put("capabilities", a.capabilities());
            item.put("matchedTactics", a.matchedTactics());
            item.put("missingTactics", a.missingTactics());
            item.put("gaps", a.gaps());
            assessments.add(item);
        }
        root.put("assessments", assessments);

        List<Map<String, Object>> steps = new ArrayList<>();
        for (AttackPath.Step step : report.attackPath().steps()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("sequence", step.sequence());
            item.put("technique", step.technique());
            item.put("tactic", step.tactic());
            item.put("objective", step.objective());
            item.put("expectedSignal", step.expectedSignal());
            item.put("coverage", step.coverage().name());
            item.put("requiresApproval", step.requiresApproval());
            steps.add(item);
        }
        root.put("attackPath", Map.of(
                "hypothesisId", report.attackPath().hypothesisId(),
                "boundary", report.attackPath().boundary(),
                "steps", steps));

        List<Map<String, Object>> backlog = new ArrayList<>();
        for (com.zifang.z.security.redteam.core.domain.DetectionBacklogItem item
                : report.backlog().items()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", item.id());
            row.put("technique", item.technique());
            row.put("tactic", item.tactic());
            row.put("coverage", item.coverage().name());
            row.put("priority", item.priority());
            row.put("suggestedDataSource", item.suggestedDataSource());
            row.put("suggestedRule", item.suggestedRule());
            row.put("rationale", item.rationale());
            backlog.add(row);
        }
        root.put("detectionBacklog", backlog);

        try {
            return mapper.writeValueAsString(root);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException("报告序列化失败", e);
        }
    }
}
