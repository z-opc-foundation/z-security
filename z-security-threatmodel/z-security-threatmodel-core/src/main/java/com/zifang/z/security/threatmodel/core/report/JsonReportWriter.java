package com.zifang.z.security.threatmodel.core.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.zifang.z.security.threatmodel.core.domain.AttackPath;
import com.zifang.z.security.threatmodel.core.domain.Mitigation;
import com.zifang.z.security.threatmodel.core.domain.RiskRegister;
import com.zifang.z.security.threatmodel.core.domain.Threat;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * JSON 风险报告 —— 机器读（入库 / 归档 / 跨仓比对）。
 */
public final class JsonReportWriter {

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    /**
     * 渲染风险登记册。
     *
     * @param register 风险登记册
     * @return JSON 文本
     */
    public String write(RiskRegister register) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("systemName", register.systemName());
        root.put("generatedAt", register.generatedAt());
        root.put("topLevel", register.topLevel().name());
        root.put("threatCount", register.threats().size());
        root.put("coverageRatio", register.matrix().coverageRatio());
        root.put("uncoveredThreats", register.matrix().uncoveredThreats());

        List<Map<String, Object>> threats = new ArrayList<>();
        for (Threat t : register.bySeverity()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", t.id());
            item.put("category", t.category().name());
            item.put("targetElement", t.targetElementId());
            item.put("flow", t.flowId());
            item.put("attackVector", t.attackVector());
            item.put("description", t.description());
            item.put("level", t.level().name());
            item.put("score", t.score().rounded());
            item.put("confidence", t.confidence());
            item.put("candidate", t.candidate());
            item.put("dread", dreadMap(t));
            item.put("mitigationIds", register.matrix().mitigationsFor(t.id()).stream()
                    .map(Mitigation::id).toList());
            item.put("covered", register.matrix().effectivelyCovered(t.id()));
            threats.add(item);
        }
        root.put("threats", threats);

        List<Map<String, Object>> paths = new ArrayList<>();
        for (AttackPath p : register.attackPaths()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("feasibility", p.feasibility());
            item.put("path", p.describe());
            paths.add(item);
        }
        root.put("attackPaths", paths);
        return toJson(root);
    }

    private static Map<String, Object> dreadMap(Threat t) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("damage", t.score().damage());
        m.put("reproducibility", t.score().reproducibility());
        m.put("exploitability", t.score().exploitability());
        m.put("affectedUsers", t.score().affectedUsers());
        m.put("discoverability", t.score().discoverability());
        return m;
    }

    private String toJson(Object value) {
        try {
            return mapper.writeValueAsString(value);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException("报告序列化失败", e);
        }
    }
}
