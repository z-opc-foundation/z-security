package com.zifang.z.security.threatmodel.web.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.zifang.z.security.threatmodel.core.domain.Dfd;
import com.zifang.z.security.threatmodel.core.domain.DfdElementKind;
import com.zifang.z.security.threatmodel.core.domain.DreadScore;
import com.zifang.z.security.threatmodel.core.domain.Mitigation;
import com.zifang.z.security.threatmodel.core.domain.RiskLevel;
import com.zifang.z.security.threatmodel.core.domain.RiskRegister;
import com.zifang.z.security.threatmodel.core.domain.SecurityControlMatrix;
import com.zifang.z.security.threatmodel.core.domain.StrideCategory;
import com.zifang.z.security.threatmodel.core.domain.Threat;
import com.zifang.z.security.threatmodel.core.engine.ThreatModelEngine;
import com.zifang.z.security.threatmodel.core.engine.ThreatTemplateCatalog;
import com.zifang.z.security.threatmodel.core.report.ControlMatrixCsvWriter;
import com.zifang.z.security.threatmodel.core.report.MarkdownReportWriter;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 威胁建模管控面端点（前缀 {@code /api/threatmodel}）。
 *
 * <p>分析端点真实调用 core 的 {@link ThreatModelEngine}（STRIDE 推导 → 覆盖矩阵 → 风险登记册），
 * 不返回假数据；引擎 bean 由 starter 自动装配注入。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/threatmodel")
public class ThreatmodelApiController {

    private final ThreatModelEngine engine;
    private final MarkdownReportWriter markdownReportWriter;
    private final ControlMatrixCsvWriter csvWriter;
    private final ThreatTemplateCatalog templateCatalog;
    private final ObjectMapper mapper;

    public ThreatmodelApiController(ThreatModelEngine engine,
                                    MarkdownReportWriter markdownReportWriter,
                                    ControlMatrixCsvWriter csvWriter,
                                    ThreatTemplateCatalog templateCatalog,
                                    ObjectMapper mapper) {
        this.engine = engine;
        this.markdownReportWriter = markdownReportWriter;
        this.csvWriter = csvWriter;
        this.templateCatalog = templateCatalog;
        this.mapper = mapper;
    }

    /** 健康检查。 */
    @GetMapping("/health")
    public Map<String, Object> health() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "UP");
        body.put("module", "z-security-threatmodel");
        return body;
    }

    /**
     * 内置示例 DFD（可直接 POST 给 {@code /analyze}）。
     */
    @GetMapping("/sample")
    public Map<String, Object> sample() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("name", "订单系统");

        List<Map<String, Object>> elements = new ArrayList<>();
        elements.add(element("E1", "用户端", DfdElementKind.EXTERNAL_ENTITY, false, "外部"));
        elements.add(element("P1", "订单服务", DfdElementKind.PROCESS, true, "后端组"));
        elements.add(element("D1", "订单库", DfdElementKind.DATA_STORE, true, "后端组"));
        body.put("elements", elements);

        List<Map<String, Object>> flows = new ArrayList<>();
        flows.add(flow("F1", "E1", "P1", "下单请求", "HTTPS", true, false));
        flows.add(flow("F2", "P1", "D1", "订单记录", "JDBC", false, true));
        body.put("flows", flows);

        body.put("mitigations", List.of());
        body.put("templateCount", templateCatalog.size());

        Map<String, String> kindLabels = new LinkedHashMap<>();
        for (DfdElementKind kind : DfdElementKind.values()) {
            kindLabels.put(kind.name(), kind.label());
        }
        body.put("kindLabels", kindLabels);
        return body;
    }

    /**
     * 威胁建模：请求体是 DFD JSON（可选带 {@code mitigations} 数组）→ 风险登记册。
     */
    @PostMapping("/analyze")
    public Map<String, Object> analyze(@RequestBody JsonNode body) {
        if (body == null || !body.isObject()) {
            throw new IllegalArgumentException("请求体必须是 DFD JSON 对象（name / elements / flows）");
        }
        JsonNode dfdNode = body.has("dfd") && body.get("dfd").isObject() ? body.get("dfd") : body;

        ObjectNode clean = mapper.createObjectNode();
        clean.set("name", dfdNode.get("name"));
        clean.set("elements", dfdNode.get("elements"));
        clean.set("flows", dfdNode.get("flows"));

        Dfd dfd;
        try {
            dfd = mapper.treeToValue(clean, Dfd.class);
        } catch (JsonProcessingException | IllegalArgumentException e) {
            throw new IllegalArgumentException("DFD 解析失败：" + rootMessage(e));
        }
        if (dfd == null) {
            throw new IllegalArgumentException("DFD 解析失败：请求体为空");
        }
        if (dfd.name() == null || dfd.name().isBlank()) {
            throw new IllegalArgumentException("DFD 缺少系统名 name");
        }
        if (dfd.elements().isEmpty()) {
            throw new IllegalArgumentException("DFD 缺少 elements（至少一个元素）");
        }

        List<Mitigation> mitigations = List.of();
        JsonNode mitigationNode = body.get("mitigations");
        if (mitigationNode != null && !mitigationNode.isNull()) {
            if (!mitigationNode.isArray()) {
                throw new IllegalArgumentException("mitigations 必须是数组");
            }
            if (mitigationNode.size() > 0) {
                try {
                    mitigations = mapper.convertValue(mitigationNode, new TypeReference<List<Mitigation>>() {
                    });
                } catch (IllegalArgumentException e) {
                    throw new IllegalArgumentException("mitigations 解析失败：" + rootMessage(e));
                }
            }
        }

        RiskRegister register = engine.model(dfd, mitigations);
        return registerView(register);
    }

    // ---------------------------------------------------------------- views

    private Map<String, Object> registerView(RiskRegister register) {
        List<Threat> sorted = register.bySeverity();
        List<Map<String, Object>> threatViews = new ArrayList<>();
        Map<String, Integer> byCategoryCount = new LinkedHashMap<>();
        Map<String, Integer> byLevelCount = new LinkedHashMap<>();
        int candidateCount = 0;
        for (Threat t : sorted) {
            threatViews.add(threatView(t));
            byCategoryCount.merge(t.category().name(), 1, Integer::sum);
            byLevelCount.merge(t.level().name(), 1, Integer::sum);
            if (t.candidate()) {
                candidateCount++;
            }
        }

        List<Map<String, Object>> byCategory = new ArrayList<>();
        for (StrideCategory category : StrideCategory.values()) {
            Integer count = byCategoryCount.get(category.name());
            if (count != null) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("category", category.name());
                item.put("label", category.label());
                item.put("count", count);
                byCategory.add(item);
            }
        }
        List<Map<String, Object>> byLevel = new ArrayList<>();
        for (RiskLevel level : RiskLevel.values()) {
            Integer count = byLevelCount.get(level.name());
            if (count != null) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("level", level.name());
                item.put("label", level.label());
                item.put("count", count);
                byLevel.add(item);
            }
        }

        SecurityControlMatrix matrix = register.matrix();
        List<Map<String, Object>> mitigationViews = new ArrayList<>();
        for (Mitigation m : matrix.mitigations()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", m.id());
            item.put("threatIds", m.threatIds());
            item.put("measures", m.measures());
            item.put("type", m.type().name());
            item.put("typeLabel", m.type().label());
            item.put("owner", m.owner());
            item.put("status", m.status().name());
            item.put("statusLabel", m.status().label());
            item.put("effective", m.status().effective());
            mitigationViews.add(item);
        }
        Map<String, Object> matrixView = new LinkedHashMap<>();
        matrixView.put("threatCount", matrix.threats().size());
        matrixView.put("mitigationCount", matrix.mitigations().size());
        matrixView.put("uncoveredThreats", matrix.uncoveredThreats());
        matrixView.put("uncoveredCount", matrix.uncoveredThreats().size());
        matrixView.put("coverageRatio", matrix.coverageRatio());
        matrixView.put("mitigations", mitigationViews);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("module", "z-security-threatmodel");
        body.put("systemName", register.systemName());
        body.put("generatedAt", register.generatedAt());
        body.put("topLevel", register.topLevel().name());
        body.put("topLevelLabel", register.topLevel().label());
        body.put("threatCount", sorted.size());
        body.put("candidateCount", candidateCount);
        body.put("coverageRatio", matrix.coverageRatio());
        body.put("uncoveredThreats", matrix.uncoveredThreats());
        body.put("byCategory", byCategory);
        body.put("byLevel", byLevel);
        body.put("threats", threatViews);
        body.put("matrix", matrixView);
        body.put("markdown", markdownReportWriter.write(register));
        body.put("matrixCsv", csvWriter.write(register));
        return body;
    }

    private static Map<String, Object> threatView(Threat t) {
        DreadScore dread = t.score();
        Map<String, Object> dreadView = new LinkedHashMap<>();
        dreadView.put("damage", dread.damage());
        dreadView.put("reproducibility", dread.reproducibility());
        dreadView.put("exploitability", dread.exploitability());
        dreadView.put("affectedUsers", dread.affectedUsers());
        dreadView.put("discoverability", dread.discoverability());
        dreadView.put("score", dread.score());
        dreadView.put("rounded", dread.rounded());
        dreadView.put("level", dread.level().name());
        dreadView.put("levelLabel", dread.level().label());

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", t.id());
        m.put("category", t.category().name());
        m.put("categoryLabel", t.category().label());
        m.put("categoryDescription", t.category().description());
        m.put("targetElementId", t.targetElementId());
        m.put("flowId", t.flowId());
        m.put("attackVector", t.attackVector());
        m.put("description", t.description());
        m.put("confidence", t.confidence());
        m.put("candidate", t.candidate());
        m.put("level", t.level().name());
        m.put("levelLabel", t.level().label());
        m.put("score", dread.rounded());
        m.put("dread", dreadView);
        return m;
    }

    private static Map<String, Object> element(String id, String name, DfdElementKind kind, boolean trusted, String owner) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("name", name);
        m.put("kind", kind.name());
        m.put("trusted", trusted);
        m.put("owner", owner);
        return m;
    }

    private static Map<String, Object> flow(String id, String from, String to, String data, String protocol,
                                            boolean crossesBoundary, boolean encrypted) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("from", from);
        m.put("to", to);
        m.put("data", data);
        m.put("protocol", protocol);
        m.put("crossesBoundary", crossesBoundary);
        m.put("encrypted", encrypted);
        return m;
    }

    private static String rootMessage(Throwable t) {
        Throwable cur = t;
        while (cur.getCause() != null && cur.getCause() != cur) {
            cur = cur.getCause();
        }
        String msg = cur.getMessage();
        if (msg == null || msg.isBlank()) {
            msg = t.getMessage();
        }
        if (msg == null || msg.isBlank()) {
            return "无法解析";
        }
        int nl = msg.indexOf('\n');
        return nl > 0 ? msg.substring(0, nl) : msg;
    }
}
