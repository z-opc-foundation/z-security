package com.zifang.z.security.compliance.web.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.compliance.core.domain.AssessmentStatus;
import com.zifang.z.security.compliance.core.domain.ComplianceFramework;
import com.zifang.z.security.compliance.core.domain.ComplianceReport;
import com.zifang.z.security.compliance.core.domain.ComplianceSample;
import com.zifang.z.security.compliance.core.domain.ControlItem;
import com.zifang.z.security.compliance.core.domain.FindingEvidence;
import com.zifang.z.security.compliance.core.domain.GapItem;
import com.zifang.z.security.compliance.core.engine.ComplianceEngine;
import com.zifang.z.security.compliance.core.engine.ComplianceSampleLoader;
import com.zifang.z.security.compliance.core.engine.ComplianceSpecParser;
import com.zifang.z.security.compliance.core.report.MarkdownReportWriter;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 安全合规管控面 REST 端点（前缀 {@code /api/compliance}）。
 *
 * <p>基于内置控制项库（等保 2.0 + ISO 27001）与跨仓证据样例做合规评估推演：
 * 控制项库 → 等级过滤 → 按 mapsTo 匹配证据 → 四态判定 → 差距分析 → Markdown 报告。
 * <b>不落库、不写盘、不联网</b>；不重新扫描、不重复判定规则。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/compliance")
public class ComplianceApiController {

    /** 模块名（错误体/健康检查回显）。 */
    static final String MODULE = "z-security-compliance";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final ComplianceEngine engine;
    private final MarkdownReportWriter markdownReportWriter;

    public ComplianceApiController(ComplianceEngine engine, MarkdownReportWriter markdownReportWriter) {
        this.engine = engine;
        this.markdownReportWriter = markdownReportWriter;
    }

    /** 健康检查。 */
    @GetMapping("/health")
    public Map<String, Object> health() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "UP");
        out.put("module", MODULE);
        return out;
    }

    /**
     * 内置样例：控制项库（两框架）+ 证据样例 + 计数。
     */
    @GetMapping("/sample")
    public Map<String, Object> sample() {
        ComplianceSample sample = ComplianceSampleLoader.builtinSample();
        List<String> repos = sample.sourceRepos();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("frameworks", frameworkSummaries(sample));
        out.put("controls", controlMaps(sample.controls()));
        out.put("findings", evidenceMaps(sample.findings()));
        out.put("counts", counts(sample, repos));
        return out;
    }

    /**
     * 控制项库查询：{@code GET /api/compliance/controls?framework=DJCP_2_0&level=3}。
     */
    @GetMapping("/controls")
    public ResponseEntity<Map<String, Object>> controls(@RequestParam(name = "framework", required = false) String framework,
                                                         @RequestParam(name = "level", required = false) Integer level) {
        ComplianceSample sample = ComplianceSampleLoader.builtinSample();
        List<ControlItem> list;
        ComplianceFramework fw = null;
        if (framework != null && !framework.isBlank()) {
            try {
                fw = ComplianceFramework.parse(framework);
            } catch (IllegalArgumentException e) {
                return badRequest(e.getMessage());
            }
            list = sample.controlsOf(fw);
        } else {
            list = new ArrayList<>(sample.controls());
        }
        int targetLevel = level != null ? level : (fw == null ? 0 : fw.defaultLevel());
        if (level != null && (level < 0 || level > 4)) {
            return badRequest("level 必须在 0-4 之间: " + level);
        }
        List<ControlItem> filtered = new ArrayList<>();
        for (ControlItem c : list) {
            if (fw == null && c.framework() == ComplianceFramework.DJCP_2_0 && level != null && !c.appliesTo(level)) {
                continue;
            }
            if (fw == ComplianceFramework.ISO_27001 && level != null && !c.appliesTo(level)) {
                continue;
            }
            filtered.add(c);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("framework", fw == null ? "ALL" : fw.name());
        out.put("targetLevel", targetLevel);
        out.put("count", filtered.size());
        out.put("controls", controlMaps(filtered));
        return ResponseEntity.ok(out);
    }

    /**
     * 评估：请求体可空（空 ⇒ 用内置证据按默认等保 LEVEL_3 评估），或
     * {@code {"framework":"DJCP_2_0"|"ISO_27001","targetLevel":3,"controls":[...]?,"findings":[...]?}}。
     *
     * <p>非法 JSON / 顶层非对象 / 未知框架 / 非法 targetLevel / 控制项或证据缺字段 / 重复 id ⇒ 400 + 错误体。
     */
    @PostMapping("/assess")
    public ResponseEntity<Map<String, Object>> assess(@RequestBody(required = false) String body) {
        ComplianceSample builtin = ComplianceSampleLoader.builtinSample();
        ComplianceFramework framework = ComplianceFramework.DJCP_2_0;
        Integer targetLevel = null;
        List<ControlItem> controls = null;
        List<FindingEvidence> findings = null;

        if (body != null && !body.isBlank()) {
            JsonNode root;
            try {
                root = MAPPER.readTree(body);
            } catch (Exception e) {
                return badRequest("请求体 JSON 解析失败: " + rootMessage(e));
            }
            if (root == null || !root.isObject()) {
                return badRequest("请求体顶层必须是对象，例如 {\"framework\":\"ISO_27001\",\"targetLevel\":3}");
            }
            String fwText = text(root, "framework");
            if (fwText != null && !fwText.isBlank()) {
                try {
                    framework = ComplianceFramework.parse(fwText);
                } catch (IllegalArgumentException e) {
                    return badRequest(e.getMessage());
                }
            }
            JsonNode levelNode = root.get("targetLevel");
            if (levelNode != null && !levelNode.isNull()) {
                if (levelNode.isIntegralNumber()) {
                    targetLevel = levelNode.asInt();
                } else if (levelNode.isTextual() && levelNode.asText().matches("\\d+")) {
                    targetLevel = Integer.parseInt(levelNode.asText());
                } else {
                    return badRequest("targetLevel 必须是 1-4 的整数（等保等级；ISO 可省略）");
                }
                if (targetLevel < 0 || targetLevel > 4) {
                    return badRequest("targetLevel 必须在 0-4 之间: " + targetLevel);
                }
            }
            JsonNode controlsNode = root.get("controls");
            if (controlsNode != null && !controlsNode.isNull()) {
                try {
                    controls = ComplianceSpecParser.controlsFromList(jsonToPlain(controlsNode));
                } catch (IllegalArgumentException e) {
                    return badRequest(e.getMessage());
                } catch (RuntimeException e) {
                    return badRequest("controls 解析失败: " + rootMessage(e));
                }
            }
            JsonNode findingsNode = root.get("findings");
            if (findingsNode != null && !findingsNode.isNull()) {
                try {
                    findings = ComplianceSpecParser.findingsFromList(jsonToPlain(findingsNode));
                } catch (IllegalArgumentException e) {
                    return badRequest(e.getMessage());
                } catch (RuntimeException e) {
                    return badRequest("findings 解析失败: " + rootMessage(e));
                }
            }
        }

        if (controls == null) {
            controls = builtin.controls();
        }
        if (findings == null) {
            findings = builtin.findings();
        }
        int effectiveLevel = targetLevel != null ? targetLevel
                : (framework == ComplianceFramework.ISO_27001 ? 0 : framework.defaultLevel());

        ComplianceReport report;
        try {
            report = engine.assess(controls, findings, framework, effectiveLevel);
        } catch (IllegalArgumentException e) {
            return badRequest(e.getMessage());
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("framework", report.framework().name());
        out.put("frameworkLabel", report.framework().label());
        out.put("targetLevel", report.targetLevel());
        out.put("summary", report.summaryView());
        out.put("assessments", assessmentMaps(report));
        out.put("gaps", gapMaps(report));
        out.put("byCategory", report.byCategory());
        out.put("markdown", markdownReportWriter.write(report));
        return ResponseEntity.ok(out);
    }

    // ------------------------------------------------------------------ helpers

    private static List<Map<String, Object>> frameworkSummaries(ComplianceSample sample) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (ComplianceFramework fw : ComplianceFramework.values()) {
            List<ControlItem> list = sample.controlsOf(fw);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("framework", fw.name());
            m.put("label", fw.label());
            m.put("controlCount", list.size());
            m.put("defaultLevel", fw.defaultLevel());
            out.add(m);
        }
        return out;
    }

    private static Map<String, Object> counts(ComplianceSample sample, List<String> repos) {
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("controls", sample.controls().size());
        counts.put("djcpControls", sample.controlsOf(ComplianceFramework.DJCP_2_0).size());
        counts.put("isoControls", sample.controlsOf(ComplianceFramework.ISO_27001).size());
        counts.put("findings", sample.findings().size());
        counts.put("sourceRepos", repos.size());
        counts.put("repos", repos);
        return counts;
    }

    private static List<Map<String, Object>> controlMaps(List<ControlItem> controls) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (ControlItem c : controls) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("controlId", c.controlId());
            m.put("framework", c.framework().name());
            m.put("frameworkLabel", c.framework().label());
            m.put("title", c.title());
            m.put("requirement", c.requirement());
            m.put("category", c.category());
            m.put("minLevel", c.minLevel());
            m.put("severity", c.severity().name());
            m.put("mapsTo", c.mapsTo());
            m.put("guidance", c.guidance());
            out.add(m);
        }
        return out;
    }

    private static List<Map<String, Object>> evidenceMaps(List<FindingEvidence> findings) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (FindingEvidence e : findings) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("evidenceId", e.evidenceId());
            m.put("sourceRepo", e.sourceRepo());
            m.put("kind", e.kind());
            m.put("severity", e.severity().name());
            m.put("passed", e.passed());
            m.put("observedValue", e.observedValue());
            m.put("resourceId", e.resourceId());
            m.put("note", e.note());
            m.put("reference", e.reference());
            out.add(m);
        }
        return out;
    }

    private static List<Map<String, Object>> assessmentMaps(ComplianceReport report) {
        List<Map<String, Object>> out = new ArrayList<>();
        report.assessments().forEach(a -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("controlId", a.controlId());
            m.put("title", a.control().title());
            m.put("category", a.control().category());
            m.put("minLevel", a.control().minLevel());
            m.put("status", a.status().name());
            m.put("statusLabel", a.status().label());
            m.put("severity", a.severity().name());
            m.put("passedCount", a.passedCount());
            m.put("failedCount", a.failedCount());
            m.put("gap", a.gap());
            m.put("recommendation", a.recommendation());
            m.put("evidenceRefs", a.evidenceRefs());
            m.put("failedRefs", a.failedRefs());
            m.put("matchedEvidence", evidenceMaps(a.matchedEvidence()));
            out.add(m);
        });
        return out;
    }

    private static List<Map<String, Object>> gapMaps(ComplianceReport report) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (GapItem g : report.gaps()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("controlId", g.controlId());
            m.put("title", g.title());
            m.put("category", g.category());
            m.put("status", g.status().name());
            m.put("severity", g.severity().name());
            m.put("gap", g.gap());
            m.put("failedRefs", g.failedRefs());
            m.put("expectedKinds", g.expectedKinds());
            m.put("recommendation", g.recommendation());
            out.add(m);
        }
        return out;
    }

    private static Object jsonToPlain(JsonNode node) {
        if (node == null || node.isNull()) {
            return null;
        }
        return MAPPER.convertValue(node, Object.class);
    }

    private static String text(JsonNode node, String field) {
        if (node == null) {
            return null;
        }
        JsonNode v = node.get(field);
        if (v == null || v.isNull()) {
            return null;
        }
        return v.asText();
    }

    private static String rootMessage(Throwable e) {
        Throwable cause = e.getCause();
        String msg = cause != null && cause.getMessage() != null ? cause.getMessage() : e.getMessage();
        if (msg == null) {
            return e.getClass().getSimpleName();
        }
        int nl = msg.indexOf('\n');
        return nl > 0 ? msg.substring(0, nl) : msg;
    }

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", false);
        out.put("status", 400);
        out.put("error", message == null ? "请求不合法" : message);
        out.put("module", MODULE);
        return ResponseEntity.badRequest().body(out);
    }
}
