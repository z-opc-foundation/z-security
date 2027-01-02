package com.zifang.z.security.redteam.web.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.redteam.core.domain.PurpleTeamReport;
import com.zifang.z.security.redteam.core.engine.CapabilityCatalog;
import com.zifang.z.security.redteam.core.engine.PurpleTeamEngine;
import com.zifang.z.security.redteam.core.engine.ThreatProfileCatalog;
import com.zifang.z.security.redteam.core.report.BacklogCsvWriter;
import com.zifang.z.security.redteam.core.report.MarkdownReportWriter;
import org.springframework.http.ResponseEntity;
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
 * 紫队覆盖度管控面 REST 端点。
 *
 * <p>全部只读推演：画像 / 假设 / 技术 / 能力目录来自内置 YAML，
 * 评估走 {@link PurpleTeamEngine}（只推演不攻击），不产生任何副作用。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/redteam")
public class RedteamApiController {

    private final ThreatProfileCatalog profileCatalog;
    private final CapabilityCatalog capabilityCatalog;
    private final PurpleTeamEngine purpleTeamEngine;
    private final MarkdownReportWriter markdownReportWriter;
    private final BacklogCsvWriter backlogCsvWriter;
    private final ObjectMapper objectMapper;

    public RedteamApiController(ThreatProfileCatalog profileCatalog,
                                CapabilityCatalog capabilityCatalog,
                                PurpleTeamEngine purpleTeamEngine,
                                MarkdownReportWriter markdownReportWriter,
                                BacklogCsvWriter backlogCsvWriter,
                                ObjectMapper objectMapper) {
        this.profileCatalog = profileCatalog;
        this.capabilityCatalog = capabilityCatalog;
        this.purpleTeamEngine = purpleTeamEngine;
        this.markdownReportWriter = markdownReportWriter;
        this.backlogCsvWriter = backlogCsvWriter;
        this.objectMapper = objectMapper;
    }

    /** 健康检查。 */
    @GetMapping("/health")
    public Map<String, Object> health() {
        return Map.of("status", "UP", "module", "z-security-redteam");
    }

    /** 威胁画像 + 假设 + ATT&CK 技术 + 我方检测能力登记。 */
    @GetMapping("/profiles")
    public Map<String, Object> profiles() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("profiles", profileCatalog.profiles());
        out.put("hypotheses", profileCatalog.hypotheses());
        out.put("techniques", profileCatalog.techniques());
        out.put("capabilities", capabilityCatalog.capabilities());

        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("profiles", profileCatalog.profileCount());
        counts.put("hypotheses", profileCatalog.hypothesisCount());
        counts.put("techniques", profileCatalog.techniqueCount());
        counts.put("capabilities", capabilityCatalog.size());
        out.put("summary", counts);
        return out;
    }

    /**
     * 跑紫队评估。
     *
     * <p>请求体可选：{@code {"hypothesisId":"HYP-RANSOM-001"}} 评估单个假设；
     * 空体或 {@code {}} 评估全部内置假设。返回每个假设的完整报告、缺口优先 Markdown 与待办 CSV。
     */
    @PostMapping("/evaluate")
    public ResponseEntity<Map<String, Object>> evaluate(@RequestBody(required = false) String body) {
        try {
            String hypothesisId = parseHypothesisId(body);
            List<PurpleTeamReport> reports = hypothesisId == null
                    ? purpleTeamEngine.evaluateAll()
                    : List.of(purpleTeamEngine.evaluate(hypothesisId));

            List<Map<String, Object>> items = new ArrayList<>();
            for (PurpleTeamReport report : reports) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("report", report);
                item.put("markdown", markdownReportWriter.write(report));
                item.put("backlogCsv", backlogCsvWriter.write(report.backlog()));
                items.add(item);
            }

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("count", items.size());
            out.put("reports", items);
            return ResponseEntity.ok(out);
        } catch (JsonProcessingException e) {
            return badRequest("请求体不是合法 JSON: " + e.getOriginalMessage());
        } catch (IllegalArgumentException e) {
            return badRequest(e.getMessage() == null ? "参数不合法" : e.getMessage());
        }
    }

    private String parseHypothesisId(String body) throws JsonProcessingException {
        if (body == null || body.isBlank()) {
            return null;
        }
        JsonNode node = objectMapper.readTree(body);
        if (node == null || node.isNull() || (node.isObject() && node.isEmpty())) {
            return null;
        }
        if (!node.isObject()) {
            throw new IllegalArgumentException("请求体必须是 JSON 对象，如 {\"hypothesisId\":\"HYP-RANSOM-001\"}");
        }
        JsonNode id = node.get("hypothesisId");
        if (id == null || id.isNull()) {
            return null;
        }
        if (!id.isTextual() || id.asText().isBlank()) {
            throw new IllegalArgumentException("hypothesisId 必须是非空字符串");
        }
        return id.asText().trim();
    }

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("error", message);
        out.put("module", "z-security-redteam");
        return ResponseEntity.badRequest().body(out);
    }
}
