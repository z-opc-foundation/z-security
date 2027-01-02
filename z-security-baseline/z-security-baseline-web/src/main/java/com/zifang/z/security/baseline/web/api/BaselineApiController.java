package com.zifang.z.security.baseline.web.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.baseline.core.domain.BaselineReport;
import com.zifang.z.security.baseline.core.domain.BaselineRule;
import com.zifang.z.security.baseline.core.domain.CheckStatus;
import com.zifang.z.security.baseline.core.domain.Finding;
import com.zifang.z.security.baseline.core.domain.OsFamily;
import com.zifang.z.security.baseline.core.engine.BaselineEngine;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 基线管控面端点（前缀 {@code /api/baseline}）。
 *
 * <p>只读 + 评估：{@code /rules} 列出引擎装载的内置规则，{@code /evaluate} 用自动装配的
 * {@link BaselineEngine}（默认本机只读探针）真实扫描并返回报告 + findings。
 * 本控制器不写文件、不改系统；错误输入一律 400 + 错误体，不抛 500 堆栈。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/baseline")
public class BaselineApiController {

    private final BaselineEngine engine;
    private final ObjectMapper mapper = new ObjectMapper();

    public BaselineApiController(BaselineEngine engine) {
        this.engine = engine;
    }

    /** 健康检查。 */
    @GetMapping("/health")
    public Map<String, Object> health() {
        return Map.of("status", "UP", "module", "z-security-baseline");
    }

    /**
     * 规则列表（可按 OS 过滤：{@code ?os=linux|macos|windows}）。
     */
    @GetMapping("/rules")
    public ResponseEntity<Map<String, Object>> rules(@RequestParam(name = "os", required = false) String os) {
        OsFamily filter = null;
        if (os != null && !os.isBlank()) {
            try {
                filter = OsFamily.fromKey(os.trim());
            } catch (IllegalArgumentException e) {
                return badRequest(e.getMessage());
            }
        }
        final OsFamily osFilter = filter;
        List<BaselineRule> rules = engine.rules().stream()
                .filter(rule -> osFilter == null || rule.os() == osFilter)
                .toList();

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", true);
        body.put("os", filter == null ? null : filter.key());
        body.put("count", rules.size());
        body.put("items", rules.stream().map(this::ruleToMap).toList());
        return ResponseEntity.ok(body);
    }

    /**
     * 执行一次基线评估。
     *
     * <p>请求体可省略（空体 / 空串 ⇒ {@code scanCurrentHost()} 扫描本机当前 OS）；
     * 也可传 {@code {"os":"linux"}} 指定 OS 族规则。
     */
    @PostMapping("/evaluate")
    public ResponseEntity<Map<String, Object>> evaluate(@RequestBody(required = false) String rawBody) {
        OsFamily target = null;
        if (rawBody != null && !rawBody.isBlank()) {
            try {
                JsonNode node = mapper.readTree(rawBody);
                if (node == null || !node.isObject()) {
                    return badRequest("请求体必须是 JSON 对象，如 {\"os\":\"linux\"}");
                }
                JsonNode osNode = node.get("os");
                if (osNode != null && !osNode.isNull()) {
                    if (!osNode.isTextual()) {
                        return badRequest("字段 os 必须是字符串（linux / macos / windows）");
                    }
                    if (!osNode.asText().isBlank()) {
                        target = OsFamily.fromKey(osNode.asText().trim());
                    }
                }
            } catch (JsonProcessingException e) {
                return badRequest("请求体不是合法 JSON: " + e.getOriginalMessage());
            } catch (IllegalArgumentException e) {
                return badRequest(e.getMessage());
            }
        }
        BaselineReport report = target == null ? engine.scanCurrentHost() : engine.scan(target);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", true);
        body.put("target", report.target());
        body.put("score", report.score());
        body.put("grade", report.grade());
        body.put("total", report.total());
        body.put("failed", report.failed());
        body.put("unknown", report.unknown());
        body.put("highestFailedSeverity", report.highestFailedSeverity() == null
                ? null : report.highestFailedSeverity().name());
        body.put("statusCounts", statusCounts(report));
        body.put("findings", report.findings().stream().map(this::findingToMap).toList());
        return ResponseEntity.ok(body);
    }

    private Map<String, Object> statusCounts(BaselineReport report) {
        Map<String, Object> counts = new LinkedHashMap<>();
        for (CheckStatus status : CheckStatus.values()) {
            counts.put(status.name(), report.statusCounts().getOrDefault(status, 0));
        }
        return counts;
    }

    private Map<String, Object> ruleToMap(BaselineRule rule) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("id", rule.id());
        item.put("title", rule.title());
        item.put("os", rule.os().key());
        item.put("severity", rule.severity().name());
        item.put("category", rule.category());
        item.put("kind", rule.kind().name());
        item.put("target", rule.target());
        item.put("expect", rule.expect());
        item.put("remediation", rule.remediation());
        item.put("references", rule.references());
        return item;
    }

    private Map<String, Object> findingToMap(Finding finding) {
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

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", false);
        body.put("error", message);
        return ResponseEntity.badRequest().body(body);
    }
}
