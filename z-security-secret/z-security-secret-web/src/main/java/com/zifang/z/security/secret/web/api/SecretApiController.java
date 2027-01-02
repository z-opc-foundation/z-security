package com.zifang.z.security.secret.web.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.secret.core.domain.AllowlistPolicy;
import com.zifang.z.security.secret.core.domain.Certainty;
import com.zifang.z.security.secret.core.domain.ScanReport;
import com.zifang.z.security.secret.core.domain.ScanTarget;
import com.zifang.z.security.secret.core.domain.SecretRule;
import com.zifang.z.security.secret.core.domain.SourceType;
import com.zifang.z.security.secret.core.engine.RuleCatalog;
import com.zifang.z.security.secret.core.engine.SampleTargetsLoader;
import com.zifang.z.security.secret.core.engine.SecretMasker;
import com.zifang.z.security.secret.core.engine.SecretScanEngine;
import com.zifang.z.security.secret.core.report.JsonReportWriter;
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
 * 凭据泄露检测管控面 REST 端点。
 *
 * <p>只读推演：规则库 / 内置样例来自内置资源，扫描走 {@link SecretScanEngine}
 * （纯内存计算，不写盘、不持久化、不联网）。
 *
 * <p><b>安全卫生</b>：任何响应都不回显凭据原文——finding 只给 {@code maskedValue} /
 * {@code contextMasked} / {@code fingerprint}；{@code /sample} 不给 content 原文；
 * 错误体不回显请求体内容。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/secret")
public class SecretApiController {

    /** 模块名。 */
    static final String MODULE = "z-security-secret";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final SecretScanEngine engine;
    private final RuleCatalog ruleCatalog;
    private final AllowlistPolicy allowlistPolicy;

    public SecretApiController(SecretScanEngine engine, RuleCatalog ruleCatalog, AllowlistPolicy allowlistPolicy) {
        this.engine = engine;
        this.ruleCatalog = ruleCatalog;
        this.allowlistPolicy = allowlistPolicy;
    }

    /** 健康检查。 */
    @GetMapping("/health")
    public Map<String, Object> health() {
        return Map.of("status", "UP", "module", MODULE);
    }

    /** 规则清单：id/name/kind/severity/enabled/是否熵规则（regex 可回显，不含任何样例值）。 */
    @GetMapping("/rules")
    public Map<String, Object> rules() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (SecretRule rule : ruleCatalog.list()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("ruleId", rule.ruleId());
            item.put("name", rule.name());
            item.put("kind", rule.kind().name());
            item.put("severity", rule.severity().name());
            item.put("enabled", rule.enabled());
            item.put("entropyRule", rule.entropyRule());
            item.put("certainty", rule.entropyRule()
                    ? Certainty.SUSPECTED_ENTROPY.name() : Certainty.CONFIRMED_PATTERN.name());
            item.put("pattern", rule.pattern());
            item.put("entropyThreshold", rule.entropyThreshold());
            item.put("minLength", rule.minLength());
            out.add(item);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("rules", out);
        body.put("count", out.size());
        return body;
    }

    /** 内置扫描目标清单：只给 path/sourceType，**不给 content 原文**。 */
    @GetMapping("/sample")
    public Map<String, Object> sample() {
        List<Map<String, Object>> targets = new ArrayList<>();
        for (ScanTarget target : SampleTargetsLoader.builtin()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("path", target.path());
            item.put("sourceType", target.sourceType().name());
            targets.add(item);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("targets", targets);
        body.put("count", targets.size());
        return body;
    }

    /**
     * 扫描。
     *
     * <p>请求体为空 ⇒ 扫描内置样例；或 {@code {"targets":[{"path":"...","content":"...","sourceType":"..."}]}}；
     * 可选 {@code "ruleIds":["..."]} 限定只跑哪些规则。非法 JSON / 未知规则 / 字段不合法 ⇒ 400。
     */
    @PostMapping("/scan")
    public ResponseEntity<Map<String, Object>> scan(@RequestBody(required = false) String body) {
        List<ScanTarget> targets;
        List<SecretRule> rules = ruleCatalog.list();

        if (body == null || body.isBlank()) {
            targets = SampleTargetsLoader.builtin();
        } else {
            JsonNode root;
            try {
                root = MAPPER.readTree(body);
            } catch (JsonProcessingException e) {
                return badRequest("请求体不是合法 JSON");
            }
            if (root == null || !root.isObject()) {
                return badRequest("请求体顶层必须是 JSON 对象");
            }

            if (root.has("ruleIds")) {
                JsonNode ruleIds = root.get("ruleIds");
                if (!ruleIds.isArray()) {
                    return badRequest("ruleIds 必须是字符串数组");
                }
                if (ruleIds.isEmpty()) {
                    return badRequest("ruleIds 不能为空数组");
                }
                List<SecretRule> selected = new ArrayList<>();
                for (JsonNode idNode : ruleIds) {
                    if (!idNode.isTextual() || idNode.asText().isBlank()) {
                        return badRequest("ruleIds 必须是字符串数组");
                    }
                    String ruleId = idNode.asText().trim();
                    SecretRule rule = ruleCatalog.find(ruleId).orElse(null);
                    if (rule == null) {
                        return badRequest("未知规则: " + ruleId);
                    }
                    selected.add(rule);
                }
                rules = selected;
            }

            if (!root.has("targets")) {
                return badRequest("缺少 targets 列表（空请求体表示扫描内置样例）");
            }
            JsonNode targetsNode = root.get("targets");
            if (!targetsNode.isArray()) {
                return badRequest("targets 必须是数组");
            }
            List<ScanTarget> parsed = new ArrayList<>();
            int idx = 0;
            for (JsonNode node : targetsNode) {
                idx++;
                if (!node.isObject()) {
                    return badRequest("targets[" + (idx - 1) + "] 必须是对象");
                }
                JsonNode pathNode = node.get("path");
                if (pathNode == null || !pathNode.isTextual() || pathNode.asText().isBlank()) {
                    return badRequest("targets[" + (idx - 1) + "].path 必须是非空字符串");
                }
                JsonNode contentNode = node.get("content");
                if (contentNode == null || !contentNode.isTextual()) {
                    return badRequest("targets[" + (idx - 1) + "].content 必须是字符串");
                }
                SourceType sourceType = SourceType.FILE;
                if (node.has("sourceType") && !node.get("sourceType").isNull()) {
                    JsonNode stNode = node.get("sourceType");
                    if (!stNode.isTextual() || SourceType.parse(stNode.asText()) == null) {
                        return badRequest("targets[" + (idx - 1) + "].sourceType 非法（可选 FILE/CONFIG/ENV/LOG）");
                    }
                    sourceType = SourceType.parse(stNode.asText());
                }
                try {
                    parsed.add(new ScanTarget(pathNode.asText(), contentNode.asText(), sourceType));
                } catch (IllegalArgumentException e) {
                    return badRequest("targets[" + (idx - 1) + "] 不合法: " + e.getMessage());
                }
            }
            targets = parsed;
        }

        ScanReport report = engine.scan(targets, rules, allowlistPolicy);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("module", MODULE);
        out.put("gateVerdict", report.gateVerdict().name());
        out.put("gateLabel", report.gateVerdict().label());
        out.put("summary", JsonReportWriter.toSummaryMap(report));
        out.put("findings", JsonReportWriter.toFindingMaps(report.activeFindings()));
        out.put("ignored", JsonReportWriter.toFindingMaps(report.ignoredFindings()));
        out.put("targetCount", targets.size());
        out.put("ruleCount", rules.size());
        out.put("verifiedNotice", "结构命中，未联网验证有效性");
        return ResponseEntity.ok(out);
    }

    /**
     * 掩码演示：返回掩码与指纹（**不回显原文**）。
     */
    @PostMapping("/mask")
    public ResponseEntity<Map<String, Object>> mask(@RequestBody(required = false) String body) {
        if (body == null || body.isBlank()) {
            return badRequest("请求体不能为空：需要 {\"value\":\"...\"}");
        }
        JsonNode root;
        try {
            root = MAPPER.readTree(body);
        } catch (JsonProcessingException e) {
            return badRequest("请求体不是合法 JSON");
        }
        if (root == null || !root.isObject()) {
            return badRequest("请求体顶层必须是 JSON 对象");
        }
        JsonNode valueNode = root.get("value");
        if (valueNode == null || !valueNode.isTextual()) {
            return badRequest("缺少字符串字段 value");
        }
        String value = valueNode.asText();
        if (value.isEmpty()) {
            return badRequest("value 不能为空字符串");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("masked", SecretMasker.mask(value));
        out.put("fingerprint", SecretMasker.fingerprint(value));
        out.put("module", MODULE);
        return ResponseEntity.ok(out);
    }

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("error", message);
        out.put("module", MODULE);
        return ResponseEntity.badRequest().body(out);
    }
}
