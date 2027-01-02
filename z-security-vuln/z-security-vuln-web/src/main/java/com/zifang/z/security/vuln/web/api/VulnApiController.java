package com.zifang.z.security.vuln.web.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.vuln.core.domain.Asset;
import com.zifang.z.security.vuln.core.domain.Finding;
import com.zifang.z.security.vuln.core.domain.RemediationStatus;
import com.zifang.z.security.vuln.core.domain.SlaPolicy;
import com.zifang.z.security.vuln.core.domain.Vulnerability;
import com.zifang.z.security.vuln.core.domain.VulnCatalog;
import com.zifang.z.security.vuln.core.domain.VulnReport;
import com.zifang.z.security.vuln.core.engine.VulnerabilityEngine;
import com.zifang.z.security.vuln.core.engine.VulnYamlLoader;
import com.zifang.z.security.vuln.core.report.MarkdownReportWriter;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 脆弱性管理管控面 REST 端点。
 *
 * <p>基于内置目录（漏洞目录 + 资产目录）与样例 findings 做处置闭环推演：
 * 注册校验 → 状态机迁移 → SLA/逾期/例外到期/待复测/高优先/未定级 → Markdown 报告。
 * <b>不落库、不写盘、不联网</b>；状态迁移只改进程内内存态（重启即回到内置样例）。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/vuln")
public class VulnApiController {

    /** 模块名（错误体/健康检查回显）。 */
    static final String MODULE = "z-security-vuln";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final VulnerabilityEngine engine;
    private final VulnCatalog catalog;
    private final SlaPolicy slaPolicy;
    private final MarkdownReportWriter markdownReportWriter;

    /** 内存态 findings 仓库（findingId → finding，保持插入顺序）。 */
    private final Map<String, Finding> findings = new LinkedHashMap<>();

    public VulnApiController(VulnerabilityEngine engine, VulnCatalog catalog, SlaPolicy slaPolicy,
                             MarkdownReportWriter markdownReportWriter) {
        this.engine = engine;
        this.catalog = catalog;
        this.slaPolicy = slaPolicy;
        this.markdownReportWriter = markdownReportWriter;
        // 内置样例 findings 按「快照参照时刻」登记校验（F-004 的例外在快照时刻尚未到期，之后才到期）。
        for (Finding f : VulnYamlLoader.builtinFindings()) {
            findings.put(f.findingId(), engine.register(catalog, f, VulnYamlLoader.BUILTIN_SNAPSHOT_AT));
        }
    }

    /** 健康检查。 */
    @GetMapping("/health")
    public Map<String, Object> health() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "UP");
        out.put("module", MODULE);
        return out;
    }

    /** 内置样例：漏洞目录 + 资产目录 + SLA 策略 + findings 视图（按当前时刻评估）。 */
    @GetMapping("/sample")
    public synchronized Map<String, Object> sample() {
        Instant now = Instant.now();
        VulnReport report = engine.evaluate(catalog, new ArrayList<>(findings.values()), now);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("vulns", vulnMaps());
        out.put("assets", assetMaps());
        out.put("slaPolicy", slaPolicyMap());
        out.put("findings", report.findings());
        out.put("summary", summaryOf(report));
        out.put("sla", report.sla());
        out.put("evaluatedAt", now.toString());
        return out;
    }

    /**
     * 评估：请求体可空（空 ⇒ 用内置样例 findings），或 {@code {"findings":[...]}}。
     *
     * <p>非法 JSON / 顶层非对象 / 缺 findings 数组 / 未知资产或漏洞 id / 例外到期时间不合法 ⇒ 400 + 错误体。
     */
    @PostMapping("/evaluate")
    public synchronized ResponseEntity<Map<String, Object>> evaluate(@RequestBody(required = false) String body) {
        Instant now = Instant.now();
        List<Finding> input;
        if (body == null || body.isBlank()) {
            input = new ArrayList<>(findings.values());
        } else {
            JsonNode root;
            try {
                root = MAPPER.readTree(body);
            } catch (Exception e) {
                return badRequest("请求体 JSON 解析失败: " + rootMessage(e));
            }
            if (root == null || !root.isObject()) {
                return badRequest("请求体顶层必须是对象，例如 {\"findings\":[...]}");
            }
            JsonNode arr = root.get("findings");
            if (arr == null || !arr.isArray()) {
                return badRequest("请求体必须包含 findings 数组（或留空使用内置样例 findings）");
            }
            try {
                input = parseFindings(arr, now);
            } catch (IllegalArgumentException e) {
                return badRequest(e.getMessage() == null ? "findings 不合法" : e.getMessage());
            } catch (RuntimeException e) {
                return badRequest("findings 解析失败: " + rootMessage(e));
            }
        }

        VulnReport report;
        try {
            report = engine.evaluate(catalog, input, now);
        } catch (IllegalArgumentException e) {
            return badRequest(e.getMessage());
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("summary", summaryOf(report));
        out.put("overdue", report.overdue());
        out.put("acceptanceExpired", report.acceptanceExpired());
        out.put("pendingVerify", report.pendingVerify());
        out.put("highPriority", report.highPriority());
        out.put("unrated", report.unrated());
        out.put("findings", report.findings());
        out.put("byOwner", report.byOwner());
        out.put("sla", report.sla());
        out.put("reportMarkdown", markdownReportWriter.write(report));
        return ResponseEntity.ok(out);
    }

    /**
     * 状态迁移：{@code {"findingId":..,"to":"VERIFIED","at":"ISO 时间或省略=now","note":".."}}。
     *
     * <p>非法迁移（例如 FIXED 直接 → CLOSED）⇒ 400，错误体里带回引擎的拒绝原因。
     */
    @PostMapping("/transition")
    public synchronized ResponseEntity<Map<String, Object>> transition(@RequestBody(required = false) String body) {
        if (body == null || body.isBlank()) {
            return badRequest("请求体不能为空：需要 {\"findingId\":..,\"to\":..}");
        }
        JsonNode root;
        try {
            root = MAPPER.readTree(body);
        } catch (Exception e) {
            return badRequest("请求体 JSON 解析失败: " + rootMessage(e));
        }
        if (root == null || !root.isObject()) {
            return badRequest("请求体顶层必须是对象");
        }
        String findingId = text(root, "findingId");
        if (findingId == null || findingId.isBlank()) {
            return badRequest("缺少 findingId");
        }
        String toText = text(root, "to");
        if (toText == null || toText.isBlank()) {
            return badRequest("缺少目标状态 to");
        }
        RemediationStatus to;
        try {
            to = RemediationStatus.valueOf(toText.trim());
        } catch (IllegalArgumentException e) {
            return badRequest("非法目标状态 to: " + toText);
        }
        Instant at;
        try {
            at = parseInstantField(root, "at");
        } catch (IllegalArgumentException e) {
            return badRequest(e.getMessage());
        }
        if (at == null) {
            at = Instant.now();
        }
        String note = text(root, "note");

        Finding current = findings.get(findingId);
        if (current == null) {
            return badRequest("未找到 finding: " + findingId);
        }
        Finding next;
        try {
            next = engine.transition(catalog, current, to, at, note);
        } catch (IllegalStateException | IllegalArgumentException e) {
            return badRequest(e.getMessage());
        }
        findings.put(findingId, next);

        VulnReport single = engine.evaluate(catalog, List.of(next), Instant.now());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("finding", single.findings().get(0));
        return ResponseEntity.ok(out);
    }

    // ------------------------------------------------------------------ helpers

    private List<Finding> parseFindings(JsonNode arr, Instant now) {
        List<Finding> out = new ArrayList<>();
        Set<String> ids = new HashSet<>();
        for (JsonNode n : arr) {
            if (n == null || !n.isObject()) {
                throw new IllegalArgumentException("findings 数组元素必须是对象");
            }
            String findingId = requiredText(n, "findingId");
            if (!ids.add(findingId)) {
                throw new IllegalArgumentException("findingId 重复: " + findingId);
            }
            String vulnId = requiredText(n, "vulnId");
            String assetId = requiredText(n, "assetId");
            String statusText = requiredText(n, "status");
            RemediationStatus status;
            try {
                status = RemediationStatus.valueOf(statusText.trim());
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("非法处置状态 status: " + statusText + "（finding " + findingId + "）");
            }
            Finding f = new Finding(
                    findingId, vulnId, assetId, status,
                    parseInstantField(n, "detectedAt"),
                    parseInstantField(n, "dueAt"),
                    parseInstantField(n, "remediatedAt"),
                    parseInstantField(n, "verifiedAt"),
                    parseInstantField(n, "acceptedUntil"),
                    text(n, "acceptedReason"),
                    text(n, "falsePositiveReason"),
                    text(n, "note"));
            if (f.detectedAt() == null) {
                throw new IllegalArgumentException("缺少必填时间字段 detectedAt（finding " + findingId + "）");
            }
            // 注册校验：资产/漏洞必须存在于目录；ACCEPTED_RISK 必须带未来 acceptedUntil；FALSE_POSITIVE 必须带原因
            out.add(engine.register(catalog, f, now));
        }
        return out;
    }

    private List<Map<String, Object>> vulnMaps() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Vulnerability v : catalog.vulnerabilities()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("vulnId", v.vulnId());
            m.put("cwe", v.cwe());
            m.put("title", v.title());
            m.put("cvss", v.cvss());
            m.put("severity", v.severity().name());
            m.put("severityLabel", v.severity().label());
            m.put("kev", v.kev());
            m.put("exploitAvailable", v.exploitAvailable());
            m.put("publishedAt", v.publishedAt());
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> assetMaps() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Asset a : catalog.assets()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("assetId", a.assetId());
            m.put("name", a.name());
            m.put("owner", a.owner());
            m.put("criticality", a.criticality().name());
            m.put("internetExposed", a.internetExposed());
            m.put("zone", a.zone());
            out.add(m);
        }
        return out;
    }

    private Map<String, Object> slaPolicyMap() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("days", slaPolicy.table());
        out.put("shortenRule", slaPolicy.shortenRule());
        return out;
    }

    private static Map<String, Object> summaryOf(VulnReport report) {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("total", report.total());
        s.put("overdue", report.overdueCount());
        s.put("acceptanceExpired", report.acceptanceExpiredCount());
        s.put("pendingVerify", report.pendingVerifyCount());
        s.put("highPriority", report.highPriorityCount());
        s.put("unrated", report.unratedCount());
        s.put("slaRate", report.sla().rate());
        return s;
    }

    private static String requiredText(JsonNode node, String field) {
        String v = text(node, field);
        if (v == null || v.isBlank()) {
            throw new IllegalArgumentException("缺少必填字段 " + field);
        }
        return v;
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

    private static Instant parseInstantField(JsonNode node, String field) {
        String raw = text(node, field);
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String s = raw.trim();
        try {
            return Instant.parse(s);
        } catch (DateTimeParseException ignored) {
            // 继续尝试带偏移的 ISO 时间
        }
        try {
            return OffsetDateTime.parse(s).toInstant();
        } catch (DateTimeParseException ignored) {
            // 继续尝试纯日期
        }
        try {
            return LocalDate.parse(s).atStartOfDay().toInstant(ZoneOffset.UTC);
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("时间字段 " + field + " 不是合法 ISO-8601: " + raw);
        }
    }

    private static String rootMessage(Throwable e) {
        Throwable cause = e.getCause();
        String msg = cause != null && cause.getMessage() != null ? cause.getMessage() : e.getMessage();
        if (msg == null) {
            return e.getClass().getSimpleName();
        }
        // 只取首行，避免把 Jackson 的长堆栈上下文塞进错误体
        int nl = msg.indexOf('\n');
        return nl > 0 ? msg.substring(0, nl) : msg;
    }

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", 400);
        out.put("error", message == null ? "请求不合法" : message);
        out.put("module", MODULE);
        return ResponseEntity.badRequest().body(out);
    }
}
