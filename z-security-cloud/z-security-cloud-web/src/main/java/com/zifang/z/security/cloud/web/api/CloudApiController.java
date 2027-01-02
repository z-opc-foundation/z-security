package com.zifang.z.security.cloud.web.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.cloud.core.domain.AuditEntry;
import com.zifang.z.security.cloud.core.domain.CheckFinding;
import com.zifang.z.security.cloud.core.domain.CloudAuditReport;
import com.zifang.z.security.cloud.core.domain.CloudSample;
import com.zifang.z.security.cloud.core.domain.CloudSnapshot;
import com.zifang.z.security.cloud.core.domain.ExposurePath;
import com.zifang.z.security.cloud.core.domain.IamPrincipal;
import com.zifang.z.security.cloud.core.engine.CiemAnalyzer;
import com.zifang.z.security.cloud.core.engine.CloudAuditor;
import com.zifang.z.security.cloud.core.engine.CloudSampleLoader;
import com.zifang.z.security.cloud.core.engine.CloudSpecParser;
import com.zifang.z.security.cloud.core.report.MarkdownReportWriter;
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
 * 云安全态势与权限治理管控面 REST 端点（前缀 {@code /api/cloud}）。
 *
 * <p>只读快照推演：不连任何云 API、不主动探测、不回写。请求体非法（非法 JSON / 缺资源类型 /
 * 重复资源 id / 非法 CIDR 或端口）一律 400 + {@code {ok:false,error:"..."}}；不静默跳过坏数据。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/cloud")
public class CloudApiController {

    /** 模块名（错误体 / 健康检查回显）。 */
    static final String MODULE = "z-security-cloud";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final CloudAuditor auditor;
    private final CiemAnalyzer ciemAnalyzer;
    private final CloudSampleLoader sampleLoader;
    private final MarkdownReportWriter markdownReportWriter;

    public CloudApiController(CloudAuditor auditor, CiemAnalyzer ciemAnalyzer,
                              CloudSampleLoader sampleLoader, MarkdownReportWriter markdownReportWriter) {
        this.auditor = auditor;
        this.ciemAnalyzer = ciemAnalyzer;
        this.sampleLoader = sampleLoader;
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

    /** 内置样例：原始快照 + 调用记录 + 计数视图。 */
    @GetMapping("/sample")
    public Map<String, Object> sample() {
        CloudSample sample = sampleLoader.load();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("snapshot", sample.rawSnapshotMap());
        out.put("usage", sample.rawUsageMap());
        out.put("counts", Map.of(
                "resources", sample.resourceCount(),
                "usagePrincipals", sample.usagePrincipals(),
                "usageActions", sample.usageActions()));
        return out;
    }

    /**
     * 审计：请求体可空（空 ⇒ 审计内置样例），或
     * {@code {"snapshot":{"resources":[...]}, "usage":{...}}}。
     *
     * <p>非法 JSON / 顶层非对象 / 缺 resources / 坏资源 / 非法 CIDR ⇒ 400 + 错误体。
     */
    @PostMapping("/audit")
    public ResponseEntity<Map<String, Object>> audit(@RequestBody(required = false) String body) {
        CloudSnapshot snapshot;
        if (body == null || body.isBlank()) {
            snapshot = sampleLoader.load().snapshot();
        } else {
            JsonNode root;
            try {
                root = MAPPER.readTree(body);
            } catch (Exception e) {
                return badRequest("请求体 JSON 解析失败: " + rootMessage(e));
            }
            if (root == null || !root.isObject()) {
                return badRequest("请求体顶层必须是对象，例如 {\"snapshot\":{\"resources\":[...]}}");
            }
            JsonNode snapshotNode = root.get("snapshot");
            if (snapshotNode == null || snapshotNode.isNull()) {
                return badRequest("请求体必须包含 snapshot 对象（含 resources 数组），或留空使用内置样例");
            }
            try {
                @SuppressWarnings("unchecked")
                Map<String, Object> snapshotMap = MAPPER.convertValue(snapshotNode, Map.class);
                if (snapshotMap == null) {
                    return badRequest("snapshot 必须是对象");
                }
                if (!snapshotMap.containsKey("usage") && root.has("usage") && !root.get("usage").isNull()) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> usageMap = MAPPER.convertValue(root.get("usage"), Map.class);
                    snapshotMap = new LinkedHashMap<>(snapshotMap);
                    snapshotMap.put("usage", usageMap);
                }
                snapshot = CloudSpecParser.parseSnapshot(snapshotMap);
            } catch (IllegalArgumentException e) {
                return badRequest(e.getMessage());
            } catch (RuntimeException e) {
                return badRequest("snapshot 解析失败: " + rootMessage(e));
            }
        }

        CloudAuditReport report = auditor.audit(snapshot);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("summary", report.summaryView());
        out.put("findings", views(report.findings()));
        out.put("checks", entryViews(report.entries()));
        out.put("passed", entryViews(report.passed()));
        out.put("unknownItems", entryViews(report.unknownItems()));
        out.put("exposurePaths", pathViews(report.exposurePaths()));
        out.put("ciem", report.ciem());
        out.put("markdown", markdownReportWriter.write(report));
        return ResponseEntity.ok(out);
    }

    /**
     * CIEM 权限分析（单独端点）：请求体 {@code {"resources":[...], "usage":{...}}}（type=IAM 的资源）
     * 或 {@code {"principals":[...]}}（同资源结构的 IAM 声明）。空体 ⇒ 分析内置样例。
     */
    @PostMapping("/ciem/analyze")
    public ResponseEntity<Map<String, Object>> ciemAnalyze(@RequestBody(required = false) String body) {
        List<IamPrincipal> principals = new ArrayList<>();
        Map<String, List<String>> usage = Map.of();
        boolean usagePresent = false;
        if (body == null || body.isBlank()) {
            CloudSnapshot snapshot = sampleLoader.load().snapshot();
            for (var r : snapshot.resources()) {
                if (r.type() == com.zifang.z.security.cloud.core.domain.ResourceType.IAM) {
                    principals.add(CloudSpecParser.parsePrincipal(r));
                }
            }
            usage = snapshot.usage();
            usagePresent = snapshot.usagePresent();
        } else {
            JsonNode root;
            try {
                root = MAPPER.readTree(body);
            } catch (Exception e) {
                return badRequest("请求体 JSON 解析失败: " + rootMessage(e));
            }
            if (root == null || !root.isObject()) {
                return badRequest("请求体顶层必须是对象，例如 {\"principals\":[...]}");
            }
            JsonNode listNode = root.has("principals") ? root.get("principals") : root.get("resources");
            if (listNode == null || !listNode.isArray()) {
                return badRequest("请求体必须包含 principals 或 resources 数组（或留空使用内置样例）");
            }
            try {
                @SuppressWarnings("unchecked")
                List<Map<String, Object>> rows = MAPPER.convertValue(listNode, List.class);
                Map<String, Object> snapshotMap = new LinkedHashMap<>();
                snapshotMap.put("resources", rows);
                if (root.has("usage") && !root.get("usage").isNull()) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> usageMap = MAPPER.convertValue(root.get("usage"), Map.class);
                    snapshotMap.put("usage", usageMap);
                }
                CloudSnapshot snapshot = CloudSpecParser.parseSnapshot(snapshotMap);
                for (var r : snapshot.resources()) {
                    if (r.type() == com.zifang.z.security.cloud.core.domain.ResourceType.IAM) {
                        principals.add(CloudSpecParser.parsePrincipal(r));
                    }
                }
                usage = snapshot.usage();
                usagePresent = snapshot.usagePresent();
            } catch (IllegalArgumentException e) {
                return badRequest(e.getMessage());
            } catch (RuntimeException e) {
                return badRequest("principals 解析失败: " + rootMessage(e));
            }
        }
        CiemAnalyzer.Analysis analysis = ciemAnalyzer.analyze(principals, usage, usagePresent);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("ciem", analysis.toView());
        out.put("entries", entryViews(analysis.entries()));
        return ResponseEntity.ok(out);
    }

    // ------------------------------------------------------------------ helpers

    private static List<Map<String, Object>> views(List<CheckFinding> findings) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (CheckFinding f : findings) {
            out.add(f.toView());
        }
        return out;
    }

    private static List<Map<String, Object>> entryViews(List<AuditEntry> entries) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (AuditEntry e : entries) {
            out.add(e.toView());
        }
        return out;
    }

    private static List<Map<String, Object>> pathViews(List<ExposurePath> paths) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (ExposurePath p : paths) {
            out.add(p.toView());
        }
        return out;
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
