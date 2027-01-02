package com.zifang.z.security.network.web.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.security.network.core.domain.AuditFinding;
import com.zifang.z.security.network.core.domain.ExposureEntry;
import com.zifang.z.security.network.core.domain.MatchResult;
import com.zifang.z.security.network.core.domain.NetworkAuditReport;
import com.zifang.z.security.network.core.domain.NetworkSample;
import com.zifang.z.security.network.core.domain.Protocol;
import com.zifang.z.security.network.core.domain.Ruleset;
import com.zifang.z.security.network.core.domain.SegmentationPolicy;
import com.zifang.z.security.network.core.engine.FirewallAuditor;
import com.zifang.z.security.network.core.engine.NetworkSampleLoader;
import com.zifang.z.security.network.core.engine.NetworkSpecParser;
import com.zifang.z.security.network.core.report.MarkdownReportWriter;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;
import com.zifang.util.core.lang.StringUtil;

/**
 * 网络安全策略审计管控面 REST 端点。
 *
 * <p>只读推演：样例规则表 / 分段策略来自内置资源，审计走
 * {@link FirewallAuditor}（纯内存计算，不写盘、不联网、不主动探测可达性）。
 * 暴露面结论均为规则推断（inferred=true），不是实测结果。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/api/network")
public class NetworkApiController {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final FirewallAuditor auditor;
    private final NetworkSampleLoader sampleLoader;
    private final MarkdownReportWriter markdownReportWriter;

    public NetworkApiController(FirewallAuditor auditor,
                                NetworkSampleLoader sampleLoader,
                                MarkdownReportWriter markdownReportWriter) {
        this.auditor = auditor;
        this.sampleLoader = sampleLoader;
        this.markdownReportWriter = markdownReportWriter;
    }

    @GetMapping("/health")
    public Map<String, Object> health() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "UP");
        body.put("module", "z-security-network");
        return body;
    }

    @GetMapping("/sample")
    public Map<String, Object> sample() {
        Map<String, Object> zones = sampleLoader.zonesMap();
        Map<String, Object> rules = sampleLoader.rulesMap();
        Map<String, Object> segmentation = sampleLoader.segmentationMap();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", true);
        body.put("zones", zones.get("zones"));
        body.put("defaultPolicy", rules.get("defaultPolicy"));
        body.put("rules", rules.get("rules"));
        body.put("segmentation", segmentation);
        return body;
    }

    @PostMapping("/audit")
    public ResponseEntity<Map<String, Object>> audit(@RequestBody(required = false) String rawBody) {
        try {
            NetworkSample sample = sampleLoader.load();
            Ruleset ruleset = sample.ruleset();
            SegmentationPolicy segmentation = sample.segmentation();
            if (rawBody != null && !rawBody.isBlank()) {
                Map<String, Object> request = MAPPER.readValue(rawBody, new TypeReference<>() {
                });
                if (request == null) {
                    return badRequest("请求体必须是 JSON 对象");
                }
                if (request.containsKey("rules")) {
                    Map<String, Object> rulesRoot = new LinkedHashMap<>(request);
                    if (!rulesRoot.containsKey("zones")) {
                        rulesRoot.put("zones", sampleLoader.zonesMap().get("zones"));
                    }
                    ruleset = NetworkSpecParser.parseRuleset(rulesRoot);
                }
                if (request.containsKey("segmentation")) {
                    segmentation = NetworkSpecParser.parseSegmentation(request.get("segmentation"));
                }
            }
            NetworkAuditReport report = auditor.audit(ruleset, segmentation);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("ok", true);
            body.put("summary", report.summaryView());
            body.put("findings", report.findings().stream().map(AuditFinding::toView).toList());
            body.put("exposure", report.exposure().stream().map(ExposureEntry::toView).toList());
            body.put("markdown", markdownReportWriter.write(report));
            return ResponseEntity.ok(body);
        } catch (JsonProcessingException e) {
            return badRequest("请求体不是合法 JSON：" + e.getOriginalMessage());
        } catch (IllegalArgumentException e) {
            return badRequest(e.getMessage());
        }
    }

    @PostMapping("/match")
    public ResponseEntity<Map<String, Object>> match(@RequestBody(required = false) Map<String, Object> request) {
        if (request == null) {
            return badRequest("请求体不能为空");
        }
        try {
            String srcIp = text(request.get("src"));
            String dstIp = text(request.get("dst"));
            if (srcIp == null || dstIp == null) {
                return badRequest("缺少 src 或 dst");
            }
            String protocolText = text(request.get("protocol"));
            Protocol protocol = Protocol.parse(protocolText == null ? "TCP" : protocolText);
            String portText = text(request.get("port"));
            if (portText == null) {
                return badRequest("缺少 port");
            }
            int port;
            try {
                port = Integer.parseInt(portText.trim());
            } catch (NumberFormatException e) {
                return badRequest("port 必须是整数：" + portText);
            }
            MatchResult result = auditor.match(sampleLoader.load().ruleset(), srcIp, dstIp, protocol, port);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("ok", true);
            body.putAll(result.toView());
            return ResponseEntity.ok(body);
        } catch (IllegalArgumentException e) {
            return badRequest(e.getMessage());
        }
    }

    private static String text(Object value) {
        return StringUtil.trimToNull(StringUtil.toString(value));
    }

    private static ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", false);
        body.put("error", message == null || message.isBlank() ? "请求不合法" : message);
        return ResponseEntity.badRequest().body(body);
    }
}
